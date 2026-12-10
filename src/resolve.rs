//! Host-name lookups for peer addresses (hub_resolve.c, hub_resolve.h;
//! 2.5.6, docs/plans/2026-12-07_hub_hostname_plan.md in ~/irchub).
//!
//! A peer address may be a host name.  A lookup blocks, and the dial, hub add
//! and network join all run on the event loop, so those lookups go to one
//! resolver thread: [`start`] queues a name, the thread looks it up, and the
//! core collects the answer with [`take`] on a later pass of the loop.  The
//! thread starts with the first lookup (a hub whose peers are all IP literals
//! never starts it) and never touches the hub state.
//!
//! -setup runs before the loop and asks with [`now`] (blocking).
//!
//! The outcome is one of a few fixed kinds, never the resolver's own text:
//! glibc and musl word it differently, and the C and Rust consoles must print
//! the same bytes.  std gives no error code for a failed lookup (only
//! "failed to lookup address information: <gai_strerror text>"), so the kind
//! is read from that text: glibc's and musl's words for EAI_NONAME /
//! EAI_NODATA and EAI_AGAIN; anything else is FAIL (ARCHITECTURE_RUST.md §7).

use std::net::ToSocketAddrs;
use std::sync::{Condvar, Mutex, OnceLock};

use crate::addr;
use crate::consts::{HUB_RESOLVE_JOBS, HUB_RESOLVE_MAX};

pub const OK: i32 = 0;
/// the name does not exist, or has no IPv4/IPv6 address
pub const NOHOST: i32 = 1;
/// no answer from DNS (a temporary failure)
pub const AGAIN: i32 = 2;
/// any other failure
pub const FAIL: i32 = 3;
/// the core gave up waiting (never the thread's answer)
pub const TIMEOUT: i32 = 4;

/// hub_resolve_result_t: one finished lookup.
#[derive(Clone, Debug, Default)]
pub struct Resolved {
    pub id: u64,
    pub name: String,
    pub err: i32,
    /// canonical IP texts, at most HUB_RESOLVE_MAX, in the resolver's order
    pub addr: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum St {
    #[default]
    Free,
    Queued,
    Running,
    Done,
}

#[derive(Default)]
struct Job {
    st: St,
    r: Resolved,
}

struct Shared {
    jobs: Vec<Job>,
    next_id: u64,
    started: bool,
}

fn shared() -> &'static (Mutex<Shared>, Condvar) {
    static S: OnceLock<(Mutex<Shared>, Condvar)> = OnceLock::new();
    S.get_or_init(|| {
        let jobs = (0..HUB_RESOLVE_JOBS).map(|_| Job::default()).collect();
        (
            Mutex::new(Shared {
                jobs,
                next_id: 0,
                started: false,
            }),
            Condvar::new(),
        )
    })
}

/// The kind of a failed lookup from std's error text (see the module note).
fn err_kind(e: &std::io::Error) -> i32 {
    let t = e.to_string();
    const NOHOST_WORDS: [&str; 4] = [
        "Name or service not known",           // glibc EAI_NONAME
        "No address associated with hostname", // glibc EAI_NODATA
        "Name does not resolve",               // musl EAI_NONAME
        "Name has no usable address",          // musl EAI_NODATA
    ];
    const AGAIN_WORDS: [&str; 2] = [
        "Temporary failure in name resolution", // glibc EAI_AGAIN
        "Try again",                            // musl EAI_AGAIN
    ];
    if NOHOST_WORDS.iter().any(|w| t.contains(w)) {
        NOHOST
    } else if AGAIN_WORDS.iter().any(|w| t.contains(w)) {
        AGAIN
    } else {
        FAIL
    }
}

/// The lookup itself: getaddrinfo (std: AF_UNSPEC, SOCK_STREAM), each
/// address as canonical unmapped text, duplicates dropped.
fn lookup(name: &str, out: &mut Resolved) -> i32 {
    out.addr.clear();
    match (name, 0u16).to_socket_addrs() {
        Err(e) => out.err = err_kind(&e),
        Ok(it) => {
            for sa in it {
                if out.addr.len() >= HUB_RESOLVE_MAX {
                    break;
                }
                let ip = addr::sockaddr_ip(&sa);
                if !out.addr.contains(&ip) {
                    out.addr.push(ip);
                }
            }
            out.err = if out.addr.is_empty() { NOHOST } else { OK };
        }
    }
    out.err
}

fn resolver_main() {
    let (mu, cv) = shared();
    loop {
        let (slot, name) = {
            let mut g = mu.lock().unwrap_or_else(|p| p.into_inner());
            loop {
                if let Some(i) = g.jobs.iter().position(|j| j.st == St::Queued) {
                    g.jobs[i].st = St::Running;
                    break (i, g.jobs[i].r.name.clone());
                }
                g = cv.wait(g).unwrap_or_else(|p| p.into_inner());
            }
        };
        let mut r = Resolved::default();
        lookup(&name, &mut r);
        let mut g = mu.lock().unwrap_or_else(|p| p.into_inner());
        g.jobs[slot].r.err = r.err;
        g.jobs[slot].r.addr = r.addr;
        g.jobs[slot].st = St::Done;
    }
}

/// hub_resolve_start(): queue a lookup of `name` (a valid host name).  The
/// job id (> 0), or 0 when the queue is full or the thread cannot start.
/// The thread is started with every signal blocked (a thread inherits the
/// caller's mask), so the stop signals stay the main thread's.
pub fn start(name: &str) -> u64 {
    if !addr::hostname_valid(name) {
        return 0;
    }
    let (mu, cv) = shared();
    let mut g = mu.lock().unwrap_or_else(|p| p.into_inner());
    if !g.started {
        use nix::sys::signal::{SigSet, SigmaskHow, pthread_sigmask};
        let mut old = SigSet::empty();
        let blocked =
            pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&SigSet::all()), Some(&mut old)).is_ok();
        g.started = std::thread::Builder::new()
            .name("resolver".into())
            .spawn(resolver_main)
            .is_ok();
        if blocked {
            let _ = pthread_sigmask(SigmaskHow::SIG_SETMASK, Some(&old), None);
        }
    }
    if !g.started {
        return 0;
    }
    let Some(i) = g.jobs.iter().position(|j| j.st == St::Free) else {
        return 0;
    };
    g.next_id += 1;
    let id = g.next_id;
    g.jobs[i].r = Resolved {
        id,
        name: name.to_string(),
        ..Resolved::default()
    };
    g.jobs[i].st = St::Queued;
    cv.notify_one();
    id
}

/// hub_resolve_take(): one finished lookup, or None.
pub fn take() -> Option<Resolved> {
    let (mu, _) = shared();
    let mut g = mu.lock().unwrap_or_else(|p| p.into_inner());
    let i = g.jobs.iter().position(|j| j.st == St::Done)?;
    g.jobs[i].st = St::Free;
    Some(std::mem::take(&mut g.jobs[i].r))
}

/// hub_resolve_now(): look `name` up now, blocking (-setup only).
pub fn now(name: &str) -> Resolved {
    let mut r = Resolved {
        name: name.to_string(),
        ..Resolved::default()
    };
    if !addr::hostname_valid(name) {
        r.err = NOHOST;
        return r;
    }
    lookup(name, &mut r);
    r
}

/// hub_resolve_err_text(): the outcome in words.
pub fn err_text(err: i32) -> &'static str {
    match err {
        OK => "resolved",
        NOHOST => "no such host",
        AGAIN => "DNS did not answer",
        TIMEOUT => "the lookup timed out",
        _ => "the lookup failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn localhost_and_invalid() {
        let r = now("localhost");
        assert_eq!(r.err, OK);
        assert!(r.addr.iter().any(|a| a == "127.0.0.1" || a == "::1"));
        assert_eq!(now("no-such-host.invalid").err, NOHOST);
        assert_eq!(now("999.1.1.1").err, NOHOST);
        let id = start("localhost");
        assert!(id > 0);
        let mut got = None;
        for _ in 0..250 {
            if let Some(r) = take() {
                got = Some(r);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let got = got.expect("an answer");
        assert_eq!((got.id, got.err), (id, OK));
    }

    #[test]
    fn names() {
        for (s, ok) in [
            ("localhost", true),
            ("East.Example.org", true),
            ("x.y1", true),
            ("999.1.1.1", false),
            ("1.2.3", false),
            ("-bad-.x", false),
            ("a..b", false),
            ("a.b.", false),
            ("a.b-", false),
            ("foo", false),
            ("a_b.c", false),
            ("x.123", false),
        ] {
            assert_eq!(addr::hostname_valid(s), ok, "{s}");
        }
        assert_eq!(
            addr::addr_canon("East.Example.org"),
            Some((addr::AddrKind::Name, "east.example.org".into()))
        );
    }
}
