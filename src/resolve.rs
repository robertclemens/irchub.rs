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
//!
//! 2.5.7 PL-2: the same threads answer forward-confirmed reverse DNS
//! (FCrDNS) of a bot's addresses, for the I| line of its config: the PTR
//! name of an ip, kept only when it is a valid host name and resolves back to
//! that ip.  Answers are cached per ip (HUB_FCRDNS_CACHE entries, least
//! recently asked evicted), a confirmed name for HUB_FCRDNS_TTL, a miss (no
//! PTR, a bad name, no confirm) for HUB_FCRDNS_NEG_TTL.  A DNS failure (no
//! answer at all) keeps the name held and asks again after HUB_FCRDNS_NEG_TTL.  At
//! most HUB_FCRDNS_RUNNING lookups run at once, so one thread is always left
//! for peer dials, which go first.  std has no getnameinfo, so the PTR name
//! comes from /etc/hosts, then one PTR query of our own to the resolv.conf
//! name servers ([`ptr_name`]); the forward confirm is getaddrinfo, as in C
//! (ARCHITECTURE_RUST.md §7).

use std::io::Read;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use crate::addr;
use crate::consts::{
    HUB_ADDR_MAX, HUB_FCRDNS_CACHE, HUB_FCRDNS_NEG_TTL, HUB_FCRDNS_RUNNING, HUB_FCRDNS_TTL,
    HUB_IP_INPUT_MAX, HUB_RESOLVE_JOBS, HUB_RESOLVE_MAX, HUB_RESOLVE_THREADS,
};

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

/// One FCrDNS cache entry (C `fc_t`); its state reuses [`St`].
#[derive(Default)]
struct Fc {
    st: St,
    /// an answer is held (name may be "")
    have: bool,
    /// the answer changed: not yet taken
    changed: bool,
    /// canonical
    ip: String,
    /// confirmed name, "" = none
    name: String,
    /// answered
    at: i64,
    /// last asked (eviction)
    used: i64,
}

struct Shared {
    jobs: Vec<Job>,
    next_id: u64,
    workers: usize,
    fc: Vec<Fc>,
    fc_running: usize,
}

fn shared() -> &'static (Mutex<Shared>, Condvar) {
    static S: OnceLock<(Mutex<Shared>, Condvar)> = OnceLock::new();
    S.get_or_init(|| {
        let jobs = (0..HUB_RESOLVE_JOBS).map(|_| Job::default()).collect();
        (
            Mutex::new(Shared {
                jobs,
                next_id: 0,
                workers: 0,
                fc: (0..HUB_FCRDNS_CACHE).map(|_| Fc::default()).collect(),
                fc_running: 0,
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

// ---- FCrDNS (2.5.7 PL-2) ----------------------------------------------------

/// The PTR name of `ip` from /etc/hosts (the first name on its line), as
/// getnameinfo reads the files source first.  Read bounded (1 MiB).
fn hosts_name(ip: &str) -> Option<String> {
    let mut text = String::new();
    std::fs::File::open("/etc/hosts")
        .ok()?
        .take(1 << 20)
        .read_to_string(&mut text)
        .ok()?;
    text.lines().find_map(|line| {
        let line = line.split('#').next().unwrap_or("");
        let mut f = line.split_ascii_whitespace();
        let a = f.next()?;
        let name = f.next()?;
        (a.len() < HUB_IP_INPUT_MAX && addr::ip_canon(a).is_some_and(|(_, t)| t == ip))
            .then(|| name.to_string())
    })
}

/// The name servers (at most 3, port 53, 127.0.0.1 when none) and the
/// per-try timeout / tries of /etc/resolv.conf (defaults 5 s / 2).
fn resolv_conf() -> (Vec<SocketAddr>, u64, u32) {
    let (mut ns, mut timeout, mut attempts) = (Vec::new(), 5u64, 2u32);
    let mut text = String::new();
    if let Ok(f) = std::fs::File::open("/etc/resolv.conf") {
        let _ = f.take(1 << 16).read_to_string(&mut text);
    }
    for line in text.lines() {
        let mut f = line.split_ascii_whitespace();
        match f.next() {
            Some("nameserver") => {
                if let Some(sa) = f
                    .next()
                    .filter(|a| a.len() < HUB_IP_INPUT_MAX)
                    .and_then(|a| addr::sockaddr_from_ip(a, 53))
                    && ns.len() < 3
                {
                    ns.push(sa);
                }
            }
            Some("options") => {
                for o in f {
                    if let Some(v) = o.strip_prefix("timeout:") {
                        timeout = v.parse::<u64>().map_or(timeout, |n| n.clamp(1, 30));
                    } else if let Some(v) = o.strip_prefix("attempts:") {
                        attempts = v.parse::<u32>().map_or(attempts, |n| n.clamp(1, 5));
                    }
                }
            }
            _ => {}
        }
    }
    if ns.is_empty() {
        ns.push(SocketAddr::from(([127, 0, 0, 1], 53)));
    }
    (ns, timeout, attempts)
}

/// The reverse-zone name of ip: d.c.b.a.in-addr.arpa / nibbles.ip6.arpa.
fn ptr_qname(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut s = String::with_capacity(72);
            for b in v6.octets().iter().rev() {
                s.push_str(&format!("{:x}.{:x}.", b & 0xf, b >> 4));
            }
            s.push_str("ip6.arpa");
            s
        }
    }
}

/// A DNS name at `off` of msg (compression followed, at most 64 jumps and
/// 255 bytes), lower case, no trailing dot; a byte that is not printable
/// ASCII or is a '.' inside a label reads as '?' (never a valid host name).
/// The name and the offset just past it where it starts.
fn dns_name(msg: &[u8], mut off: usize) -> Option<(String, usize)> {
    let (mut out, mut end, mut jumps) = (String::new(), None, 0);
    loop {
        let len = *msg.get(off)? as usize;
        if len & 0xc0 == 0xc0 {
            let lo = *msg.get(off + 1)? as usize;
            end.get_or_insert(off + 2);
            jumps += 1;
            if jumps > 64 {
                return None;
            }
            off = (len & 0x3f) << 8 | lo;
            continue;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        if len == 0 {
            return Some((out, end.unwrap_or(off + 1)));
        }
        let label = msg.get(off + 1..off + 1 + len)?;
        if !out.is_empty() {
            out.push('.');
        }
        for &c in label {
            out.push(if c.is_ascii_graphic() && c != b'.' {
                c.to_ascii_lowercase() as char
            } else {
                '?'
            });
        }
        if out.len() > 255 {
            return None;
        }
        off += 1 + len;
    }
}

fn be16(msg: &[u8], off: usize) -> Option<usize> {
    let b = msg.get(off..off + 2)?;
    Some(usize::from(u16::from_be_bytes([b[0], b[1]])))
}

/// One answer to our query: Ok(Some(name)) / Ok(None) final (a name, none,
/// NXDOMAIN), Err(()) = not ours or worth another server.
fn ptr_answer(msg: &[u8], id: u16, qname: &str) -> Result<Option<String>, ()> {
    const PTR: usize = 12;
    const CNAME: usize = 5;
    const IN: usize = 1;
    if msg.len() < 12 || be16(msg, 0) != Some(usize::from(id)) {
        return Err(());
    }
    let (f1, f2) = (msg[2], msg[3]);
    // a response, standard query, not truncated
    if f1 & 0x80 == 0 || f1 & 0x78 != 0 || f1 & 0x02 != 0 {
        return Err(());
    }
    if be16(msg, 4) != Some(1) {
        return Err(());
    }
    let (q, mut off) = dns_name(msg, 12).ok_or(())?;
    if q != qname || be16(msg, off) != Some(PTR) || be16(msg, off + 2) != Some(IN) {
        return Err(());
    }
    off += 4;
    match f2 & 0x0f {
        0 => {}
        3 => return Ok(None), // NXDOMAIN
        _ => return Err(()),
    }
    let ancount = be16(msg, 6).ok_or(())?.min(64);
    let mut target = q;
    for _ in 0..ancount {
        let (owner, o) = dns_name(msg, off).ok_or(())?;
        let typ = be16(msg, o).ok_or(())?;
        let class = be16(msg, o + 2).ok_or(())?;
        let rdlen = be16(msg, o + 8).ok_or(())?;
        let rd = o + 10;
        if rd + rdlen > msg.len() {
            return Err(());
        }
        if class == IN && owner == target && (typ == PTR || typ == CNAME) {
            let (name, end) = dns_name(msg, rd).ok_or(())?;
            if end != rd + rdlen {
                return Err(());
            }
            if typ == PTR {
                return Ok(Some(name));
            }
            target = name; // classless reverse delegation
        }
        off = rd + rdlen;
    }
    Ok(None)
}

/// A reply to our own query (id, question) that says the server failed it
/// (SERVFAIL, REFUSED, ...): worth the next server at once, not the rest of the
/// wait.  NXDOMAIN is an answer, not a failure.
fn ptr_failed(msg: &[u8], id: u16, qname: &str) -> bool {
    if msg.len() < 12 || be16(msg, 0) != Some(usize::from(id)) {
        return false;
    }
    let (f1, f2) = (msg[2], msg[3]);
    if f1 & 0x80 == 0 || f1 & 0x78 != 0 || be16(msg, 4) != Some(1) {
        return false;
    }
    let Some((q, off)) = dns_name(msg, 12) else {
        return false;
    };
    q == qname && be16(msg, off) == Some(12) && be16(msg, off + 2) == Some(1) && {
        let rcode = f2 & 0x0f;
        rcode != 0 && rcode != 3
    }
}

/// One query to one server: Some(answer) when it gave a final one.
fn ptr_ask(
    ns: SocketAddr,
    pkt: &[u8],
    id: u16,
    qname: &str,
    wait: Duration,
) -> Option<Option<String>> {
    let local: SocketAddr = if ns.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let sock = UdpSocket::bind(local).ok()?;
    sock.connect(ns).ok()?; // the kernel drops datagrams from anyone else
    sock.send(pkt).ok()?;
    let deadline = Instant::now() + wait;
    let mut buf = [0u8; 4096];
    loop {
        let left = deadline.checked_duration_since(Instant::now())?;
        if left.is_zero() || sock.set_read_timeout(Some(left)).is_err() {
            return None;
        }
        let n = sock.recv(&mut buf).ok()?;
        if let Ok(a) = ptr_answer(&buf[..n], id, qname) {
            return Some(a);
        }
        if ptr_failed(&buf[..n], id, qname) {
            return None; // SERVFAIL / REFUSED: the next server now
        }
        // not ours (a stale id): wait out the rest, then the next
    }
}

/// The PTR name of ip: /etc/hosts, then DNS (C getnameinfo, NI_NAMEREQD).
/// Err when DNS gave no answer at all (a temporary failure).
fn ptr_name(ip: &str) -> Result<Option<String>, ()> {
    if let Some(n) = hosts_name(ip) {
        return Ok(Some(n));
    }
    let Some(sa) = addr::sockaddr_from_ip(ip, 0) else {
        return Ok(None);
    };
    let qname = ptr_qname(sa.ip());
    let mut idb = [0u8; 2];
    getrandom::fill(&mut idb).map_err(|_| ())?;
    let id = u16::from_be_bytes(idb);
    let mut pkt = Vec::with_capacity(qname.len() + 18);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, 1 question
    for l in qname.split('.') {
        pkt.push(u8::try_from(l.len()).map_err(|_| ())?);
        pkt.extend_from_slice(l.as_bytes());
    }
    pkt.extend_from_slice(&[0, 0, 12, 0, 1]); // root, PTR, IN
    let (ns, timeout, attempts) = resolv_conf();
    for _ in 0..attempts {
        for &n in &ns {
            if let Some(a) = ptr_ask(n, &pkt, id, &qname, Duration::from_secs(timeout)) {
                return Ok(a);
            }
        }
    }
    Err(())
}

/// fcrdns(): the PTR name of ip, kept only when it is a valid host name
/// whose forward lookup holds ip itself; "" otherwise.  Err when DNS gave no
/// answer at all (temporary failure): the caller keeps what it held.  Runs on
/// a resolver thread.
fn fcrdns(ip: &str) -> Result<String, ()> {
    let Some(mut host) = ptr_name(ip)? else {
        return Ok(String::new());
    };
    if host.ends_with('.') {
        host.pop(); // one root dot
    }
    host.make_ascii_lowercase();
    // a DNS answer is hostile too: only a plain LDH name is looked at
    if host.len() >= HUB_ADDR_MAX || !addr::hostname_valid(&host) {
        return Ok(String::new());
    }
    let ok = match (host.as_str(), 0u16).to_socket_addrs() {
        Ok(it) => it.take(64).any(|sa| addr::sockaddr_ip(&sa) == ip),
        Err(e) if err_kind(&e) == NOHOST => false,
        Err(_) => return Err(()),
    };
    Ok(if ok { host } else { String::new() })
}

/// Take a lookup's result into its cache entry (C fc_store): not answered,
/// the held name stands and `changed` is left alone.
fn fc_store(f: &mut Fc, answer: Result<String, ()>, now: i64) {
    let mut at = now;
    match answer {
        Ok(name) => {
            if f.name != name {
                f.changed = true; // a first "" is no change
            }
            f.name = name;
        }
        Err(()) => {
            if !f.name.is_empty() {
                at -= HUB_FCRDNS_TTL - HUB_FCRDNS_NEG_TTL;
            }
        }
    }
    f.have = true;
    f.at = at;
}

/// What a resolver thread picked up.
enum Work {
    /// a peer-dial / console lookup: its slot and name
    Job(usize, String),
    /// an FCrDNS lookup: its cache slot and ip
    Fc(usize, String),
}

fn resolver_main() {
    let (mu, cv) = shared();
    loop {
        let work = {
            let mut g = mu.lock().unwrap_or_else(|p| p.into_inner());
            loop {
                // peer dials and console adds first; FCrDNS leaves one thread free
                if let Some(i) = g.jobs.iter().position(|j| j.st == St::Queued) {
                    g.jobs[i].st = St::Running;
                    break Work::Job(i, g.jobs[i].r.name.clone());
                }
                if g.fc_running < HUB_FCRDNS_RUNNING.min(g.workers.saturating_sub(1))
                    && let Some(i) = g.fc.iter().position(|f| f.st == St::Queued)
                {
                    g.fc[i].st = St::Running;
                    g.fc_running += 1;
                    break Work::Fc(i, g.fc[i].ip.clone());
                }
                g = cv.wait(g).unwrap_or_else(|p| p.into_inner());
            }
        };
        match work {
            Work::Fc(i, ip) => {
                let answer = fcrdns(&ip);
                let mut g = mu.lock().unwrap_or_else(|p| p.into_inner());
                g.fc_running -= 1;
                // the entry stays this ip's while it runs: eviction takes Done only
                let f = &mut g.fc[i];
                fc_store(f, answer, crate::cstr::now());
                f.st = St::Done;
                cv.notify_all(); // a waiting FCrDNS lookup may run now
            }
            Work::Job(slot, name) => {
                let mut r = Resolved::default();
                lookup(&name, &mut r);
                let mut g = mu.lock().unwrap_or_else(|p| p.into_inner());
                g.jobs[slot].r.err = r.err;
                g.jobs[slot].r.addr = r.addr;
                g.jobs[slot].st = St::Done;
            }
        }
    }
}

/// Start the resolver threads once (under the lock), every signal blocked
/// (a thread inherits the caller's mask) so the stop signals stay the main
/// thread's.  False when none could start.
fn ensure_started(g: &mut MutexGuard<'_, Shared>) -> bool {
    if g.workers == 0 {
        use nix::sys::signal::{SigSet, SigmaskHow, pthread_sigmask};
        let mut old = SigSet::empty();
        let blocked =
            pthread_sigmask(SigmaskHow::SIG_BLOCK, Some(&SigSet::all()), Some(&mut old)).is_ok();
        // RS-1: a few threads, so one name whose DNS never answers does not
        // hold up every other peer's lookup.
        for _ in 0..HUB_RESOLVE_THREADS {
            if std::thread::Builder::new()
                .name("resolver".into())
                .spawn(resolver_main)
                .is_err()
            {
                break;
            }
            g.workers += 1;
        }
        if blocked {
            let _ = pthread_sigmask(SigmaskHow::SIG_SETMASK, Some(&old), None);
        }
    }
    g.workers > 0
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
    if !ensure_started(&mut g) {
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

/// fc_queue(): under the lock, queue entry i's lookup, starting the threads
/// if need be; false when no thread runs.
fn fc_queue(g: &mut MutexGuard<'_, Shared>, cv: &Condvar, i: usize) -> bool {
    if !ensure_started(g) || g.workers < 2 {
        return false;
    }
    g.fc[i].st = St::Queued;
    cv.notify_one();
    true
}

/// hub_fcrdns_name(): the event loop's view of ip's FCrDNS name: the cached
/// name, None when there is none or it is not known yet.  A missing or stale
/// entry queues a lookup (never blocks); a stale name is still given until
/// its answer replaces it.
pub fn fcrdns_name(ip: &str, now: i64) -> Option<String> {
    if ip.len() >= HUB_IP_INPUT_MAX {
        return None;
    }
    let (_, canon) = addr::ip_canon(ip)?;
    let (mu, cv) = shared();
    let mut g = mu.lock().unwrap_or_else(|p| p.into_inner());
    let (mut f, mut spare): (Option<usize>, Option<usize>) = (None, None);
    for (i, e) in g.fc.iter().enumerate() {
        if e.st != St::Free && e.ip == canon {
            f = Some(i);
            break;
        } else if e.st == St::Free {
            if spare.is_none_or(|s| g.fc[s].st != St::Free) {
                spare = Some(i);
            }
        } else if e.st == St::Done
            && spare.is_none_or(|s| g.fc[s].st == St::Done && e.used < g.fc[s].used)
        {
            spare = Some(i); // least recently asked answer: evicted when full
        }
    }
    if f.is_none()
        && let Some(i) = spare
    {
        g.fc[i] = Fc {
            ip: canon,
            ..Fc::default()
        };
        f = Some(i);
        if !fc_queue(&mut g, cv, i) {
            g.fc[i].st = St::Free; // no thread: asked again later
        }
    } else if let Some(i) = f {
        let e = &g.fc[i];
        let ttl = if e.name.is_empty() {
            HUB_FCRDNS_NEG_TTL
        } else {
            HUB_FCRDNS_TTL
        };
        if e.st == St::Done && (now < e.at || now - e.at >= ttl) && !fc_queue(&mut g, cv, i) {
            // stale: refreshed, the old answer stands meanwhile
            g.fc[i].st = St::Done;
        }
    }
    let i = f?;
    let e = &mut g.fc[i];
    if e.st == St::Free {
        return None;
    }
    e.used = now;
    (e.have && !e.name.is_empty()).then(|| e.name.clone())
}

/// hub_fcrdns_take_changed(): one ip whose cached answer changed since it
/// was last taken (its I| lines need a push); None = none.
pub fn fcrdns_take_changed() -> Option<String> {
    let (mu, _) = shared();
    let mut g = mu.lock().unwrap_or_else(|p| p.into_inner());
    let e = g.fc.iter_mut().find(|e| e.st != St::Free && e.changed)?;
    e.changed = false;
    Some(e.ip.clone())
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

    /// A reply to `id` for qname with these (owner, type, rdata name) RRs;
    /// names written plain, the first owner as a pointer to the question.
    fn reply(id: u16, rcode: u8, qname: &str, rrs: &[(&str, u16, &str)]) -> Vec<u8> {
        fn name(out: &mut Vec<u8>, n: &str) {
            for l in n.split('.') {
                out.push(l.len() as u8);
                out.extend_from_slice(l.as_bytes());
            }
            out.push(0);
        }
        let mut m = id.to_be_bytes().to_vec();
        m.extend_from_slice(&[0x81, 0x80 | rcode, 0, 1, 0, rrs.len() as u8, 0, 0, 0, 0]);
        name(&mut m, qname);
        m.extend_from_slice(&[0, 12, 0, 1]);
        for (i, (owner, typ, rd)) in rrs.iter().enumerate() {
            if i == 0 && *owner == qname {
                m.extend_from_slice(&[0xc0, 12]); // compression pointer
            } else {
                name(&mut m, owner);
            }
            m.extend_from_slice(&typ.to_be_bytes());
            m.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
            let mut r = Vec::new();
            name(&mut r, rd);
            m.extend_from_slice(&(r.len() as u16).to_be_bytes());
            m.extend_from_slice(&r);
        }
        m
    }

    /// DL-25: a SERVFAIL / REFUSED reply to our query moves on at once instead of
    /// waiting out the timeout; a stale id still waits.
    #[test]
    fn ptr_servfail_goes_to_the_next_server() {
        let q = ptr_qname("203.0.113.7".parse().unwrap());
        for rc in [1u8, 2, 4, 5] {
            assert!(ptr_failed(&reply(1, rc, &q, &[]), 1, &q));
        }
        assert!(!ptr_failed(&reply(1, 3, &q, &[]), 1, &q)); // NXDOMAIN is an answer
        assert!(!ptr_failed(&reply(1, 0, &q, &[]), 1, &q));
        assert!(!ptr_failed(&reply(2, 2, &q, &[]), 1, &q)); // another id
        assert!(!ptr_failed(
            &reply(1, 2, "8.113.0.203.in-addr.arpa", &[]),
            1,
            &q
        ));
        // the real wait: a server that says SERVFAIL ends ptr_ask long before the timeout
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ns = srv.local_addr().unwrap();
        let qn = q.clone();
        let t = std::thread::spawn(move || {
            let mut b = [0u8; 512];
            let (_, from) = srv.recv_from(&mut b).unwrap();
            let id = u16::from_be_bytes([b[0], b[1]]);
            srv.send_to(&reply(id, 2, &qn, &[]), from).unwrap();
        });
        let mut pkt = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in q.split('.') {
            pkt.push(l.len() as u8);
            pkt.extend_from_slice(l.as_bytes());
        }
        pkt.extend_from_slice(&[0, 0, 12, 0, 1]);
        let t0 = Instant::now();
        assert_eq!(ptr_ask(ns, &pkt, 0x1234, &q, Duration::from_secs(5)), None);
        assert!(t0.elapsed() < Duration::from_secs(2));
        t.join().unwrap();
    }

    #[test]
    fn ptr_parse() {
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        let q = ptr_qname(v4);
        assert_eq!(q, "7.113.0.203.in-addr.arpa");
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            ptr_qname(v6),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
        let m = reply(7, 0, &q, &[(&q, 12, "Bot.Example.NET")]);
        assert_eq!(ptr_answer(&m, 7, &q), Ok(Some("bot.example.net".into())));
        let mut short = m.clone();
        let len_byte = short.len() - "Bot.Example.NET".len() - 3;
        short[len_byte] -= 1;
        assert_eq!(ptr_answer(&short, 7, &q), Err(()));
        short[len_byte] += 2;
        short.push(0);
        assert_eq!(ptr_answer(&short, 7, &q), Err(()));
        assert_eq!(ptr_answer(&m, 8, &q), Err(())); // another id
        assert_eq!(ptr_answer(&m, 7, "8.113.0.203.in-addr.arpa"), Err(()));
        // classless delegation: CNAME, then the PTR
        let m = reply(
            1,
            0,
            &q,
            &[
                (&q, 5, "7.0-25.113.0.203.in-addr.arpa"),
                ("7.0-25.113.0.203.in-addr.arpa", 12, "x.example.org"),
            ],
        );
        assert_eq!(ptr_answer(&m, 1, &q), Ok(Some("x.example.org".into())));
        // a PTR for some other owner is not ours
        let m = reply(1, 0, &q, &[("other.example", 12, "x.example.org")]);
        assert_eq!(ptr_answer(&m, 1, &q), Ok(None));
        assert_eq!(ptr_answer(&reply(1, 3, &q, &[]), 1, &q), Ok(None)); // NXDOMAIN
        assert_eq!(ptr_answer(&reply(1, 2, &q, &[]), 1, &q), Err(())); // SERVFAIL
        let mut tc = reply(1, 0, &q, &[(&q, 12, "a.example")]);
        tc[2] |= 0x02;
        assert_eq!(ptr_answer(&tc, 1, &q), Err(())); // truncated
        // hostile: a pointer loop, a cut packet, a bad byte in the name
        let mut lp = reply(1, 0, &q, &[(&q, 12, "a.example")]);
        let at = lp.len() - 11; // the rdata's first label
        lp[at] = 0xc0;
        lp[at + 1] = at as u8; // points at itself;
        assert_eq!(ptr_answer(&lp, 1, &q), Err(()));
        let cut = &m[..m.len() - 3];
        assert!(ptr_answer(cut, 1, &q).is_err());
        let bad = reply(1, 0, &q, &[(&q, 12, "a\u{1}b.example")]);
        let got = ptr_answer(&bad, 1, &q).unwrap().unwrap();
        assert!(!addr::hostname_valid(&got));
        assert!(ptr_answer(&[0u8; 5], 1, &q).is_err());
    }

    #[test]
    fn fcrdns_cache_bounds() {
        // a non-literal is never cached or looked up
        assert_eq!(fcrdns_name("bot.example.net", 0), None);
        assert_eq!(fcrdns_name(&"1".repeat(80), 0), None);
        // a TEST-NET address: no name now (queued), never a confirmed one
        assert_eq!(fcrdns_name("::ffff:192.0.2.55", 1), None);
        let (mu, _) = shared();
        let g = mu.lock().unwrap();
        assert!(
            g.fc.iter()
                .any(|f| f.ip == "192.0.2.55" && f.st != St::Free)
        );
        assert!(g.fc_running <= HUB_FCRDNS_RUNNING);
        assert_eq!(g.fc.len(), HUB_FCRDNS_CACHE);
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

#[cfg(test)]
mod fix1224b_store_tests {
    use super::*;

    /// CH-050 / CH-098: a DNS failure keeps the held name and signals no change.
    #[test]
    fn failure_keeps_the_name() {
        let mut f = Fc::default();
        fc_store(&mut f, Ok(String::new()), 100);
        assert!(!f.changed && f.have); // a first "" is no change
        fc_store(&mut f, Ok("a.example".into()), 200);
        assert!(f.changed);
        f.changed = false;
        fc_store(&mut f, Err(()), 300);
        assert_eq!(f.name, "a.example");
        assert!(!f.changed);
        assert_eq!(f.at, 300 - (HUB_FCRDNS_TTL - HUB_FCRDNS_NEG_TTL));
    }
}
