//! SSH admin console — the console thread.  docs/console.md; mirrors irchub
//! `hub_console.c`.
//!
//! One thread, one single-threaded tokio runtime, every SSH session of the
//! hub (russh).  The core hands over accepted sockets whose first bytes were
//! "SSH-" (`ToConsole::New`); this thread runs the key exchange,
//! authenticates the admin against the credential snapshot the core
//! published, enforces the channel policy, and then connects the session's
//! UI (`ui::Ui`) to the core through a fresh socketpair (`FromConsole::Open`).
//! It never touches HubState and never logs: refusals and audit lines go to
//! the core as `FromConsole::Fail` / `Log` and are logged there.

use std::borrow::Cow;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{
    Auth, Config, Handle, Handler, Msg, PublicKeyOffer, Session, VerifiedPublicKey,
};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Preferred};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use super::ui::Ui;
use super::{FromConsole, Shared, ToConsole};
use crate::connlimits::{self, ConnCfg};
use crate::consts::*;

// ---------------------------------------------------------------------------
// Thread-wide context
// ---------------------------------------------------------------------------

/// One SSH login in progress (no shell yet): what eviction chooses among.
struct Pre {
    id: u64,
    ip: String,
    start_ms: i64,
    /// Set when a newer connection replaced it (hub_ssh_evict_pick); it no
    /// longer counts and its task ends at once.
    dropped: bool,
    kill: Arc<tokio::sync::Notify>,
}

#[derive(Default)]
struct Counts {
    /// SSH connections not yet in a shell.
    pre: Vec<Pre>,
    next_id: u64,
    consoles: usize,
}

impl Counts {
    /// count_preauth(): logins in progress (a dropped one is about to go),
    /// and those from `ip`.
    fn count_pre(&self, ip: &str) -> (usize, usize) {
        let live = self.pre.iter().filter(|p| !p.dropped);
        let k = crate::addr::limit_key(ip); // IPv6: per /64 (H4)
        (
            live.clone().count(),
            live.filter(|p| crate::addr::limit_key(&p.ip) == k).count(),
        )
    }

    fn unregister(&mut self, id: u64) {
        self.pre.retain(|p| p.id != id);
    }
}

struct Ctx {
    from: Mutex<std::sync::mpsc::Sender<FromConsole>>,
    wake: Mutex<UnixStream>,
    shared: Shared,
    counts: Mutex<Counts>,
    config: Mutex<Option<(u32, Arc<Config>)>>,
    shutdown: tokio::sync::watch::Receiver<bool>,
}

impl Ctx {
    /// Queue a message for the core and wake its poll loop.
    fn notify(&self, m: FromConsole) {
        if self
            .from
            .lock()
            .map(|tx| tx.send(m).is_ok())
            .unwrap_or(false)
            && let Ok(mut w) = self.wake.lock()
        {
            let _ = w.write(&[1]);
        }
    }

    fn log(&self, level: i32, text: String) {
        self.notify(FromConsole::Log { level, text });
    }

    /// The russh server config for the current host key (rebuilt when the
    /// core published a new one).
    fn server_config(&self) -> Option<Arc<Config>> {
        let (generation, seed) = {
            let p = self.shared.lock().ok()?;
            if p.host_gen == 0 {
                return None;
            }
            (p.host_gen, zeroize::Zeroizing::new(*p.host_seed.get()))
        };
        let mut cache = self.config.lock().ok()?;
        if let Some((g, c)) = cache.as_ref()
            && *g == generation
        {
            return Some(c.clone());
        }
        let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
        let cfg = Config {
            server_id: russh::SshId::Standard(Cow::Borrowed("SSH-2.0-irchub")),
            methods: MethodSet::from(&[MethodKind::PublicKey][..]),
            auth_rejection_time: Duration::from_millis(500),
            auth_rejection_time_initial: Some(Duration::ZERO),
            keys: vec![key],
            preferred: Preferred {
                kex: Cow::Borrowed(&[
                    russh::kex::MLKEM768X25519_SHA256,
                    russh::kex::CURVE25519,
                    russh::kex::CURVE25519_PRE_RFC_8731,
                    russh::kex::EXTENSION_SUPPORT_AS_SERVER,
                    russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
                ]),
                key: Cow::Borrowed(&[Algorithm::Ed25519]),
                cipher: Cow::Borrowed(&[
                    russh::cipher::CHACHA20_POLY1305,
                    russh::cipher::AES_256_GCM,
                ]),
                mac: Cow::Borrowed(&[russh::mac::HMAC_SHA256_ETM, russh::mac::HMAC_SHA512_ETM]),
                compression: Cow::Borrowed(&[russh::compression::NONE]),
                ..Preferred::default()
            },
            max_auth_attempts: 10, // our own limit (CONSOLE_MAX_AUTH_TRIES) drops first
            inactivity_timeout: None,
            keepalive_interval: None,
            nodelay: true,
            ..Config::default()
        };
        let cfg = Arc::new(cfg);
        *cache = Some((generation, cfg.clone()));
        Some(cfg)
    }
}

/// Monotonic, so grace, idle and eviction age survive a clock step; shifted
/// once to the wall clock's epoch, as the UI's clock display and its minute
/// redraw are aligned to wall time (C `now_ms`).
fn now_ms() -> i64 {
    static BASE: std::sync::OnceLock<(std::time::Instant, i64)> = std::sync::OnceLock::new();
    let (t0, w0) = BASE.get_or_init(|| {
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        (std::time::Instant::now(), wall)
    });
    w0 + t0.elapsed().as_millis() as i64
}

/// A client-supplied user name, safe for a log line and a record lookup.
fn clean_name(s: &str) -> String {
    s.chars()
        .take(64)
        .map(|c| {
            if (c as u32) < 0x20 || c == '\u{7f}' || c == '|' || !c.is_ascii() {
                '?'
            } else {
                c
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// One SSH connection
// ---------------------------------------------------------------------------

/// What the console task hears from the handler.
enum Ev {
    Data(zeroize::Zeroizing<Vec<u8>>),
    Eof,
    Close,
    /// More input arrived unread than INPUT_QUEUE_MAX allows (M-11).
    Flood,
}

/// Input the console task has not taken yet, in bytes (M-11).  A bound by
/// bytes, not by packets: a stalled network delivers dozens of one-key packets
/// at once, which a packet count dropped the admin for, while a client that
/// floods input is still held to this much.  Past it the session closes with
/// a reason (`Ev::Flood`) and the rest of the input is dropped.
const INPUT_QUEUE_MAX: usize = 256 * 1024;
/// Every packet counts at least this much, so empty packets are bounded too.
const INPUT_COST_MIN: usize = 64;

/// The handler's end of the console task's event queue.
struct EvTx {
    tx: UnboundedSender<Ev>,
    /// Bytes sent as `Ev::Data` and not yet taken by the console task.
    queued: Arc<AtomicUsize>,
    /// The bound was hit: the rest of the input is dropped.
    full: bool,
    /// The end of the input was passed on already.
    eof: bool,
}

impl EvTx {
    fn new(tx: UnboundedSender<Ev>, queued: Arc<AtomicUsize>) -> Self {
        Self {
            tx,
            queued,
            full: false,
            eof: false,
        }
    }

    /// Queue one data packet.  Err = the console task is gone.  Over the
    /// bound: `Ev::Flood` once, then input is dropped, Ok.
    fn push_data(&mut self, data: &[u8]) -> Result<(), ()> {
        if self.full {
            return Ok(());
        }
        let cost = data.len().max(INPUT_COST_MIN);
        if self.queued.load(Ordering::Relaxed) + cost > INPUT_QUEUE_MAX {
            self.full = true;
            return self.tx.send(Ev::Flood).map_err(|_| ());
        }
        self.queued.fetch_add(cost, Ordering::Relaxed);
        if self
            .tx
            .send(Ev::Data(zeroize::Zeroizing::new(data.to_vec())))
            .is_err()
        {
            backlog_sub(&self.queued, cost);
            return Err(());
        }
        Ok(())
    }
}

/// Why a key was refused, most telling last.  Only the hub's log says this:
/// the client is told no more than "denied", whatever the reason.
#[derive(Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Refuse {
    #[default]
    None,
    KeyType,
    Unknown,
    WrongKey,
    OthersKey,
}

/// State the handler and the connection task share.
#[derive(Default)]
struct Info {
    user: String,
    authed: bool,
    refused: u32,
    /// How telling `refuse_why` is (`Refuse` order).
    refuse_rank: Refuse,
    /// The most telling refusal, for the hub's log only.
    refuse_why: String,
    fail_sent: bool,
    /// CS-2: the key exchange finished (run_stream returned).
    kex_done: bool,
    shell: bool,
    drop_why: Option<String>,
    /// CO-1: the Ed25519 key that passed auth.
    authed_pub: [u8; 32],
}

struct H {
    ctx: Arc<Ctx>,
    ip: String,
    /// `hub set ssh` as of this connection.
    lim: ConnCfg,
    /// This login's entry in `Counts::pre`.
    pre_id: u64,
    info: Arc<Mutex<Info>>,
    channel: Option<ChannelId>,
    have_pty: bool,
    term: String,
    cols: u32,
    rows: u32,
    events: Option<EvTx>,
    resize: Option<tokio::sync::watch::Sender<(u32, u32)>>,
}

fn violation(info: &Mutex<Info>, why: &str) -> russh::Error {
    if let Ok(mut i) = info.lock()
        && i.drop_why.is_none()
    {
        i.drop_why = Some(why.to_string());
    }
    russh::Error::Disconnect
}

impl H {
    fn refuse_note(&self, rank: Refuse, why: String) {
        if let Ok(mut i) = self.info.lock()
            && rank >= i.refuse_rank
        {
            i.refuse_rank = rank;
            i.refuse_why = why;
        }
    }

    fn key_matches(&self, user: &str, key: &PublicKey) -> bool {
        let offered: Option<[u8; 32]> = key.key_data().ed25519().map(|k| k.0);
        // Same work for every name: an unknown one is compared against a dummy,
        // and the offered key against every admin's (whose it is, for the log).
        let mut want = [0u8; 32];
        let mut known = false;
        let mut owner = String::new();
        let mut ncreds = usize::MAX;
        if let Ok(p) = self.ctx.shared.lock() {
            ncreds = p.creds.len();
            for c in &p.creds {
                if !known && c.name == user {
                    want = c.ed_pub;
                    known = true;
                }
                if let Some(o) = &offered
                    && owner.is_empty()
                    && crate::crypto::ct_eq(&c.ed_pub, o)
                {
                    owner = clean_name(&c.name);
                }
            }
        }
        let eq = crate::crypto::ct_eq(&want, &offered.unwrap_or([0u8; 32]));
        if let Some(o) = offered
            && known
            && eq
        {
            if let Ok(mut i) = self.info.lock() {
                i.authed_pub = o;
            }
            return true;
        }
        if offered.is_none() {
            self.refuse_note(Refuse::KeyType, "not an Ed25519 key".into());
        } else if !owner.is_empty() {
            self.refuse_note(
                Refuse::OthersKey,
                if known {
                    format!("the key offered belongs to admin '{owner}', not to this one")
                } else {
                    format!("no such admin; the key offered belongs to admin '{owner}'")
                },
            );
        } else if known {
            self.refuse_note(
                Refuse::WrongKey,
                "the key offered is not this admin's".into(),
            );
        } else if ncreds == 0 {
            // a hub set up to join a network has none until it first links
            self.refuse_note(
                Refuse::Unknown,
                "this hub has no admins yet (it takes them from its network when it first links)"
                    .into(),
            );
        } else {
            self.refuse_note(
                Refuse::Unknown,
                "no such admin, and no admin has the key offered".into(),
            );
        }
        false
    }

    fn report_fail(&self, why: &str) {
        let (name, send, detail) = {
            let Ok(mut i) = self.info.lock() else { return };
            let send = !i.fail_sent;
            i.fail_sent = true;
            (clean_name(&i.user), send, i.refuse_why.clone())
        };
        if send {
            self.ctx.notify(FromConsole::Fail {
                ip: self.ip.clone(),
                name: if name.is_empty() { "?".into() } else { name },
                reason: if detail.is_empty() {
                    why.to_string()
                } else {
                    format!("{why} ({detail})")
                },
            });
        }
    }

    fn refuse(&self) -> Result<Auth, russh::Error> {
        let n = {
            let Ok(mut i) = self.info.lock() else {
                return Err(russh::Error::Disconnect);
            };
            i.refused += 1;
            i.refused
        };
        if i64::from(n) >= i64::from(self.lim.authtries) {
            self.report_fail("too many refused keys");
            return Err(violation(&self.info, "authentication failed"));
        }
        Ok(Auth::reject())
    }
}

impl Handler for H {
    type Error = russh::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        if let Ok(mut i) = self.info.lock() {
            if i.authed {
                return Ok(Auth::reject());
            }
            i.user = user.to_string();
        }
        if self.key_matches(user, offer.public_key) {
            return Ok(Auth::Accept);
        }
        self.refuse()
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if self.key_matches(user, key.public_key) {
            if let Ok(mut i) = self.info.lock() {
                i.authed = true;
                i.user = user.to_string();
            }
            return Ok(Auth::Accept);
        }
        self.refuse()
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let authed = self.info.lock().map(|i| i.authed).unwrap_or(false);
        if !authed || self.channel.is_some() {
            drop(reply);
            return Err(violation(&self.info, "extra channel refused"));
        }
        self.channel = Some(channel.id());
        reply.accept().await;
        // The Channel object is not read: everything arrives through the
        // handler callbacks (dropping it closes nothing).
        drop(channel);
        Ok(())
    }

    async fn channel_open_x11(
        &mut self,
        _c: Channel<Msg>,
        _a: &str,
        _p: u32,
        _r: russh::server::ChannelOpenHandle,
        _s: &mut Session,
    ) -> Result<(), Self::Error> {
        Err(violation(&self.info, "x11 forwarding refused"))
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        _c: Channel<Msg>,
        _h: &str,
        _p: u32,
        _oa: &str,
        _op: u32,
        _r: russh::server::ChannelOpenHandle,
        _s: &mut Session,
    ) -> Result<(), Self::Error> {
        Err(violation(&self.info, "channel type refused"))
    }

    async fn channel_open_forwarded_tcpip(
        &mut self,
        _c: Channel<Msg>,
        _h: &str,
        _p: u32,
        _oa: &str,
        _op: u32,
        _r: russh::server::ChannelOpenHandle,
        _s: &mut Session,
    ) -> Result<(), Self::Error> {
        Err(violation(&self.info, "channel type refused"))
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        _c: Channel<Msg>,
        _p: &str,
        _r: russh::server::ChannelOpenHandle,
        _s: &mut Session,
    ) -> Result<(), Self::Error> {
        Err(violation(&self.info, "channel type refused"))
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pw: u32,
        _ph: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let shell = self.info.lock().map(|i| i.shell).unwrap_or(true);
        if self.have_pty || shell || Some(channel) != self.channel {
            session.channel_failure(channel)?;
            return Ok(());
        }
        self.have_pty = true;
        self.term = clean_name(term);
        self.cols = col_width;
        self.rows = row_height;
        session.channel_success(channel)?;
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _n: &str,
        _v: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // Refused, but clients send LANG/LC_* by default: not a violation.
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        _c: ChannelId,
        _d: &[u8],
        _s: &mut Session,
    ) -> Result<(), Self::Error> {
        Err(violation(&self.info, "exec refused"))
    }

    async fn subsystem_request(
        &mut self,
        _c: ChannelId,
        _n: &str,
        _s: &mut Session,
    ) -> Result<(), Self::Error> {
        Err(violation(&self.info, "subsystem refused"))
    }

    async fn x11_request(
        &mut self,
        _c: ChannelId,
        _s1: bool,
        _p: &str,
        _k: &str,
        _n: u32,
        _s: &mut Session,
    ) -> Result<(), Self::Error> {
        Err(violation(&self.info, "x11 forwarding refused"))
    }

    async fn agent_request(
        &mut self,
        _c: ChannelId,
        _s: &mut Session,
    ) -> Result<bool, Self::Error> {
        Err(violation(&self.info, "agent forwarding refused"))
    }

    async fn tcpip_forward(
        &mut self,
        _a: &str,
        _p: &mut u32,
        _s: &mut Session,
    ) -> Result<bool, Self::Error> {
        Err(violation(&self.info, "port forwarding refused"))
    }

    async fn streamlocal_forward(
        &mut self,
        _p: &str,
        _s: &mut Session,
    ) -> Result<bool, Self::Error> {
        Err(violation(&self.info, "port forwarding refused"))
    }

    async fn window_change_request(
        &mut self,
        _c: ChannelId,
        col_width: u32,
        row_height: u32,
        _pw: u32,
        _ph: u32,
        _s: &mut Session,
    ) -> Result<(), Self::Error> {
        self.cols = col_width;
        self.rows = row_height;
        if let Some(tx) = &self.resize {
            tx.send_replace((col_width, row_height));
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _s: &mut Session,
    ) -> Result<(), Self::Error> {
        if Some(channel) == self.channel
            && let Some(ev) = &mut self.events
        {
            if data.len() > 65536 {
                return Err(russh::Error::Disconnect);
            }
            ev.push_data(data).map_err(|()| russh::Error::Disconnect)?;
        }
        Ok(())
    }

    async fn channel_eof(&mut self, _c: ChannelId, _s: &mut Session) -> Result<(), Self::Error> {
        // No more input, but what was typed still gets its answer (a script
        // piping commands in and closing stdin).
        if let Some(ev) = &mut self.events {
            // once: repeats are not counted against the input bound
            if ev.eof {
                return Ok(());
            }
            ev.eof = true;
            ev.tx.send(Ev::Eof).map_err(|_| russh::Error::Disconnect)?;
        } else {
            return Err(violation(&self.info, "client closed"));
        }
        Ok(())
    }

    async fn channel_close(&mut self, _c: ChannelId, _s: &mut Session) -> Result<(), Self::Error> {
        if let Some(ev) = &self.events {
            ev.tx
                .send(Ev::Close)
                .map_err(|_| russh::Error::Disconnect)?;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let (authed, shell, user, authed_pub) = match self.info.lock() {
            Ok(i) => (i.authed, i.shell, i.user.clone(), i.authed_pub),
            Err(_) => return Err(russh::Error::Disconnect),
        };
        if shell || !authed || Some(channel) != self.channel {
            session.channel_failure(channel)?;
            return Ok(());
        }
        {
            let Ok(mut c) = self.ctx.counts.lock() else {
                return Err(russh::Error::Disconnect);
            };
            if c.consoles as i64 >= i64::from(super::limits_get(&self.ctx.shared).sessions) {
                session.channel_failure(channel)?;
                return Err(violation(&self.info, "too many consoles"));
            }
            c.consoles += 1;
            // no longer pre-auth
            c.unregister(self.pre_id);
        }
        let permit = ConsolePermit(self.ctx.clone());
        let Ok((ours, theirs)) = UnixStream::pair() else {
            return Err(violation(&self.info, "no socketpair"));
        };
        if ours.set_nonblocking(true).is_err() {
            return Err(violation(&self.info, "no socketpair"));
        }
        let Ok(core) = tokio::net::UnixStream::from_std(ours) else {
            return Err(violation(&self.info, "no socketpair"));
        };
        if let Ok(mut i) = self.info.lock() {
            i.shell = true;
        }
        self.ctx.notify(FromConsole::Open {
            stream: theirs,
            name: user.clone(),
            ip: self.ip.clone(),
            key: authed_pub,
        });
        let hub = self
            .ctx
            .shared
            .lock()
            .map(|p| p.hubname.clone())
            .unwrap_or_default();
        // TERM=dumb, or no pty at all, is line mode (docs/console.md §3).
        let line_mode = !self.have_pty || self.term == "dumb";
        let mut ui = Ui::new(
            line_mode,
            self.cols as i32,
            self.rows as i32,
            &user,
            &self.ip,
            &hub,
        );
        ui.set_limits(self.lim.idle, self.lim.cmdrate_n, self.lim.cmdrate_s);
        ui.start(now_ms());
        let (tx, rx) = unbounded_channel::<Ev>();
        let queued = Arc::new(AtomicUsize::new(0));
        self.events = Some(EvTx::new(tx, queued.clone()));
        let (resize, sizes) = tokio::sync::watch::channel((self.cols, self.rows));
        self.resize = Some(resize);
        session.channel_success(channel)?;

        let handle = session.handle();
        let ip = self.ip.clone();
        tokio::spawn(console_task(
            permit, ui, core, handle, channel, rx, queued, sizes, user, ip,
        ));
        Ok(())
    }
}

struct ConsolePermit(Arc<Ctx>);
impl Drop for ConsolePermit {
    fn drop(&mut self) {
        if let Ok(mut c) = self.0.counts.lock() {
            c.consoles = c.consoles.saturating_sub(1);
        }
    }
}
/// Subtracts a written buffer from the backlog without wrapping below zero.
fn backlog_sub(backlog: &AtomicUsize, n: usize) {
    let mut cur = backlog.load(Ordering::Relaxed);
    while let Err(seen) = backlog.compare_exchange_weak(
        cur,
        cur.saturating_sub(n),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        cur = seen;
    }
}

/// Queues terminal output for the writer task, counting it in the backlog;
/// the count is rolled back when the writer is gone.
fn backlog_send(wtx: &UnboundedSender<Vec<u8>>, backlog: &AtomicUsize, t: Vec<u8>) {
    let n = t.len();
    backlog.fetch_add(n, Ordering::Relaxed);
    if wtx.send(t).is_err() {
        backlog_sub(backlog, n);
    }
}

/// The running console: UI <-> core socketpair <-> SSH channel.
#[allow(clippy::too_many_arguments)]
async fn console_task(
    permit: ConsolePermit,
    mut ui: Ui,
    core: tokio::net::UnixStream,
    handle: Handle,
    ch: ChannelId,
    mut ev: UnboundedReceiver<Ev>,
    queued: Arc<AtomicUsize>,
    mut sizes: tokio::sync::watch::Receiver<(u32, u32)>,
    user: String,
    ip: String,
) {
    let (mut core_r, mut core_w) = core.into_split();
    let backlog = Arc::new(AtomicUsize::new(0));
    let ctx = &permit.0;
    let (wtx, mut wrx) = unbounded_channel::<Vec<u8>>();
    let writer = {
        let handle = handle.clone();
        let backlog = backlog.clone();
        tokio::spawn(async move {
            while let Some(b) = wrx.recv().await {
                let n = b.len();
                let failed = handle.data(ch, b).await.is_err();
                backlog_sub(&backlog, n);
                if failed {
                    break;
                }
            }
        })
    };
    let mut shutdown = ctx.shutdown.clone();
    let mut tick = tokio::time::interval(Duration::from_millis(25));
    // plaintext from the hub: wiped when dropped; sized for a whole frame and one read, so it
    // never moves to a new block
    let mut inbuf: zeroize::Zeroizing<Vec<u8>> =
        zeroize::Zeroizing::new(Vec::with_capacity(CONSOLE_FRAME_MAX + 5 + 65536));
    let mut rbuf = zeroize::Zeroizing::new(vec![0u8; 65536]);
    let mut eof = false;
    let why: String = loop {
        tokio::select! {
            _ = tick.tick() => ui.tick(now_ms()),
            Ok(()) = sizes.changed() => {
                let (cols, rows) = *sizes.borrow_and_update();
                ui.resize(cols as i32, rows as i32, now_ms());
            },
            e = ev.recv() => match e {
                Some(Ev::Data(b)) => {
                    backlog_sub(&queued, b.len().max(INPUT_COST_MIN));
                    ui.input(&b, now_ms())
                }
                Some(Ev::Flood) => break "input flood: too much typed ahead".to_string(),

                Some(Ev::Eof) => eof = true,
                Some(Ev::Close) | None => break "client closed".to_string(),
            },
            r = core_r.read(&mut rbuf) => match r {
                Ok(0) | Err(_) => break "closed by the hub".to_string(),
                Ok(n) => {
                    inbuf.extend_from_slice(&rbuf[..n]);
                    let mut off = 0;
                    let mut bad = false;
                    while inbuf.len() - off >= 4 {
                        let len = u32::from_be_bytes([inbuf[off], inbuf[off + 1], inbuf[off + 2], inbuf[off + 3]]) as usize;
                        if !(1..=CONSOLE_FRAME_MAX).contains(&len) {
                            bad = true;
                            break;
                        }
                        if inbuf.len() - off - 4 < len {
                            break;
                        }
                        let f = &inbuf[off + 4..off + 4 + len];
                        ui.core_frame_in(f[0], &f[1..], now_ms());
                        off += 4 + len;
                    }
                    if bad {
                        break "bad frame from the hub".to_string();
                    }
                    let old = inbuf.len();
                    inbuf.drain(..off);
                    let keep = inbuf.len();
                    inbuf.resize(old, 0); // wipe the bytes the frames left behind
                    inbuf.truncate(keep);
                }
            },
            _ = shutdown.changed() => break "hub shutting down".to_string(),
        }
        let c = zeroize::Zeroizing::new(ui.take_core());
        if !c.is_empty() {
            tokio::select! {
                _ = shutdown.changed() => break "hub shutting down".to_string(),
                result = tokio::time::timeout(Duration::from_secs(10), core_w.write_all(&c)) => {
                    if !matches!(result, Ok(Ok(()))) {
                        break "hub link error".to_string();
                    }
                }
            }
        }
        ui.backlog = backlog.load(Ordering::Relaxed);
        let t = ui.take_term();
        if !t.is_empty() {
            backlog_send(&wtx, &backlog, t);
        }
        while let Some((lvl, line)) = ui.take_audit() {
            ctx.log(lvl, String::from_utf8_lossy(&line).into_owned());
        }
        if let Some(w) = ui.closing() {
            break w.to_string();
        }
        if eof && !ui.busy() {
            break "client closed".to_string();
        }
    };
    ui.goodbye(&why);
    let t = ui.take_term();
    if !t.is_empty() {
        backlog_send(&wtx, &backlog, t);
    }
    while let Some((lvl, line)) = ui.take_audit() {
        ctx.log(lvl, String::from_utf8_lossy(&line).into_owned());
    }
    ctx.log(
        LOG_INFO,
        format!("[CONSOLE] {user}@{ip} console closed: {why}"),
    );
    drop(wtx);
    let mut writer = writer;
    if tokio::time::timeout(Duration::from_secs(2), &mut writer)
        .await
        .is_err()
    {
        writer.abort();
        let _ = writer.await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), handle.eof(ch)).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), handle.close(ch)).await;
    // The client's own close means it has every byte before ours.  A
    // disconnect queued with the last output (a script whose stdin ended at
    // once) can otherwise go out without it; libssh flushes, russh may not.
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(e) = ev.recv().await {
            if matches!(e, Ev::Close) {
                break;
            }
        }
    })
    .await;
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        handle.disconnect(
            russh::Disconnect::ByApplication,
            String::new(),
            String::new(),
        ),
    )
    .await;
    drop(core_w);

    drop(ui);
}

async fn connection(ctx: Arc<Ctx>, sock: std::net::TcpStream, ip: String) {
    let lim = super::limits_get(&ctx.shared);
    let evict = Arc::new(tokio::sync::Notify::new());
    let pre_id = {
        let Ok(mut c) = ctx.counts.lock() else { return };
        let (total, per_ip) = c.count_pre(&ip);
        if per_ip >= lim.preauthip() as usize {
            drop(c);
            ctx.log(
                LOG_WARNING,
                format!("[CONSOLE] Too many SSH logins in progress from {ip}; dropped it"),
            );
            return;
        }
        if total >= lim.preauth as usize {
            // Every slot is taken: the newcomer replaces the oldest login in
            // progress of the address holding the most slots, so a few
            // addresses cannot keep the admin out.
            const EV_MAX: usize = 128;
            let live: Vec<usize> = (0..c.pre.len())
                .filter(|&i| !c.pre[i].dropped)
                .take(EV_MAX)
                .collect();
            let logins: Vec<(&str, i64)> = live
                .iter()
                .map(|&i| (c.pre[i].ip.as_str(), c.pre[i].start_ms))
                .collect();
            let Some(v) = connlimits::evict_pick(&logins, &ip) else {
                drop(c);
                ctx.log(
                    LOG_WARNING,
                    format!("[CONSOLE] Too many SSH logins in progress; dropped {ip}"),
                );
                return;
            };
            let victim = live[v];
            let vip = c.pre[victim].ip.clone();
            c.pre[victim].dropped = true;
            c.pre[victim].kill.notify_one();
            ctx.log(
                LOG_WARNING,
                format!(
                    "[CONSOLE] SSH logins full: dropped the oldest login of {vip} for a new one from {ip}"
                ),
            );
        }
        c.next_id += 1;
        let id = c.next_id;
        c.pre.push(Pre {
            id,
            ip: ip.clone(),
            start_ms: now_ms(),
            dropped: false,
            kill: evict.clone(),
        });
        id
    };
    let info = Arc::new(Mutex::new(Info::default()));
    let run = async {
        let Some(cfg) = ctx.server_config() else {
            return;
        };
        if sock.set_nonblocking(true).is_err() {
            return;
        }
        // russh runs the session in a task of its own, which dropping
        // the RunningSession does not stop: ending a session early means
        // shutting its socket down through this second handle.
        let Ok(kill) = sock.try_clone() else {
            return;
        };
        let Ok(stream) = tokio::net::TcpStream::from_std(sock) else {
            return;
        };
        let h = H {
            ctx: ctx.clone(),
            ip: ip.clone(),
            lim,
            pre_id,
            info: info.clone(),
            channel: None,
            have_pty: false,
            term: String::new(),
            cols: 80,
            rows: 24,
            events: None,
            resize: None,
        };
        // Login grace: connect -> running shell within CONSOLE_LOGIN_GRACE,
        // counted from the connect.  run_stream itself waits for the client's
        // identification and key exchange, so it is inside the deadline too:
        // a client that stalls there would otherwise hold its pre-auth slot
        // for good (the C hub times the whole session the same way).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(lim.grace as u64);
        // Eviction (a newer connection took this login slot) ends it at
        // any point, handshake included.
        let handshake = async {
            tokio::select! {
                r = russh::server::run_stream(cfg, stream, h) => Some(r),
                _ = evict.notified() => None,
            }
        };
        let running = match tokio::time::timeout_at(deadline, handshake).await {
            Ok(Some(Ok(r))) => {
                // the key exchange is done: the link is encrypted (CS-2)
                if let Ok(mut i) = info.lock() {
                    i.kex_done = true;
                }
                r
            }
            Ok(Some(Err(_))) => return,
            Ok(None) => {
                if let Ok(mut i) = info.lock()
                    && i.drop_why.is_none()
                {
                    i.drop_why = Some("replaced by a newer connection".into());
                }
                return;
            }
            Err(_) => {
                if let Ok(mut i) = info.lock()
                    && i.drop_why.is_none()
                {
                    i.drop_why = Some("login grace expired".into());
                }
                return;
            }
        };
        let handle = running.handle();
        tokio::pin!(running);
        // At the deadline a session without a shell ends: its socket is
        // shut down even while it still waits for the client's key
        // exchange, where a disconnect request alone is never acted on.
        let info2 = info.clone();
        let evict2 = evict.clone();
        let grace = async move {
            let why = tokio::select! {
                _ = async {
                    tokio::time::sleep_until(deadline).await;
                    if info2.lock().map(|i| i.shell).unwrap_or(false) {
                        std::future::pending::<()>().await;
                    }
                } => "login grace expired",
                _ = evict2.notified() => "replaced by a newer connection",
            };
            if let Ok(mut i) = info2.lock()
                && i.drop_why.is_none()
            {
                i.drop_why = Some(why.into());
            }
        };
        let mut shutdown = ctx.shutdown.clone();
        tokio::select! {
            _ = &mut running => {}
            _ = shutdown.changed() => {}
            _ = grace => {
                // say goodbye where the protocol allows it, then drop
                let bye = handle.disconnect(
                    russh::Disconnect::ByApplication,
                    String::new(),
                    String::new(),
                );
                let _ = tokio::time::timeout(Duration::from_secs(1), bye).await;
                let _ = kill.shutdown(std::net::Shutdown::Both);
                let _ = tokio::time::timeout(Duration::from_secs(1), &mut running).await;
            }
        }
    };
    run.await;
    let (authed, refused, kex_done, shell, user, why) = match info.lock() {
        Ok(i) => (
            i.authed,
            i.refused,
            i.kex_done,
            i.shell,
            clean_name(&i.user),
            i.drop_why.clone(),
        ),
        Err(_) => return,
    };
    if let Ok(mut c) = ctx.counts.lock() {
        c.unregister(pre_id);
    }
    // CS-2 (C sess_service): a client that finished the key exchange and then
    // let the grace run out without offering a key counts as a failed login
    // too; a bare TCP connect never gets that far.
    let silent =
        !authed && refused == 0 && kex_done && why.as_deref() == Some("login grace expired");
    if !authed && (refused > 0 || silent) {
        let h = H {
            ctx: ctx.clone(),
            ip: ip.clone(),
            lim,
            pre_id,
            info: info.clone(),
            channel: None,
            have_pty: false,
            term: String::new(),
            cols: 0,
            rows: 0,
            events: None,
            resize: None,
        };
        if silent {
            h.report_fail("login grace expired, no key offered");
        } else {
            h.report_fail(why.as_deref().unwrap_or("key refused"));
        }
    }
    if authed
        && !shell
        && let Some(w) = why
    {
        ctx.log(
            LOG_WARNING,
            format!("[CONSOLE] {user}@{ip} dropped before the console opened: {w}"),
        );
    }
}

/// The console thread's body: serve SSH until the core drops its sender.
pub fn run(
    mut rx: UnboundedReceiver<ToConsole>,
    from: std::sync::mpsc::Sender<FromConsole>,
    wake: UnixStream,
    shared: Shared,
    stop: Arc<AtomicBool>,
) {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return;
    };
    let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
    let ctx = Arc::new(Ctx {
        from: Mutex::new(from),
        wake: Mutex::new(wake),
        shared,
        counts: Mutex::new(Counts::default()),
        config: Mutex::new(None),
        shutdown: sd_rx,
    });
    rt.block_on(async move {
        while let Some(m) = rx.recv().await {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            match m {
                ToConsole::New(sock, ip) => {
                    tokio::spawn(connection(ctx.clone(), sock, ip));
                }
            }
        }
        // Shutting down: every session says goodbye, briefly.
        let _ = sd_tx.send(true);
        tokio::time::sleep(Duration::from_millis(300)).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backlog_send_rolls_back_when_writer_is_gone() {
        let backlog = AtomicUsize::new(0);
        let (tx, rx) = unbounded_channel::<Vec<u8>>();
        backlog_send(&tx, &backlog, vec![0; 10]);
        assert_eq!(backlog.load(Ordering::Relaxed), 10);
        drop(rx);
        backlog_send(&tx, &backlog, vec![0; 7]);
        assert_eq!(backlog.load(Ordering::Relaxed), 10);
    }

    #[test]
    fn m11_many_small_packets_are_not_a_flood() {
        // 60 one-key packets arriving before the task runs (a network stall)
        let (tx, mut rx) = unbounded_channel::<Ev>();
        let mut ev = EvTx::new(tx, Arc::new(AtomicUsize::new(0)));
        for _ in 0..60 {
            assert!(ev.push_data(b"x").is_ok());
        }
        assert!(!ev.full);
        let mut n = 0;
        while let Ok(e) = rx.try_recv() {
            assert!(matches!(e, Ev::Data(_)));
            n += 1;
        }
        assert_eq!(n, 60);
    }

    #[test]
    fn m11_flood_is_bounded_by_bytes_and_ends_with_a_reason() {
        let (tx, mut rx) = unbounded_channel::<Ev>();
        let queued = Arc::new(AtomicUsize::new(0));
        let mut ev = EvTx::new(tx, queued.clone());
        let chunk = vec![b'a'; 65536];
        for _ in 0..64 {
            assert!(ev.push_data(&chunk).is_ok());
        }
        assert!(ev.full);
        assert!(queued.load(Ordering::Relaxed) <= INPUT_QUEUE_MAX);
        let (mut data, mut flood) = (0usize, 0);
        while let Ok(e) = rx.try_recv() {
            match e {
                Ev::Data(b) => data += b.len(),
                Ev::Flood => flood += 1,
                _ => {}
            }
        }
        assert!(data <= INPUT_QUEUE_MAX);
        assert_eq!(flood, 1);
        // empty packets count too, and the queue drains as the task reads
        let (tx, _rx) = unbounded_channel::<Ev>();
        let mut ev = EvTx::new(tx, Arc::new(AtomicUsize::new(0)));
        for _ in 0..=INPUT_QUEUE_MAX / INPUT_COST_MIN {
            let _ = ev.push_data(b"");
        }
        assert!(ev.full);
        // dropped input after the bound is Ok and queues nothing
        assert!(ev.push_data(b"more").is_ok());
        // a closed console task is an error
        let (tx, rx) = unbounded_channel::<Ev>();
        drop(rx);
        let mut ev = EvTx::new(tx, Arc::new(AtomicUsize::new(0)));
        assert!(ev.push_data(b"x").is_err());
        assert_eq!(ev.queued.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn backlog_sub_never_wraps() {
        let backlog = AtomicUsize::new(3);
        backlog_sub(&backlog, 9);
        assert_eq!(backlog.load(Ordering::Relaxed), 0);
    }
}
