//! Presence v2, phases 1-2: one versioned record per hub (hub_presence2.c).
//!
//! Plan: irchub docs/plans/2026-11-14_presence_v2_plan.md (§9 phase 1, §10
//! phase 2).  Reference state machine, simulator and differential fuzz:
//! ~/ircbot-testnet/proto/presence2 (SPEC.md).  The C hub speaks the same
//! frames byte for byte.
//!
//! Each hub publishes {origin, epoch, seq, caps, links, bots}.  epoch is a boot
//! counter kept in P2_EPOCH_FILE, so a clock that steps or runs fast can never
//! make a restart look old.  Each change to it is one D frame (b+ b- l+ l-),
//! flooded at once with a per-origin seen window and split horizon; a seq gap
//! makes the receiver pull the record (R -> S), and a pulled record is passed
//! on, so a repair spreads in one go.  Each bot and each peer link is damped on
//! its own (P2_FLAP_*), so one flapping entity never slows anyone else's news;
//! past a token bucket (P2_BUCKET_*) changes go silent and one snapshot per
//! P2_STORM_GAP_MS carries them.  The whole record is flooded again every
//! P2_FULL_EVERY_MS at a new seq, and every link carries H|count|fnv64 every
//! P2_DIGEST_MS: on a mismatch the two sides swap full digests and pull.
//!
//! Reachability is a breadth-first walk over the records; a link counts only
//! when both ends list it.  It also bounds how long the roster shows
//! something that is gone:
//! - a reachable hub's record is authoritative for which bots it has: a bot
//!   it no longer lists is dropped at once (`presence::p2_reconcile`);
//! - a hub unreachable for P2_GRACE_MS loses its roster entries and its
//!   mesh-map entry (`presence::p2_drop_hub`), the tree hides it at once.
//!
//! Both run only on change: a record accepted, a roster entry of that hub
//! upserted (`roster_touched`) or the hub turning reachable again.
//!
//! Both need every linked peer to speak v2 and every mesh-map hub to have a
//! record ("ready"): behind a hub that never publishes nothing can be walked,
//! and today's view stays in charge.

use std::sync::OnceLock;
use std::time::Instant;

use crate::consts::*;
use crate::queue;
use crate::state::QueuedMsg;
use crate::state::{ClientType, HubState, Lane};

pub const P2_EPOCH_FILE: &str = ".irchub.epoch";
pub const P2_TTL_HOPS: u64 = 16;
pub const P2_MAX_LINKS: usize = 16;
pub const P2_MAX_BOTS: usize = 128;
pub const P2_ID_MAX: usize = 63;
pub const P2_CAPS_MAX: usize = 15;
pub const P2_MAX_FRAME: usize = 16384;
pub const P2_EPOCH_MAX: u64 = 1 << 40;
pub const P2_SEQ_MAX: u64 = 1 << 48;
/// A relayed epoch jump refused above this...
pub const P2_EPOCH_JUMP: u64 = 1024;
/// ...and a seq jump within one epoch.
pub const P2_SEQ_JUMP: u64 = 1 << 20;
pub const P2_PULL_RETRY_MS: i64 = 2000;
/// Origins remembered per link for the Y| rate limit (CL-13).
const P2_Y_SLOTS: usize = 8;
/// Unreachable this long = gone for decisions.
pub const P2_GRACE_MS: i64 = 5000;
/// Own record re-flooded at a new seq.
pub const P2_FULL_EVERY_MS: i64 = 300_000;
pub const P2_RECONCILE_MS: i64 = 1000;
/// `tick` runs at most this often.
pub const P2_TICK_MS: i64 = 100;
// phase 2: deltas, damping, storm cap, compact digest
/// Per-origin seen window for D frames.
pub const P2_SEEN_WINDOW: u64 = 64;
pub const P2_FLAP_WINDOW_MS: i64 = 30_000;
/// Flips per window before damping.
pub const P2_FLAP_FREE: i32 = 4;
pub const P2_HOLD_MAX_MS: i64 = 30_000;
/// Deltas per second...
pub const P2_BUCKET_RATE: i64 = 20;
/// ...with this burst; past it: snapshots.
pub const P2_BUCKET_BURST: i64 = 100;
/// At most one storm snapshot per gap.
pub const P2_STORM_GAP_MS: i64 = 1000;
/// H|count|fnv64 on every link.
pub const P2_DIGEST_MS: i64 = 15_000;
/// Live + damped gone entities.
pub const P2_MAX_ENTS: usize = 2 * (P2_MAX_BOTS + P2_MAX_LINKS);
/// Phase 3: seconds a v2 peer link may go unheard (3 missed 15 s digests)
/// before it is dropped; such links carry no pings.
pub const P2_LINK_TIMEOUT: i64 = 45;
/// The jump guard trusts a held record only while its origin is heard: past
/// one full re-flood and a link timeout without a word, a far-ahead claim is
/// taken (below half the ceilings), so a stale record that still looks
/// reachable through a neighbour's links cannot refuse a real restart for good.
pub const P2_JUMP_TRUST_MS: i64 = P2_FULL_EVERY_MS + P2_LINK_TIMEOUT * 1000;

// ---- Presence v2 detail (G1, 2.5.5) -- C hub.h: one item per entity of
// each origin (h hub, l peer link, b bot, i its IRC link, j its channels),
// counted in a per-origin iseq; only on links whose peer's own S said caps d.
/// d: detail (G1); g: global ACL (2.5.7); v: HUBv4 hello (2.5.7, pins the
/// peer); h: history body fingerprints.
pub const P2_CAPS_SELF: &str = "d,g,v,h,t";
/// b has 9; room for later fields.
pub const P2_BODY_FIELDS_MAX: usize = 12;
/// The longest: a j body.
pub const P2_BODY_MAX: usize = CHAN_STATE_MAX + 64;
pub const P2_MAX_ITEMS: usize = 1 + MAX_PEERS + 3 * P2_MAX_BOTS;
/// I: 7 header fields + body.
pub const P2_SPLIT_MAX: usize = 7 + P2_BODY_FIELDS_MAX;
/// One N part.
pub const P2_DFRAME_BUDGET: usize = 8192;
/// N header, generous.
pub const P2_DHDR_MAX: usize = 128;
pub const P2_DPARTS_MAX: u64 = 64;
/// Own items re-flooded (backstop).
pub const P2_DFULL_EVERY_MS: i64 = 1_800_000;
/// Item changes per second ...
pub const P2_DBUCKET_RATE: i64 = 20;
/// ... past it: one N per storm gap.
pub const P2_DBUCKET_BURST: i64 = 100;
/// Own items rebuilt from live state.
pub const P2_DREFRESH_MS: i64 = 1000;
/// View rewrite + TTL refresh.
pub const P2_DOVERLAY_MS: i64 = BOT_PRESENCE_INTERVAL * 1000;
pub const P2_ITEM_FRAME_MAX: usize = P2_ID_MAX * 2 + 96 + P2_BODY_MAX;
const _: () = assert!(P2_ITEM_FRAME_MAX < P2_DFRAME_BUDGET - P2_DHDR_MAX);
const _: () = assert!(P2_DFRAME_BUDGET + P2_DHDR_MAX <= P2_MAX_FRAME);
const _: () = assert!(P2_MAX_FRAME <= MAX_BUFFER);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct P2Bot {
    pub id: String,
    /// Its link to the origin (unix s).
    pub since: i64,
}

#[derive(Clone, Debug, Default)]
pub struct P2Rec {
    pub origin: String,
    /// 0 = known name, no record yet.
    pub epoch: u64,
    pub seq: u64,
    pub caps: String,
    /// This epoch was first learned from a delta without capabilities.
    pub caps_missing: bool,
    pub links: Vec<String>,
    pub bots: Vec<P2Bot>,
    /// `BotRoster::p2_stamp` order at accept.
    pub stamp: u64,
    pub pull_next_ms: i64,
    /// Monotonic: when it became unreachable.
    pub gone_ms: i64,
    pub reach: bool,
    pub purged: bool,
    /// Roster or record changed: reconcile.
    pub rdirty: bool,
    /// D seen window (P2_SEEN_WINDOW).
    pub win_epoch: u64,
    pub win_top: u64,
    pub win_mask: u64,
    /// Monotonic: last S/D at its epoch.
    pub heard_ms: i64,
}

/// One of our bots or peer links, damped on its own (P2_FLAP_*).
#[derive(Clone, Debug, Default)]
pub struct P2Ent {
    pub id: String,
    /// 'b' bot, 'l' peer link.
    pub kind: char,
    pub live: bool,
    /// Bot: its link time while live.
    pub since: i64,
    pub flips: i32,
    /// Flap window start.
    pub window_ms: i64,
    /// Hold until.
    pub hold_ms: i64,
}

#[derive(Debug, Default)]
pub struct P2State {
    /// the epoch file could not be read at start: never replaced
    pub epoch_keep: bool,
    pub me: P2Rec,
    pub recs: Vec<P2Rec>,
    /// Storm pending: snapshot instead of D.
    pub dirty: bool,
    pub last_flood_ms: i64,
    /// P2_TICK_MS gate.
    pub last_tick_ms: i64,
    pub next_full_ms: i64,
    pub next_reconcile_ms: i64,
    pub next_digest_ms: i64,
    pub stamp_ctr: u64,
    pub ents: Vec<P2Ent>,
    /// Storm cap token bucket.
    pub tokens_milli: i64,
    pub bucket_ms: i64,
    /// Last tick's `ready()`.
    pub ready: bool,
    pub c_rx: u64,
    pub c_rx_bad: u64,
    pub c_tx: u64,
    pub c_relays: u64,
    pub c_pulls: u64,
    pub c_heals: u64,
    pub c_jumps: u64,
    pub c_purges: u64,
    pub c_deltas: u64,
    pub c_snaps: u64,
    pub c_held: u64,
    pub c_digest_miss: u64,
    /// G1 detail, one per `recs` entry.
    pub ds: Vec<P2Dst>,
    pub own: P2Items,
    pub iseq: u64,
    /// Detail storm: N instead of I.
    pub dstorm: bool,
    pub dstorm_last_ms: i64,
    pub dtokens_milli: i64,
    pub dbucket_ms: i64,
    pub next_dfull_ms: i64,
    pub next_drefresh_ms: i64,
    pub c_items: u64,
    pub c_dapplied: u64,
    pub c_drelays: u64,
    pub c_dsnaps: u64,
    pub c_dsnap_ok: u64,
    pub c_dpulls: u64,
    pub c_ddigests: u64,
    pub c_keys: u64,
    pub c_dheals: u64,
    pub c_ddups: u64,
    pub c_dstale: u64,
    pub c_dbad: u64,
    pub c_dstorms: u64,
    pub c_dviews: u64,
    /// P2-3: digest of the live state `own` was last rebuilt from; the
    /// refresh skips the rebuild while it holds (`own_dg_ok`).
    pub own_dg: u64,
    pub own_dg_ok: bool,
}

/// The clock the timers here keep (hub stats turns them into seconds left);
/// the pinned test clock when one is set (`test-hooks` builds only, see
/// cstr::testclock), as the C fuzz harness pins CLOCK_MONOTONIC.
pub(crate) fn now_ms() -> i64 {
    #[cfg(feature = "test-hooks")]
    if let Some(ms) = crate::cstr::testclock::ms() {
        return ms;
    }
    static START: OnceLock<Instant> = OnceLock::new();
    // Offset so the first reading is never 0 (C's monotonic clock is not).
    START.get_or_init(Instant::now).elapsed().as_millis() as i64 + 1_000_000
}

// ---------- validation ----------

fn id_ok(s: &str) -> bool {
    (1..=P2_ID_MAX).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase() || c == b'-')
}

/// 1..19 decimal digits, <= i64::MAX.
fn num_ok(s: &str) -> Option<u64> {
    if !(1..=19).contains(&s.len()) || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok().filter(|v| *v <= i64::MAX as u64)
}

/// Split on sep; None when more than max fields.
fn split(s: &str, sep: char, max: usize) -> Option<Vec<&str>> {
    let v: Vec<&str> = s.split(sep).collect();
    (v.len() <= max).then_some(v)
}

fn es_sane(e: u64, s: u64) -> bool {
    e <= P2_EPOCH_MAX && s <= P2_SEQ_MAX
}

// ---------- epoch file ----------

/// The boot counter on disk, and whether the file may be written.  Only a
/// missing file is a first boot (0, writable).  A file that cannot be read
/// for any other reason leaves the counter unknown: the unix time stands in,
/// which is above any boot count peers can hold, so they accept the new
/// epoch; the file is kept as it is while the read error may be transient,
/// and replaced only when its content is not a counter.  C `p2_epoch_read`.
fn epoch_read() -> (u64, bool) {
    epoch_read_at(P2_EPOCH_FILE)
}

fn epoch_read_at(path: &str) -> (u64, bool) {
    use std::io::Read;
    let clock = u64::try_from(crate::cstr::now()).unwrap_or(0);
    let mut buf = Vec::new();
    // At most 32 bytes: a counter is 19 digits and a newline.
    let read = std::fs::File::open(path).and_then(|f| f.take(32).read_to_end(&mut buf));
    match read {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (0, true),
        Err(e) => {
            crate::hlog_warning!(
                "[PRESENCE] cannot read {path}: {e}; the file is kept, the boot counter restarts from the clock\n"
            );
            return (clock, false);
        }
    }
    let line = buf.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    match std::str::from_utf8(line)
        .ok()
        .and_then(num_ok)
        .filter(|v| *v < P2_EPOCH_MAX)
    {
        Some(v) => (v, true),
        None => {
            crate::hlog_warning!(
                "[PRESENCE] {path} unreadable: boot counter restarts from the clock\n"
            );
            (clock, true)
        }
    }
}

fn epoch_write(epoch: u64) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = format!("{P2_EPOCH_FILE}.tmp");
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(format!("{epoch}\n").as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, P2_EPOCH_FILE)?;
        crate::crypto::fsync_parent(P2_EPOCH_FILE);
        Ok(())
    })();
    if let Err(e) = res {
        crate::hlog_error!("[PRESENCE] cannot write {P2_EPOCH_FILE}: {e}\n");
        let _ = std::fs::remove_file(&tmp);
    }
}

// ---------- records ----------

fn rec_find(p: &P2State, o: &str) -> Option<usize> {
    p.recs.iter().position(|r| r.origin == o)
}

/// Find or create.  Full: reuse the record unreachable the longest, never a
/// reachable one.
fn rec_get(p: &mut P2State, o: &str) -> Option<usize> {
    if let Some(i) = rec_find(p, o) {
        return Some(i);
    }
    let fresh = P2Rec {
        origin: o.to_string(),
        ..Default::default()
    };
    if p.recs.len() < MAX_MESH_HUBS {
        p.recs.push(fresh);
        p.ds.push(P2Dst::default());
        return Some(p.recs.len() - 1);
    }
    // When an unreachable record went; one never reached has no gone_ms and
    // counts as the newest, so it is the last to be evicted (C p2_gone_key).
    let key = |r: &P2Rec| if r.gone_ms != 0 { r.gone_ms } else { i64::MAX };
    let mut pick: Option<usize> = None;
    for (i, r) in p.recs.iter().enumerate() {
        if !r.reach && pick.is_none_or(|k| key(r) < key(&p.recs[k])) {
            pick = Some(i);
        }
    }
    let i = pick?;
    p.recs[i] = fresh;
    p.ds[i] = P2Dst::default();
    Some(i)
}

/// `S|origin|epoch|seq|ttl|caps|links|bots`
fn snap_frame(r: &P2Rec, ttl: u64) -> Option<String> {
    if r.caps_missing {
        return None;
    }
    let mut out = format!(
        "S|{}|{}|{}|{}|{}|",
        r.origin,
        r.epoch,
        r.seq,
        ttl,
        if r.caps.is_empty() { "-" } else { &r.caps }
    );
    if r.links.is_empty() {
        out.push('-');
    } else {
        out.push_str(&r.links.join(","));
    }
    out.push('|');
    if r.bots.is_empty() {
        out.push('-');
    }
    for (i, b) in r.bots.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!("{}:{}", b.id, b.since));
    }
    // C: the frame must fit P2_MAX_FRAME with its NUL.
    (out.len() < P2_MAX_FRAME).then_some(out)
}

// ---------- peers ----------

/// The configured peer uuid behind an authenticated hub connection, or "".
fn peer_uuid(state: &HubState, ci: usize) -> String {
    let Some(c) = state.clients.get(ci) else {
        return String::new();
    };
    if c.typ != ClientType::Hub || !c.authenticated || !c.peer_heard || c.fd < 0 {
        return String::new();
    }
    state
        .peers
        .iter()
        .find(|p| p.connected && p.fd == c.fd)
        .map(|p| p.uuid.clone())
        .unwrap_or_default()
}

/// Linked peers in configuration order, one connection each: (client, uuid).
fn linked(state: &HubState) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    for pc in &state.peers {
        if out.len() >= MAX_PEERS {
            break;
        }
        if !pc.connected || pc.fd <= 0 || !id_ok(&pc.uuid) || out.iter().any(|(_, u)| *u == pc.uuid)
        {
            continue;
        }
        if let Some(ci) = state.clients.iter().position(|c| {
            c.typ == ClientType::Hub && c.authenticated && c.peer_heard && c.fd == pc.fd
        }) {
            out.push((ci, pc.uuid.clone()));
        }
    }
    out
}

fn tx(state: &mut HubState, ci: usize, frame: &str) -> bool {
    let Some(m) = QueuedMsg::new(CMD_PRESENCE2, Lane::Delta, frame.as_bytes()) else {
        return false;
    };
    if !queue::enqueue(&mut state.clients[ci], m) {
        return false;
    }
    if let Some(p) = state.p2.as_mut() {
        p.c_tx += 1;
    }
    true
}

/// To every linked peer but the sender, the origin and the hubs the origin
/// lists as linked (they had it first hand).
fn relay(state: &mut HubState, frame: &str, from: usize, origin: &str, links: &[String]) {
    for (ci, id) in linked(state) {
        if ci == from || id == origin || links.contains(&id) {
            continue;
        }
        tx(state, ci, frame);
        if let Some(p) = state.p2.as_mut() {
            p.c_relays += 1;
        }
    }
}

fn flood_self(state: &mut HubState) {
    let Some(p) = state.p2.as_mut() else { return };
    let frame = snap_frame(&p.me, P2_TTL_HOPS);
    p.dirty = false;
    p.last_flood_ms = now_ms();
    if let Some(f) = frame {
        for (ci, _) in linked(state) {
            tx(state, ci, &f);
        }
    }
}

fn send_digest(state: &mut HubState, ci: usize, kind: char) {
    let Some(p) = state.p2.as_ref() else { return };
    let mut out = format!("{kind}|{}:{}:{}", p.me.origin, p.me.epoch, p.me.seq);
    for r in p.recs.iter().filter(|r| r.epoch > 0 && !r.caps_missing) {
        out.push_str(&format!(",{}:{}:{}", r.origin, r.epoch, r.seq));
    }
    if out.len() < P2_MAX_FRAME {
        tx(state, ci, &out);
    }
}

/// FNV-1a 64 over "origin:epoch:seq;" (with_iseq, the K form:
/// "origin:epoch:seq:iseq;") for us and every complete record with epoch > 0, sorted by
/// origin; also the entry count.
fn hash(p: &P2State, with_iseq: bool) -> (usize, u64) {
    let mut v: Vec<(&P2Rec, u64)> = vec![(&p.me, p.iseq)];
    v.extend(
        p.recs
            .iter()
            .zip(&p.ds)
            .filter(|(r, _)| r.epoch > 0 && !r.caps_missing)
            .map(|(r, d)| (r, rec_iseq(r, d))),
    );
    v.sort_by(|a, b| a.0.origin.cmp(&b.0.origin));
    let mut h: u64 = 0xcbf29ce484222325;
    for (r, is) in &v {
        let ent = if with_iseq {
            format!("{}:{}:{}:{is};", r.origin, r.epoch, r.seq)
        } else {
            format!("{}:{}:{};", r.origin, r.epoch, r.seq)
        };
        for b in ent.bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    (v.len(), h)
}

fn send_hash(state: &mut HubState, ci: usize) {
    let Some(p) = state.p2.as_ref() else { return };
    let (n, h) = hash(p, false);
    tx(state, ci, &format!("H|{n}|{h:016x}"));
}

fn pull(state: &mut HubState, ri: usize, ci: usize) {
    let Some(p) = state.p2.as_mut() else { return };
    let now = now_ms();
    let r = &mut p.recs[ri];
    if now < r.pull_next_ms {
        return;
    }
    r.pull_next_ms = now + P2_PULL_RETRY_MS;
    let frame = format!("R|{}", r.origin);
    p.c_pulls += 1;
    tx(state, ci, &frame);
}

// ---------- detail (G1): items ----------

fn caps_has_d(caps: &str) -> bool {
    caps_has(caps, "d")
}

/// A presence caps list ("d,g") holds the one-letter capability `cap`.
pub fn caps_has(caps: &str, cap: &str) -> bool {
    caps.split(',').any(|t| t == cap)
}

/// 2.5.7: the hubs whose presence record lacks capability `cap` (g = global
/// ACL), names comma-separated, at most `outcap - 1` bytes (C
/// `hub_p2_hubs_without`, 256-byte buffer).  Their count and the text.  A
/// record already dropped from the mesh view (unreachable past its grace) is
/// no hub of the network now: a deleted or vanished peer's is never named.
pub fn hubs_without(state: &HubState, cap: &str, outcap: usize) -> (usize, String) {
    let mut out = String::new();
    let mut n = 0;
    let Some(p) = state.p2.as_ref() else {
        return (0, out);
    };
    for r in p
        .recs
        .iter()
        .filter(|r| !r.purged && !caps_has(&r.caps, cap))
    {
        let nm = crate::presence::mesh_hub_find(state, &r.origin)
            .map(|i| state.mesh_hubs[i].name.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(&r.origin);
        let piece = format!("{}{nm}", if n > 0 { ", " } else { "" });
        if out.len() + 1 < outcap {
            let room = outcap - 1 - out.len();
            out.push_str(&crate::cstr::trunc_string(&piece, room + 1));
        }
        n += 1;
    }
    (n, out)
}

/// One body field: 1..P2_BODY_MAX bytes, no control byte (the N part splits
/// items on '\n'), never '|' (the frame splits on it).
fn field_ok(s: &str) -> bool {
    (1..=P2_BODY_MAX).contains(&s.len()) && s.bytes().all(|c| c >= 0x20 && c != 0x7f && c != b'|')
}

/// A whole body: 1..P2_BODY_FIELDS_MAX fields joined by '|', each one
/// `field_ok` (never empty), at most P2_BODY_MAX bytes.
fn body_ok(body: &str) -> bool {
    (1..=P2_BODY_MAX).contains(&body.len())
        && body.bytes().all(|c| c >= 0x20 && c != 0x7f)
        && body.split('|').count() <= P2_BODY_FIELDS_MAX
        && body.split('|').all(|f| !f.is_empty())
}

/// Fields joined with '|'; None when a field is bad, there are too many, or
/// the body is too long.
fn body_join(f: &[&str]) -> Option<String> {
    if !(1..=P2_BODY_FIELDS_MAX).contains(&f.len()) || !f.iter().all(|x| field_ok(x)) {
        return None;
    }
    let body = f.join("|");
    (body.len() <= P2_BODY_MAX).then_some(body)
}

/// "h" "l" "b" "i" "j" set an item; "l-" "b-" "i-" "j-" remove (b- takes the
/// bot's i and j with it).  h is never removed.  (op, del).
fn op_parse(s: &str) -> Option<(u8, bool)> {
    let b = s.as_bytes();
    if b.is_empty() || !b"hlbij".contains(&b[0]) {
        return None;
    }
    match b.len() {
        1 => Some((b[0], false)),
        2 if b[1] == b'-' && b[0] != b'h' => Some((b[0], true)),
        _ => None,
    }
}

/// One detail item: op h l b i j, the entity id, the body (fields joined by
/// '|').
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct P2Item {
    pub op: u8,
    pub id: String,
    pub body: String,
}

/// Items sorted by (op, id).
#[derive(Clone, Debug, Default)]
pub struct P2Items {
    pub v: Vec<P2Item>,
}

impl P2Items {
    fn find(&self, op: u8, id: &str) -> Result<usize, usize> {
        self.v
            .binary_search_by(|it| (it.op, it.id.as_bytes()).cmp(&(op, id.as_bytes())))
    }

    pub fn get(&self, op: u8, id: &str) -> Option<&P2Item> {
        self.find(op, id).ok().map(|i| &self.v[i])
    }

    fn remove(&mut self, op: u8, id: &str) -> bool {
        match self.find(op, id) {
            Ok(i) => {
                self.v.remove(i);
                true
            }
            Err(_) => false,
        }
    }

    /// Some(true) changed, Some(false) no change, None full (P2_MAX_ITEMS).
    fn apply(&mut self, op: u8, del: bool, id: &str, body: &str) -> Option<bool> {
        if del {
            if op == b'b' {
                let a = self.remove(b'b', id);
                let b = self.remove(b'i', id);
                let c = self.remove(b'j', id);
                return Some(a | b | c);
            }
            return Some(self.remove(op, id));
        }
        match self.find(op, id) {
            Ok(i) => {
                if self.v[i].body == body {
                    return Some(false);
                }
                self.v[i].body = body.to_string();
                Some(true)
            }
            Err(i) => {
                if self.v.len() >= P2_MAX_ITEMS {
                    return None;
                }
                self.v.insert(
                    i,
                    P2Item {
                        op,
                        id: id.to_string(),
                        body: body.to_string(),
                    },
                );
                Some(true)
            }
        }
    }

    /// For the view builder (presence.rs): set one item (C hub_p2_items_set).
    pub fn set(&mut self, op: u8, id: &str, body: &str) -> Option<bool> {
        if !id_ok(id) || !body_ok(body) {
            return None;
        }
        self.apply(op, false, id, body)
    }

    /// FNV-1a 64 over "op|id|body\n" in list order.
    fn fnv(&self) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        for it in &self.v {
            for b in [it.op, b'|']
                .iter()
                .chain(it.id.as_bytes())
                .chain(b"|")
                .chain(it.body.as_bytes())
                .chain(b"\n")
            {
                h ^= u64::from(*b);
                h = h.wrapping_mul(0x100000001b3);
            }
        }
        h
    }
}

/// The detail held of one other origin (C p2_dst_t; kept beside `recs` so a
/// tick's record copies never carry the items).
#[derive(Clone, Debug, Default)]
pub struct P2Dst {
    pub items: P2Items,
    pub d_epoch: u64,
    pub d_iseq: u64,
    /// I seen window (P2_SEEN_WINDOW).
    pub seen_epoch: u64,
    pub seen_hi: u64,
    pub seen_mask: u64,
    pub pull_next_ms: i64,
    /// Reached over detail hubs only.
    pub dreach: bool,
    /// Direct equal-version snapshot repair requested after a matching K.
    pub repair_epoch: u64,
    pub repair_iseq: u64,
    pub repair_hash: u64,
    pub repair_serial: u64,
    /// A snapshot is being collected.
    pub sn_on: bool,
    pub sn_epoch: u64,
    pub sn_iseq: u64,
    pub sn_mask: u64,
    pub sn_parts: u64,
    pub sn: P2Items,
    pub overlay_due: bool,
    pub was_current: bool,
    /// Last view rewrite.
    pub overlay_ms: i64,
}

fn hex16(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// True when (e, s) is new in d's P2_SEEN_WINDOW-wide I window.
fn dseen_new(d: &mut P2Dst, e: u64, s: u64) -> bool {
    if e != d.seen_epoch {
        if e < d.seen_epoch {
            return false;
        }
        d.seen_epoch = e;
        d.seen_hi = s;
        d.seen_mask = 1;
        return true;
    }
    if s > d.seen_hi {
        let sh = s - d.seen_hi;
        d.seen_mask = if sh >= P2_SEEN_WINDOW {
            0
        } else {
            d.seen_mask << sh
        };
        d.seen_mask |= 1;
        d.seen_hi = s;
        return true;
    }
    let df = d.seen_hi - s;
    if df >= P2_SEEN_WINDOW || d.seen_mask & (1u64 << df) != 0 {
        return false;
    }
    d.seen_mask |= 1u64 << df;
    true
}

/// To every linked d-peer but the sender, the origin and its listed links.
fn relay_d(state: &mut HubState, frame: &str, from: usize, origin: &str, links: &[String]) {
    for (ci, id) in linked(state) {
        if !state.clients[ci].p2_d || ci == from || id == origin || links.contains(&id) {
            continue;
        }
        tx(state, ci, frame);
        if let Some(p) = state.p2.as_mut() {
            p.c_drelays += 1;
        }
    }
}

fn item_len(it: &P2Item) -> usize {
    3 + it.id.len() + 1 + it.body.len()
}

/// An origin's items as N parts, to `only`, or (None) to every linked d-peer.
fn dsnap_send(
    state: &mut HubState,
    only: Option<usize>,
    origin: &str,
    e: u64,
    is: u64,
    l: &P2Items,
    ttl: u64,
) {
    let area = P2_DFRAME_BUDGET - P2_DHDR_MAX;
    let mut parts: u64 = 1;
    let mut used = 0usize;
    for it in &l.v {
        let len = item_len(it);
        if used > 0 && used + 1 + len > area {
            parts += 1;
            used = len;
        } else {
            used += usize::from(used > 0) + len;
        }
    }
    if parts > P2_DPARTS_MAX {
        if let Some(p) = state.p2.as_mut() {
            p.c_dbad += 1;
        }
        return;
    }
    let targets: Vec<usize> = match only {
        Some(ci) => vec![ci],
        None => linked(state)
            .into_iter()
            .filter(|(ci, _)| state.clients[*ci].p2_d)
            .map(|(ci, _)| ci)
            .collect(),
    };
    let mut idx = 0;
    for part in 0..parts {
        let mut buf = format!("N|{origin}|{e}|{is}|{ttl}|{part}|{parts}|");
        if buf.len() >= P2_DHDR_MAX {
            break;
        }
        let start = buf.len();
        let mut any = false;
        while idx < l.v.len() {
            let it = &l.v[idx];
            let len = item_len(it);
            if any && (buf.len() - start) + 1 + len > area {
                break;
            }
            if any {
                buf.push('\n');
            }
            buf.push(char::from(it.op));
            buf.push('|');
            buf.push_str(&it.id);
            buf.push('|');
            buf.push_str(&it.body);
            any = true;
            idx += 1;
        }
        if !any {
            buf.push('-');
        }
        if buf.len() > P2_DFRAME_BUDGET {
            return;
        }
        for &ci in &targets {
            tx(state, ci, &buf);
        }
    }
    if let Some(p) = state.p2.as_mut() {
        p.c_dsnaps += 1;
    }
}

fn dflood_self(state: &mut HubState) {
    let Some(p) = state.p2.as_ref() else { return };
    let (o, e, is, own) = (p.me.origin.clone(), p.me.epoch, p.iseq, p.own.clone());
    dsnap_send(state, None, &o, e, is, &own, P2_TTL_HOPS);
}

fn dpull(state: &mut HubState, ri: usize, ci: usize) -> bool {
    let Some(p) = state.p2.as_mut() else {
        return false;
    };
    let now = now_ms();
    if now < p.ds[ri].pull_next_ms {
        return false;
    }
    p.ds[ri].pull_next_ms = now + P2_PULL_RETRY_MS;
    let frame = format!("Y|{}", p.recs[ri].origin);
    p.c_dpulls += 1;
    tx(state, ci, &frame)
}

fn dbucket_refill(p: &mut P2State, now: i64) {
    if now > p.dbucket_ms {
        p.dtokens_milli =
            (p.dtokens_milli + (now - p.dbucket_ms) * P2_DBUCKET_RATE).min(P2_DBUCKET_BURST * 1000);
    }
    p.dbucket_ms = now;
}

/// One own item change: apply, iseq++, one I (ttl 16) to every linked
/// d-peer (`peers`: `linked`, worked out once by the caller), or the detail
/// storm when the bucket is empty.  False when it could not be applied.
fn d_emit(
    state: &mut HubState,
    peers: &[(usize, String)],
    op: u8,
    del: bool,
    id: &str,
    body: &str,
) -> bool {
    let Some(p) = state.p2.as_mut() else {
        return false;
    };
    match p.own.apply(op, del, id, body) {
        None => {
            p.c_dbad += 1;
            return false;
        }
        Some(false) => return true,
        Some(true) => {}
    }
    p.iseq += 1;
    dbucket_refill(p, now_ms());
    if p.dstorm || p.dtokens_milli < 1000 {
        p.dstorm = true;
        return true;
    }
    p.dtokens_milli -= 1000;
    let frame = format!(
        "I|{}|{}|{}|{}|{}{}|{}|{}",
        p.me.origin,
        p.me.epoch,
        p.iseq,
        P2_TTL_HOPS,
        char::from(op),
        if del { "-" } else { "" },
        id,
        if del { "-" } else { body }
    );
    if frame.len() >= P2_ITEM_FRAME_MAX {
        return true;
    }
    for &(ci, _) in peers {
        if state.clients[ci].p2_d {
            tx(state, ci, &frame);
        }
    }
    if let Some(p) = state.p2.as_mut() {
        p.c_items += 1;
    }
    true
}

/// Our own items, rebuilt from live state (`presence::p2_own`) and published
/// as the differences: bot removals first (b- takes i and j along), then the
/// other removals, then every set in list order.  P2-3 (review 2026-12-13):
/// first a digest of that live state; while it matches the last whole
/// rebuild, nothing changed and nothing is rebuilt.
fn detail_refresh_self(state: &mut HubState) {
    let mut dg = 0u64;
    crate::presence::p2_own(state, None, Some(&mut dg));
    match state.p2.as_ref() {
        Some(p) if p.own_dg_ok && p.own_dg == dg => return,
        Some(_) => {}
        None => return,
    }
    let mut want = P2Items::default();
    if !crate::presence::p2_own(state, Some(&mut want), None) {
        if let Some(p) = state.p2.as_mut() {
            p.own_dg_ok = false;
        }
        return;
    }
    let peers = linked(state);
    let mut all = true;
    for pass in 0..2 {
        let gone: Vec<(u8, String)> = match state.p2.as_ref() {
            Some(p) => p
                .own
                .v
                .iter()
                .filter(|it| (pass == 0) == (it.op == b'b') && want.get(it.op, &it.id).is_none())
                .map(|it| (it.op, it.id.clone()))
                .collect(),
            None => return,
        };
        for (op, id) in gone {
            all = d_emit(state, &peers, op, true, &id, "-") && all;
        }
    }
    for it in &want.v {
        all = d_emit(state, &peers, it.op, false, &it.id, &it.body) && all;
    }
    // a change that could not be applied is tried again next refresh
    if let Some(p) = state.p2.as_mut() {
        p.own_dg = dg;
        p.own_dg_ok = all;
    }
}

/// A detail claim about ourselves (I, N, U/V entry).
fn dself_claim(state: &mut HubState, e: u64, is: u64) {
    let Some(p) = state.p2.as_mut() else { return };
    if e >= P2_EPOCH_MAX / 2 || is >= P2_SEQ_MAX / 2 {
        return;
    }
    if e > p.me.epoch {
        return self_claim(state, e, 0);
    }
    if e == p.me.epoch && is > p.iseq {
        p.iseq = is;
        p.dstorm = true;
        p.c_dheals += 1;
    }
}

fn jump_lapsed(r: &P2Rec, e: u64, s: u64) -> bool {
    now_ms() - r.heard_ms >= P2_JUMP_TRUST_MS && e < P2_EPOCH_MAX / 2 && s < P2_SEQ_MAX / 2
}

/// As `jump_refused`, but the epoch part is anchored on the S record (its own
/// guard already judged a restart; the detail follows it) and the iseq part on
/// the held detail.
fn djump_refused(state: &mut HubState, from: usize, ri: usize, e: u64, is: u64) -> bool {
    let sender = peer_uuid(state, from);
    let Some(p) = state.p2.as_mut() else {
        return false;
    };
    let (r, d) = (&p.recs[ri], &p.ds[ri]);
    if sender == r.origin || !r.reach || r.epoch == 0 || jump_lapsed(r, e, is) {
        return false;
    }
    if e > r.epoch + P2_EPOCH_JUMP
        || (d.d_epoch > 0 && e == d.d_epoch && is > d.d_iseq + P2_SEQ_JUMP)
    {
        p.c_jumps += 1;
        return true;
    }
    false
}

/// The origin's items changed: the direct peer's header is read at once (its
/// version gates the sync), the view is rewritten on the next tick.
fn detail_changed(state: &mut HubState, from: usize, ri: usize) {
    let sender = peer_uuid(state, from);
    let Some(p) = state.p2.as_mut() else { return };
    p.ds[ri].overlay_due = true;
    if sender != p.recs[ri].origin {
        return;
    }
    if let Some(body) = p.ds[ri].items.get(b'h', &sender).map(|it| it.body.clone()) {
        crate::presence::p2_peer_header(state, from, &body);
    }
}

/// `I|origin|epoch|iseq|ttl|op|id|body...` (in order, like D)
fn rx_item(state: &mut HubState, from: usize, f: &[&str]) {
    let (Some(e), Some(is), Some(ttl)) = (num_ok(f[2]), num_ok(f[3]), num_ok(f[4])) else {
        return bad(state);
    };
    let Some((op, del)) = op_parse(f[5]) else {
        return bad(state);
    };
    if f.len() < 8
        || !id_ok(f[1])
        || !(1..=P2_TTL_HOPS).contains(&ttl)
        || !es_sane(e, is)
        || e == 0
        || is == 0
        || !id_ok(f[6])
        || (op == b'h' && f[6] != f[1])
    {
        return bad(state);
    }
    let body = if del {
        if f.len() != 8 || f[7] != "-" {
            return bad(state);
        }
        "-".to_string()
    } else {
        match body_join(&f[7..]) {
            Some(b) => b,
            None => return bad(state),
        }
    };
    let Some(p) = state.p2.as_mut() else { return };
    if f[1] == p.me.origin {
        return dself_claim(state, e, is);
    }
    let Some(ri) = rec_get(p, f[1]) else { return };
    // P2-2: the stale and jump checks come first, as in rx_delta: a forged
    // far-ahead frame must not move the dedupe window before it is refused.
    if e < p.ds[ri].d_epoch {
        p.c_dstale += 1;
        return;
    }
    if djump_refused(state, from, ri, e, is) {
        return;
    }
    let Some(p) = state.p2.as_mut() else { return };
    if !dseen_new(&mut p.ds[ri], e, is) {
        p.c_ddups += 1;
        return;
    }
    let d = &mut p.ds[ri];
    let mut changed = false;
    let mut gap = false;
    if e == d.d_epoch && is == d.d_iseq + 1 {
        match d.items.apply(op, del, f[6], &body) {
            None => p.c_dbad += 1,
            Some(c) => {
                d.d_iseq = is;
                p.c_dapplied += 1;
                changed = c;
            }
        }
    } else if e > d.d_epoch && is == 1 {
        d.items = P2Items::default();
        d.d_epoch = e;
        d.d_iseq = 0;
        changed = true;
        match d.items.apply(op, del, f[6], &body) {
            None => p.c_dbad += 1,
            Some(_) => {
                d.d_iseq = 1;
                p.c_dapplied += 1;
            }
        }
    } else if !(e == d.d_epoch && is <= d.d_iseq) {
        gap = true;
    }
    if gap {
        dpull(state, ri, from); // a gap: fetch the origin's items
    }
    if changed {
        detail_changed(state, from, ri);
    }
    if ttl > 1 {
        let frame = format!(
            "I|{}|{}|{}|{}|{}|{}|{}",
            f[1],
            f[2],
            f[3],
            ttl - 1,
            f[5],
            f[6],
            body
        );
        let Some(p) = state.p2.as_ref() else { return };
        let (o, l) = (p.recs[ri].origin.clone(), p.recs[ri].links.clone());
        if frame.len() < P2_ITEM_FRAME_MAX {
            relay_d(state, &frame, from, &o, &l);
        }
    }
}

/// `N|origin|epoch|iseq|ttl|part|parts|items`: validated whole before use.
fn rx_dsnap(state: &mut HubState, from: usize, f: &[&str]) {
    let (Some(e), Some(is), Some(ttl), Some(part), Some(parts)) = (
        num_ok(f[2]),
        num_ok(f[3]),
        num_ok(f[4]),
        num_ok(f[5]),
        num_ok(f[6]),
    ) else {
        return bad(state);
    };
    if !id_ok(f[1])
        || ttl > P2_TTL_HOPS
        || !es_sane(e, is)
        || e == 0
        || !(1..=P2_DPARTS_MAX).contains(&parts)
        || part >= parts
        || f[7].len() > P2_DFRAME_BUDGET
    {
        return bad(state);
    }
    let mut tmp = P2Items::default();
    if f[7] != "-" {
        let Some(its) = split(f[7], '\n', P2_MAX_ITEMS) else {
            return bad(state);
        };
        for x in its {
            let Some(fl) = split(x, '|', 2 + P2_BODY_FIELDS_MAX) else {
                return bad(state);
            };
            let ok = fl.len() >= 3
                && matches!(op_parse(fl[0]), Some((op, false)) if !(op == b'h' && fl[1] != f[1]))
                && id_ok(fl[1]);
            let body = if ok { body_join(&fl[2..]) } else { None };
            let (Some(body), Some((op, _))) = (body, op_parse(fl[0])) else {
                return bad(state);
            };
            if tmp.get(op, fl[1]).is_some() || tmp.apply(op, false, fl[1], &body) != Some(true) {
                return bad(state);
            }
        }
    }
    let sender = peer_uuid(state, from);
    let serial = state.clients[from].conn_serial;
    let Some(p) = state.p2.as_mut() else { return };
    if f[1] == p.me.origin {
        return dself_claim(state, e, is);
    }
    let Some(ri) = rec_get(p, f[1]) else { return };
    let repair = {
        let d = &p.ds[ri];
        let repair = ttl == 0
            && e == d.d_epoch
            && is == d.d_iseq
            && e == d.repair_epoch
            && is == d.repair_iseq
            && serial == d.repair_serial
            && sender == p.recs[ri].origin;
        if !repair && !(e > d.d_epoch || (e == d.d_epoch && is > d.d_iseq)) {
            p.c_dstale += 1;
            return;
        }
        repair
    };
    if djump_refused(state, from, ri, e, is) {
        return;
    }
    let Some(p) = state.p2.as_mut() else { return };
    let d = &mut p.ds[ri];
    if d.sn_on && d.sn_epoch == e && d.sn_iseq == is {
        if d.sn_parts != parts {
            p.c_rx_bad += 1;
            return;
        }
    } else if d.sn_on && (e < d.sn_epoch || (e == d.sn_epoch && is < d.sn_iseq)) {
        p.c_dstale += 1;
        return;
    } else {
        d.sn = P2Items::default();
        d.sn_on = true;
        d.sn_epoch = e;
        d.sn_iseq = is;
        d.sn_parts = parts;
        d.sn_mask = 0;
    }
    if d.sn_mask & (1u64 << part) != 0 {
        p.c_ddups += 1;
        return;
    }
    let mut clash = d.sn.v.len() + tmp.v.len() > P2_MAX_ITEMS
        || tmp.v.iter().any(|it| d.sn.get(it.op, &it.id).is_some());
    if !clash {
        for it in &tmp.v {
            if d.sn.apply(it.op, false, &it.id, &it.body).is_none() {
                clash = true;
                break;
            }
        }
    }
    if clash {
        // items repeated across parts, or too many: the snapshot is bad
        d.sn = P2Items::default();
        d.sn_on = false;
        p.c_dbad += 1;
        return;
    }
    d.sn_mask |= 1u64 << part;
    let full = if parts == 64 {
        u64::MAX
    } else {
        (1u64 << parts) - 1
    };
    let complete = d.sn_mask == full;
    if complete {
        if repair && d.sn.fnv() != d.repair_hash {
            d.sn = P2Items::default();
            d.sn_on = false;
            p.c_dbad += 1;
            return;
        }
        d.items = std::mem::take(&mut d.sn);
        d.sn_on = false;
        d.repair_epoch = 0;
        d.d_epoch = e;
        d.d_iseq = is;
        d.seen_epoch = e; // a forged far-ahead I cannot keep later ones out
        d.seen_hi = is;
        d.seen_mask = 1;
        p.c_dsnap_ok += 1;
    }
    let out_ttl = if ttl == 0 { P2_TTL_HOPS - 1 } else { ttl - 1 };
    if !repair && out_ttl > 0 {
        let frame = format!(
            "N|{}|{}|{}|{out_ttl}|{}|{}|{}",
            f[1], f[2], f[3], f[5], f[6], f[7]
        );
        let (o, l) = (p.recs[ri].origin.clone(), p.recs[ri].links.clone());
        if frame.len() <= P2_MAX_FRAME {
            relay_d(state, &frame, from, &o, &l);
        }
    }
    if complete {
        detail_changed(state, from, ri);
    }
}

/// The detail iseq the K digest pairs with a record: held only for its
/// current epoch.
fn rec_iseq(r: &P2Rec, d: &P2Dst) -> u64 {
    if d.d_epoch == r.epoch { d.d_iseq } else { 0 }
}

/// kind 'V': our detail digest, asking for theirs ('U') back.
fn send_ddigest(state: &mut HubState, ci: usize, kind: char) {
    let Some(p) = state.p2.as_mut() else { return };
    let mut out = format!("{kind}|{}:{}:{}", p.me.origin, p.me.epoch, p.iseq);
    for (r, d) in p.recs.iter().zip(&p.ds) {
        if d.d_epoch == 0 {
            continue;
        }
        out.push_str(&format!(",{}:{}:{}", r.origin, d.d_epoch, d.d_iseq));
    }
    if out.len() < P2_MAX_FRAME {
        p.c_ddigests += 1;
        tx(state, ci, &out);
    }
}

/// U / V: pull every origin the sender holds newer detail of.  All entries
/// are checked before any is acted on.
fn rx_ddigest(state: &mut HubState, from: usize, list: &str) -> bool {
    let Some(ents) = split(list, ',', MAX_MESH_HUBS + 1) else {
        bad(state);
        return false;
    };
    let mut parsed: Vec<(&str, u64, u64)> = Vec::new();
    for x in ents {
        let kv = split(x, ':', 3).filter(|kv| kv.len() == 3);
        let ok = kv.and_then(|kv| {
            let (e, s) = (num_ok(kv[1])?, num_ok(kv[2])?);
            (id_ok(kv[0]) && es_sane(e, s)).then_some((kv[0], e, s))
        });
        let Some(t) = ok else {
            bad(state);
            return false;
        };
        parsed.push(t);
    }
    for (o, e, is) in parsed {
        let Some(p) = state.p2.as_mut() else {
            return false;
        };
        if o == p.me.origin {
            dself_claim(state, e, is);
            continue;
        }
        let Some(ri) = rec_get(p, o) else { continue };
        let newer = {
            let d = &p.ds[ri];
            e > d.d_epoch || (e == d.d_epoch && is > d.d_iseq)
        };
        if newer && !djump_refused(state, from, ri, e, is) {
            dpull(state, ri, from);
        }
    }
    true
}

/// `Y|origin`: that origin's items, to this peer alone (ttl 0).
fn rx_dpull(state: &mut HubState, from: usize, o: &str) {
    if !id_ok(o) {
        return bad(state);
    }
    // CL-13: one full snapshot per origin and link per half retry period.  A
    // requester asks again no sooner than P2_PULL_RETRY_MS (dpull), so a real
    // gap is still answered; a peer that repeats Y| is not.
    {
        let now = now_ms();
        let y = &mut state.clients[from].p2_y;
        if let Some(e) = y.iter_mut().find(|e| e.0 == o) {
            if now - e.1 < P2_PULL_RETRY_MS / 2 {
                return;
            }
            e.1 = now;
        } else if y.len() < P2_Y_SLOTS {
            y.push((o.to_string(), now));
        } else if let Some(e) = y.iter_mut().min_by_key(|e| e.1) {
            *e = (o.to_string(), now);
        }
    }
    let Some(p) = state.p2.as_ref() else { return };
    if o == p.me.origin {
        let (e, is, own) = (p.me.epoch, p.iseq, p.own.clone());
        return dsnap_send(state, Some(from), o, e, is, &own, 0);
    }
    let Some(ri) = rec_find(p, o) else { return };
    let d = &p.ds[ri];
    if d.d_epoch > 0 && d.d_iseq > 0 {
        let (e, is, items) = (d.d_epoch, d.d_iseq, d.items.clone());
        dsnap_send(state, Some(from), o, e, is, &items, 0);
    }
}

/// The direct peer's own S says caps d: from now on it gets detail, and both
/// sides send their own items and a detail digest once per link.  A direct
/// peer whose own S has no d (a hub before 2.5.5) is refused (G1 Q3): its
/// presence would never reach this hub.  False = refused.
fn dhandshake(state: &mut HubState, from: usize, origin: &str, caps: &str) -> bool {
    if origin != peer_uuid(state, from) {
        return true;
    }
    state.clients[from].p2_h = caps_has(caps, "h");
    state.clients[from].p2_g = caps_has(caps, "g"); // 2.5.7: gets gx| lines and digests
    state.clients[from].p2_t = caps_has(caps, "t"); // 2.5.7: gets J| lines (a server's TLS) and digests
    if !caps_has_d(caps) {
        crate::hlog_warning!(
            "[MESH] {} at {} sends no presence detail (a hub before {MESH_MIN_VERSION}): link \
             refused; upgrade it by hand to {MESH_MIN_VERSION}\n",
            state.who('h', origin),
            state.clients[from].ip
        );
        state.clients[from].refused = true;
        return false;
    }
    if state.clients[from].p2_dsent {
        return true;
    }
    state.clients[from].p2_d = true;
    state.clients[from].p2_dsent = true;
    let Some(p) = state.p2.as_ref() else {
        return true;
    };
    let (o, e, is, own) = (p.me.origin.clone(), p.me.epoch, p.iseq, p.own.clone());
    dsnap_send(state, Some(from), &o, e, is, &own, 0);
    send_ddigest(state, from, 'V');
    true
}

fn send_k(state: &mut HubState, ci: usize) {
    let Some(p) = state.p2.as_mut() else { return };
    let (n, h) = hash(p, true);
    let frame = format!("K|{n}|{h:016x}|{:016x}", p.own.fnv());
    p.c_keys += 1;
    tx(state, ci, &frame);
}

/// `K|count|fnv64|ownfnv`: versions differ -> both digests; versions agree ->
/// our copy of the sender's own items is checked against its own hash.
fn rx_k(state: &mut HubState, from: usize, f: &[&str]) {
    let cnt = num_ok(f[1]).filter(|c| *c <= (MAX_MESH_HUBS + 1) as u64);
    let (Some(cnt), true, true) = (cnt, hex16(f[2]), hex16(f[3])) else {
        return bad(state);
    };
    let sender = peer_uuid(state, from);
    let Some(p) = state.p2.as_mut() else { return };
    let (n, h) = hash(p, true);
    if n as u64 != cnt || format!("{h:016x}") != f[2] {
        p.c_digest_miss += 1;
        send_digest(state, from, 'W');
        send_ddigest(state, from, 'V');
        return;
    }
    let Some(ri) = rec_find(p, &sender) else {
        return;
    };
    if format!("{:016x}", p.ds[ri].items.fnv()) == f[3] {
        p.ds[ri].repair_epoch = 0;
        return;
    }
    if dpull(state, ri, from) {
        let Some(p) = state.p2.as_mut() else { return };
        let d = &mut p.ds[ri];
        if d.d_epoch == p.recs[ri].epoch && d.d_epoch > 0 {
            if d.sn_on && d.sn_epoch == d.d_epoch && d.sn_iseq == d.d_iseq {
                d.sn = P2Items::default();
                d.sn_on = false;
            }
            d.repair_epoch = d.d_epoch;
            d.repair_iseq = d.d_iseq;
            d.repair_hash = u64::from_str_radix(f[3], 16).expect("validated hexadecimal hash");
            d.repair_serial = state.clients[from].conn_serial;
        }
    }
}

fn rec_current(r: &P2Rec, d: &P2Dst) -> bool {
    r.reach && d.dreach && r.epoch > 0 && d.d_epoch == r.epoch && d.d_iseq > 0
}

// ---------- own record ----------

// ---------- own record: entities, deltas, storm cap ----------

fn ent_get(p: &mut P2State, kind: char, id: &str) -> Option<usize> {
    if let Some(i) = p.ents.iter().position(|e| e.kind == kind && e.id == id) {
        return Some(i);
    }
    if p.ents.len() >= P2_MAX_ENTS {
        return None;
    }
    p.ents.push(P2Ent {
        id: id.to_string(),
        kind,
        ..Default::default()
    });
    Some(p.ents.len() - 1)
}

/// A bot or link of ours changed: count the flip; past P2_FLAP_FREE flips in
/// one window it is held 1, 2, 4 ... P2_HOLD_MAX_MS, and the hold publishes
/// the net change when it ends.
fn ent_event(p: &mut P2State, i: usize, live: bool, since: i64, now: i64) {
    let e = &mut p.ents[i];
    if now - e.window_ms >= P2_FLAP_WINDOW_MS {
        e.flips = 0;
        e.window_ms = now;
    }
    e.flips += 1;
    e.live = live;
    e.since = since;
    if e.flips > P2_FLAP_FREE {
        let sh = (e.flips - P2_FLAP_FREE - 1).min(15);
        e.hold_ms = now + (1000i64 << sh).min(P2_HOLD_MAX_MS);
        p.c_held += 1;
    }
}

fn take_token(p: &mut P2State, now: i64) -> bool {
    if now > p.bucket_ms {
        p.tokens_milli =
            (p.tokens_milli + (now - p.bucket_ms) * P2_BUCKET_RATE).min(P2_BUCKET_BURST * 1000);
    }
    p.bucket_ms = now;
    if p.tokens_milli < 1000 {
        return false;
    }
    p.tokens_milli -= 1000;
    true
}

/// One published change of ours: seq moves on, and a D goes to every linked
/// peer but `skip` while the bucket allows and no storm snapshot is pending;
/// otherwise the change stays silent and the next snapshot carries it.
#[allow(clippy::too_many_arguments)]
fn publish(
    state: &mut HubState,
    linked_now: &[(usize, String)],
    skip: Option<usize>,
    op: &str,
    id: &str,
    since: i64,
    now: i64,
) {
    let peers: Vec<usize> = linked_now
        .iter()
        .map(|&(ci, _)| ci)
        .filter(|ci| Some(*ci) != skip)
        .collect();
    let Some(p) = state.p2.as_mut() else { return };
    p.me.seq += 1;
    if peers.is_empty() {
        return; // nobody to tell: link-up sends the record
    }
    if p.dirty || !take_token(p, now) {
        p.dirty = true;
        return;
    }
    let frame = format!(
        "D|{}|{}|{}|{}|{op}|{id}|{since}",
        p.me.origin, p.me.epoch, p.me.seq, P2_TTL_HOPS
    );
    p.c_deltas += 1;
    for ci in peers {
        tx(state, ci, &frame);
    }
}

/// Compare the live links and bots with our entities, then publish every
/// entity that is not held and differs from the record.  `skip`: a link
/// coming up gets the whole record instead.
fn refresh_self(state: &mut HubState, skip: Option<usize>) {
    let now = now_ms();
    // P2-3: the linked set once for the whole pass (every publish below
    // worked it out again); only what is listed as our links is capped
    let linked_now = linked(state);
    let mut links: Vec<String> = linked_now.iter().map(|(_, u)| u.clone()).collect();
    links.truncate(P2_MAX_LINKS);
    let mut bots: Vec<P2Bot> = Vec::new();
    for c in &state.clients {
        if bots.len() >= P2_MAX_BOTS {
            break;
        }
        if c.typ != ClientType::Bot
            || !c.authenticated
            || c.superseded
            || !id_ok(&c.id)
            || bots.iter().any(|b| b.id == c.id)
        {
            continue;
        }
        bots.push(P2Bot {
            id: c.id.clone(),
            since: c.connected_at,
        });
    }
    let Some(p) = state.p2.as_mut() else { return };
    for l in &links {
        if let Some(i) = ent_get(p, 'l', l)
            && !p.ents[i].live
        {
            ent_event(p, i, true, 0, now);
        }
    }
    for b in &bots {
        if let Some(i) = ent_get(p, 'b', &b.id)
            && (!p.ents[i].live || p.ents[i].since != b.since)
        {
            ent_event(p, i, true, b.since, now);
        }
    }
    for i in 0..p.ents.len() {
        let e = &p.ents[i];
        if !e.live {
            continue;
        }
        let there = if e.kind == 'l' {
            links.contains(&e.id)
        } else {
            bots.iter().any(|b| b.id == e.id)
        };
        if !there {
            ent_event(p, i, false, 0, now);
        }
    }
    let n = p.ents.len();
    for i in 0..n {
        let Some(p) = state.p2.as_mut() else { return };
        let e = p.ents[i].clone();
        if now < e.hold_ms {
            continue;
        }
        if e.kind == 'l' {
            let k = p.me.links.iter().position(|l| *l == e.id);
            if e.live && k.is_none() && p.me.links.len() < P2_MAX_LINKS {
                p.me.links.push(e.id.clone());
                publish(state, &linked_now, skip, "l+", &e.id, 0, now);
            } else if let (false, Some(k)) = (e.live, k) {
                p.me.links.remove(k);
                publish(state, &linked_now, skip, "l-", &e.id, 0, now);
            }
            continue;
        }
        let k = p.me.bots.iter().position(|b| b.id == e.id);
        if e.live && k.is_none_or(|k| p.me.bots[k].since != e.since) {
            match k {
                Some(k) => p.me.bots[k].since = e.since,
                None if p.me.bots.len() >= P2_MAX_BOTS => continue,
                None => p.me.bots.push(P2Bot {
                    id: e.id.clone(),
                    since: e.since,
                }),
            }
            publish(state, &linked_now, skip, "b+", &e.id, e.since, now);
        } else if let (false, Some(k)) = (e.live, k) {
            p.me.bots.remove(k);
            publish(state, &linked_now, skip, "b-", &e.id, 0, now);
        }
    }
    // Forget entities that are gone, published and past their flap window.
    let Some(p) = state.p2.as_mut() else { return };
    let (me_links, me_bots) = (&p.me.links, &p.me.bots);
    p.ents.retain(|e| {
        let listed = if e.kind == 'l' {
            me_links.contains(&e.id)
        } else {
            me_bots.iter().any(|b| b.id == e.id)
        };
        e.live || listed || now < e.hold_ms || now - e.window_ms < P2_FLAP_WINDOW_MS
    });
}

/// Someone claims a version of OUR record above ours (a lost epoch file, a
/// bug, a forged frame): jump above it and flood the truth.  Claims near the
/// limits are ignored, so a heal always stays well inside the sane range.
fn self_claim(state: &mut HubState, e: u64, s: u64) {
    let Some(p) = state.p2.as_mut() else { return };
    if e >= P2_EPOCH_MAX / 2 || s >= P2_SEQ_MAX / 2 {
        return;
    }
    if e > p.me.epoch {
        p.me.epoch = e + 1;
        p.me.seq = 0;
        p.iseq = 0; // the detail restarts at the new epoch: flood it
        p.dstorm = true;
        if !p.epoch_keep {
            epoch_write(p.me.epoch); // an unread file may hold a higher count
        }
        crate::hlog_warning!(
            "[PRESENCE] a peer holds our record at epoch {e}: boot counter moved to {}\n",
            p.me.epoch
        );
    } else if e == p.me.epoch && s > p.me.seq {
        p.me.seq = s;
    } else {
        return;
    }
    p.me.seq += 1;
    p.dirty = true;
    p.c_heals += 1;
}

/// Unsigned records: a reachable hub moves its epoch by one per boot and its
/// seq by a few thousand at most between our hearing from it.  A relayed
/// claim far above that is a bug or a forgery that would freeze the origin at
/// the ceiling, so it is refused.  The origin on its own link, an unreachable
/// origin (it may have rebooted many times while cut off), a first sighting,
/// and a record not heard for P2_JUMP_TRUST_MS pass (a stale record can look
/// reachable through a neighbour's links and would otherwise refuse a real
/// restart for good).
fn jump_refused(state: &mut HubState, from: usize, ri: usize, e: u64, s: u64) -> bool {
    let sender = peer_uuid(state, from);
    let Some(p) = state.p2.as_mut() else {
        return false;
    };
    let r = &p.recs[ri];
    if sender == r.origin || !r.reach || r.epoch == 0 || jump_lapsed(r, e, s) {
        return false;
    }
    if e > r.epoch + P2_EPOCH_JUMP || (e == r.epoch && s > r.seq + P2_SEQ_JUMP) {
        p.c_jumps += 1;
        return true;
    }
    false
}

fn bad(state: &mut HubState) {
    if let Some(p) = state.p2.as_mut() {
        p.c_rx_bad += 1;
    }
}

// ---------- frames ----------

fn rx_snap(state: &mut HubState, from: usize, f: &[&str]) {
    let (Some(e), Some(s), Some(ttl)) = (num_ok(f[2]), num_ok(f[3]), num_ok(f[4])) else {
        return bad(state);
    };
    if !id_ok(f[1]) || ttl > P2_TTL_HOPS || !es_sane(e, s) || e == 0 || f[5].len() > P2_CAPS_MAX {
        return bad(state);
    }
    if !f[5]
        .bytes()
        .all(|c| c.is_ascii_lowercase() || c == b',' || c == b'-')
    {
        return bad(state);
    }
    let mut links: Vec<String> = Vec::new();
    if f[6] != "-" {
        let Some(l) = split(f[6], ',', P2_MAX_LINKS) else {
            return bad(state);
        };
        for x in l {
            if links.iter().any(|k| k == x) || !id_ok(x) {
                return bad(state);
            }
            links.push(x.to_string());
        }
    }
    let mut bots: Vec<P2Bot> = Vec::new();
    if f[7] != "-" {
        let Some(b) = split(f[7], ',', P2_MAX_BOTS) else {
            return bad(state);
        };
        for x in b {
            let Some(kv) = split(x, ':', 2).filter(|kv| kv.len() == 2) else {
                return bad(state);
            };
            let Some(since) = num_ok(kv[1]) else {
                return bad(state);
            };
            if !id_ok(kv[0]) || bots.iter().any(|k| k.id == kv[0]) {
                return bad(state);
            }
            bots.push(P2Bot {
                id: kv[0].to_string(),
                since: since as i64,
            });
        }
    }
    // A well-formed frame, new or not: the peer speaks presence v2.
    state.clients[from].p2_seen = true;
    let caps = if f[5] == "-" { "" } else { f[5] };
    if !dhandshake(state, from, f[1], caps) {
        return;
    }
    let Some(p) = state.p2.as_mut() else { return };
    if f[1] == p.me.origin {
        return self_claim(state, e, s);
    }
    let Some(ri) = rec_get(p, f[1]) else { return };
    let newer = {
        let r = &p.recs[ri];
        e > r.epoch || (e == r.epoch && (s > r.seq || (s == r.seq && r.caps_missing)))
    };
    if !newer || jump_refused(state, from, ri, e, s) {
        return;
    }
    let Some(p) = state.p2.as_mut() else { return };
    p.stamp_ctr += 1;
    let stamp = p.stamp_ctr;
    let r = &mut p.recs[ri];
    r.caps = if f[5] == "-" {
        String::new()
    } else {
        f[5].to_string()
    };
    r.caps_missing = false;
    r.epoch = e;
    r.seq = s;
    r.links = links;
    r.bots = bots;
    r.stamp = stamp;
    r.rdirty = true;
    r.heard_ms = now_ms();
    p.ds[ri].overlay_due = true;
    let r = &p.recs[ri];
    // A pulled (ttl 0) record is news to our other peers too: pass it on, so
    // a repair spreads at once instead of one exchange per hop.
    let out_ttl = if ttl == 0 { P2_TTL_HOPS - 1 } else { ttl - 1 };
    let rec = r.clone();
    if out_ttl > 0
        && let Some(frame) = snap_frame(&rec, out_ttl)
    {
        relay(state, &frame, from, &rec.origin, &rec.links);
    }
    // Reconcile now if it is reachable (the walk next tick catches the rest).
    if rec.reach {
        if let Some(p) = state.p2.as_mut() {
            p.recs[ri].rdirty = false;
        }
        crate::presence::p2_reconcile(state, &rec);
    }
}

/// True when (e, s) is new in the record's P2_SEEN_WINDOW-wide window.
fn win_new(r: &mut P2Rec, e: u64, s: u64) -> bool {
    if e != r.win_epoch {
        if e < r.win_epoch {
            return false;
        }
        r.win_epoch = e;
        r.win_top = s;
        r.win_mask = 1;
        return true;
    }
    if s > r.win_top {
        let d = s - r.win_top;
        r.win_mask = if d >= P2_SEEN_WINDOW {
            0
        } else {
            r.win_mask << d
        };
        r.win_mask |= 1;
        r.win_top = s;
        return true;
    }
    let d = r.win_top - s;
    if d >= P2_SEEN_WINDOW || r.win_mask & (1u64 << d) != 0 {
        return false;
    }
    r.win_mask |= 1u64 << d;
    true
}

/// Apply one change; false when it cannot be (a list is full): pull instead.
/// Adding what is there or removing what is not leaves the record as the
/// origin has it.
fn apply(r: &mut P2Rec, op: &str, id: &str, since: i64) -> bool {
    let add = op.as_bytes()[1] == b'+';
    if op.starts_with('l') {
        let k = r.links.iter().position(|l| l == id);
        match (add, k) {
            (true, Some(_)) | (false, None) => {}
            (true, None) if r.links.len() >= P2_MAX_LINKS => return false,
            (true, None) => r.links.push(id.to_string()),
            (false, Some(k)) => {
                r.links.remove(k);
            }
        }
        return true;
    }
    let k = r.bots.iter().position(|b| b.id == id);
    match (add, k) {
        (true, Some(k)) => r.bots[k].since = since,
        (true, None) if r.bots.len() >= P2_MAX_BOTS => return false,
        (true, None) => r.bots.push(P2Bot {
            id: id.to_string(),
            since,
        }),
        (false, Some(k)) => {
            r.bots.remove(k);
        }
        (false, None) => {}
    }
    true
}

/// `D|origin|epoch|seq|ttl|op|id|since`
fn rx_delta(state: &mut HubState, from: usize, f: &[&str]) {
    let (Some(e), Some(s), Some(ttl), Some(since)) =
        (num_ok(f[2]), num_ok(f[3]), num_ok(f[4]), num_ok(f[7]))
    else {
        return bad(state);
    };
    let op_ok = matches!(f[5], "b+" | "b-" | "l+" | "l-");
    if !id_ok(f[1])
        || !(1..=P2_TTL_HOPS).contains(&ttl)
        || !es_sane(e, s)
        || e == 0
        || s == 0
        || !op_ok
        || !id_ok(f[6])
        || (f[5].starts_with('l') && f[6] == f[1])
    {
        return bad(state);
    }
    state.clients[from].p2_seen = true; // as in rx_snap
    let Some(p) = state.p2.as_mut() else { return };
    if f[1] == p.me.origin {
        return self_claim(state, e, s);
    }
    let Some(ri) = rec_get(p, f[1]) else { return };
    if jump_refused(state, from, ri, e, s) {
        return;
    }
    let Some(p) = state.p2.as_mut() else { return };
    if !win_new(&mut p.recs[ri], e, s) {
        return;
    }
    let r = &mut p.recs[ri];
    if e < r.epoch || (e == r.epoch && s <= r.seq) {
        return; // stale: a snapshot had it
    }
    let mut applied = false;
    let new_epoch = e > r.epoch && s == 1;
    if e == r.epoch && s == r.seq + 1 {
        applied = apply(r, f[5], f[6], since as i64);
    } else if new_epoch {
        // A restart: its first change, on an empty record.
        r.epoch = e;
        r.seq = 0;
        r.caps.clear();
        r.caps_missing = true;
        r.pull_next_ms = 0;
        r.links.clear();
        r.bots.clear();
        applied = apply(r, f[5], f[6], since as i64);
    }
    if applied {
        p.stamp_ctr += 1;
        let stamp = p.stamp_ctr;
        let r = &mut p.recs[ri];
        r.seq = s;
        r.stamp = stamp;
        r.rdirty = true;
        p.ds[ri].overlay_due = true;
    }
    if !applied || new_epoch {
        pull(state, ri, from); // missing caps, a gap or a full list: fetch the record
    }
    if let Some(p) = state.p2.as_mut()
        && e == p.recs[ri].epoch
    {
        p.recs[ri].heard_ms = now_ms();
    }
    let Some(p) = state.p2.as_ref() else { return };
    let rec = p.recs[ri].clone();
    if ttl > 1 {
        let frame = format!("D|{}|{e}|{s}|{}|{}|{}|{since}", f[1], ttl - 1, f[5], f[6]);
        relay(state, &frame, from, &rec.origin, &rec.links);
    }
    if applied && rec.reach {
        if let Some(p) = state.p2.as_mut() {
            p.recs[ri].rdirty = false;
        }
        crate::presence::p2_reconcile(state, &rec);
    }
}

/// `H|count|hash`: a mismatch with ours asks for the sender's full digest.
fn rx_hash(state: &mut HubState, from: usize, f: &[&str]) {
    let ok = num_ok(f[1]).filter(|c| *c <= (MAX_MESH_HUBS + 1) as u64);
    let hex_ok = f[2].len() == 16
        && f[2]
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    let (Some(cnt), true) = (ok, hex_ok) else {
        return bad(state);
    };
    let Some(p) = state.p2.as_mut() else { return };
    let (n, h) = hash(p, false);
    if n as u64 == cnt && format!("{h:016x}") == f[2] {
        return;
    }
    p.c_digest_miss += 1;
    send_digest(state, from, 'W');
}

/// G / W: pull every origin the sender holds newer.  All entries are checked
/// before any is acted on: a bad digest does nothing.
fn rx_digest(state: &mut HubState, from: usize, list: &str) -> bool {
    let Some(ents) = split(list, ',', MAX_MESH_HUBS + 1) else {
        bad(state);
        return false;
    };
    let mut parsed: Vec<(&str, u64, u64)> = Vec::new();
    for x in ents {
        let kv = split(x, ':', 3).filter(|kv| kv.len() == 3);
        let ok = kv.and_then(|kv| {
            let (e, s) = (num_ok(kv[1])?, num_ok(kv[2])?);
            (id_ok(kv[0]) && es_sane(e, s)).then_some((kv[0], e, s))
        });
        let Some(t) = ok else {
            bad(state);
            return false;
        };
        parsed.push(t);
    }
    for (o, e, s) in parsed {
        let Some(p) = state.p2.as_mut() else {
            return false;
        };
        if o == p.me.origin {
            self_claim(state, e, s);
            continue;
        }
        let Some(ri) = rec_get(p, o) else { continue };
        let newer = {
            let r = &p.recs[ri];
            e > r.epoch || (e == r.epoch && (s > r.seq || (s == r.seq && r.caps_missing)))
        };
        if newer && !jump_refused(state, from, ri, e, s) {
            pull(state, ri, from);
        }
    }
    true
}

pub fn rx(state: &mut HubState, from: usize, payload: &str) {
    if state.p2.is_none() || peer_uuid(state, from).is_empty() {
        return; // not a configured, linked peer
    }
    if let Some(p) = state.p2.as_mut() {
        p.c_rx += 1;
    }
    if payload.len() > P2_MAX_FRAME {
        return bad(state);
    }
    // N keeps its items (which hold '|') whole in field 7
    let f: Vec<&str> = if payload.starts_with("N|") {
        payload.splitn(8, '|').collect()
    } else {
        payload.splitn(P2_SPLIT_MAX + 1, '|').collect()
    };
    let n = if f.len() > P2_SPLIT_MAX {
        usize::MAX
    } else {
        f.len()
    };
    // detail only from a peer whose own S said caps d
    let d_ok = state.clients[from].p2_d;
    if n != usize::MAX && n >= 8 && f[0] == "I" && d_ok {
        rx_item(state, from, &f);
    } else if n == 8 && f[0] == "N" && d_ok {
        rx_dsnap(state, from, &f);
    } else if n == 4 && f[0] == "K" && d_ok {
        rx_k(state, from, &f);
    } else if n == 2 && f[0] == "V" && d_ok {
        if rx_ddigest(state, from, f[1]) {
            send_ddigest(state, from, 'U');
        }
    } else if n == 2 && f[0] == "U" && d_ok {
        rx_ddigest(state, from, f[1]);
    } else if n == 2 && f[0] == "Y" && d_ok {
        rx_dpull(state, from, f[1]);
    } else if n == 8 && f[0] == "S" {
        rx_snap(state, from, &f);
    } else if n == 8 && f[0] == "D" {
        rx_delta(state, from, &f);
    } else if n == 3 && f[0] == "H" {
        rx_hash(state, from, &f);
    } else if n == 2 && f[0] == "G" {
        rx_digest(state, from, f[1]);
    } else if n == 2 && f[0] == "W" {
        if rx_digest(state, from, f[1]) {
            send_digest(state, from, 'G');
        }
    } else if n == 2 && f[0] == "R" {
        if !id_ok(f[1]) {
            return bad(state);
        }
        let Some(p) = state.p2.as_ref() else { return };
        let r = if f[1] == p.me.origin {
            Some(&p.me)
        } else {
            rec_find(p, f[1]).map(|i| &p.recs[i])
        };
        if let Some(frame) = r.filter(|r| r.epoch > 0).and_then(|r| snap_frame(r, 0)) {
            tx(state, from, &frame);
        }
    } else if n == usize::MAX || f[0].len() != 1 {
        bad(state);
    } // else: a tag of a later phase, ignored
}

// ---------- link-up, tick ----------

/// Bumps the boot counter: after the config gave us our uuid.
pub fn init(state: &mut HubState) {
    if state.p2.is_some() {
        return;
    }
    let mut p = Box::<P2State>::default();
    p.me.origin = state.hub_uuid.clone();
    p.me.caps = P2_CAPS_SELF.to_string(); // G1 detail capable
    let (prev, may_write) = epoch_read();
    p.me.epoch = prev + 1;
    p.epoch_keep = !may_write;
    if may_write {
        epoch_write(p.me.epoch);
    }
    let now = now_ms();
    // The full round lands half a digest period off the digest ticks.
    p.next_full_ms = now + P2_FULL_EVERY_MS + P2_DIGEST_MS / 2;
    p.next_digest_ms = now + P2_DIGEST_MS;
    p.tokens_milli = P2_BUCKET_BURST * 1000;
    p.bucket_ms = now;
    // never on a digest or full-round tick
    p.next_dfull_ms = now + P2_DFULL_EVERY_MS + P2_DIGEST_MS / 3;
    p.dtokens_milli = P2_DBUCKET_BURST * 1000;
    p.dbucket_ms = now;
    p.dstorm_last_ms = now - P2_STORM_GAP_MS;
    state.p2 = Some(p);
}

/// A peer link just authenticated: our record (ttl 0, for it alone) and our
/// digest, so each side pulls what the other holds newer, far hubs included.
pub fn link_up(state: &mut HubState, ci: usize) {
    if state.p2.is_none() || peer_uuid(state, ci).is_empty() {
        return;
    }
    refresh_self(state, Some(ci)); // the others hear of this link as a delta
    if let Some(frame) = state.p2.as_ref().and_then(|p| snap_frame(&p.me, 0)) {
        tx(state, ci, &frame);
    }
    send_digest(state, ci, 'G');
}

/// Every hub linked here (a dialled link once it has answered) speaks v2 and
/// every hub in the mesh map has a record: only then may the walk say "gone".
fn ready(state: &HubState) -> bool {
    let Some(p) = state.p2.as_ref() else {
        return false;
    };
    if state
        .clients
        .iter()
        .any(|c| c.typ == ClientType::Hub && c.authenticated && c.peer_heard && !c.p2_seen)
    {
        return false;
    }
    state
        .mesh_hubs
        .iter()
        .all(|h| h.uuid == p.me.origin || rec_find(p, &h.uuid).is_some_and(|i| p.recs[i].epoch > 0))
}

fn reach(p: &mut P2State, now: i64) {
    let mut queue: Vec<String> = Vec::new();
    for l in &p.me.links {
        if queue.len() < MAX_MESH_HUBS * 2 {
            queue.push(l.clone());
        }
    }
    let mut mark = vec![false; p.recs.len()];
    let mut qh = 0;
    while qh < queue.len() {
        let h = queue[qh].clone();
        qh += 1;
        let Some(ri) = rec_find(p, &h) else { continue };
        mark[ri] = true;
        let r = &p.recs[ri];
        for q in &r.links {
            if *q == p.me.origin {
                continue;
            }
            if let Some(qi) = rec_find(p, q) {
                let rq = &p.recs[qi];
                if rq.epoch > 0 && !rq.links.contains(&r.origin) {
                    continue;
                }
            }
            if !queue.contains(q) && queue.len() < MAX_MESH_HUBS * 2 {
                queue.push(q.clone());
            }
        }
    }
    for (i, r) in p.recs.iter_mut().enumerate() {
        if mark[i] {
            if !r.reach {
                r.rdirty = true;
            }
            r.reach = true;
            r.purged = false;
        } else {
            if r.reach || r.gone_ms == 0 {
                r.gone_ms = now;
            }
            r.reach = false;
        }
    }
}

/// Detail reach: over detail hubs only.  From our linked d-peers, then r -> q where both records say caps d
/// and q's record lists r.
fn dreach(state: &mut HubState) {
    let starts: Vec<String> = linked(state)
        .into_iter()
        .filter(|(ci, _)| state.clients[*ci].p2_d)
        .map(|(_, id)| id)
        .collect();
    let Some(p) = state.p2.as_mut() else { return };
    let mut dm = vec![false; p.recs.len()];
    let mut dq: Vec<usize> = Vec::new();
    for id in &starts {
        let Some(ri) = rec_find(p, id) else { continue };
        if !caps_has_d(&p.recs[ri].caps) || dm[ri] {
            continue;
        }
        dm[ri] = true;
        dq.push(ri);
    }
    let mut dh = 0;
    while dh < dq.len() {
        let ri = dq[dh];
        dh += 1;
        for l in &p.recs[ri].links {
            if *l == p.me.origin {
                continue;
            }
            let Some(qi) = rec_find(p, l) else { continue };
            let rq = &p.recs[qi];
            if !caps_has_d(&rq.caps) || !rq.links.contains(&p.recs[ri].origin) || dm[qi] {
                continue;
            }
            dm[qi] = true;
            dq.push(qi);
        }
    }
    for i in 0..p.recs.len() {
        p.ds[i].dreach = dm[i] && p.recs[i].reach;
    }
}

/// Runs from every maintenance pass; the work below needs no finer clock than
/// P2_TICK_MS, so a busy poll loop does not repeat it per event.
pub fn tick(state: &mut HubState) {
    let now = now_ms();
    {
        let Some(p) = state.p2.as_mut() else { return };
        if p.last_tick_ms != 0 && now - p.last_tick_ms < P2_TICK_MS {
            return;
        }
        p.last_tick_ms = now;
    }
    refresh_self(state, None);
    let Some(p) = state.p2.as_mut() else { return };
    if now >= p.next_drefresh_ms {
        p.next_drefresh_ms = now + P2_DREFRESH_MS;
        detail_refresh_self(state);
    }
    let Some(p) = state.p2.as_mut() else { return };
    if p.dstorm && now - p.dstorm_last_ms >= P2_STORM_GAP_MS {
        p.dstorm = false;
        p.dstorm_last_ms = now;
        p.iseq += 1;
        dflood_self(state);
        if let Some(p) = state.p2.as_mut() {
            p.c_dstorms += 1;
        }
    }
    let Some(p) = state.p2.as_mut() else { return };
    if now >= p.next_dfull_ms {
        p.next_dfull_ms = now + P2_DFULL_EVERY_MS;
        p.iseq += 1;
        dflood_self(state);
    }
    let Some(p) = state.p2.as_mut() else { return };
    if now >= p.next_full_ms {
        p.next_full_ms = now + P2_FULL_EVERY_MS;
        p.me.seq += 1;
        p.dirty = true;
    }
    if p.dirty && now - p.last_flood_ms >= P2_STORM_GAP_MS {
        flood_self(state);
        if let Some(p) = state.p2.as_mut() {
            p.c_snaps += 1;
        }
    }
    let Some(p) = state.p2.as_mut() else { return };
    if now >= p.next_digest_ms {
        p.next_digest_ms = now + P2_DIGEST_MS;
        for (ci, _) in linked(state) {
            if state.clients[ci].p2_d {
                send_k(state, ci); // K replaces H on a detail link
            } else {
                send_hash(state, ci);
            }
        }
    }
    let Some(p) = state.p2.as_mut() else { return };
    reach(p, now);
    dreach(state);
    let rdy = ready(state);
    let Some(p) = state.p2.as_mut() else { return };
    p.ready = rdy;
    let rec_due = now >= p.next_reconcile_ms;
    if rec_due {
        p.next_reconcile_ms = now + P2_RECONCILE_MS;
    }
    for i in 0..p.recs.len() {
        let Some(p) = state.p2.as_ref() else { return };
        let r = p.recs[i].clone();
        if r.epoch == 0 {
            continue;
        }
        if r.reach {
            // Only when its record or its roster entries changed since.
            if rec_due && r.rdirty {
                if let Some(p) = state.p2.as_mut() {
                    p.recs[i].rdirty = false;
                }
                crate::presence::p2_reconcile(state, &r);
            }
        } else if rdy && now - r.gone_ms >= P2_GRACE_MS && (!r.purged || r.rdirty) {
            // Once per outage, and again only if a late frame brought entries
            // of it back (roster_upsert marks rdirty).
            if let Some(p) = state.p2.as_mut() {
                p.recs[i].rdirty = false;
            }
            let n = crate::presence::p2_drop_hub(state, &r.origin);
            if !r.purged && n > 0 {
                crate::hlog_info!(
                    "[PRESENCE] {} unreachable: dropped from the mesh view\n",
                    state.who('h', &r.origin)
                );
                if let Some(p) = state.p2.as_mut() {
                    p.c_purges += 1;
                }
            }
            if let Some(p) = state.p2.as_mut() {
                p.recs[i].purged = true;
            }
        }
    }
    // The view from detail: on a change, on turning current, and every
    // P2_DOVERLAY_MS (keeps the view inside BOT_ROSTER_TTL).
    let Some(n) = state.p2.as_ref().map(|p| p.recs.len()) else {
        return;
    };
    for i in 0..n {
        let Some(p) = state.p2.as_mut() else { return };
        let cur = rec_current(&p.recs[i], &p.ds[i]);
        let d = &mut p.ds[i];
        let due = cur && (d.overlay_due || !d.was_current || now - d.overlay_ms >= P2_DOVERLAY_MS);
        d.was_current = cur;
        if !due {
            continue;
        }
        d.overlay_due = false;
        d.overlay_ms = now;
        p.c_dviews += 1;
        let (rec, items) = (p.recs[i].clone(), p.ds[i].items.clone());
        crate::presence::p2_detail(state, &rec, &items);
    }
}

/// `roster_upsert` touched an entry of `hub_uuid` (C hub_p2_roster_touched):
/// its record is compared with the roster again on the next reconcile pass
/// (P2_RECONCILE_MS), and only then; an idle mesh costs no reconcile work.
pub fn roster_touched(state: &mut HubState, hub_uuid: &str) {
    let Some(p) = state.p2.as_mut() else { return };
    if let Some(i) = rec_find(p, hub_uuid) {
        p.recs[i].rdirty = true;
    }
}

/// bot move (admin.rs `bot_move_act`): the target need not be a peer of the
/// bot's hub, only reachable over the mesh now.  C `hub_p2_hub_reachable`.
pub fn hub_reachable(state: &HubState, uuid: &str) -> bool {
    let Some(p) = state.p2.as_ref() else {
        return false;
    };
    !uuid.is_empty() && rec_find(p, uuid).is_some_and(|i| p.recs[i].epoch > 0 && p.recs[i].reach)
}

/// An origin's items while its detail is current.  C `hub_p2_detail_items`.
pub fn detail_items<'a>(state: &'a HubState, origin: &str) -> Option<&'a P2Items> {
    let p = state.p2.as_ref()?;
    let i = rec_find(p, origin)?;
    rec_current(&p.recs[i], &p.ds[i]).then_some(&p.ds[i].items)
}

/// For display: a hub the walk cannot reach right now (no grace).
pub fn hub_gone(state: &HubState, uuid: &str) -> bool {
    let Some(p) = state.p2.as_ref() else {
        return false;
    };
    if uuid.is_empty() {
        return false;
    }
    // p.ready: the last tick's ready()
    rec_find(p, uuid).is_some_and(|i| p.recs[i].epoch > 0 && !p.recs[i].reach) && p.ready
}

/// Phase 3: a link whose keepalive is the 15 s digest rather than pings — a
/// connected configured peer: every hub the mesh admits (MESH_MIN_VERSION
/// 2.5.3) runs v2 and sends `H` every `P2_DIGEST_MS` from link-up.  Its
/// liveness is the digest; it is pinged no more and dropped after
/// `P2_LINK_TIMEOUT` unheard.  A bot and an unconfigured inbound hub are not
/// such links and keep the ping and `CLIENT_TIMEOUT`.  C `hub_p2_digest_keepalive`.
pub fn digest_keepalive(state: &HubState, c: &crate::state::HubClient) -> bool {
    if c.typ != ClientType::Hub || !c.authenticated {
        return false;
    }
    state.peers.iter().any(|pc| pc.connected && pc.fd == c.fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_read_only_a_missing_file_is_first_boot() {
        let dir = std::env::temp_dir().join(format!("p2epoch{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("epoch");
        let p = path.to_str().unwrap();
        let clock = u64::try_from(crate::cstr::now()).unwrap();
        assert_eq!(epoch_read_at(p), (0, true));
        std::fs::write(&path, "7\n").unwrap();
        assert_eq!(epoch_read_at(p), (7, true));
        // Not a counter: the clock stands in and the file may be replaced.
        std::fs::write(&path, [0xff, 0xfe, b'\n']).unwrap();
        let (v, w) = epoch_read_at(p);
        assert!(v >= clock && w);
        std::fs::write(&path, "").unwrap();
        assert!(epoch_read_at(p).0 >= clock);
        // A read error (here a directory) keeps the file: no write.
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let (v, w) = epoch_read_at(sub.to_str().unwrap());
        assert!(v >= clock && !w);
        let _ = std::fs::remove_dir_all(&dir);
    }

    use crate::state::{HubClient, PeerConfig};

    fn linked_state() -> HubState {
        let mut state = HubState::new();
        state.hub_uuid = "me".into();
        let mut p = Box::<P2State>::default();
        p.me.origin = "me".into();
        p.me.epoch = 1;
        p.me.seq = 1;
        p.me.links = vec!["s".into(), "x".into()];
        state.p2 = Some(p);
        for (fd, uuid) in [(10, "s"), (11, "x")] {
            let mut c = HubClient::new_detached(fd, "127.0.0.1", MAX_BUFFER);
            c.typ = ClientType::Hub;
            c.authenticated = true;
            c.peer_heard = true;
            c.p2_d = true;
            c.p2_dsent = true;
            state.clients.push(c);
            state.peers.push(PeerConfig {
                uuid: uuid.into(),
                connected: true,
                fd,
                ..Default::default()
            });
        }
        state
    }

    fn queued(state: &HubState, ci: usize, payload: &[u8]) -> bool {
        state.clients[ci].out_lanes[Lane::Delta.index()]
            .msgs
            .iter()
            .any(|m| m.cmd == CMD_PRESENCE2 && m.payload.as_slice() == payload)
    }

    /// CL-13: a repeated Y| is answered once per half retry period.
    #[test]
    fn a_repeated_y_pull_is_answered_once() {
        let mut state = linked_state();
        let me = state.p2.as_ref().unwrap().me.origin.clone();
        let before = state.p2.as_ref().unwrap().c_dsnaps;
        for _ in 0..20 {
            rx_dpull(&mut state, 0, &me);
        }
        assert_eq!(state.p2.as_ref().unwrap().c_dsnaps, before + 1);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        rx_dpull(&mut state, 0, &me);
        assert_eq!(state.p2.as_ref().unwrap().c_dsnaps, before + 2);
        for i in 0..40 {
            rx_dpull(&mut state, 0, &format!("o{i}"));
        }
        assert!(state.clients[0].p2_y.len() <= P2_Y_SLOTS);
    }

    #[test]
    fn rejected_frame_does_not_mark_the_peer_as_speaking_v2() {
        let mut state = linked_state();
        for bad in [
            "S|s|x|1|0|d|me|-",
            "S|s|1|1|0|d|me|me,me",
            "D|s|1|1|2|q+|x|0",
            "D|s|1|0|2|b+|x|0",
        ] {
            rx(&mut state, 0, bad);
            assert!(!state.clients[0].p2_seen, "{bad}");
        }
        rx(&mut state, 0, "S|s|1|1|0|d|me|-");
        assert!(state.clients[0].p2_seen);
        // A duplicate of a valid frame still counts.
        rx(&mut state, 1, "S|s|1|1|0|d|me|-");
        rx(&mut state, 1, "S|s|1|1|0|d|me|-");
        assert!(state.clients[1].p2_seen);
    }

    #[test]
    fn equal_detail_repair_requires_direct_request_and_complete_matching_hash() {
        let mut state = linked_state();
        rx(&mut state, 0, "S|s|1|1|0|d|me|-");
        rx(&mut state, 0, "N|s|1|2|0|0|1|b|bot|old");
        let ri = rec_find(state.p2.as_ref().unwrap(), "s").unwrap();
        let mut wanted = P2Items::default();
        wanted.set(b'b', "bot", "new");
        wanted.set(b'l', "x", "other");
        let (n, h) = hash(state.p2.as_ref().unwrap(), true);
        let k = format!("K|{n}|{h:016x}|{:016x}", wanted.fnv());
        rx(&mut state, 0, "N|s|1|2|0|0|1|b|bot|unrequested");
        rx(&mut state, 0, &k);
        assert!(queued(&state, 0, b"Y|s"));
        rx(&mut state, 1, "N|s|1|2|0|0|2|b|bot|new");
        assert!(!state.p2.as_ref().unwrap().ds[ri].sn_on);
        rx(&mut state, 0, "N|s|1|2|0|0|2|b|bot|new");
        assert_eq!(
            state.p2.as_ref().unwrap().ds[ri]
                .items
                .get(b'b', "bot")
                .unwrap()
                .body,
            "old"
        );
        rx(&mut state, 0, "N|s|1|2|0|1|2|l|x|wrong");
        assert_eq!(
            state.p2.as_ref().unwrap().ds[ri]
                .items
                .get(b'b', "bot")
                .unwrap()
                .body,
            "old"
        );
        state.clients[0].conn_serial += 1;
        rx(&mut state, 0, "N|s|1|2|0|0|2|b|bot|new");
        assert!(!state.p2.as_ref().unwrap().ds[ri].sn_on);
        state.p2.as_mut().unwrap().ds[ri].pull_next_ms = 0;
        rx(&mut state, 0, &k);
        rx(&mut state, 0, "N|s|1|2|0|1|2|l|x|other");
        rx(&mut state, 0, "N|s|1|2|0|0|2|b|bot|new");
        let d = &state.p2.as_ref().unwrap().ds[ri];
        assert_eq!(d.items.v, wanted.v);
        assert_eq!(d.d_iseq, 2);
        assert_eq!(d.repair_epoch, 0);
        assert!(!queued(&state, 1, b"N|s|1|2|15|0|2|b|bot|new"));
    }

    #[test]
    fn delta_first_restart_completes_capabilities_at_same_version() {
        for delta_first in [false, true] {
            let mut state = linked_state();
            rx(&mut state, 0, "S|s|1|1|0|d|me|old:1");
            let ri = rec_find(state.p2.as_ref().unwrap(), "s").unwrap();
            let snap = "S|s|2|1|0|d,g|me|new:2";
            let delta = "D|s|2|1|1|b+|new|2";
            if delta_first {
                rx(&mut state, 0, delta);
                let p = state.p2.as_ref().unwrap();
                assert!(p.recs[ri].caps_missing);
                assert!(p.recs[ri].caps.is_empty());
                assert!(snap_frame(&p.recs[ri], 0).is_none());
                assert_eq!(hash(p, false).0, 1);
                assert!(queued(&state, 0, b"R|s"));
                state.p2.as_mut().unwrap().recs[ri].pull_next_ms = 0;
                rx(&mut state, 0, "G|s:2:1");
                assert_eq!(state.p2.as_ref().unwrap().c_pulls, 2);
                rx(&mut state, 0, snap);
            } else {
                rx(&mut state, 0, snap);
                rx(&mut state, 0, delta);
            }
            let p = state.p2.as_mut().unwrap();
            assert_eq!(p.recs[ri].caps, "d,g");
            assert!(!p.recs[ri].caps_missing);
            assert_eq!(
                p.recs[ri].bots,
                [P2Bot {
                    id: "new".into(),
                    since: 2
                }]
            );
            reach(p, now_ms());
            dreach(&mut state);
            assert!(state.p2.as_ref().unwrap().ds[ri].dreach);
        }
    }
}
