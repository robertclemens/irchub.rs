//! 2.5.7 clock check between linked hubs (C `hub_clock.c`).
//!
//! Each hub asks every linked peer for its wall clock (`Q|<nonce>` in a
//! `CMD_PING`, every `SKEW_QUERY_SECS`) and the peer answers `T|<nonce>|<ms>`
//! in a `CMD_PING`.  The asker holds the answer against its own clock, half a
//! round trip in (NTP's midpoint), keeps the last `SKEW_RING` offsets and
//! uses their median.  A round trip over `SKEW_RTT_MAX_MS`, or one where our
//! own wall clock moved differently from the monotonic clock, is dropped: a
//! late frame must not look like skew.
//!
//! The value only drives a warning (above `SKEW_WARN_MS`, clear below
//! `SKEW_CLEAR_MS`), the figure in `hub stats` and the peer card, and the
//! console guard ([`refused`]).  It is never applied to anything.  A 2.5.6
//! hub ignores a PING payload and answers with an empty PING: a round trip
//! and no time, so it is never measured; this hub is measured by it only when
//! it is 2.5.7 too.
//!
//! Wall time is [`crate::cstr::wall_ms`] (the test hook's step is in it) and
//! monotonic time [`crate::cstr::mono_ms`].

use crate::consts::*;
use crate::cstr::{mono_ms, wall_ms};
use crate::state::{ClientType, HubState};

/// What one linked peer's clock looks like from here.  Volatile, per link: it
/// dies with the connection (`HubClient::skew`).  Never used to set anything:
/// only the warning, hub stats and the console guard read it.
#[derive(Debug, Clone, Default)]
pub struct Skew {
    /// Last offsets, ms: peer clock minus ours.
    pub ring: [i64; SKEW_RING],
    /// Samples held (<= `SKEW_RING`).
    pub n: usize,
    /// Next slot to write.
    pub head: usize,
    /// Median of the ring, once `known`.
    pub med_ms: i64,
    /// `SKEW_MIN_SAMPLES` held.
    pub known: bool,
    /// Above `SKEW_WARN_MS`, not yet below `SKEW_CLEAR_MS`.
    pub warned: bool,
    /// A query is outstanding ...
    pub q_out: bool,
    /// ... its nonce ...
    pub q_nonce: u32,
    /// ... sent at (monotonic ms) ...
    pub q_mono_ms: i64,
    /// ... sent at (our wall clock, ms).
    pub q_wall_ms: i64,
    pub nonce_ctr: u32,
    /// Queries sent since the ring was empty.
    pub warm: i32,
    /// Next query due (monotonic s; 0 = in 2 s).
    pub next_q: i64,
    /// Last query answered (monotonic s, the rate limit).
    pub last_reply: i64,
    /// Newest kept sample (monotonic ms).
    pub last_ok_mono_ms: i64,
    /// Samples kept / refused (late or odd).
    pub taken: u32,
    pub dropped: u32,
}

/// The hub-wide part of the check: our own clock stepping and the guard's last
/// state (C `g_step_wall_ms`, `g_step_mono_ms`, `g_guard_on`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ClockState {
    pub step_wall_ms: i64,
    pub step_mono_ms: i64,
    pub guard_on: bool,
}

/// digits only, 1..`maxd` of them, value <= `maxv`.
fn num_field(s: &[u8], maxd: usize, maxv: u64) -> Option<u64> {
    if s.is_empty() || s.len() > maxd {
        return None;
    }
    let mut v: u64 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
    }
    (v <= maxv).then_some(v)
}

/// The bytes before the first NUL, at most `cap` of them (`strnlen`).
fn bounded(s: &[u8], cap: usize) -> &[u8] {
    let s = crate::cstr::until_nul_bytes(s);
    &s[..s.len().min(cap)]
}

/// `Q|<nonce>` -> nonce; None for anything else.
pub fn parse_query(payload: &[u8]) -> Option<u32> {
    let p = crate::cstr::until_nul_bytes(payload);
    if p.first() != Some(&b'Q') || p.get(1) != Some(&b'|') {
        return None;
    }
    let n = num_field(bounded(&p[2..], 16), 10, 0xffff_ffff)?;
    u32::try_from(n).ok()
}

/// `T|<nonce>|<ms>` -> nonce, ms; None for anything else (length, digits,
/// range).
pub fn parse_reply(payload: &[u8]) -> Option<(u32, i64)> {
    let p = crate::cstr::until_nul_bytes(payload);
    if p.first() != Some(&b'T') || p.get(1) != Some(&b'|') {
        return None;
    }
    let p = &p[2..];
    let head = bounded(p, 32);
    let bar = head.iter().position(|&b| b == b'|')?;
    let n = num_field(&p[..bar], 10, 0xffff_ffff)?;
    // 14 digits of milliseconds reach the year 5138; nothing later is a clock
    let ms = num_field(bounded(&p[bar + 1..], 20), 14, 99_999_999_999_999)?;
    if ms == 0 {
        return None;
    }
    Some((u32::try_from(n).ok()?, i64::try_from(ms).ok()?))
}

fn recompute(k: &mut Skew) {
    let n = k.n.min(SKEW_RING);
    let mut s = [0i64; SKEW_RING];
    s[..n].copy_from_slice(&k.ring[..n]);
    s[..n].sort_unstable();
    k.known = n >= SKEW_MIN_SAMPLES;
    // odd n: the middle; even n: the upper middle
    k.med_ms = if n > 0 { s[n / 2] } else { 0 };
}

impl Skew {
    /// The ring forgotten: ask again in 2 s, and every 2 s while it fills.
    pub fn forget(&mut self) {
        self.n = 0;
        self.head = 0;
        self.known = false;
        self.med_ms = 0;
        self.next_q = 0;
        self.warm = 0;
    }

    /// One answered query: our wall clock at send and at receipt, the
    /// monotonic round trip, the peer's wall clock.  false = not a sample
    /// (late, or our own clock stepped meanwhile).
    pub fn add(
        &mut self,
        wall_send_ms: i64,
        wall_recv_ms: i64,
        mono_rtt_ms: i64,
        peer_ms: i64,
    ) -> bool {
        let wall_rtt = wall_recv_ms.saturating_sub(wall_send_ms);
        if mono_rtt_ms >= 0 && wall_rtt.saturating_sub(mono_rtt_ms).saturating_abs() > 1000 {
            // our own wall clock stepped (NTP, a resumed VM): what the ring
            // holds was measured against the old clock.  Forget it and ask
            // again in 2 s, so the new offset shows after three quick samples,
            // not five slow ones.
            self.dropped = self.dropped.saturating_add(1);
            self.forget();
            return false;
        }
        if !(0..=SKEW_RTT_MAX_MS).contains(&mono_rtt_ms) {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        let off = peer_ms
            .saturating_sub(wall_send_ms.saturating_add(mono_rtt_ms / 2))
            .clamp(-SKEW_MAX_MS, SKEW_MAX_MS);
        self.ring[self.head % SKEW_RING] = off;
        self.head = (self.head + 1) % SKEW_RING;
        if self.n < SKEW_RING {
            self.n += 1;
        }
        self.taken = self.taken.saturating_add(1);
        self.last_ok_mono_ms = mono_ms();
        recompute(self);
        true
    }

    /// A link that stopped answering: after `SKEW_STALE_MS` without a kept
    /// sample the ring is forgotten (also when a step already emptied it: the
    /// warning still goes; the value must not outlive what was measured) and
    /// the warning is cleared.  true = something was forgotten.
    pub fn expire(&mut self, now_mono_ms: i64) -> bool {
        if (self.n == 0 && !self.warned)
            || now_mono_ms.saturating_sub(self.last_ok_mono_ms) <= SKEW_STALE_MS
        {
            return false;
        }
        self.forget();
        self.warned = false;
        true
    }

    /// Hysteresis: +1 when the value crosses above `SKEW_WARN_MS`, -1 when it
    /// falls below `SKEW_CLEAR_MS`, else 0.  Needs `known`.
    pub fn cross(&mut self) -> i32 {
        if !self.known {
            return 0;
        }
        let a = self.med_ms.saturating_abs();
        if !self.warned && a > SKEW_WARN_MS {
            self.warned = true;
            return 1;
        }
        if self.warned && a < SKEW_CLEAR_MS {
            self.warned = false;
            return -1;
        }
        0
    }
}

impl ClockState {
    /// Our own wall clock moved against the monotonic one by more than 1 s
    /// between two looks (the tick runs every maintenance pass): NTP step,
    /// resumed VM, test hook.  Every ring was measured against the old clock.
    pub fn stepped(&mut self, wall_ms: i64, mono_ms: i64) -> bool {
        let moved = wall_ms
            .saturating_sub(self.step_wall_ms)
            .saturating_sub(mono_ms.saturating_sub(self.step_mono_ms));
        let stepped = self.step_mono_ms != 0 && moved.saturating_abs() > 1000;
        self.step_wall_ms = wall_ms;
        self.step_mono_ms = if mono_ms != 0 { mono_ms } else { 1 };
        stepped
    }
}

/// Guard: refuse when more than half of the `linked` peers, and at least two
/// of them, are off by more than `SKEW_REFUSE_MS` (so one peer alone never
/// can).  `mid` = the median of the known values (the peers' view of us is its
/// negative); left alone when nothing is known or nothing is linked.
pub fn guard(known_ms: &[i64], linked: usize, mid: &mut i64) -> bool {
    if known_ms.is_empty() || linked < 1 {
        return false;
    }
    let n = known_ms.len().min(MAX_PEERS + 1);
    let mut s = [0i64; MAX_PEERS + 1];
    let mut bad = 0usize;
    for (d, &v) in s.iter_mut().zip(&known_ms[..n]) {
        *d = v;
        if v.saturating_abs() > SKEW_REFUSE_MS {
            bad += 1;
        }
    }
    s[..n].sort_unstable();
    *mid = s[n / 2];
    // two bad links at least: one peer alone (a liar, or the only link) never
    // locks the console, whatever it claims
    bad >= 2 && 2 * bad > linked
}

/// The links this hub measures: authenticated peers on a digest keepalive.
/// (values of the known ones, links)
fn collect(state: &HubState) -> (Vec<i64>, usize) {
    let mut vals = Vec::new();
    let mut linked = 0;
    for c in &state.clients {
        if c.typ != ClientType::Hub || !crate::presence2::digest_keepalive(state, c) {
            continue;
        }
        linked += 1;
        if c.skew.known && vals.len() < MAX_PEERS + 1 {
            vals.push(c.skew.med_ms);
        }
    }
    (vals, linked)
}

/// The guard's verdict for this hub (C `hub_clock_refused`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Refused {
    pub refused: bool,
    /// Median of the known peer values (0 when none).
    pub mid_ms: i64,
    pub known: usize,
    pub linked: usize,
}

pub fn refused(state: &HubState) -> Refused {
    let (v, linked) = collect(state);
    let mut mid = 0;
    let refused = guard(&v, linked, &mut mid);
    Refused {
        refused,
        mid_ms: mid,
        known: v.len(),
        linked,
    }
}

/// "1 min 20 s" style span for log lines and the refusal text.
pub fn span_text(ms: i64) -> String {
    let s = ms.saturating_abs().saturating_add(500) / 1000;
    if s >= 3600 {
        format!("{} h {} min", s / 3600, (s % 3600) / 60)
    } else if s >= 60 {
        format!("{} min {} s", s / 60, s % 60)
    } else {
        format!("{s} s")
    }
}

/// A PING from a linked hub carrying `Q|n` (answered with our clock) or
/// `T|n|ms` (an answer to our query).  true = it was one of ours and is
/// handled; an empty PING (a 2.5.6 hub's answer, or a bot-style keepalive) is
/// not.  `payload` is the frame past its 5-byte header, padding included.
pub fn rx(state: &mut HubState, ci: usize, payload: &[u8]) -> bool {
    if payload.is_empty() || payload.len() > 40 {
        return false;
    }
    let Some(c) = state.clients.get_mut(ci) else {
        return false;
    };
    if c.typ != ClientType::Hub {
        return false;
    }
    let k = &mut c.skew;
    if let Some(nonce) = parse_query(payload) {
        let now = mono_ms() / 1000; // not time(): a clock step must not stall it
        if k.last_reply == now {
            return true; // one answer a second at most
        }
        k.last_reply = now;
        let buf = format!("T|{nonce}|{}", wall_ms());
        crate::client::client_send(c, CMD_PING, &buf);
        return true;
    }
    if let Some((nonce, peer_ms)) = parse_reply(payload) {
        if !k.q_out || nonce != k.q_nonce {
            return true; // not the one asked: ignored
        }
        k.q_out = false;
        let (qw, qm) = (k.q_wall_ms, k.q_mono_ms);
        k.add(qw, wall_ms(), mono_ms().saturating_sub(qm), peer_ms);
        return true;
    }
    false
}

/// Every pass of the maintenance loop (cheap; queries are paced by `next_q`
/// on the monotonic clock): look for a step of our own clock, ask each linked
/// peer, log a crossing once, and note the guard turning on or off.
pub fn tick(state: &mut HubState) {
    // schedule on the monotonic clock: a wall clock stepped back an hour would
    // otherwise hold every query for an hour
    let now = mono_ms() / 1000;
    let stepped = state.clock.stepped(wall_ms(), mono_ms());
    if stepped {
        crate::hlog_warning!(
            "[CLOCK] this hub's own clock stepped; peer clock readings are measured again\n"
        );
    }
    for ci in 0..state.clients.len() {
        let c = &state.clients[ci];
        if c.typ != ClientType::Hub || !crate::presence2::digest_keepalive(state, c) {
            continue;
        }
        let who = state.who_client(ci);
        let c = &mut state.clients[ci];
        if stepped {
            c.skew.q_out = false; // an answer in flight was asked on the old clock
            c.skew.forget();
        }
        if c.skew.expire(mono_ms()) {
            crate::hlog_info!(
                "[CLOCK] {who}: no clock answer for {} s; its clock is no longer measured\n",
                SKEW_STALE_MS / 1000
            );
        }
        if c.skew.next_q == 0 {
            c.skew.next_q = now.saturating_add(2);
        }
        if now >= c.skew.next_q {
            // quick queries while the ring fills (link up, our own step): a
            // value in about 6 s; then one every SKEW_QUERY_SECS
            let k = &mut c.skew;
            k.next_q = now.saturating_add(if k.n < SKEW_MIN_SAMPLES && k.warm < SKEW_WARM_MAX {
                SKEW_WARM_SECS
            } else {
                SKEW_QUERY_SECS
            });
            k.warm = k.warm.saturating_add(1);
            k.nonce_ctr = k.nonce_ctr.wrapping_add(1);
            k.q_nonce = k.nonce_ctr;
            let buf = format!("Q|{}", k.q_nonce);
            k.q_mono_ms = mono_ms();
            k.q_wall_ms = wall_ms();
            let sent = crate::client::client_send(c, CMD_PING, &buf);
            c.skew.q_out = sent;
        }
        let x = c.skew.cross();
        if x != 0 {
            let med = c.skew.med_ms;
            let sp = span_text(med);
            if x > 0 {
                crate::hlog_warning!(
                    "[CLOCK] {who}: its clock is {sp} {} this hub's (warning above {} s): \
                     records stamped by one of the two are refused by the other past {} s \
                     ahead; fix the clock of the hub that is wrong\n",
                    if med > 0 { "ahead of" } else { "behind" },
                    SKEW_WARN_MS / 1000,
                    LWW_MAX_FUTURE
                );
            } else {
                crate::hlog_info!(
                    "[CLOCK] {who}: its clock is within {} s of this hub's again ({sp})\n",
                    SKEW_CLEAR_MS / 1000
                );
            }
        }
    }
    let r = refused(state);
    if r.refused != state.clock.guard_on {
        state.clock.guard_on = r.refused;
        let sp = span_text(r.mid_ms);
        if r.refused {
            crate::hlog_warning!(
                "[CLOCK] this hub's clock is about {sp} {} most of its linked hubs ({} of {} \
                 linked hubs measured, most off by more than {} s): console changes are \
                 refused until it is fixed\n",
                if r.mid_ms > 0 { "behind" } else { "ahead of" },
                r.known,
                r.linked,
                SKEW_REFUSE_MS / 1000
            );
        } else {
            crate::hlog_info!(
                "[CLOCK] this hub's clock agrees with most of its linked hubs again: console \
                 changes allowed\n"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    //! clock1222_skew_probe.c, every case.
    use super::*;
    use crate::state::{HubClient, PeerConfig};
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};

    const W: i64 = 1_700_000_000_000;

    fn q(s: &str) -> Option<u32> {
        parse_query(s.as_bytes())
    }
    fn t(s: &str) -> Option<(u32, i64)> {
        parse_reply(s.as_bytes())
    }

    #[test]
    fn wire() {
        assert_eq!(q("Q|7"), Some(7));
        assert_eq!(q("Q|4294967295"), Some(4_294_967_295));
        assert_eq!(q("Q|4294967296"), None); // past 32 bits
        assert!(q("Q|").is_none() && q("Q|-1").is_none());
        assert!(q("Q|1x").is_none() && q("T|1").is_none());
        assert!(q("Q|12345678901").is_none()); // eleven digits
        assert!(q("").is_none());
        assert_eq!(t("T|7|1797981002123"), Some((7, 1_797_981_002_123)));
        assert!(t("T|7|").is_none() && t("T|7").is_none());
        assert!(t("T|7|0").is_none()); // not a clock
        assert!(t("T|7|-5").is_none());
        assert!(t("T|7|999999999999999").is_none()); // 15 digits
        assert!(t("T|7|12ab").is_none());
        assert!(t("T||12").is_none());
        assert!(t("T|x|12").is_none());
        assert!(t("Q|7|12").is_none());
        assert_eq!(t("T|7|99999999999999"), Some((7, 99_999_999_999_999)));
        // hostile bytes: a NUL ends the text, high bytes are no digits, nothing panics
        assert_eq!(q("Q|7\0junk"), Some(7));
        assert!(q("Q|7\u{ff}").is_none());
        assert!(parse_query(b"Q|\xff\xfe").is_none());
        assert!(parse_reply(b"T|1|\xff").is_none());
        assert!(parse_reply(b"T|1").is_none());
        assert!(parse_query(b"Q").is_none() && parse_reply(b"T").is_none());
        assert!(parse_reply(&[b'T'; 400]).is_none());
        let mut long = b"T|".to_vec();
        long.extend(std::iter::repeat_n(b'9', 300));
        assert!(parse_reply(&long).is_none());
        // the bar must be within 32 bytes of the start of the nonce
        let far = format!("T|{}|5", "1".repeat(40));
        assert!(t(&far).is_none());
    }

    #[test]
    fn samples() {
        let mut k = Skew::default();
        // peer 12.5 s ahead, 40 ms round trip: offset = peer - (send + rtt/2)
        assert!(k.add(W, W + 40, 40, W + 20 + 12500));
        assert!(k.n == 1 && !k.known && k.ring[0] == 12500);
        // a slow frame is no sample (queued behind a bulk sync)
        assert!(!k.add(W, W + 5000, 5000, W + 2500 + 12500) && k.dropped == 1 && k.n == 1);
        assert!(!k.add(W, W + 40, -1, W) && k.dropped == 2 && k.n == 1);
        assert!(k.add(W, W + 60, 60, W + 30 + 12600));
        assert!(k.n == 2 && !k.known);
        assert!(k.add(W, W + 20, 20, W + 10 + 12400));
        assert!(k.known && k.n == 3 && k.med_ms == 12500);
        // our own clock stepped between send and receipt: wall and monotonic
        // disagree.  Not a sample, and what the ring holds was measured against
        // the old clock: forgotten, and the next query comes in 2 s (next_q = 0).
        k.next_q = 99999;
        assert!(!k.add(W, W + 90000, 100, W + 12500) && k.dropped == 3);
        assert!(k.n == 0 && !k.known && k.med_ms == 0 && k.next_q == 0);
        assert!(k.add(W, W + 40, 40, W + 20 + 12500));
        assert!(k.add(W, W + 20, 20, W + 10 + 12500));
        assert!(k.add(W, W + 20, 20, W + 10 + 12500));
        assert!(k.known && k.n == 3 && k.med_ms == 12500);
        // an outlier among five does not move the median
        assert!(k.add(W, W + 20, 20, W + 10 + 400_000));
        assert!(k.add(W, W + 20, 20, W + 10 + 12550));
        assert!(k.n == 5 && k.med_ms == 12500);
        // two samples, an even count: the upper middle
        let mut e = Skew::default();
        assert!(e.add(W, W + 20, 20, W + 10 + 1000));
        assert!(e.add(W, W + 20, 20, W + 10 + 3000));
        assert!(!e.known && e.med_ms == 3000);
        // the ring turns over: five new values replace the old
        for _ in 0..5 {
            assert!(k.add(W, W + 20, 20, W + 10 + 3000));
        }
        assert!(k.n == 5 && k.med_ms == 3000);
        // clamp: ten years, whatever the peer says
        let mut k = Skew::default();
        for _ in 0..3 {
            assert!(k.add(1_000_000_000_000, 1_000_000_000_020, 20, 99_999_999_999_999));
        }
        assert_eq!(k.med_ms, SKEW_MAX_MS);
        let mut k = Skew::default();
        for _ in 0..3 {
            assert!(k.add(99_999_999_999_000, 99_999_999_999_020, 20, 1000));
        }
        assert_eq!(k.med_ms, -SKEW_MAX_MS);
        // no arithmetic can overflow on hostile inputs
        let mut k = Skew::default();
        k.add(i64::MIN, i64::MAX, 0, i64::MAX);
        k.add(i64::MAX, i64::MIN, 10, i64::MIN);
        k.add(i64::MAX, i64::MAX, i64::MAX, i64::MAX);
        k.add(0, 0, 0, i64::MIN);
    }

    fn set_med(k: &mut Skew, ms: i64) {
        *k = Skew::default();
        for _ in 0..3 {
            assert!(k.add(W, W + 10, 10, W + 5 + ms));
        }
        assert!(k.known && k.med_ms == ms);
    }

    #[test]
    fn hysteresis() {
        let mut k = Skew::default();
        assert_eq!(k.cross(), 0); // unknown: nothing
        set_med(&mut k, 29000);
        assert!(k.cross() == 0 && !k.warned);
        set_med(&mut k, 30000); // "above 30 s": exactly 30 s is not
        assert_eq!(k.cross(), 0);
        set_med(&mut k, 30001);
        assert!(k.cross() == 1 && k.warned);
        assert_eq!(k.cross(), 0); // one crossing, one line
        k.med_ms = 25000; // between the two: stays warned, silent
        assert!(k.cross() == 0 && k.warned);
        k.med_ms = 20000; // "below 20 s": exactly 20 s is not
        assert!(k.cross() == 0 && k.warned);
        k.med_ms = 19999;
        assert!(k.cross() == -1 && !k.warned);
        assert_eq!(k.cross(), 0);
        k.med_ms = -45000; // behind counts the same as ahead
        assert_eq!(k.cross(), 1);
        k.med_ms = -10000;
        assert_eq!(k.cross(), -1);
    }

    fn g(v: &[i64], linked: usize, mid: &mut i64) -> bool {
        guard(v, linked, mid)
    }

    #[test]
    fn guard_cases() {
        let mut mid = 12345;
        assert!(!g(&[], 3, &mut mid)); // nothing measured: never
        assert!(!g(&[], 0, &mut mid));
        assert_eq!(mid, 12345, "no median without a value");
        assert!(!g(&[61000], 1, &mut mid) && mid == 61000); // one peer alone never refuses
        assert!(!g(&[1_000_000_000], 1, &mut mid)); // however far it claims to be
        assert!(g(&[61000, 62000], 2, &mut mid) && mid == 62000); // two linked, both off
        assert!(!g(&[61000, 60000], 2, &mut mid)); // exactly 60 s is not more
        assert!(g(&[-61000, -90000], 2, &mut mid) && mid == -61000);
        assert!(!g(&[-61000, 5], 2, &mut mid)); // two linked, one off: half
        assert!(!g(&[-61000, 5], 3, &mut mid));
        // the whole table (linked, off): refuses only with two or more off AND
        // more than half
        let tab: [(usize, usize, bool); 15] = [
            (0, 0, false),
            (1, 0, false),
            (1, 1, false),
            (2, 0, false),
            (2, 1, false),
            (2, 2, true),
            (3, 1, false),
            (3, 2, true),
            (3, 3, true),
            (4, 1, false),
            (4, 2, false),
            (4, 3, true),
            (4, 4, true),
            (5, 2, false),
            (5, 3, true),
        ];
        for (linked, off, want) in tab {
            let v: Vec<i64> = (0..linked)
                .map(|j| if j < off { 61000 } else { 50 })
                .collect();
            assert_eq!(g(&v, linked, &mut mid), want, "linked {linked} off {off}");
        }
        // unmeasured links count as linked, not as off (a 2.5.6 hub is never measured)
        assert!(!g(&[61000, 61000], 5, &mut mid));
        assert!(g(&[61000, 61000], 3, &mut mid));
        // three linked: one off of three is not more than half; two are
        assert!(!g(&[100_000, 100, 50], 3, &mut mid));
        assert!(g(&[100_000, 99_000, 50], 3, &mut mid) && mid == 99_000);
        // four linked: two off of four is half, not more
        assert!(!g(&[100_000, 100_000, 10, 20], 4, &mut mid));
        // five linked, one measured and off: it is one of five, no refusal
        assert!(!g(&[100_000], 5, &mut mid));
        // the peers' median names the hub's own error
        assert!(g(&[-300_000, -301_000, -299_000], 3, &mut mid) && mid == -300_000);
        // more values than a hub can have peers: read up to the cap, no panic
        let many = vec![70_000i64; 40];
        assert!(!g(&many, 40, &mut mid)); // capped at 11 values: 22 of 40 is not more than half
        assert!(g(&many, 20, &mut mid));
        assert!(!g(&[i64::MIN, i64::MAX], 9, &mut mid));
    }

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (b, _) = l.accept().unwrap();
        b.set_nonblocking(true).unwrap();
        (a, b)
    }

    fn drain(far: &mut TcpStream) -> usize {
        let mut total = 0;
        let mut b = [0u8; 4096];
        while let Ok(n) = far.read(&mut b) {
            if n == 0 {
                break;
            }
            total += n;
        }
        total
    }

    /// a configured, authenticated peer link; `sock` for those that send
    fn peer(
        s: &mut HubState,
        fd: i32,
        med: i64,
        known: bool,
        sock: bool,
    ) -> (usize, Option<TcpStream>) {
        let mut c = HubClient::new_detached(fd, "127.0.0.1", MAX_BUFFER);
        c.typ = ClientType::Hub;
        c.authenticated = true;
        let mut far = None;
        if sock {
            let (a, b) = pair();
            c.sock = Some(a);
            far = Some(b);
        }
        if known {
            set_med(&mut c.skew, med);
        }
        s.clients.push(c);
        s.peers.push(PeerConfig {
            uuid: format!("00000000-0000-4000-8000-00000000000{}", fd % 10),
            connected: true,
            fd,
            remote_version: "2.5.7".into(),
            ..Default::default()
        });
        (s.clients.len() - 1, far)
    }

    #[test]
    fn state_guard() {
        let mut s = HubState::new();
        let r = refused(&s);
        assert!(!r.refused && r.known == 0 && r.linked == 0);
        peer(&mut s, 11, 70000, true, false);
        peer(&mut s, 12, 500, true, false);
        peer(&mut s, 13, 0, false, false);
        let r = refused(&s);
        assert!(!r.refused && r.known == 2 && r.linked == 3);
        peer(&mut s, 14, 80000, true, false);
        let r = refused(&s);
        assert!(!r.refused && r.known == 3 && r.linked == 4); // 2 of 4: half, not more
        peer(&mut s, 15, -90000, true, false);
        let r = refused(&s);
        assert!(r.refused && r.known == 4 && r.linked == 5); // 3 of 5
        // an unconfigured inbound hub (not on the digest keepalive) is not counted
        let mut x = HubClient::new_detached(99, "127.0.0.1", MAX_BUFFER);
        x.typ = ClientType::Hub;
        x.authenticated = true;
        s.clients.push(x);
        let r = refused(&s);
        assert!(r.refused && r.linked == 5);
    }

    #[test]
    fn steps_and_stale() {
        // once a second the tick compares wall and monotonic clocks: a step of
        // more than 1 s shows, in either direction, whatever the monotonic did
        let (w, m) = (W, 5_000_000i64);
        let mut c = ClockState::default();
        assert!(!c.stepped(w, m)); // first look: nothing to compare
        assert!(!c.stepped(w + 1000, m + 1000));
        assert!(!c.stepped(w + 2900, m + 2000)); // 900 ms of slew: not a step
        assert!(c.stepped(w + 3000 - 600_000, m + 3000)); // back 10 min
        assert!(!c.stepped(w + 4000 - 600_000, m + 4000)); // one step, one report
        assert!(c.stepped(w + 5000 + 3_600_000, m + 5000)); // forward 1 h
        assert!(!c.stepped(w + 6000 + 3_600_000, m + 6000));
        assert!(c.stepped(w + 8000 + 3_600_000 - 2500, m + 7000)); // 2.5 s too
        // a monotonic reading of 0 is stored as 1 (0 means "no look yet")
        let mut z = ClockState::default();
        assert!(!z.stepped(w, 0));
        assert_eq!(z.step_mono_ms, 1);
        assert!(!ClockState::default().stepped(i64::MIN, i64::MAX));
        let mut o = ClockState::default();
        o.stepped(i64::MAX, 5);
        o.stepped(i64::MIN, 6); // no overflow
        // a stale ring is forgotten, the warning with it
        let mut k = Skew::default();
        set_med(&mut k, 45000);
        assert_eq!(k.cross(), 1);
        assert!(k.warned);
        k.last_ok_mono_ms = 1_000_000;
        assert!(!k.expire(1_000_000 + SKEW_STALE_MS)); // exactly the limit: still held
        assert!(k.known && k.warned);
        assert!(k.expire(1_000_000 + SKEW_STALE_MS + 1));
        assert!(!k.known && !k.warned && k.n == 0 && k.next_q == 0);
        assert!(!k.expire(99_999_999_999)); // nothing left: nothing to do
        // a warned link whose ring a step (ours, or a straddling sample) emptied,
        // and which then never answers: the warning does not stay for ever
        set_med(&mut k, 45000);
        assert_eq!(k.cross(), 1);
        k.last_ok_mono_ms = 2_000_000;
        k.forget();
        assert!(k.n == 0 && !k.known && k.warned); // forgotten, still warned
        assert!(!k.expire(2_000_000 + SKEW_STALE_MS)); // not yet
        assert!(k.warned);
        assert!(k.expire(2_000_000 + SKEW_STALE_MS + 1) && !k.warned);
        assert!(!k.expire(2_000_000 + 10 * SKEW_STALE_MS)); // once
        // guard: a link gone quiet no longer counts as measured, only as linked
        let mut s = HubState::new();
        peer(&mut s, 61, 90000, true, false);
        peer(&mut s, 62, 95000, true, false);
        let r = refused(&s);
        assert!(r.refused && r.known == 2 && r.linked == 2);
        s.clients[0].skew.last_ok_mono_ms = 1;
        assert!(s.clients[0].skew.expire(1 + SKEW_STALE_MS + 1));
        let r = refused(&s);
        assert!(!r.refused && r.known == 1 && r.linked == 2); // one of two: half
        // a hostile peer reporting a huge time cannot do it alone with company:
        // one of three bad; two of three (the same peer plus an honest-but-far
        // one) can
        set_med(&mut s.clients[1].skew, 100);
        let (z, _) = peer(&mut s, 63, 0, false, false);
        for _ in 0..3 {
            assert!(s.clients[z].skew.add(
                1_700_000_000_000,
                1_700_000_000_020,
                20,
                99_999_999_999_999
            ));
        }
        assert_eq!(s.clients[z].skew.med_ms, SKEW_MAX_MS);
        let r = refused(&s);
        assert!(!r.refused && r.known == 2 && r.linked == 3);
        set_med(&mut s.clients[1].skew, -70000);
        let r = refused(&s);
        assert!(r.refused && r.known == 2 && r.linked == 3);
    }

    #[test]
    fn rx_frames() {
        let mut s = HubState::new();
        let (ci, far) = peer(&mut s, 71, 0, false, true);
        let mut far = far.unwrap();
        // a query is answered with this hub's clock, once a second
        assert!(rx(&mut s, ci, b"Q|77"));
        assert!(drain(&mut far) > 0);
        let first = s.clients[ci].skew.last_reply;
        assert!(rx(&mut s, ci, b"Q|78")); // same second: handled, not answered
        if s.clients[ci].skew.last_reply == first {
            assert_eq!(drain(&mut far), 0); // (the clock may have ticked over)
        } else {
            drain(&mut far);
        }
        // only a hub link is read: a bot's PING text is not ours
        let mut bot = HubClient::new_detached(5, "x", MAX_BUFFER);
        bot.typ = ClientType::Bot;
        s.clients.push(bot);
        let bi = s.clients.len() - 1;
        assert!(!rx(&mut s, bi, b"Q|1"));
        assert!(!rx(&mut s, 999, b"Q|1")); // no such client: no panic
        // empty, long and unknown payloads are not ours
        assert!(!rx(&mut s, ci, b""));
        assert!(!rx(&mut s, ci, &[b'Q'; 200]));
        assert!(!rx(&mut s, ci, &[b'Q'; 41]));
        assert!(!rx(&mut s, ci, b"t|0123456789abcdef")); // the old keepalive text
        for p in [&b"Q|"[..], b"T|1", b"T|1|x", b"Q|1x", b"\0\0"] {
            assert!(!rx(&mut s, ci, p), "{p:?}");
        }
        assert_eq!(drain(&mut far), 0);
        assert!(s.clients[ci].skew.n == 0 && s.clients[ci].skew.taken == 0);
        // an answer nobody asked for, or for another nonce, changes nothing
        assert!(rx(&mut s, ci, b"T|5|1700000000000") && s.clients[ci].skew.n == 0);
        let k = &mut s.clients[ci].skew;
        k.q_out = true;
        k.q_nonce = 9;
        k.q_wall_ms = wall_ms();
        k.q_mono_ms = mono_ms();
        assert!(rx(&mut s, ci, b"T|8|1700000000000"));
        assert!(s.clients[ci].skew.n == 0 && s.clients[ci].skew.q_out);
        // the right nonce: one sample (+ the offset to the peer's stated time),
        // query closed
        let ans = format!("T|9|{}", wall_ms() + 45000);
        assert!(rx(&mut s, ci, ans.as_bytes()));
        let k = &s.clients[ci].skew;
        assert!(k.n == 1 && !k.q_out);
        assert!(k.ring[0] > 44000 && k.ring[0] < 46000, "{}", k.ring[0]);
        assert!(rx(&mut s, ci, ans.as_bytes()));
        assert_eq!(s.clients[ci].skew.n, 1); // a repeat: not asked again
        // the tick asks (after its 2 s), numbering queries, one outstanding
        s.clients[ci].skew = Skew::default();
        tick(&mut s);
        assert!(s.clients[ci].skew.next_q != 0 && drain(&mut far) == 0);
        s.clients[ci].skew.next_q = 1;
        tick(&mut s);
        let k = &s.clients[ci].skew;
        assert!(k.q_out && k.q_nonce == 1 && k.next_q > 1);
        assert!(drain(&mut far) > 0);
        // while the ring fills the next query is 2 s away, when it is full 20 s
        let m = mono_ms() / 1000;
        assert!(k.next_q <= m + SKEW_WARM_SECS && k.warm == 1);
        let k = &mut s.clients[ci].skew;
        k.n = SKEW_MIN_SAMPLES;
        k.last_ok_mono_ms = mono_ms();
        k.next_q = 1;
        tick(&mut s);
        assert!(s.clients[ci].skew.next_q >= mono_ms() / 1000 + SKEW_QUERY_SECS - 1);
        let k = &mut s.clients[ci].skew;
        k.n = 0;
        k.warm = SKEW_WARM_MAX; // a link that never answers: slow down
        k.next_q = 1;
        tick(&mut s);
        assert!(s.clients[ci].skew.next_q >= mono_ms() / 1000 + SKEW_QUERY_SECS - 1);
    }

    /// a refused (future) stamp: not stored, not forwarded, nothing to loop on
    #[test]
    fn future_refused() {
        let mut s = HubState::new();
        for fd in [31, 32] {
            let mut c = HubClient::new_detached(fd, "127.0.0.1", MAX_BUFFER);
            c.typ = ClientType::Hub;
            c.authenticated = true;
            c.peer_heard = true;
            s.clients.push(c);
            s.peers.push(PeerConfig {
                uuid: format!("p{fd}"),
                connected: true,
                fd,
                remote_version: MESH_MIN_VERSION.into(),
                ..Default::default()
            });
        }
        let queued = |s: &HubState, fd: i32| -> usize {
            s.clients
                .iter()
                .find(|c| c.fd == fd)
                .unwrap()
                .out_lanes
                .iter()
                .map(|l| l.msgs.len())
                .sum()
        };
        let now = crate::cstr::now();
        let before = s.global_entries.len();
        let snap1 = crate::mesh::generate_sync_packet(&s).to_string();
        for _ in 0..5 {
            crate::mesh::process_peer_sync(
                &mut s,
                &format!("c|#future|key|0|add|{}\n", now + 400),
                31,
                false,
            );
        }
        assert_eq!(s.global_entries.len(), before);
        let snap2 = crate::mesh::generate_sync_packet(&s).to_string();
        assert_eq!(snap1, snap2); // a refused line leaves the same state
        assert_eq!(queued(&s, 32), 0); // nothing forwarded
        // the same line within the limit is stored and forwarded (the check has teeth)
        crate::mesh::process_peer_sync(
            &mut s,
            &format!("c|#nearby|key|0|add|{}\n", now + 250),
            31,
            false,
        );
        assert_eq!(s.global_entries.len(), before + 1);
        assert!(queued(&s, 32) > 0);
    }

    /// which commands the guard holds back
    #[test]
    fn gate() {
        use crate::admin::clock_gated_cmd as gated;
        for cmd in [
            CMD_ADMIN_CREATE_BOT,
            CMD_ADMIN_DEL,
            CMD_ADMIN_REKEY_BOT,
            CMD_ADMIN_BOT_MOVE,
            CMD_ADMIN_ADD_CHANNEL,
            CMD_ADMIN_DEL_CHANNEL,
            CMD_ADMIN_ADD_ADMIN,
            CMD_ADMIN_DEL_ADMIN,
            CMD_ADMIN_ADD_OPER_RECORD,
            CMD_ADMIN_DEL_OPER_RECORD,
            CMD_ADMIN_ADD_USERMASK,
            CMD_ADMIN_DEL_USERMASK,
            CMD_ADMIN_SET_USERKEY,
            CMD_ADMIN_USER_ACCESS,
            CMD_ADMIN_SET_OPT_FLAGS,
            CMD_ADMIN_PURGE_TOMBSTONES,
            CMD_ADMIN_SET_PURGE_DAYS,
            CMD_ADMIN_UPGRADE_NET,
        ] {
            assert!(gated(cmd, "x|y"), "0x{cmd:02x}");
        }
        assert!(gated(CMD_ADMIN_CHAN_MODE, "#c|+i"));
        assert!(!gated(CMD_ADMIN_CHAN_MODE, "#c")); // the view
        assert!(gated(CMD_ADMIN_CHAN_SET, "#c|+opt"));
        assert!(!gated(CMD_ADMIN_CHAN_SET, "#c"));
        assert!(gated(CMD_ADMIN_BAN, "add|#c|m"));
        assert!(!gated(CMD_ADMIN_BAN, "list"));
        assert!(gated(CMD_ADMIN_POOL, "add|h:1"));
        assert!(!gated(CMD_ADMIN_POOL, "list"));
        assert!(!gated(CMD_ADMIN_POOL, "net"));
        assert!(gated(CMD_ADMIN_NET_SET, "x|1"));
        assert!(!gated(CMD_ADMIN_NET_SET, ""));
        assert!(gated(CMD_ADMIN_ADD_DENYLIST, "p|s|global|x"));
        assert!(!gated(CMD_ADMIN_ADD_DENYLIST, "p|s")); // local acl
        assert!(gated(CMD_ADMIN_UPGRADE_STATUS, "continue"));
        assert!(gated(CMD_ADMIN_UPGRADE_STATUS, "keep|5"));
        assert!(!gated(CMD_ADMIN_UPGRADE_STATUS, "abort"));
        assert!(!gated(CMD_ADMIN_UPGRADE_STATUS, "forget"));
        assert!(!gated(CMD_ADMIN_UPGRADE_STATUS, ""));
        assert!(!gated(CMD_ADMIN_UPGRADE_STATUS, "history"));
        // allowed: how a hub is put right, and every read and local setting
        for cmd in [
            CMD_ADMIN_NETWORK,
            CMD_ADMIN_ADD_PEER,
            CMD_ADMIN_DEL_PEER,
            CMD_ADMIN_SET_PEER_PUBKEY,
            CMD_ADMIN_SET_PEER_ADDR,
            CMD_ADMIN_SET_PUBKEY,
            CMD_ADMIN_REGEN_KEYS,
            CMD_ADMIN_SET_HUB_NAME,
            CMD_ADMIN_SET_BIND_IP,
            CMD_ADMIN_SET_BIND_PORT,
            CMD_ADMIN_SET_LOG_SIZE,
            CMD_ADMIN_SET_LOG_LEVEL,
            CMD_ADMIN_SET_SSH,
            CMD_ADMIN_STATS,
            CMD_ADMIN_GET_OPT_FLAGS,
            CMD_ADMIN_LIST_FULL,
            CMD_ADMIN_LIST_PEERS,
            CMD_ADMIN_SYNC_MESH,
            CMD_ADMIN_BOT_RESYNC,
            CMD_ADMIN_OP_USER,
            CMD_ADMIN_INVITE_USER,
            CMD_ADMIN_KICK_USER,
            CMD_ADMIN_ADD_ALLOWLIST,
            CMD_ADMIN_DEL_ALLOWLIST,
            CMD_ADMIN_ACL_UNBLOCK,
            CMD_ADMIN_FLOOD,
            CMD_ADMIN_LIST_ADMINS,
            CMD_ADMIN_LIST_CHANNELS,
            CMD_ADMIN_MATCH,
        ] {
            assert!(!gated(cmd, "x|y"), "0x{cmd:02x}");
        }
        // the payload of upgrade status is a hostile console string: no panic
        assert!(!gated(CMD_ADMIN_UPGRADE_STATUS, "kee"));
        assert!(gated(CMD_ADMIN_UPGRADE_STATUS, "CONTINUE"));
    }

    fn console_admin() -> HubState {
        let mut s = HubState::new();
        let uuid = "a0000000-0000-4000-8000-000000000001";
        s.user_records.push(crate::state::UserRecord {
            uuid: uuid.into(),
            name: "root".into(),
            typ: 'a',
            is_active: true,
            timestamp: crate::cstr::now() - 100,
            ..Default::default()
        });
        assert!(crate::access::uflag_put(
            &mut s,
            uuid,
            "a",
            crate::cstr::now() - 100
        ));
        let mut c = HubClient::new_detached(1, "local", 16);
        c.typ = ClientType::Admin;
        c.internal = true;
        c.id = "ADMIN:root".into();
        c.console = Some(Box::new(crate::console::ConsoleLink::test_link()));
        s.clients.push(c);
        s
    }

    /// the end to end: a console change under a bad clock is refused and
    /// writes nothing; under a good one it goes through
    #[test]
    fn end_to_end() {
        let _g = crate::config::NoSave::new();
        let mut s = console_admin();
        peer(&mut s, 21, 90000, true, false);
        peer(&mut s, 22, 95000, true, false);
        let run = |s: &mut HubState, cmd: u8, pl: &str| -> String {
            assert!(crate::admin::handle_admin_command(
                s,
                0,
                cmd,
                pl,
                pl.as_bytes(),
                pl.len()
            ));
            s.clients[0].console.as_mut().unwrap().test_reply()
        };
        // refused: the channel list does not change, the option does not move
        let before = s.global_entries.len();
        let said = run(&mut s, CMD_ADMIN_ADD_CHANNEL, "#clock1");
        assert!(
            said.starts_with("err|clock.skew|msg=this hub's clock is about "),
            "{said}"
        );
        assert!(
            said.contains("(2 of 2 measured, most off by more than 60 s)"),
            "{said}"
        );
        assert!(
            said.contains("ahead of the hubs it is linked to") || said.contains("behind"),
            "{said}"
        );
        assert!(said.contains("hint=set this host's clock (ntp/chrony), then retry; views, hub settings, hub and network commands and upgrade abort still work"), "{said}");
        assert_eq!(s.global_entries.len(), before);
        run(&mut s, CMD_ADMIN_SET_OPT_FLAGS, "h");
        assert!(s.opt_flags.is_empty() && s.opt_flags_ts == 0);
        // allowed under the same clock: the hub's own settings and the views
        run(&mut s, CMD_ADMIN_SET_HUB_NAME, "clockhub");
        assert_eq!(s.hub_friendly_name, "clockhub");
        // the peers agree again: the same two commands go through
        for c in s.clients.iter_mut().skip(1) {
            set_med(&mut c.skew, 400);
        }
        run(&mut s, CMD_ADMIN_ADD_CHANNEL, "#clock1");
        assert_eq!(s.global_entries.len(), before + 1);
        run(&mut s, CMD_ADMIN_SET_OPT_FLAGS, "h");
        assert!(s.opt_flags == "h" && s.opt_flags_ts > 1);
    }

    /// the 300 s stamp limit
    #[test]
    fn lww_limit() {
        let now = crate::cstr::now();
        assert_eq!(LWW_MAX_FUTURE, 300);
        assert!(!crate::state::ts_ahead(now + 290));
        assert!(crate::state::ts_ahead(now + 310));
        assert!(crate::state::ts_ahead(now + 3000)); // accepted by 2.5.6, refused here
        assert!(!crate::state::ts_ahead(now - 5000));
        assert!(!crate::state::lww_accepts(now + 400, true, now - 10, true));
        assert!(crate::state::lww_accepts(now + 100, true, now - 10, true));
        assert!(!crate::state::opt_accepts(now + 301 + 1, "h", 0, ""));
        assert!(crate::state::opt_accepts(now + 100, "h", 0, ""));
    }

    /// uhist: a run that started 10 min ahead is refused, 2 min ahead is kept
    #[test]
    fn uhist_started_limit() {
        let now = crate::cstr::now();
        for (ahead, ok) in [(120, true), (600, false)] {
            let v = crate::uhist::UhistView {
                id: format!("run{ahead}"),
                rev: 1,
                driver_uuid: "d".into(),
                driver_name: "d".into(),
                by: "root".into(),
                started: now + ahead,
                result: "done".into(),
                bot_ver: "2.5.7".into(),
                hub_ver: "2.5.7".into(),
                ..Default::default()
            };
            let body = crate::uhist::format(&v).expect("format");
            assert_eq!(crate::uhist::parse(&body).is_some(), ok, "{ahead} s ahead");
        }
    }

    #[test]
    fn span_texts() {
        assert_eq!(span_text(0), "0 s");
        assert_eq!(span_text(499), "0 s");
        assert_eq!(span_text(500), "1 s");
        assert_eq!(span_text(-59_500), "1 min 0 s");
        assert_eq!(span_text(252_000), "4 min 12 s");
        assert_eq!(span_text(3_600_000 + 60_000), "1 h 1 min");
        assert_eq!(span_text(i64::MIN), span_text(i64::MAX));
    }

    #[cfg(feature = "test-hooks")]
    #[test]
    fn hook_file() {
        // the step file (a private path: the real one would move every test's clock)
        use crate::cstr::clockstep::Hook;
        let dir = std::env::temp_dir().join(format!("clk{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join(".irchub.test_clock");
        let mut h = Hook::new(f.to_str().unwrap().to_string());
        assert_eq!(h.step_at(100), 0); // absent = no step
        std::fs::write(&f, "-600\n").unwrap();
        assert_eq!(h.step_at(100), 0); // looked at once a second
        assert_eq!(h.step_at(101), -600);
        std::fs::write(&f, "junk\n").unwrap(); // a garbled file is no step
        assert_eq!(h.step_at(101), -600);
        assert_eq!(h.step_at(102), 0);
        std::fs::write(&f, "  +90 trailing").unwrap();
        assert_eq!(h.step_at(103), 90);
        std::fs::write(&f, vec![b'9'; 5000]).unwrap(); // huge: no panic
        let _ = h.step_at(104);
        let _ = std::fs::remove_dir_all(&dir);
        // wall and monotonic clocks read as the hook's: without the file the
        // real second is the hub's second
        let (w, n) = (crate::cstr::wall_ms(), crate::cstr::now());
        assert!((w / 1000 - n).abs() <= 1);
        // a step shows to the tick as a step of the wall clock against the monotonic one
        let mut c = ClockState::default();
        let m = mono_ms();
        c.stepped(w, m - 2000);
        assert!(c.stepped(w - 600_000, m));
    }
}
