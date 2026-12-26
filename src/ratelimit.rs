//! Rate limiting and IP access control (hub_logic.c).
//!
//! Three independent gates sit on `accept()`:
//!   * the allow/deny lists — local policy, never replicated;
//!   * a per-IP concurrency cap;
//!   * D1's churn window, which catches a connect/close flood that never
//!     exceeds the concurrency cap and never fails an auth.
//!
//! Plus a failed-auth counter that temporarily blocks an address once it has
//! burned its allowance.  The limits are `HubState::conn_cfg` (`hub set conn`,
//! built-ins in `consts`); the SSH-only table is in `connlimits`.

use crate::connlimits;
use crate::connlimits::{SSH_BLOCK_MAX, SSH_BLOCK_MEMORY};
use crate::consts::*;
use crate::cstr::now;

use crate::state::{HubState, IpRateLimit};

/// The slot an address would take in the rate-limit table: its own entry
/// (`Some((i, false))`), a free one or the entry idle longest (no
/// connection open, not blocked) (`Some((i, true))`).  None when every
/// entry is open or blocked.  Without the reuse, MAX_IP_RATE_LIMITS
/// addresses inside the hourly prune left every new one untracked.
fn ip_limit_slot(state: &HubState, ip: &str, t: i64) -> Option<(usize, bool)> {
    if let Some(i) = state.ip_limits.iter().position(|e| e.ip == ip) {
        return Some((i, false));
    }
    if state.ip_limits.len() < MAX_IP_RATE_LIMITS {
        return Some((state.ip_limits.len(), true));
    }
    let mut slot: Option<(usize, i64)> = None;
    for (i, e) in state.ip_limits.iter().enumerate() {
        if e.active_connections > 0 || (e.blocked_until > 0 && t < e.blocked_until) {
            continue;
        }
        let last = e
            .first_seen
            .max(e.last_failed_auth)
            .max(e.churn_window_start)
            .max(e.last_block);
        if slot.is_none_or(|(_, oldest)| last < oldest) {
            slot = Some((i, last));
        }
    }
    slot.map(|(i, _)| (i, true))
}

/// find_or_create_ip_limit(): the index of this IP's entry, or None when the
/// table is full of open or blocked entries.
fn find_or_create(state: &mut HubState, ip: &str) -> Option<usize> {
    let key = crate::addr::limit_key(ip); // IPv6: per /64 (H4)
    let ip: &str = &key;
    let t = now();
    let (i, fresh) = ip_limit_slot(state, ip, t)?;
    if !fresh {
        return Some(i);
    }
    let entry = IpRateLimit {
        ip: crate::cstr::trunc_string(ip, 64),
        first_seen: t,
        churn_window_start: t,
        ..Default::default()
    };
    if i == state.ip_limits.len() {
        state.ip_limits.push(entry);
    } else {
        state.ip_limits[i] = entry;
    }
    Some(i)
}

/// 13b: a bot or peer authenticated from `ip`.
pub fn known_ip_note(state: &mut HubState, ip: &str) {
    if ip.is_empty() {
        return;
    }
    let t = now();
    if let Some(e) = state.known_ips.iter_mut().find(|e| e.0 == ip) {
        e.1 = t;
    } else if state.known_ips.len() < MAX_KNOWN_IPS {
        state.known_ips.push((crate::cstr::trunc_string(ip, 64), t));
    } else if let Some(e) = state.known_ips.iter_mut().min_by_key(|e| e.1) {
        *e = (crate::cstr::trunc_string(ip, 64), t);
    }
}

/// An address this hub has reason to trust: a configured peer, a bot in the
/// roster (any hub's), a bot or peer that authenticated here lately, or a
/// console login within SSH_SUCCESS_MEMORY.
fn ip_known(state: &HubState, ip: &str, t: i64) -> bool {
    // 2.5.6: a host-name peer by what its name last resolved to, too
    if state
        .peers
        .iter()
        .any(|p| p.ip == ip || p.remote_ip == ip || p.resolved.iter().any(|a| a == ip))
    {
        return true;
    }
    if let Some(e) = state.known_ips.iter().find(|e| e.0 == ip) {
        // a stale hit is not a verdict: the roster and SSH checks still apply
        if t - e.1 < KNOWN_IP_MEMORY {
            return true;
        }
    }
    if state.roster.iter().any(|r| r.ip == ip) {
        return true;
    }
    connlimits::ssh_table_recent_ok(&state.ssh_ips, ip, t)
}

fn startup_refused(state: &mut HubState, t: i64, ip: &str, why: &str) {
    if t - state.startup_logged >= STARTUP_LOG_EVERY {
        if state.startup_unlogged > 0 {
            crate::hlog_warning!(
                "[RATE_LIMIT] Connection from {ip} refused ({why}); {} more refused in the last {}s\n",
                state.startup_unlogged,
                t - state.startup_logged
            );
        } else {
            crate::hlog_warning!("[RATE_LIMIT] Connection from {ip} refused ({why})\n");
        }
        state.startup_logged = t;
        state.startup_unlogged = 0;
    } else {
        state.startup_unlogged += 1;
    }
}

/// hub_startup_admit() (13b): the gate before is_ip_allowed.  Known
/// addresses always pass; an unknown one is refused while the rate-limit
/// table has no room for it (rather than let through untracked), and
/// otherwise goes through a random early drop on the connections not yet
/// authenticated (`hub set conn startups`), so a flood of stalled
/// handshakes cannot hold every slot.
pub fn startup_admit(state: &mut HubState, ip: &str) -> bool {
    if trusted_loopback(state, ip) {
        return true;
    }
    let t = now();
    if ip_known(state, ip, t) {
        return true;
    }
    if ip_limit_slot(state, &crate::addr::limit_key(ip), t).is_none() {
        startup_refused(state, t, ip, "unknown address, rate-limit table full");
        return false;
    }
    let open = state
        .clients
        .iter()
        .filter(|c| c.inbound && !c.authenticated)
        .count() as i32;
    let cc = state.conn_cfg;
    let start = cc.startups_start;
    let full = cc.startups_full.max(start);
    if open < start {
        return true;
    }
    let mut drop = true;
    if open < full {
        let p = cc.startups_rate + (100 - cc.startups_rate) * (open - start) / (full - start);
        let mut r = [0u8; 4];
        if crate::crypto::random_bytes(&mut r) {
            drop = (u32::from_ne_bytes(r) % 100) < p as u32;
        }
    }
    if drop {
        let why = format!("unknown address, {open} connections not yet authenticated");
        startup_refused(state, t, ip, &why);
    }
    !drop
}

/// D3: loopback is exempt only when explicitly trusted.  The default is to
/// treat 127.0.0.1/::1 like any other IP, so a local / SSRF / co-tenant
/// source cannot bypass per-IP limits.
pub fn trusted_loopback(state: &HubState, ip: &str) -> bool {
    state.trust_loopback && (ip == "127.0.0.1" || ip == "::1")
}

/// 2.5.5: start a block on entry `i`.  A strike block (garbage before login, a
/// failed login) of an address this hub has no reason to trust doubles each
/// time within SSH_BLOCK_MEMORY, capped at SSH_BLOCK_MAX, as SSH blocks do; a
/// known bot or peer address, and a churn block, keep the flat length.
fn ip_block_start(
    state: &mut HubState,
    i: usize,
    t: i64,
    base: i32,
    strike_ip: Option<&str>, // Some(address) for a strike block
    why: &str,
    strikes: i32,
) -> i32 {
    let mut secs = i64::from(base);
    if let Some(ip) = strike_ip {
        // the address itself: the entry's key may be its /64
        let known = ip_known(state, ip, t);
        let e = &mut state.ip_limits[i];
        if e.last_block > 0 && t - e.last_block < SSH_BLOCK_MEMORY {
            if e.level < 30 {
                e.level += 1;
            }
        } else {
            e.level = 0;
        }
        e.last_block = t;
        if !known {
            let mut n = 0;
            while n < e.level && secs < i64::from(SSH_BLOCK_MAX) {
                secs *= 2;
                n += 1;
            }
        }
        secs = secs.min(i64::from(SSH_BLOCK_MAX));
    }
    let e = &mut state.ip_limits[i];
    e.blocked_until = t.saturating_add(secs);
    e.block_start = t;
    e.dropped = 0;
    e.strikes = strikes;
    e.reason = crate::cstr::trunc_string(why, 48);
    secs as i32
}

/// The block on `e` is over.  quiet: counted into the tick's summary instead
/// of a line of its own.
fn ip_block_end(e: &mut IpRateLimit, t: i64, quiet: bool) {
    if !quiet {
        crate::hlog_info!(
            "[RATE_LIMIT] IP {} block ended after {}s ({}): {} connect{} refused during it\n",
            e.ip,
            t - e.block_start,
            e.reason,
            e.dropped,
            if e.dropped == 1 { "" } else { "s" }
        );
    }
    e.blocked_until = 0;
    e.failed_auth_count = 0;
    e.dropped = 0;
}

/// At most this many block ends get a line each per tick; the rest are one
/// summary line (a flood from many addresses ends many blocks at once).
const BLOCK_END_LINES: i32 = 5;

/// hub_ip_blocks_tick(): end the blocks whose time is up (one log line each,
/// with the number of connects refused during it).  Main thread, every few
/// seconds.
pub fn hub_ip_blocks_tick(state: &mut HubState, t: i64) {
    if t >= state.last_block_tick && t - state.last_block_tick < 2 {
        return; // (a clock set back must not stall the tick)
    }
    state.last_block_tick = t;
    let mut lines = 0;
    let mut more = 0;
    let mut more_refused: i64 = 0;
    for e in state.ip_limits.iter_mut() {
        if e.blocked_until <= 0 || t < e.blocked_until {
            continue;
        }
        let quiet = lines >= BLOCK_END_LINES;
        if quiet {
            more += 1;
            more_refused += i64::from(e.dropped);
        } else {
            lines += 1;
        }
        ip_block_end(e, t, quiet);
    }
    for e in state.ssh_ips.iter_mut() {
        if e.blocked_until <= 0 || t < e.blocked_until {
            continue;
        }
        if lines >= BLOCK_END_LINES {
            more += 1;
            more_refused += i64::from(e.dropped);
        } else {
            lines += 1;
            crate::hlog_info!(
                "[RATE_LIMIT] SSH from {} block ended after {}s ({}): {} connect{} refused during it\n",
                e.ip,
                t - e.last_block,
                e.reason,
                e.dropped,
                if e.dropped == 1 { "" } else { "s" }
            );
        }
        e.blocked_until = 0;
        e.conn_n = 0;
        e.fail_n = 0;
        e.dropped = 0;
    }
    if more > 0 {
        crate::hlog_info!(
            "[RATE_LIMIT] {more} more block{} ended: {more_refused} connect{} refused during them\n",
            if more == 1 { "" } else { "s" },
            if more_refused == 1 { "" } else { "s" }
        );
    }
}

/// is_ip_allowed(): the per-accept gate.  Each call is exactly one new
/// connection attempt, which is what makes the churn window meaningful.
pub fn is_ip_allowed(state: &mut HubState, ip: &str) -> bool {
    if trusted_loopback(state, ip) {
        return true;
    }
    // Untracked: only a known address gets here (13b, startup_admit).
    let Some(i) = find_or_create(state, ip) else {
        return true;
    };
    let t = now();

    // Blocked: refused quietly (the start and the end of a block are logged,
    // not each attempt; acl list shows the count).
    if state.ip_limits[i].blocked_until > 0 && t < state.ip_limits[i].blocked_until {
        state.ip_limits[i].dropped = state.ip_limits[i].dropped.saturating_add(1);
        return false;
    }
    if state.ip_limits[i].blocked_until > 0 {
        ip_block_end(&mut state.ip_limits[i], t, false);
    }

    // D1: churn-based throttle.  Count attempts in a sliding window; a
    // connect/close flood trips a temporary block here even though it never
    // exceeds the concurrency limit or fails auth.
    let cc = state.conn_cfg; // hub set conn
    // An address with a console login in the last 24 h is not held to the
    // churn limit (a tightened limit must not lock its admin out); the block
    // above (authfail, or a churn block from before) still applies.
    if connlimits::ssh_table_recent_ok(&state.ssh_ips, ip, t) {
        if state.ip_limits[i].active_connections < cc.perip {
            return true;
        }
        crate::hlog_warning!(
            "[RATE_LIMIT] IP {ip} exceeded connection limit ({}/{})\n",
            state.ip_limits[i].active_connections,
            cc.perip
        );
        return false;
    }
    if t - state.ip_limits[i].churn_window_start >= i64::from(cc.churn_s) {
        state.ip_limits[i].churn_window_start = t;
        state.ip_limits[i].churn_count = 0;
    }
    state.ip_limits[i].churn_count += 1;
    if state.ip_limits[i].churn_count > cc.churn_n {
        let n = state.ip_limits[i].churn_count;
        let secs = ip_block_start(state, i, t, cc.churn_block, None, "connection churn", n);
        crate::hlog_warning!(
            "[RATE_LIMIT] IP {ip} connection churn flood ({} conns/{}s) — blocked {}s\n",
            n,
            cc.churn_s,
            secs
        );
        return false;
    }

    if state.ip_limits[i].active_connections >= cc.perip {
        crate::hlog_warning!(
            "[RATE_LIMIT] IP {ip} exceeded connection limit ({}/{})\n",
            state.ip_limits[i].active_connections,
            cc.perip
        );
        return false;
    }
    true
}

pub fn increment_active_connections(state: &mut HubState, ip: &str) {
    if let Some(i) = find_or_create(state, ip) {
        state.ip_limits[i].active_connections += 1;
    }
}

pub fn decrement_active_connections(state: &mut HubState, ip: &str) {
    let key = crate::addr::limit_key(ip);
    let ip: &str = &key;
    if let Some(e) = state.ip_limits.iter_mut().find(|e| e.ip == ip)
        && e.active_connections > 0
    {
        e.active_connections -= 1;
    }
}

/// record_failed_auth().
pub fn record_failed_auth(state: &mut HubState, ip: &str, why: &str) {
    if trusted_loopback(state, ip) {
        return;
    }
    let Some(i) = find_or_create(state, ip) else {
        return;
    };
    let t = now();

    // Reset the counter if the last failure was over the window ago.
    let cc = state.conn_cfg; // hub set conn
    if t - state.ip_limits[i].last_failed_auth > i64::from(cc.fail_s) {
        state.ip_limits[i].failed_auth_count = 0;
    }
    if state.ip_limits[i].blocked_until > t {
        return; // already blocked: nothing to add
    }
    state.ip_limits[i].failed_auth_count += 1;
    state.ip_limits[i].last_failed_auth = t;

    crate::hlog_warning!(
        "[AUTH_FAIL] IP {ip} failed auth (attempt {}/{}): {why}\n",
        state.ip_limits[i].failed_auth_count,
        cc.fail_n
    );

    if state.ip_limits[i].failed_auth_count >= cc.fail_n {
        let n = state.ip_limits[i].failed_auth_count;
        let secs = ip_block_start(state, i, t, cc.fail_block, Some(ip), why, n);
        let rep = if state.ip_limits[i].level > 0 {
            format!(", block {} within 24 h", state.ip_limits[i].level + 1)
        } else {
            String::new()
        };
        crate::hlog_warning!(
            "[AUTH_BLOCK] IP {ip} blocked for {secs} seconds: {n} strike{} ({why}){rep}\n",
            if n == 1 { "" } else { "s" }
        );
        state.ip_limits[i].failed_auth_count = 0;
    }
}

/// hub_ip_strike(): a strike against a connection that never logged in
/// (garbage before the handshake, a failed login); `fail_n` in the authfail
/// window block the address.
pub fn hub_ip_strike(state: &mut HubState, ip: &str, why: &str) {
    record_failed_auth(state, ip, why);
}

/// hub_console_ssh_failed(): a refused SSH login (FAIL frame), counted in the
/// SSH-only table (D26), so an admin's mistyped keys never block a bot or
/// peer on the same address.
pub fn ssh_failed(state: &mut HubState, ip: &str) {
    if trusted_loopback(state, ip) {
        return;
    }
    let blk = connlimits::ssh_table_failed(&mut state.ssh_ips, &state.conn_cfg, ip, now());
    if blk > 0 {
        crate::hlog_warning!(
            "[AUTH_BLOCK] SSH from {ip} blocked for {blk} seconds (too many refused logins)\n"
        );
    }
}

/// hub_console_ssh_admit(): the connection from `ip` just sniffed as SSH: the
/// console scope of the ACL (D27), then the SSH block and connect window.
/// False = close it.
pub fn ssh_admit(state: &mut HubState, ip: &str) -> bool {
    if crate::addr::ip_acl_check(state, ip, true) != 0 {
        // counts the entry's hit
        crate::hlog_warning!(
            "[ACCESS_CONTROL] SSH from {ip} refused (console scope of the allow/deny lists)\n"
        );
        return false;
    }
    if trusted_loopback(state, ip) {
        return true;
    }
    let (ok, blk) = connlimits::ssh_table_connect(&mut state.ssh_ips, &state.conn_cfg, ip, now());
    if ok {
        return true;
    }
    if blk > 0 {
        crate::hlog_warning!(
            "[RATE_LIMIT] SSH from {ip} connecting too fast; blocked for {blk} seconds\n"
        );
    }
    // else: refused quietly during a block (its end is logged with the count)
    false
}

/// cleanup_old_ip_limits(): drop idle, unblocked entries older than an hour.
pub fn cleanup_old_ip_limits(state: &mut HubState) {
    let t = now();
    let (fail_s, churn_s) = (
        i64::from(state.conn_cfg.fail_s),
        i64::from(state.conn_cfg.churn_s),
    );
    state.ip_limits.retain(|e| {
        !(e.active_connections == 0
            && e.blocked_until == 0
            && t - e.first_seen > 3600
            // a strike count or churn window still running is not idle
            && t - e.last_failed_auth > fail_s
            && t - e.churn_window_start >= churn_s
            && (e.last_block == 0 || t - e.last_block >= SSH_BLOCK_MEMORY))
    });
}

// ---------------------------------------------------------------------------
// IP access control
// ---------------------------------------------------------------------------

// hub_ip_acl_parse, the matcher and the list add/remove: `addr` (hub_addr.c,
// 2.5.5 H4).

/// check_ip_access_lists(): the accept-time decision, which logs a refusal.
pub fn check_ip_access_lists(state: &mut HubState, ip: &str) -> bool {
    let verdict = crate::addr::ip_acl_check(state, ip, false); // counts the entry's hit
    if verdict == 0 {
        return true;
    }
    crate::hlog_warning!(
        "[ACCESS_CONTROL] IP {ip} denied ({})\n",
        match verdict {
            1 => "denylist",
            3 => "global denylist",
            _ => "not in allowlist",
        }
    );
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn churn_window_blocks_a_connect_flood() {
        let mut s = HubState::new();
        for _ in 0..CHURN_MAX_CONNS {
            assert!(is_ip_allowed(&mut s, "203.0.113.9"));
        }
        // One past the window's cap trips the temporary block.
        assert!(!is_ip_allowed(&mut s, "203.0.113.9"));
        assert!(!is_ip_allowed(&mut s, "203.0.113.9"));
    }

    #[test]
    fn expired_known_ip_still_checks_the_roster() {
        let mut s = HubState::new();
        let t = 10_000_000;
        s.known_ips
            .push(("203.0.113.5".to_string(), t - KNOWN_IP_MEMORY - 1));
        assert!(!ip_known(&s, "203.0.113.5", t));
        s.roster.push(crate::state::BotRoster {
            ip: "203.0.113.5".to_string(),
            ..Default::default()
        });
        assert!(ip_known(&s, "203.0.113.5", t));
        // a fresh hit still answers on its own
        s.roster.clear();
        s.known_ips[0].1 = t - 1;
        assert!(ip_known(&s, "203.0.113.5", t));
    }

    /// CH-003: an entry first seen long ago but with a running strike count or churn window is
    /// kept; an idle one is dropped.
    #[test]
    fn cleanup_keeps_entries_with_recent_activity() {
        let mut s = HubState::new();
        let t = now();
        for ip in ["198.51.100.1", "198.51.100.2", "198.51.100.3"] {
            let i = find_or_create(&mut s, ip).unwrap();
            s.ip_limits[i].first_seen = t - 7200;
            s.ip_limits[i].churn_window_start = t - 7200;
        }
        s.ip_limits[0].last_failed_auth = t - 5;
        s.ip_limits[0].failed_auth_count = 2;
        s.ip_limits[1].churn_window_start = t - 1;
        s.ip_limits[1].churn_count = 3;
        cleanup_old_ip_limits(&mut s);
        let left: Vec<&str> = s.ip_limits.iter().map(|e| e.ip.as_str()).collect();
        assert_eq!(left, ["198.51.100.1", "198.51.100.2"]);
    }

    /// CH-002: a known IPv6 peer's strikes keep the flat block length: the entry's key is
    /// its /64, not its address.
    #[test]
    fn known_ipv6_peer_blocks_stay_flat() {
        let mut s = HubState::new();
        s.peers.push(crate::state::PeerConfig {
            ip: "2001:db8:1:2::5".to_string(),
            ..Default::default()
        });
        s.conn_cfg.fail_n = 1;
        s.conn_cfg.fail_s = 1000;
        s.conn_cfg.fail_block = 60;
        for _ in 0..3 {
            record_failed_auth(&mut s, "2001:db8:1:2::5", "bad login");
            let i = find_or_create(&mut s, "2001:db8:1:2::5").unwrap();
            assert!(s.ip_limits[i].blocked_until > 0);
            assert!(s.ip_limits[i].blocked_until - now() <= 61);
            s.ip_limits[i].blocked_until = 0;
        }
    }

    #[test]
    fn concurrency_cap_counts_live_connections() {
        let mut s = HubState::new();
        for _ in 0..MAX_CONNECTIONS_PER_IP {
            assert!(is_ip_allowed(&mut s, "198.51.100.7"));
            increment_active_connections(&mut s, "198.51.100.7");
        }
        assert!(!is_ip_allowed(&mut s, "198.51.100.7"));
        decrement_active_connections(&mut s, "198.51.100.7");
        assert!(is_ip_allowed(&mut s, "198.51.100.7"));
    }

    #[test]
    fn failed_auth_blocks_after_the_cap() {
        let mut s = HubState::new();
        for _ in 0..MAX_FAILED_AUTH_ATTEMPTS {
            record_failed_auth(&mut s, "198.51.100.8", "test");
        }
        assert!(!is_ip_allowed(&mut s, "198.51.100.8"));
    }
}
