//! Server pool records N|, S| and R| (2.5.4): pool_rec.c in the C hub and bot,
//! rule for rule.  Byte-identical in irchub.rs and ircbot.rs.  Plan:
//! irchub/docs/plans/2026-10-29_server_pool_plan.md §3.  Pure apart from
//! SHA-256: no I/O, no globals.
//!
//! Stored value (the line minus its "N|"/"S|" tag and its trailing |<ts>):
//!   N: <net_id>|<label>|<name>|<aliases csv>|<split_wait min>|<pace_gap s>|<add|del>
//!   S: <uuid>|<net_id>|<host>|<port>|<weight>|<max>|<state>|<seen>|<add|del>
//!   R: <gen 8 hex>|<slot>|<slots>|<pace_gap s>|<uuid>,<uuid>,...
//!      slot (0-based) of slots = the bots of one origin with this first
//!      server; with slots > 1 a dial waits for a second t where
//!      t % (slots * pace_gap) == slot * pace_gap (one host, one clock);
//!      no uuids = no current candidates; U distinguishes placed from unplaced
//!      a bot's server order, computed by the hubs (never stored on a hub,
//!      cached by the bot; server order plan 2026-11-24)
//!   I: <hub-seen ip>|<its fcrdns name|->|<irc src ip|->|<its fcrdns name|->|
//!      <hub public ip|->|<its fcrdns name|->
//!      (2.5.7 PL-2) the addresses this bot's hub knows for it, outside IRC:
//!      the ip its hub link comes from (the hub's public ip for a loopback
//!      link), the source it dials IRC from (CMD_BOT_IRC_SRC), and the hub's
//!      public ip when the link comes from a private or link-local address
//!      (ip_private: a bot on the hub's LAN behind its NAT), each with its
//!      forward-confirmed reverse DNS name; computed per hub link, in that
//!      link's payload only, never stored (hub) or saved (bot); stamp 0
//!   U: <1 unplaced|0 placed> (2.5.7 HP-1) why an empty R| order is empty:
//!      1 = no server has room under maxperhost, 0 = placed, every server of
//!      its order full of its host for now (a seat frees later); stamp 0
//!
//! An S| uuid is derived, never chosen: the first 16 bytes of
//! SHA-256(<net_id> "|" <key>) with the RFC 9562 version-8 / variant bits set,
//! where <key> = lower(host without one trailing '.') ":" port.  Every entry
//! has an explicit port (1..65535): one typed without gets POOL_DEFAULT_PORT,
//! so "host" and "host:6667" are one entry.  The same server added on any hub
//! or bot is the same record, and a value whose uuid does not match its own
//! net_id/host/port is refused.
//!
//!   J: <uuid>|<verify|noverify|off>|<admin|auto>|<add|del>   (2.5.7, stamp ts)
//!      the TLS setting of the S| entry <uuid>: its own record, so S| stays
//!      byte for byte what 2.5.6 parses.  Any port.  `admin`: typed by an
//!      admin; `auto`: decided by the hubs from the bots' certificate checks,
//!      always stamped POOL_AUTO_TS so any admin record wins after a split, and
//!      between two automatic ones verify beats noverify (the byte-wise greater
//!      value wins a stamp tie, "verify" > "noverify").  A server with no J
//!      record was added before 2.5.7: on 6697 it is "checking" (TLS, any
//!      certificate, the result reported), else off.

use std::net::{Ipv4Addr, Ipv6Addr};

use sha2::{Digest, Sha256};

pub const POOL_NET_ID_MAX: usize = 16; // [a-z0-9-], immutable
pub const POOL_NET_LABEL_MAX: usize = 32;
pub const POOL_NET_NAME_MAX: usize = 64; // a NETWORK= value
pub const POOL_NET_ALIASES: usize = 8; // aliases per network
pub const POOL_NET_ALIASES_MAX: usize = POOL_NET_ALIASES * (POOL_NET_NAME_MAX + 1);
pub const POOL_SPLIT_WAIT_MAX: i32 = 1440; // minutes
pub const POOL_PACE_GAP_DEFAULT: i32 = 15; // s between two dials of one server
pub const POOL_PACE_GAP_MAX: i32 = 600; // s; 0 = no pacing
pub const POOL_ORDER_MAX: usize = 64; // servers in one R| order
pub const POOL_ORDER_SLOTS_MAX: i32 = 1000; // bots in one slot group
pub const POOL_HOST_MAX: usize = 253;
pub const POOL_WEIGHT_MAX: i32 = 100;
pub const POOL_MAX_MAX: i32 = 100; // soft cap on bots per entry; 0 = none
pub const POOL_UUID_LEN: usize = 36;
pub const POOL_DEFAULT_NET: &str = "main";
pub const POOL_DEFAULT_PORT: i32 = 6667;

/// One serialized line each at its caps: tag + fields + op + 20-digit stamp +
/// separators + newline, rounded up.
pub const POOL_N_LINE_MAX: usize = 2
    + POOL_NET_ID_MAX
    + POOL_NET_LABEL_MAX
    + POOL_NET_NAME_MAX
    + POOL_NET_ALIASES_MAX
    + 4
    + 3
    + 3
    + 20
    + 16;
pub const POOL_S_LINE_MAX: usize = 2
    + POOL_UUID_LEN
    + POOL_NET_ID_MAX
    + POOL_HOST_MAX
    + 5
    + 3
    + 4
    + 8
    + POOL_NET_NAME_MAX
    + 3
    + 20
    + 16;
pub const POOL_R_LINE_MAX: usize =
    2 + 8 + 4 + 4 + 3 + 4 + POOL_ORDER_MAX * (POOL_UUID_LEN + 1) + 20 + 16;
/// I| (2.5.7 PL-2): an IP literal's text (INET6_ADDRSTRLEN) and a DNS name.
pub const POOL_IP_TEXT_MAX: usize = 46;
pub const POOL_DNS_NAME_MAX: usize = 253;
pub const POOL_I_LINE_MAX: usize = 2 + 3 * (POOL_IP_TEXT_MAX + 1 + POOL_DNS_NAME_MAX + 1) + 20 + 16;
pub const POOL_U_LINE_MAX: usize = 2 + 1 + 1 + 20 + 16;
/// What I| and U| add to a bot's payload (one each).
pub const POOL_IU_LINES_MAX: usize = POOL_I_LINE_MAX + POOL_U_LINE_MAX;
/// J| (2.5.7): tag + uuid + mode + by + op + separators + stamp, rounded up.
pub const POOL_J_LINE_MAX: usize = 2 + POOL_UUID_LEN + 1 + 8 + 1 + 5 + 1 + 3 + 1 + 20 + 16;
/// The oldest stamp: any admin record is newer.
pub const POOL_AUTO_TS: i64 = 1;
/// A server with no J| on this port is "checking".
pub const POOL_TLS_DEFAULT_PORT: i32 = 6697;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum PoolState {
    #[default]
    Ok,
    WrongNet,
    Disabled,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolNet {
    pub net_id: String,
    pub label: String,
    pub name: String,
    pub aliases: String,
    pub split_wait: i32,
    /// 0..POOL_PACE_GAP_MAX
    pub pace_gap: i32,
    pub deleted: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolSrv {
    pub uuid: String,
    pub net_id: String,
    pub host: String,
    /// 1..65535
    pub port: i32,
    /// 1..POOL_WEIGHT_MAX
    pub weight: i32,
    /// 0..POOL_MAX_MAX, 0 = none
    pub max: i32,
    pub state: PoolState,
    /// NETWORK= that flagged it
    pub seen: String,
    pub deleted: bool,
}

/// The TLS setting of a server (J|).  Values are ordered loosest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum PoolTlsMode {
    #[default]
    Off,
    Noverify,
    Verify,
}

/// A parsed J| value (C `pool_tls_t`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolTls {
    pub uuid: String,
    pub mode: PoolTlsMode,
    /// decided by the hubs, not typed by an admin
    pub by_auto: bool,
    pub deleted: bool,
}

/// A bot's R| server order (C `pool_order_t`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolOrder {
    /// FNV-1a 32 of the rest of the value
    pub generation: u32,
    /// 0..slots-1
    pub slot: i32,
    /// 1..POOL_ORDER_SLOTS_MAX
    pub slots: i32,
    /// the network's pace gap
    pub gap: i32,
    /// 0..POOL_ORDER_MAX server uuids (0 = no current candidates)
    pub ids: Vec<String>,
}

/// I| (2.5.7 PL-2, C `pool_addr_t`).  "" = none (a '-' on the wire); ip is
/// never empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolAddr {
    /// hub-seen ip
    pub ip: String,
    /// its fcrdns name
    pub ip_name: String,
    /// the IRC source (vhost) ip
    pub src: String,
    /// its fcrdns name
    pub src_name: String,
    /// the hub's public ip (a private or link-local hub-seen ip only)
    pub pub_ip: String,
    /// its fcrdns name
    pub pub_name: String,
}

/// Exactly `want` '|'-separated fields (the C split_fields; its scratch cap
/// is the line cap).
fn split_fields(value: &str, want: usize, cap: usize) -> Option<Vec<&str>> {
    if value.len() >= cap || value.as_bytes().contains(&0) {
        return None;
    }
    let f: Vec<&str> = value.split('|').collect();
    (f.len() == want).then_some(f)
}

/// A decimal 0..hi with no sign, no leading zero (except "0"), ≤ 5 digits.
fn num_ok(s: &str, hi: i32) -> Option<i32> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 5 || (b.len() > 1 && b[0] == b'0') {
        return None;
    }
    let mut v: i32 = 0;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + i32::from(c - b'0');
    }
    (v <= hi).then_some(v)
}

fn op_parse(s: &str) -> Option<bool> {
    match s {
        "add" => Some(false),
        "del" => Some(true),
        _ => None,
    }
}

/// A net_id: 1..POOL_NET_ID_MAX of [a-z0-9-].
pub fn net_id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= POOL_NET_ID_MAX
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// A host: 1..POOL_HOST_MAX of [A-Za-z0-9.-] not starting with '-' or '.',
/// no "..", at least one alphanumeric; or a bracketed IPv6 literal [hex:.].
pub fn host_ok(s: &str) -> bool {
    let b = s.as_bytes();
    let n = b.len();
    if n == 0 || n > POOL_HOST_MAX {
        return false;
    }
    if b[0] == b'[' {
        if n < 4 || b[n - 1] != b']' {
            return false;
        }
        let mut colon = false;
        for &c in &b[1..n - 1] {
            let c = c.to_ascii_lowercase();
            if c == b':' {
                colon = true;
            } else if !(c.is_ascii_digit() || (b'a'..=b'f').contains(&c) || c == b'.') {
                return false;
            }
        }
        return colon;
    }
    if b[0] == b'-' || b[0] == b'.' {
        return false;
    }
    let mut alnum = false;
    for i in 0..n {
        let c = b[i];
        if c.is_ascii_alphanumeric() {
            alnum = true;
        } else if c == b'.' {
            if i + 1 < n && b[i + 1] == b'.' {
                return false;
            }
        } else if c == b'-' {
            // a label may not start or end with '-' (PR-1)
            if (i + 1 < n && b[i + 1] == b'.') || (i > 0 && b[i - 1] == b'.') {
                return false;
            }
        } else {
            return false;
        }
    }
    if b[n - 1] == b'-' {
        return false;
    }
    alnum
}

/// [`host_ok`] plus: a bracketed host must hold a real IPv6 address.  For
/// admin entry only; stored and peer records keep loading by [`host_ok`].
pub fn host_dialable(s: &str) -> bool {
    host_ok(s)
        && match s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            Some(lit) => lit.parse::<Ipv6Addr>().is_ok(),
            None => true,
        }
}

/// A NETWORK= value: 1..POOL_NET_NAME_MAX printable ASCII, no '|' or ','.
pub fn net_name_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= POOL_NET_NAME_MAX
        && s.bytes()
            .all(|c| c > 0x20 && c < 0x7f && c != b'|' && c != b',')
}

/// Up to POOL_NET_ALIASES names, comma separated, no empty items; "" valid.
/// `split` keeps empty items, and `net_name_ok` refuses them, so no edge
/// check is needed for a leading, trailing or doubled comma (review PR-3).
fn aliases_ok(s: &str) -> bool {
    s.is_empty()
        || (s.len() <= POOL_NET_ALIASES_MAX
            && s.split(',').count() <= POOL_NET_ALIASES
            && s.split(',').all(net_name_ok))
}

/// Printable text without '|' (a label); "" valid.
fn text_ok(s: &str, cap: usize) -> bool {
    s.len() <= cap && s.bytes().all(|c| (0x20..0x7f).contains(&c) && c != b'|')
}

/// The derived uuid for (net_id, host, port).  None on a bad net_id/host or
/// a port outside 1..65535.
pub fn srv_uuid(net_id: &str, host: &str, port: i32) -> Option<String> {
    if !net_id_ok(net_id) || !host_ok(host) || !(1..=65535).contains(&port) {
        return None;
    }
    let hb = host.as_bytes();
    let hl = if hb.len() > 1 && hb[hb.len() - 1] == b'.' {
        hb.len() - 1
    } else {
        hb.len()
    };
    let mut key = Vec::with_capacity(POOL_NET_ID_MAX + 1 + POOL_HOST_MAX + 8);
    key.extend_from_slice(net_id.as_bytes());
    key.push(b'|');
    key.extend(hb[..hl].iter().map(u8::to_ascii_lowercase));
    key.extend_from_slice(format!(":{port}").as_bytes());
    let d = Sha256::digest(&key);
    let mut h = [0u8; 16];
    h.copy_from_slice(&d[..16]);
    h[6] = (h[6] & 0x0f) | 0x80; // version 8
    h[8] = (h[8] & 0x3f) | 0x80; // RFC 9562 variant
    let mut out = String::with_capacity(POOL_UUID_LEN);
    for (i, b) in h.iter().enumerate() {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            out.push('-');
        }
        out.push_str(&format!("{b:02x}"));
    }
    Some(out)
}

pub fn state_name(s: PoolState) -> &'static str {
    match s {
        PoolState::WrongNet => "wrongnet",
        PoolState::Disabled => "disabled",
        PoolState::Ok => "ok",
    }
}

/// The state of its text; None if unknown.
pub fn state_parse(s: &str) -> Option<PoolState> {
    match s {
        "ok" => Some(PoolState::Ok),
        "wrongnet" => Some(PoolState::WrongNet),
        "disabled" => Some(PoolState::Disabled),
        _ => None,
    }
}

/// Parse a stored N| value.  None on any shape, cap or charset error.
pub fn net_parse(value: &str) -> Option<PoolNet> {
    let f = split_fields(value, 7, POOL_N_LINE_MAX)?;
    if !net_id_ok(f[0]) || !text_ok(f[1], POOL_NET_LABEL_MAX) {
        return None;
    }
    if !f[2].is_empty() && !net_name_ok(f[2]) {
        return None;
    }
    if !aliases_ok(f[3]) {
        return None;
    }
    let split_wait = num_ok(f[4], POOL_SPLIT_WAIT_MAX)?;
    let pace_gap = num_ok(f[5], POOL_PACE_GAP_MAX)?;
    let deleted = op_parse(f[6])?;
    Some(PoolNet {
        net_id: f[0].to_string(),
        label: f[1].to_string(),
        name: f[2].to_string(),
        aliases: f[3].to_string(),
        split_wait,
        pace_gap,
        deleted,
    })
}

/// Parse a stored S| value.  None on any shape, cap or charset error, or a
/// uuid that is not the derived one.
pub fn srv_parse(value: &str) -> Option<PoolSrv> {
    let f = split_fields(value, 9, POOL_S_LINE_MAX)?;
    if f[0].len() != POOL_UUID_LEN || !net_id_ok(f[1]) || !host_ok(f[2]) {
        return None;
    }
    let port = num_ok(f[3], 65535)?;
    if port < 1 {
        return None;
    }
    let weight = num_ok(f[4], POOL_WEIGHT_MAX)?;
    if weight < 1 {
        return None;
    }
    let max = num_ok(f[5], POOL_MAX_MAX)?;
    let state = state_parse(f[6])?;
    let deleted = op_parse(f[8])?;
    // seen is set only on a wrongnet entry
    if !f[7].is_empty() && (state != PoolState::WrongNet || !net_name_ok(f[7])) {
        return None;
    }
    let want = srv_uuid(f[1], f[2], port)?;
    if want != f[0] {
        return None;
    }
    Some(PoolSrv {
        uuid: want,
        net_id: f[1].to_string(),
        host: f[2].to_string(),
        port,
        weight,
        max,
        state,
        seen: f[7].to_string(),
        deleted,
    })
}

/// Format a stored N| value (no tag, no stamp); None if the record is
/// invalid or longer than the C buffer would take.
pub fn net_format(n: &PoolNet) -> Option<String> {
    let s = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        n.net_id,
        n.label,
        n.name,
        n.aliases,
        n.split_wait,
        n.pace_gap,
        if n.deleted { "del" } else { "add" }
    );
    (s.len() < POOL_N_LINE_MAX && net_parse(&s).is_some()).then_some(s)
}

/// Format a stored S| value (no tag, no stamp); None if the record is
/// invalid or longer than the C buffer would take.
pub fn srv_format(s: &PoolSrv) -> Option<String> {
    let v = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        s.uuid,
        s.net_id,
        s.host,
        s.port,
        s.weight,
        s.max,
        state_name(s.state),
        s.seen,
        if s.deleted { "del" } else { "add" }
    );
    (v.len() < POOL_S_LINE_MAX && srv_parse(&v).is_some()).then_some(v)
}

/// ASCII case-insensitive match of `network` against a network's name and
/// aliases.  An empty name matches nothing (the caller decides "not learned").
pub fn net_matches(n: &PoolNet, network: &str) -> bool {
    if network.is_empty() || n.name.is_empty() {
        return false;
    }
    if n.name.eq_ignore_ascii_case(network) {
        return true;
    }
    !n.aliases.is_empty()
        && n.aliases
            .split(',')
            .any(|a| a.len() <= POOL_NET_NAME_MAX && a.eq_ignore_ascii_case(network))
}

/// Split "host[:port]" or "[v6][:port]" as typed by an admin; a missing port
/// is POOL_DEFAULT_PORT.  None on a bad host or port.
pub fn hostport_parse(input: &str) -> Option<(String, i32)> {
    let (host, port) = if input.starts_with('[') {
        let rb = input.find(']')?;
        let rest = &input[rb + 1..];
        match rest.strip_prefix(':') {
            Some(p) => (&input[..=rb], Some(p)),
            None if rest.is_empty() => (&input[..=rb], None),
            None => return None,
        }
    } else {
        match input.rfind(':') {
            Some(c) => (&input[..c], Some(&input[c + 1..])),
            None => (input, None),
        }
    };
    if host.is_empty() || host.len() > POOL_HOST_MAX {
        return None;
    }
    let port = match port {
        Some(p) => {
            let v = num_ok(p, 65535)?;
            if v == 0 {
                return None;
            }
            v
        }
        None => POOL_DEFAULT_PORT,
    };
    host_ok(host).then(|| (host.to_string(), port))
}

// ---- J| (2.5.7) --------------------------------------------------------------

pub fn tls_mode_name(m: PoolTlsMode) -> &'static str {
    match m {
        PoolTlsMode::Verify => "verify",
        PoolTlsMode::Noverify => "noverify",
        PoolTlsMode::Off => "off",
    }
}

pub fn tls_mode_parse(s: &str) -> Option<PoolTlsMode> {
    match s {
        "verify" => Some(PoolTlsMode::Verify),
        "noverify" => Some(PoolTlsMode::Noverify),
        "off" => Some(PoolTlsMode::Off),
        _ => None,
    }
}

/// Is `s` shaped like a pool uuid (8-4-4-4-12 lower-case hex)?
pub fn uuid_shape_ok(s: &str) -> bool {
    uuid_shape(s.as_bytes())
}

/// Parse a J| value.  None on any shape error or a uuid that is not 36
/// lower-case hex-and-dash characters.
pub fn tls_parse(value: &str) -> Option<PoolTls> {
    let f = split_fields(value, 4, POOL_J_LINE_MAX)?;
    if !uuid_shape_ok(f[0]) {
        return None;
    }
    let mode = tls_mode_parse(f[1])?;
    let deleted = op_parse(f[3])?;
    let by_auto = match f[2] {
        "admin" => false,
        "auto" => true,
        _ => return None,
    };
    Some(PoolTls {
        uuid: f[0].to_string(),
        mode,
        by_auto,
        deleted,
    })
}

/// Format a J| value (no tag, no stamp); None if it would not parse back.
pub fn tls_format(t: &PoolTls) -> Option<String> {
    let v = format!(
        "{}|{}|{}|{}",
        t.uuid,
        tls_mode_name(t.mode),
        if t.by_auto { "auto" } else { "admin" },
        if t.deleted { "del" } else { "add" }
    );
    (v.len() < POOL_J_LINE_MAX && tls_parse(&v).is_some()).then_some(v)
}

pub const POOL_TLS_REASON_MAX: usize = 120;
pub const POOL_TLS_NAMES_MAX: usize = 120;
pub const POOL_TLS_NAME_MAX: usize = 64;
pub const POOL_TLS_DETAIL_MAX: usize = POOL_TLS_REASON_MAX + 9 + POOL_TLS_NAMES_MAX;

/// The kinds of a bot's certificate-check report (CMD_SERVER_REPORT, 2.5.7).
pub fn tls_kind_ok(kind: &str) -> bool {
    matches!(kind, "tlsok" | "tlsbad" | "tlsnoca" | "tlserr" | "tlsneeds")
}

/// Printable ASCII only (other bytes become '?'), '|' and ',' dropped to ' ',
/// at most cap-1 bytes.
pub fn tls_clean(input: &str, cap: usize) -> String {
    let mut out = String::new();
    if cap == 0 {
        return out;
    }
    for &c in input.as_bytes() {
        if out.len() + 1 >= cap {
            break;
        }
        out.push(if c == b'|' || c == b',' {
            ' '
        } else if !(0x20..0x7f).contains(&c) {
            '?'
        } else {
            c as char
        });
    }
    out
}

fn name_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'.' | b'*' | b'_' | b':' | b'-')
}

/// A name list: names of [A-Za-z0-9.*_:-] (at most POOL_TLS_NAME_MAX each),
/// single-space separated; anything else in `input` is a separator.  cap is at
/// least POOL_TLS_NAMES_MAX + 1.
pub fn tls_clean_names(input: &str, cap: usize) -> String {
    let mut out = String::new();
    if cap == 0 {
        return out;
    }
    let limit = (cap - 1).min(POOL_TLS_NAMES_MAX);
    let b = input.as_bytes();
    let mut p = 0;
    while p < b.len() {
        while p < b.len() && !name_char(b[p]) {
            p += 1;
        }
        let mut e = p;
        while e < b.len() && name_char(b[e]) {
            e += 1;
        }
        let mut n = e - p;
        if n == 0 {
            break;
        }
        n = n.min(POOL_TLS_NAME_MAX);
        let need = n + usize::from(!out.is_empty());
        if out.len() + need > limit {
            break;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&input[p..p + n]);
        p = e;
    }
    out
}

/// detail <- reason ["; names: " names]; None when it does not fit `cap`.
pub fn tls_detail_format(reason: &str, names: &str, cap: usize) -> Option<String> {
    let r = tls_clean(reason, POOL_TLS_REASON_MAX + 1);
    let n = tls_clean_names(names, POOL_TLS_NAMES_MAX + 1);
    let d = if n.is_empty() {
        r
    } else {
        format!("{r}; names: {n}")
    };
    (d.len() < cap).then_some(d)
}

/// The reverse, cleaned: (reason, names).
pub fn tls_detail_parse(detail: &str) -> (String, String) {
    let d = tls_clean(detail, POOL_TLS_DETAIL_MAX + 1);
    let (head, tail) = match d.find("; names: ") {
        Some(i) => (&d[..i], &d[i + 9..]),
        None => (d.as_str(), ""),
    };
    (
        tls_clean(head, POOL_TLS_REASON_MAX + 1),
        tls_clean_names(tail, POOL_TLS_NAMES_MAX + 1),
    )
}

// ---- R| ----------------------------------------------------------------------

fn fnv32(s: &[u8]) -> u32 {
    let mut h: u32 = 2166136261;
    for &c in s {
        h ^= u32::from(c);
        h = h.wrapping_mul(16777619);
    }
    h
}

fn uuid_shape(s: &[u8]) -> bool {
    s.len() == POOL_UUID_LEN
        && s.iter().enumerate().all(|(i, &c)| {
            if i == 8 || i == 13 || i == 18 || i == 23 {
                c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
            }
        })
}

/// "<slot>|<slots>|<gap>|<ids>" of an order; None when it is not a valid one.
fn order_body(o: &PoolOrder) -> Option<String> {
    if o.ids.len() > POOL_ORDER_MAX
        || !(1..=POOL_ORDER_SLOTS_MAX).contains(&o.slots)
        || !(0..o.slots).contains(&o.slot)
        || !(0..=POOL_PACE_GAP_MAX).contains(&o.gap)
    {
        return None;
    }
    let mut out = format!("{}|{}|{}|", o.slot, o.slots, o.gap);
    for (i, id) in o.ids.iter().enumerate() {
        if !uuid_shape(id.as_bytes()) || o.ids[..i].contains(id) {
            return None;
        }
        if i > 0 {
            out.push(',');
        }
        out.push_str(id);
    }
    (out.len() < POOL_R_LINE_MAX).then_some(out)
}

/// Format an R| value, filling `o.generation` from the rest; None if the order is
/// invalid or longer than the C buffer would take.
pub fn order_format(o: &mut PoolOrder) -> Option<String> {
    let body = order_body(o)?;
    o.generation = fnv32(body.as_bytes());
    let v = format!("{:08x}|{body}", o.generation);
    (v.len() < POOL_R_LINE_MAX).then_some(v)
}

/// Parse an R| value: None on a gen that does not match or a repeated or
/// malformed id.  No ids means no current candidates; U distinguishes placement.
pub fn order_parse(value: &str) -> Option<PoolOrder> {
    let f = split_fields(value, 5, POOL_R_LINE_MAX)?;
    let g = f[0].as_bytes();
    if g.len() != 8
        || !g
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
    {
        return None;
    }
    let generation = u32::from_str_radix(f[0], 16).ok()?;
    let slot = num_ok(f[1], POOL_ORDER_SLOTS_MAX)?;
    let slots = num_ok(f[2], POOL_ORDER_SLOTS_MAX)?;
    let gap = num_ok(f[3], POOL_PACE_GAP_MAX)?;
    let mut ids: Vec<String> = Vec::new();
    let list = f[4];
    if !list.is_empty() {
        // a leading, doubled or trailing ',' leaves an empty part: refused
        for p in list.split(',') {
            if ids.len() >= POOL_ORDER_MAX
                || !uuid_shape(p.as_bytes())
                || ids.iter().any(|x| x == p)
            {
                return None;
            }
            ids.push(p.to_string());
        }
    }
    // no ids: no current candidates; U distinguishes placement
    let o = PoolOrder {
        generation,
        slot,
        slots,
        gap,
        ids,
    };
    let body = order_body(&o)?;
    (fnv32(body.as_bytes()) == generation).then_some(o)
}

// ---- I| / U| (2.5.7 PL-2, HP-1) ---------------------------------------------

/// s as 16 bytes (IPv4 as ::ffff:a.b.c.d), None when not a literal (C
/// inet_pton, never DNS).
fn ip16(s: &str) -> Option<[u8; 16]> {
    if s.len() >= POOL_IP_TEXT_MAX {
        return None;
    }
    if let Ok(v4) = s.parse::<Ipv4Addr>() {
        return Some(v4.to_ipv6_mapped().octets());
    }
    s.parse::<Ipv6Addr>().ok().map(|v6| v6.octets())
}

/// An IPv4 or IPv6 literal (never DNS), < POOL_IP_TEXT_MAX.
pub fn ip_ok(s: &str) -> bool {
    ip16(s).is_some()
}

/// Two IP literals name one address (an IPv4-mapped IPv6 one = its IPv4).
pub fn ip_same(a: &str, b: &str) -> bool {
    matches!((ip16(a), ip16(b)), (Some(x), Some(y)) if x == y)
}

/// PL-2: a private or link-local IP literal (IPv4 10/8, 172.16/12,
/// 192.168/16, 100.64/10, 169.254/16; IPv6 fc00::/7, fe80::/10; the
/// IPv4-mapped forms too).  Loopback is not (the hub handles it apart).
pub fn ip_private(s: &str) -> bool {
    let Some(a) = ip16(s) else {
        return false;
    };
    if a[..10].iter().all(|&b| b == 0) && a[10] == 0xff && a[11] == 0xff {
        let v = &a[12..];
        return v[0] == 10
            || (v[0] == 172 && (v[1] & 0xf0) == 16)
            || (v[0] == 192 && v[1] == 168)
            || (v[0] == 100 && (v[1] & 0xc0) == 64)
            || (v[0] == 169 && v[1] == 254);
    }
    (a[0] & 0xfe) == 0xfc || (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)
}

/// A DNS host name: LDH labels of 1-63 bytes ('-' never first or last), at
/// most POOL_DNS_NAME_MAX bytes, no trailing dot, at least one dot or the
/// single label "localhost", a last label not all digits.
pub fn dns_name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    let n = b.len();
    if n == 0 || n > POOL_DNS_NAME_MAX {
        return false;
    }
    let (mut label, mut dots) = (0usize, 0usize);
    let mut digits = true;
    for i in 0..=n {
        let c = if i < n { b[i] } else { b'.' };
        if c == b'.' {
            if label == 0 || label > 63 || b[i - 1] == b'-' {
                return false;
            }
            if i < n {
                dots += 1;
            }
            label = 0;
            continue;
        }
        let digit = c.is_ascii_digit();
        if !c.is_ascii_alphabetic() && !digit && c != b'-' {
            return false;
        }
        if c == b'-' && label == 0 {
            return false;
        }
        if label == 0 {
            digits = true;
        }
        if !digit {
            digits = false;
        }
        label += 1;
    }
    if digits {
        return false;
    }
    dots > 0 || s.eq_ignore_ascii_case("localhost")
}

/// An I| value: "<ip>|<name|->|<src|->|<name|->|<pub|->|<name|->" (no tag,
/// no stamp); None on a bad field.  A name that is not dns_name_ok goes out
/// as '-'.
pub fn addr_format(a: &PoolAddr) -> Option<String> {
    if !ip_ok(&a.ip)
        || (!a.src.is_empty() && !ip_ok(&a.src))
        || (!a.pub_ip.is_empty() && !ip_ok(&a.pub_ip))
    {
        return None;
    }
    let inm = if dns_name_ok(&a.ip_name) {
        a.ip_name.as_str()
    } else {
        "-"
    };
    let sn = if !a.src.is_empty() && dns_name_ok(&a.src_name) {
        a.src_name.as_str()
    } else {
        "-"
    };
    let src = if a.src.is_empty() {
        "-"
    } else {
        a.src.as_str()
    };
    let pn = if !a.pub_ip.is_empty() && dns_name_ok(&a.pub_name) {
        a.pub_name.as_str()
    } else {
        "-"
    };
    let pubip = if a.pub_ip.is_empty() {
        "-"
    } else {
        a.pub_ip.as_str()
    };
    let v = format!("{}|{inm}|{src}|{sn}|{pubip}|{pn}", a.ip);
    (v.len() < POOL_I_LINE_MAX).then_some(v)
}

/// One I| name field: '-' = none, else a DNS name.
fn addr_name_take(f: &str) -> Option<String> {
    if f == "-" {
        return Some(String::new());
    }
    dns_name_ok(f).then(|| f.to_string())
}

/// Parse an I| value: None on any shape, length or charset error.
pub fn addr_parse(value: &str) -> Option<PoolAddr> {
    let f = split_fields(value, 6, POOL_I_LINE_MAX)?;
    if !ip_ok(f[0]) {
        return None;
    }
    let ip_name = addr_name_take(f[1])?;
    let src = if f[2] == "-" {
        String::new()
    } else if ip_ok(f[2]) {
        f[2].to_string()
    } else {
        return None;
    };
    let src_name = addr_name_take(f[3])?;
    if src.is_empty() && !src_name.is_empty() {
        return None; // a name for no address
    }
    let pub_ip = if f[4] == "-" {
        String::new()
    } else if ip_ok(f[4]) {
        f[4].to_string()
    } else {
        return None;
    };
    let pub_name = addr_name_take(f[5])?;
    if pub_ip.is_empty() && !pub_name.is_empty() {
        return None;
    }
    Some(PoolAddr {
        ip: f[0].to_string(),
        ip_name,
        src,
        src_name,
        pub_ip,
        pub_name,
    })
}

/// A U| value: "1" (unplaced) or "0" (placed); None on anything else.
pub fn unplaced_parse(value: &str) -> Option<bool> {
    match value {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// PL-2: is `host` (the host part of an ident@host a peer sees us as) one of
/// the I| addresses or names (hub-seen, IRC source, hub public), or the
/// bot's own vhost ip (`vhost`, "" = none;
/// used only when it is an IP literal)?  IPs compare as addresses, names
/// ASCII case-insensitively; a host that is neither an IP literal nor a DNS
/// name (a cloak, '?') never matches.
pub fn addr_host_matches(a: &PoolAddr, vhost: &str, host: &str) -> bool {
    if ip_ok(host) {
        if ip_same(host, &a.ip)
            || (!a.src.is_empty() && ip_same(host, &a.src))
            || (!a.pub_ip.is_empty() && ip_same(host, &a.pub_ip))
        {
            return true;
        }
        return !vhost.is_empty() && ip_same(host, vhost);
    }
    if !dns_name_ok(host) {
        return false;
    }
    (!a.ip_name.is_empty() && host.eq_ignore_ascii_case(&a.ip_name))
        || (!a.src_name.is_empty() && host.eq_ignore_ascii_case(&a.src_name))
        || (!a.pub_name.is_empty() && host.eq_ignore_ascii_case(&a.pub_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// tls1222_hub_probe record_shape()
    #[test]
    fn tls_record_shape_parse_format_and_refusals() {
        let u = "11111111-2222-4333-8444-555555555555";
        let t = tls_parse(&format!("{u}|verify|admin|add")).unwrap();
        assert!(t.mode == PoolTlsMode::Verify && !t.by_auto && !t.deleted);
        assert_eq!(tls_format(&t).unwrap(), format!("{u}|verify|admin|add"));
        let t = tls_parse(&format!("{u}|noverify|auto|del")).unwrap();
        assert!(t.mode == PoolTlsMode::Noverify && t.by_auto && t.deleted);
        assert_eq!(
            tls_parse(&format!("{u}|off|admin|add")).unwrap().mode,
            PoolTlsMode::Off
        );
        for bad in [
            "".to_string(),
            "x".into(),
            format!("{u}|verify|admin"),
            format!("{u}|verify|admin|add|x"),
            format!("{u}|VERIFY|admin|add"),
            format!("{u}|tls|admin|add"),
            format!("{u}|verify|root|add"),
            format!("{u}|verify|admin|zap"),
            "1111|verify|admin|add".into(),
            "||||".into(),
        ] {
            assert!(tls_parse(&bad).is_none(), "{bad:?}");
        }
        // the S| line is untouched: 2.5.6 refuses any other field count
        let mut s = PoolSrv {
            net_id: POOL_DEFAULT_NET.into(),
            host: "irc.example.net".into(),
            port: 6697,
            weight: 1,
            ..Default::default()
        };
        s.uuid = srv_uuid(POOL_DEFAULT_NET, &s.host, s.port).unwrap();
        assert_eq!(srv_format(&s).unwrap().matches('|').count(), 8);
    }

    /// The tie rule is the store's: on one stamp the byte-greater value wins.
    /// verify beats noverify (the case that matters: two automatic records);
    /// off beats noverify too, as bytes go.
    #[test]
    fn tls_tie_rule_is_the_byte_greater_value() {
        let u = "11111111-2222-4333-8444-555555555555";
        let v = |m: &str| format!("{u}|{m}|auto|add");
        assert!(v("verify") > v("noverify"));
        assert!(v("off") > v("noverify"));
        assert!(v("verify") > v("off"));
        assert_eq!(tls_mode_parse("verify"), Some(PoolTlsMode::Verify));
        assert_eq!(tls_mode_parse("VERIFY"), None);
        assert_eq!(tls_mode_parse(""), None);
    }

    /// tls1222_hub_probe hostile_reports(): kinds, names, detail
    #[test]
    fn tls_detail_names_and_kinds_are_clean_and_bounded() {
        assert!(!tls_kind_ok("tlsx") && !tls_kind_ok("") && !tls_kind_ok("tlsok|"));
        for k in ["tlsok", "tlsbad", "tlsnoca", "tlserr", "tlsneeds"] {
            assert!(tls_kind_ok(k));
        }
        let out = tls_clean_names(
            "a.example.net b.example.net\x01 *.x.y <script> ok_1:2",
            POOL_TLS_NAMES_MAX + 1,
        );
        assert!(!out.contains(['<', '>', '\x01']), "{out}");
        assert!(out.starts_with("a.example.net b.example.net"));
        let out = tls_clean_names(&"n".repeat(150), POOL_TLS_NAMES_MAX + 1);
        assert!(out.is_empty() || out.len() <= POOL_TLS_NAME_MAX);
        assert_eq!(tls_detail_parse(""), (String::new(), String::new()));
        assert_eq!(
            tls_detail_parse("only a reason"),
            ("only a reason".to_string(), String::new())
        );
        assert_eq!(
            tls_detail_parse("; names: "),
            (String::new(), String::new())
        );
        // control bytes, bars, a huge reason and a huge name list: bounded and clean
        let big = "A".repeat(2047);
        let hostile = format!("bad\x1b[31m|\r\n\x01reason {big};names: {big}|x \x7f\u{ff}");
        let (r, n) = tls_detail_parse(&hostile);
        assert!(r.len() <= POOL_TLS_REASON_MAX && n.len() <= POOL_TLS_NAMES_MAX);
        for t in [&r, &n] {
            assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b) && b != b'|'));
        }
        // format: a lone separator, a reason with bars and escapes
        let d = tls_detail_format(
            "a|b\x01\x1b[31mc",
            "n1.example.net\r\n|n2",
            POOL_TLS_DETAIL_MAX + 8,
        )
        .unwrap();
        assert!(!d.contains(['|', '\r', '\n', '\x1b']));
    }

    #[test]
    fn host_label_dashes() {
        assert!(host_ok("irc-1.example.net"));
        assert!(!host_ok("irc-.example.net"));
        assert!(!host_ok("irc.-example.net"));
        assert!(!host_ok("irc.example.net-"));
        assert!(!host_ok("-irc.example.net"));
    }

    #[test]
    fn uuid_matches_c() {
        // vectors from pool_rec.c (ircbot-testnet cross-check)
        assert_eq!(
            srv_uuid("main", "127.0.0.1", 6697).unwrap(),
            "60be3bd3-8d40-8411-81ac-96a777cd8710"
        );
        assert_eq!(
            srv_uuid("main", "Irc.EFnet.org.", 6667).unwrap(),
            "e55d6c0e-5410-8298-ae4e-2a88b713c421"
        );
    }

    #[test]
    fn round_trip() {
        let s = PoolSrv {
            uuid: srv_uuid("main", "irc.example.net", 6697).unwrap(),
            net_id: "main".into(),
            host: "irc.example.net".into(),
            port: 6697,
            weight: 2,
            max: 0,
            state: PoolState::Ok,
            seen: String::new(),
            deleted: false,
        };
        let v = srv_format(&s).unwrap();
        assert_eq!(srv_parse(&v).unwrap(), s);
        assert!(srv_parse(&v.replace("|6697|", "|6667|")).is_none()); // uuid no longer derived
        let n = net_parse("main|main|EFnet|EFNet,efnet|0|15|add").unwrap();
        assert!(net_matches(&n, "efNET"));
        assert_eq!(n.pace_gap, 15);
        assert_eq!(
            net_format(&n).unwrap(),
            "main|main|EFnet|EFNet,efnet|0|15|add"
        );
        assert!(net_parse("main|main|EFnet|EFNet,efnet|0|add").is_none()); // 6 fields
        assert!(net_parse("main|main|EFnet||0|601|add").is_none());
    }

    #[test]
    fn order_matches_c() {
        // vectors from pool_rec.c (a C harness against irchub/ircbot pool_rec.c)
        let mut o = PoolOrder {
            generation: 0,
            slot: 1,
            slots: 3,
            gap: 15,
            ids: vec![
                "60be3bd3-8d40-8411-81ac-96a777cd8710".into(),
                "e55d6c0e-5410-8298-ae4e-2a88b713c421".into(),
                "00000000-0000-8000-8000-000000000001".into(),
            ],
        };
        let v = order_format(&mut o).unwrap();
        assert_eq!(
            v,
            "d298d0f3|1|3|15|60be3bd3-8d40-8411-81ac-96a777cd8710,\
             e55d6c0e-5410-8298-ae4e-2a88b713c421,00000000-0000-8000-8000-000000000001"
        );
        assert_eq!(order_parse(&v).unwrap(), o);
        let mut one = PoolOrder {
            slots: 1,
            ids: vec!["60be3bd3-8d40-8411-81ac-96a777cd8710".into()],
            ..Default::default()
        };
        assert_eq!(
            order_format(&mut one).unwrap(),
            "a9850126|0|1|0|60be3bd3-8d40-8411-81ac-96a777cd8710"
        );
        assert!(order_parse("00000000|0|1|0|60be3bd3-8d40-8411-81ac-96a777cd8710").is_none());
        assert!(order_parse("a9850126|0|1|0|60be3bd3-8d40-8411-81ac-96a777cd8710,").is_none());
        assert!(order_parse("a9850126|0|1|0|").is_none()); // gen of another body
        // An empty candidate list round-trips for either placement state.
        let mut empty = PoolOrder {
            generation: 0,
            slot: 0,
            slots: 1,
            gap: 15,
            ids: Vec::new(),
        };
        let line = order_format(&mut empty).expect("an empty order formats");
        for (u, expected) in [("0", false), ("1", true)] {
            assert_eq!(order_parse(&line), Some(empty.clone()));
            assert_eq!(unplaced_parse(u), Some(expected));
        }
        assert!(order_parse("x").is_none());
        let mut bad = one.clone();
        bad.slot = 1; // slot < slots
        assert!(order_format(&mut bad).is_none());
        bad.slot = 0;
        bad.slots = 0;
        assert!(order_format(&mut bad).is_none());
        let mut dup = o.clone();
        dup.ids[1] = dup.ids[0].clone();
        assert!(order_format(&mut dup).is_none());
        assert_eq!(POOL_R_LINE_MAX, 2429);
        assert_eq!(POOL_N_LINE_MAX, 680);
    }

    #[test]
    fn hostport() {
        assert_eq!(
            hostport_parse("irc.x.net"),
            Some(("irc.x.net".into(), 6667))
        );
        assert_eq!(hostport_parse("[::1]:6697"), Some(("[::1]".into(), 6697)));
        assert_eq!(hostport_parse("[::1]"), Some(("[::1]".into(), 6667)));
        assert!(hostport_parse("irc.x.net:0").is_none());
        assert!(hostport_parse("irc.x.net:06667").is_none());
        assert!(hostport_parse("::1").is_none());
    }

    #[test]
    fn admin_host_needs_a_real_ipv6_literal() {
        // stored / peer records still load by the loose rule
        assert!(host_ok("[1:2]"));
        assert!(!host_dialable("[1:2]"));
        assert!(!host_dialable("[::g]"));
        assert!(!host_dialable("[1:2:3:4:5:6:7:8:9]"));
        for h in ["[::1]", "[2001:DB8::1]", "[::ffff:1.2.3.4]", "irc.x.net"] {
            assert!(host_dialable(h), "{h}");
        }
    }

    #[test]
    fn addr_round_trip() {
        let a = PoolAddr {
            ip: "203.0.113.7".into(),
            ip_name: "bot.example.net".into(),
            src: "2001:db8::7".into(),
            src_name: String::new(),
            ..Default::default()
        };
        let v = addr_format(&a).unwrap();
        assert_eq!(v, "203.0.113.7|bot.example.net|2001:db8::7|-|-|-");
        assert_eq!(addr_parse(&v).unwrap(), a);
        // the hub public ip pair (a private hub-seen ip)
        let mut p = a.clone();
        p.ip = "192.168.1.5".into();
        p.pub_ip = "198.51.100.3".into();
        p.pub_name = "nat.example.net".into();
        let pv = addr_format(&p).unwrap();
        assert_eq!(
            pv,
            "192.168.1.5|bot.example.net|2001:db8::7|-|198.51.100.3|nat.example.net"
        );
        assert_eq!(addr_parse(&pv).unwrap(), p);
        // all '-'
        let only = addr_parse("198.51.100.1|-|-|-|-|-").unwrap();
        assert_eq!(only.ip, "198.51.100.1");
        assert!(only.ip_name.is_empty() && only.src.is_empty() && only.src_name.is_empty());
        assert!(only.pub_ip.is_empty() && only.pub_name.is_empty());
        assert_eq!(addr_format(&only).unwrap(), "198.51.100.1|-|-|-|-|-");
        // a bad name goes out as '-'; a src/pub name with no address too
        let mut b = a.clone();
        b.ip_name = "not a name".into();
        b.src.clear();
        b.src_name = "x.example".into();
        b.pub_name = "y.example".into();
        assert_eq!(addr_format(&b).unwrap(), "203.0.113.7|-|-|-|-|-");
        // refused
        b = a.clone();
        b.ip.clear();
        assert!(addr_format(&b).is_none());
        b.ip = "host.example".into();
        assert!(addr_format(&b).is_none());
        b = a.clone();
        b.pub_ip = "nat.example".into();
        assert!(addr_format(&b).is_none());
        for bad in [
            "",
            "-|-|-|-|-|-",
            "203.0.113.7|-|-",
            "203.0.113.7|-|-|-",   // the 2.5.7 scratch 4-field form
            "203.0.113.7|-|-|-|-", // five
            "203.0.113.7|-|-|-|-|-|-",
            "203.0.113.7|-|-|a.example|-|-", // a name for no address
            "203.0.113.7|-|-|-|-|a.example",
            "203.0.113.7|-|-|-|nat.example|-",
            "203.0.113.7|bad_name.example|-|-|-|-",
            "203.0.113.7|-|irc.example|-|-|-",
            "203.0.113.7|-.example|-|-|-|-",
            "203.0.113.7|1.2.3.4|-|-|-|-", // last label all digits
            "203.0.113.7|example.|-|-|-|-",
            "01.2.3.4|-|-|-|-|-",
            "fe80::1%eth0|-|-|-|-|-",
            "203.0.113.7||-|-|-|-",
            "203.0.113.7|-|-|-||-",
        ] {
            assert!(addr_parse(bad).is_none(), "{bad}");
        }
        assert!(addr_parse("::ffff:203.0.113.7|LOCALHOST|::1|localhost|-|-").is_some());
        assert_eq!(POOL_IU_LINES_MAX, 981);
    }

    #[test]
    fn dns_and_ip() {
        assert!(dns_name_ok("a.b"));
        assert!(dns_name_ok("Host-1.Example.NET"));
        assert!(dns_name_ok("localhost"));
        assert!(dns_name_ok("1.2.3.4a"));
        assert!(!dns_name_ok("host"));
        assert!(!dns_name_ok("a-.b"));
        assert!(!dns_name_ok("a..b"));
        assert!(!dns_name_ok(".a.b"));
        assert!(!dns_name_ok(&format!("{}.b", "a".repeat(64))));
        assert!(dns_name_ok(&format!("{}.b", "a".repeat(63))));
        let long = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(long.len(), 253);
        assert!(dns_name_ok(&long));
        assert!(!dns_name_ok(&format!("{long}e")));
        assert!(ip_ok("10.0.0.1") && ip_ok("::1") && ip_ok("::ffff:10.0.0.1"));
        assert!(!ip_ok("10.0.0") && !ip_ok("10.0.0.256") && !ip_ok("") && !ip_ok("?"));
        assert!(ip_same("10.0.0.1", "::ffff:10.0.0.1"));
        assert!(ip_same("2001:DB8::1", "2001:db8:0:0::1"));
        assert!(!ip_same("10.0.0.1", "10.0.0.2"));
        assert!(!ip_same("10.0.0.1", "::10.0.0.1"));
    }

    /// PL-2: private / link-local classification, edges and IPv4-mapped.
    #[test]
    fn private_addresses() {
        for yes in [
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "169.254.1.1",
            "fc00::",
            "fd00::1",
            "fdff:ffff::1",
            "fe80::1",
            "febf::1",
            "::ffff:10.0.0.1",
            "::ffff:172.20.1.1",
            "::ffff:192.168.9.9",
            "::FFFF:100.64.1.1",
            "::ffff:169.254.0.1",
        ] {
            assert!(ip_private(yes), "{yes}");
        }
        for no in [
            "172.15.255.255",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "11.0.0.1",
            "9.255.255.255",
            "192.169.0.1",
            "169.253.1.1",
            "127.0.0.1",
            "::1",
            "203.0.113.7",
            "fec0::1",
            "fb00::1",
            "2001:db8::1",
            "::10.0.0.1", // IPv4-compatible, not mapped
            "::ffff:203.0.113.7",
            "",
            "host.example",
            "fe80::1%eth0",
        ] {
            assert!(!ip_private(no), "{no}");
        }
    }

    #[test]
    fn unplaced() {
        assert_eq!(unplaced_parse("1"), Some(true));
        assert_eq!(unplaced_parse("0"), Some(false));
        for bad in ["", "2", "01", " 1", "1|0", "true"] {
            assert!(unplaced_parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn host_matches() {
        let a = PoolAddr {
            ip: "203.0.113.7".into(),
            ip_name: "Bot.Example.net".into(),
            src: "2001:db8::7".into(),
            src_name: "v6.example.net".into(),
            pub_ip: "198.51.100.3".into(),
            pub_name: "nat.example.net".into(),
        };
        assert!(addr_host_matches(&a, "", "198.51.100.3")); // hub public ip
        assert!(addr_host_matches(&a, "", "::ffff:198.51.100.3"));
        assert!(addr_host_matches(&a, "", "NAT.example.net"));
        assert!(addr_host_matches(&a, "", "203.0.113.7"));
        assert!(addr_host_matches(&a, "", "::ffff:203.0.113.7")); // IPv4-mapped
        assert!(addr_host_matches(&a, "", "2001:DB8:0::7"));
        assert!(addr_host_matches(&a, "", "bot.example.NET")); // case
        assert!(addr_host_matches(&a, "", "V6.EXAMPLE.NET"));
        assert!(!addr_host_matches(&a, "", "198.51.100.9"));
        assert!(addr_host_matches(&a, "198.51.100.9", "198.51.100.9")); // vhost
        assert!(!addr_host_matches(
            &a,
            "vhost.example.net",
            "vhost.example.net"
        ));
        assert!(!addr_host_matches(&a, "", "other.example.net"));
        assert!(!addr_host_matches(&a, "", "?"));
        assert!(!addr_host_matches(&a, "", "-"));
        assert!(!addr_host_matches(&a, "", ""));
        assert!(!addr_host_matches(&a, "", "user/robert/cloak")); // a cloak
        assert!(!addr_host_matches(&a, "", "9A3F1C2B.5D7E8A01.IP")); // hash cloak
        // no names / no src ('-' fields): only the ip
        let b = addr_parse("203.0.113.7|-|-|-|-|-").unwrap();
        assert!(addr_host_matches(&b, "", "203.0.113.7"));
        assert!(!addr_host_matches(&b, "", "bot.example.net"));
        assert!(!addr_host_matches(&b, "", "2001:db8::7"));
    }
}
