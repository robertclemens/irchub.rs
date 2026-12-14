//! IP literals, host:port text and the IP allow/deny lists (hub_addr.c,
//! hub_addr.h; 2.5.5 H4: IPv6 on the hub).
//!
//! The hub listens, accepts and dials over IPv4 and IPv6.  Every address it
//! keeps (client ip, peer ip, bind_ip, listen_ip) is a bare IP literal in
//! canonical text: dotted quad for IPv4, RFC 5952 for IPv6 (lowercase, the
//! longest run of zero groups as "::", never a dotted tail), and an
//! IPv4-mapped ::ffff:a.b.c.d is always kept as plain a.b.c.d.  Only text
//! shown or pasted as host:port carries brackets: "[v6]:port", "v4:port".
//!
//! Byte-identical to the C hub on purpose: the literal parser is glibc's
//! inet_pton (inet_pton4 / inet_pton6) rule for rule, not `Ipv6Addr`'s
//! `FromStr`, and the canonical text is written by hand ([`ip_format`]), not
//! by `Display` (which prints a mapped address as "::ffff:1.2.3.4" where the
//! C formatter writes "::ffff:102:304").  Nothing here resolves a name: a
//! peer address may also be a host name (2.5.6), only checked and lowered
//! here; resolve.rs looks it up, off the event loop.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::consts::*;
use crate::state::{HubState, IpAcl, IpAclAdd};

/// The family of a parsed literal (AF_INET / AF_INET6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IpFam {
    #[default]
    V4,
    V6,
}

impl IpFam {
    /// Address bits of the family.
    pub fn bits(self) -> u32 {
        match self {
            IpFam::V4 => 32,
            IpFam::V6 => 128,
        }
    }
}

/// The part of `s` a C string handler sees (up to the first NUL).
fn c_bytes(s: &[u8]) -> &[u8] {
    match s.iter().position(|&b| b == 0) {
        Some(i) => &s[..i],
        None => s,
    }
}

/// glibc inet_pton4: a strict dotted quad (no short forms, no leading zeros,
/// no spaces).
fn pton4(s: &[u8]) -> Option<[u8; 4]> {
    let mut tmp = [0u8; 4];
    let mut tp = 0usize;
    let mut saw_digit = false;
    let mut octets = 0;
    for &ch in s {
        if ch.is_ascii_digit() {
            let new = u32::from(tmp[tp]) * 10 + u32::from(ch - b'0');
            if saw_digit && tmp[tp] == 0 {
                return None;
            }
            if new > 255 {
                return None;
            }
            tmp[tp] = new as u8;
            if !saw_digit {
                octets += 1;
                if octets > 4 {
                    return None;
                }
                saw_digit = true;
            }
        } else if ch == b'.' && saw_digit {
            if octets == 4 {
                return None;
            }
            tp += 1;
            tmp[tp] = 0;
            saw_digit = false;
        } else {
            return None;
        }
    }
    if octets < 4 {
        return None;
    }
    Some(tmp)
}

/// glibc inet_pton6 (2.26+): hex groups, one "::", an optional dotted IPv4
/// tail; no zone id.
fn pton6(s: &[u8]) -> Option<[u8; 16]> {
    let mut tmp = [0u8; 16];
    let mut tp = 0usize;
    let mut colonp: Option<usize> = None;
    let mut i = 0usize;
    if s.is_empty() {
        return None;
    }
    // Leading :: requires some special handling.
    if s[0] == b':' {
        i = 1;
        if i == s.len() || s[i] != b':' {
            return None;
        }
    }
    let mut curtok = i;
    let mut xdigits = 0;
    let mut val: u32 = 0;
    while i < s.len() {
        let ch = s[i];
        i += 1;
        if let Some(d) = (ch as char).to_digit(16) {
            if xdigits == 4 {
                return None;
            }
            val = (val << 4) | d;
            if val > 0xffff {
                return None;
            }
            xdigits += 1;
            continue;
        }
        if ch == b':' {
            curtok = i;
            if xdigits == 0 {
                if colonp.is_some() {
                    return None;
                }
                colonp = Some(tp);
                continue;
            } else if i == s.len() {
                return None;
            }
            if tp + 2 > 16 {
                return None;
            }
            tmp[tp] = (val >> 8) as u8;
            tmp[tp + 1] = val as u8;
            tp += 2;
            xdigits = 0;
            val = 0;
            continue;
        }
        if ch == b'.'
            && tp + 4 <= 16
            && let Some(v4) = pton4(&s[curtok..])
        {
            tmp[tp..tp + 4].copy_from_slice(&v4);
            tp += 4;
            xdigits = 0;
            break;
        }
        return None;
    }
    if xdigits > 0 {
        if tp + 2 > 16 {
            return None;
        }
        tmp[tp] = (val >> 8) as u8;
        tmp[tp + 1] = val as u8;
        tp += 2;
    }
    if let Some(cp) = colonp {
        // Replace :: with zeros; :: would not expand to a zero-width field.
        if tp == 16 {
            return None;
        }
        let n = tp - cp;
        tmp.copy_within(cp..cp + n, 16 - n);
        tmp[cp..16 - n].fill(0);
        tp = 16;
    }
    if tp != 16 {
        return None;
    }
    Some(tmp)
}

/// hub_ip_parse() over raw bytes (up to a NUL): an IPv4 or IPv6 literal
/// (never DNS) into a[16] (IPv4 in a[0..4]).  A mapped ::ffff:a.b.c.d comes
/// back as V6: see [`ip6_mapped`] / [`ip_canon`].
pub fn ip_parse_bytes(s: &[u8]) -> Option<(IpFam, [u8; 16])> {
    let s = c_bytes(s);
    if s.is_empty() || s.len() >= HUB_IP_INPUT_MAX {
        return None;
    }
    let mut a = [0u8; 16];
    if let Some(v4) = pton4(s) {
        a[..4].copy_from_slice(&v4);
        return Some((IpFam::V4, a));
    }
    pton6(s).map(|v6| (IpFam::V6, v6))
}

/// hub_ip_parse().
pub fn ip_parse(s: &str) -> Option<(IpFam, [u8; 16])> {
    ip_parse_bytes(s.as_bytes())
}

/// hub_ip6_mapped(): a is in ::ffff:0:0/96 (an IPv4 address carried as IPv6).
pub fn ip6_mapped(a: &[u8; 16]) -> bool {
    a[..10].iter().all(|&b| b == 0) && a[10] == 0xff && a[11] == 0xff
}

/// hub_ip_format(): the canonical text of fam/a.  IPv6 by RFC 5952 written
/// by hand: the longest run of two or more zero groups (the first on a tie)
/// becomes "::", groups in lowercase hex without leading zeros, never a
/// dotted tail.
pub fn ip_format(fam: IpFam, a: &[u8; 16]) -> String {
    if fam == IpFam::V4 {
        return format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]);
    }
    let g: Vec<u16> = (0..8)
        .map(|i| u16::from(a[2 * i]) << 8 | u16::from(a[2 * i + 1]))
        .collect();
    let (mut best, mut best_len) = (usize::MAX, 0usize);
    let mut i = 0;
    while i < 8 {
        if g[i] != 0 {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < 8 && g[j] == 0 {
            j += 1;
        }
        if j - i > best_len {
            best = i;
            best_len = j - i;
        }
        i = j;
    }
    if best_len < 2 {
        best = usize::MAX;
    }
    let mut out = String::with_capacity(HUB_IP_TEXT_MAX);
    let mut i = 0;
    while i < 8 {
        if i == best {
            out.push_str("::");
            i += best_len;
            continue;
        }
        let after_gap = best != usize::MAX && i == best + best_len;
        if i != 0 && !after_gap {
            out.push(':');
        }
        out.push_str(&format!("{:x}", g[i]));
        i += 1;
    }
    out
}

/// a with a mapped IPv6 address turned into IPv4.
fn unmap(fam: IpFam, a: [u8; 16]) -> (IpFam, [u8; 16]) {
    if fam == IpFam::V6 && ip6_mapped(&a) {
        let mut b = [0u8; 16];
        b[..4].copy_from_slice(&a[12..16]);
        (IpFam::V4, b)
    } else {
        (fam, a)
    }
}

/// hub_ip_canon(): parse s, turn a mapped address into IPv4, and give the
/// family it ends up as with its canonical text; None when s is not a
/// literal.
pub fn ip_canon(s: &str) -> Option<(IpFam, String)> {
    let (fam, a) = ip_parse(s)?;
    let (fam, a) = unmap(fam, a);
    Some((fam, ip_format(fam, &a)))
}

/// hub_hostname_valid(): a host name a peer address may hold — LDH labels
/// of 1-63 bytes ('-' never first or last), 253 bytes at most, no trailing
/// dot, at least one dot or the single label "localhost", and a last label
/// that is not all digits (a mistyped IPv4 address such as 999.1.1.1 is
/// never taken for a name).  Letters in either case.
pub fn hostname_valid(s: &str) -> bool {
    let b = c_bytes(s.as_bytes());
    let n = b.len().min(HUB_ADDR_MAX);
    if n == 0 || n >= HUB_ADDR_MAX {
        return false;
    }
    let b = &b[..n];
    let (mut label, mut dots, mut digits) = (0usize, 0usize, true);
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
    dots > 0 || b.eq_ignore_ascii_case(b"localhost")
}

/// What [`addr_canon`] found: an IP literal of a family, or a host name
/// (hub_addr_canon's family / HUB_ADDR_NAME).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrKind {
    Ip(IpFam),
    Name,
}

/// hub_addr_canon(): a peer address into its stored form — an IP literal as
/// [`ip_canon`], a host name in lowercase; None for anything else.
pub fn addr_canon(s: &str) -> Option<(AddrKind, String)> {
    if let Some((fam, t)) = ip_canon(s) {
        return Some((AddrKind::Ip(fam), t));
    }
    if !hostname_valid(s) {
        return None;
    }
    Some((
        AddrKind::Name,
        String::from_utf8_lossy(c_bytes(s.as_bytes())).to_ascii_lowercase(),
    ))
}

/// hub_addr_is_name(): the address is a host name (stored form).
pub fn addr_is_name(addr: &str) -> bool {
    !addr.is_empty() && ip_parse(addr).is_none() && hostname_valid(addr)
}

/// hub_sockaddr_ip(): the canonical (unmapped) text of an accepted socket
/// address.  A dual-stack listener hands IPv4 clients over as
/// ::ffff:a.b.c.d: they are shown, rate-limited and matched as plain IPv4.
pub fn sockaddr_ip(sa: &SocketAddr) -> String {
    let (fam, a) = match sa.ip() {
        IpAddr::V4(v4) => {
            let mut a = [0u8; 16];
            a[..4].copy_from_slice(&v4.octets());
            (IpFam::V4, a)
        }
        IpAddr::V6(v6) => unmap(IpFam::V6, v6.octets()),
    };
    ip_format(fam, &a)
}

/// hub_ip_format() of a socket address's IP as it stands (a mapped IPv6
/// address stays IPv6): the listener's listen_ip.
pub fn ip_text(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let mut a = [0u8; 16];
            a[..4].copy_from_slice(&v4.octets());
            ip_format(IpFam::V4, &a)
        }
        IpAddr::V6(v6) => ip_format(IpFam::V6, &v6.octets()),
    }
}

/// hub_sockaddr_from_ip(): ip:port for bind() / connect(), a literal only.
/// None for anything else or a port outside 0..=65535.
pub fn sockaddr_from_ip(ip: &str, port: i64) -> Option<SocketAddr> {
    let port = u16::try_from(port).ok()?;
    let (fam, a) = ip_parse(ip)?;
    Some(match fam {
        IpFam::V4 => SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3])), port),
        IpFam::V6 => SocketAddr::new(IpAddr::V6(Ipv6Addr::from(a)), port),
    })
}

/// hub_limit_key(): the key the per-address limits count `ip` under
/// (review L1): an IPv6 address (not v4-mapped) by its /64, as
/// "2001:db8:1:2::/64"; IPv4 and anything else stays as given.
pub fn limit_key(ip: &str) -> std::borrow::Cow<'_, str> {
    match ip_parse(ip) {
        Some((IpFam::V6, mut a)) if !ip6_mapped(&a) => {
            a[8..].fill(0);
            std::borrow::Cow::Owned(format!("{}/64", ip_format(IpFam::V6, &a)))
        }
        _ => std::borrow::Cow::Borrowed(ip),
    }
}

/// hub_ip_is_loopback(): 127.0.0.0/8 or ::1 (accepted addresses are
/// already unmapped).
pub fn ip_is_loopback(ip: &str) -> bool {
    let mut one = [0u8; 16];
    one[15] = 1;
    match ip_parse(ip) {
        Some((IpFam::V4, a)) => a[0] == 127,
        Some((IpFam::V6, a)) => a == one,
        None => false,
    }
}

/// hub_ip_is_wild(): "", "0.0.0.0" or an all-zero IPv6 literal ("::"):
/// every address.
pub fn ip_is_wild(ip: &str) -> bool {
    if c_bytes(ip.as_bytes()).is_empty() {
        return true;
    }
    match ip_parse(ip) {
        Some((IpFam::V4, a)) => a[..4] == [0; 4],
        Some((IpFam::V6, a)) => a == [0; 16],
        None => false,
    }
}

/// hub_hostport_format() over bytes: "[host]:port" when the host holds a ':'
/// (IPv6), else "host:port" (IPv4 output is byte-identical to the old
/// "%s:%d").  No host prints "?"; a port outside 0..=65535 prints 0.
pub fn hostport_bytes(host: Option<&[u8]>, port: i64) -> Vec<u8> {
    let h = c_bytes(host.unwrap_or(b"?"));
    let v6 = h.contains(&b':');
    let p = if (0..=65535).contains(&port) { port } else { 0 };
    let mut out = Vec::with_capacity(h.len() + 8);
    if v6 {
        out.push(b'[');
    }
    out.extend_from_slice(h);
    if v6 {
        out.push(b']');
    }
    out.push(b':');
    out.extend_from_slice(p.to_string().as_bytes());
    out
}

/// [`hostport_bytes`] for text (cut to HUB_HOSTPORT_MAX - 1 bytes, as the C
/// callers' `char hp[HUB_HOSTPORT_MAX]`).
pub fn hostport(host: &str, port: i64) -> String {
    let v = hostport_bytes(Some(host.as_bytes()), port);
    let s = String::from_utf8_lossy(&v).into_owned();
    crate::cstr::trunc_string(&s, HUB_HOSTPORT_MAX)
}

/// 1-5 decimal digits, no sign or leading zero, 1..=65535.
fn port_ok(s: &[u8]) -> Option<i32> {
    let n = s.len().min(6);
    if n == 0 || n > 5 || s[0] == b'0' {
        return None;
    }
    let mut v: i32 = 0;
    for &c in &s[..n] {
        if !c.is_ascii_digit() {
            return None;
        }
        v = v * 10 + i32::from(c - b'0');
    }
    (1..=65535).contains(&v).then_some(v)
}

/// hub_hostport_parse(): "[v6]:port", "host:port", or with defport > 0 a
/// bare "host" / "[v6]".  The host comes back without brackets.  An
/// unbracketed text with two or more ':' ("::1:80") is refused as ambiguous:
/// IPv6 with a port needs [ ].  Port: 1-5 digits, no sign or leading zero,
/// 1-65535.  `hcap` is the C host buffer (the host must be shorter).
/// Syntax only: callers that need a literal check the host with [`ip_parse`].
pub fn hostport_parse(input: &str, hcap: usize, defport: i32) -> Option<(String, i32)> {
    let s = c_bytes(input.as_bytes());
    if hcap == 0 || s.is_empty() || s.len() >= HUB_HOSTPORT_MAX {
        return None;
    }
    let (h, rest): (&[u8], &[u8]);
    if s[0] == b'[' {
        let rb = s.iter().position(|&b| b == b']')?; // "[::1"
        h = &s[1..rb];
        let mut colon = false;
        for &c in h {
            if c == b':' {
                colon = true;
            } else if !(c.is_ascii_hexdigit() || c == b'.') {
                return None;
            }
        }
        if !colon {
            return None; // "[]", "[1.2.3.4]"
        }
        rest = &s[rb + 1..];
        if !rest.is_empty() && rest[0] != b':' {
            return None; // "[::1]x"
        }
    } else {
        let c1 = s.iter().position(|&b| b == b':');
        if let Some(c1) = c1
            && s[c1 + 1..].contains(&b':')
        {
            return None; // "::1:80": needs [ ]
        }
        let hl = c1.unwrap_or(s.len());
        h = &s[..hl];
        if !h
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-' || c == b'_')
        {
            return None;
        }
        rest = &s[hl..];
    }
    if h.is_empty() || h.len() >= hcap {
        return None;
    }
    let port = if rest.first() == Some(&b':') {
        port_ok(&rest[1..])? // "[::1]:", ":0", ":65536"
    } else {
        if !(1..=65535).contains(&defport) {
            return None;
        }
        defport
    };
    // h is ASCII by the checks above
    Some((String::from_utf8_lossy(h).into_owned(), port))
}

// ---------------------------------------------------------------------------
// IP allow/deny lists (moved here from ratelimit.rs for H4, as hub_addr.c)
// ---------------------------------------------------------------------------

/// hub_ip_acl_parse(): "addr" or "addr/N", addr an IPv4 or IPv6 literal (not
/// an IPv4-mapped ::ffff: one), N decimal with no sign or leading zero, at
/// most 2 digits and <= 32 for IPv4, 3 digits and <= 128 for IPv6, into a
/// canonical entry with the host bits cleared (added = 0).  None on anything
/// else.
pub fn ip_acl_parse(input: &str) -> Option<IpAcl> {
    let s = c_bytes(input.as_bytes());
    if s.is_empty() || s.len() >= IP_ACL_INPUT_MAX {
        return None;
    }
    let slash = s.iter().position(|&b| b == b'/');
    let addr = &s[..slash.unwrap_or(s.len())];
    let (fam, mut a) = ip_parse_bytes(addr)?;
    // An IPv4 client is always matched as IPv4 (mapped addresses are
    // unmapped at accept): a ::ffff: entry could never match, so it is
    // refused.
    if fam == IpFam::V6 && ip6_mapped(&a) {
        return None;
    }
    let bits = fam.bits();
    let mut prefix = bits;
    if let Some(sl) = slash {
        // Decimal digits only, no sign/space/leading zero, at most 2 (IPv4)
        // or 3 (IPv6): atoi() once turned "10.0.0.0/" or "/x" into prefix 0,
        // which matches every address.
        let p = &s[sl + 1..];
        let maxd = if fam == IpFam::V4 { 2 } else { 3 };
        if p.is_empty() || p.len() > maxd || (p.len() > 1 && p[0] == b'0') {
            return None;
        }
        prefix = 0;
        for &c in p {
            if !c.is_ascii_digit() {
                return None;
            }
            prefix = prefix * 10 + u32::from(c - b'0');
        }
        if prefix > bits {
            return None;
        }
    }
    // clear the host bits
    for (i, b) in a.iter_mut().enumerate() {
        let keep = prefix as i32 - 8 * i as i32; // bits of byte i inside the prefix
        if keep <= 0 {
            *b = 0;
        } else if keep < 8 {
            *b &= (0xFFu32 << (8 - keep)) as u8;
        }
    }
    let text = ip_format(fam, &a);
    let pattern = if prefix == bits {
        text
    } else {
        format!("{text}/{prefix}")
    };
    if pattern.len() >= IP_ACL_PATTERN_MAX {
        return None;
    }
    Some(IpAcl {
        pattern,
        net: a,
        family: fam,
        prefix: prefix as u8,
        added: 0,
        console: false,
        last_hit: 0,
        hits: 0,
        ..Default::default()
    })
}

/// The first `prefix` bits of a and b agree (prefix <= 128).
fn prefix_eq(a: &[u8; 16], b: &[u8; 16], prefix: u32) -> bool {
    let whole = (prefix / 8) as usize;
    let rem = prefix % 8;
    if a[..whole] != b[..whole] {
        return false;
    }
    if rem == 0 {
        return true;
    }
    let m = ((0xFFu32 << (8 - rem)) & 0xFF) as u8;
    (a[whole] & m) == (b[whole] & m)
}

/// Entries of one scope: console (D27, applies once the first bytes say SSH)
/// or not (every inbound connection).  The two scopes never mix: an
/// allowlist with only console entries leaves bots and peers unrestricted.
/// Only entries of the client's family are compared.
fn ip_acl_match(list: &[IpAcl], fam: IpFam, a: &[u8; 16], console: bool) -> bool {
    ip_acl_first_match(list, fam, a, console).is_some()
}

/// The first entry of that scope covering the address (C ip_acl_first_match).
fn ip_acl_first_match(list: &[IpAcl], fam: IpFam, a: &[u8; 16], console: bool) -> Option<usize> {
    list.iter().position(|e| {
        e.console == console && e.family == fam && prefix_eq(a, &e.net, u32::from(e.prefix))
    })
}

/// The first live global entry of that scope covering the address (2.5.7).
fn gacl_first_match(state: &HubState, fam: IpFam, a: &[u8; 16], console: bool) -> Option<usize> {
    state.gacl.iter().position(|g| {
        crate::gacl::live(g)
            && g.e.console == console
            && g.e.family == fam
            && prefix_eq(a, &g.e.net, u32::from(g.e.prefix))
    })
}

/// hub_ip_acl_covers() (2.5.7): entry e covers address ip (any scope).
pub fn ip_acl_covers(e: &IpAcl, ip: &str) -> bool {
    ip_parse(ip)
        .map(|(f, a)| unmap(f, a))
        .is_some_and(|(f, a)| f == e.family && prefix_eq(&a, &e.net, u32::from(e.prefix)))
}

/// hub_ip_acl_scope_count(): entries of one scope in a list.
pub fn ip_acl_scope_count(list: &[IpAcl], console: bool) -> usize {
    list.iter().filter(|e| e.console == console).count()
}

/// hub_ip_acl_verdict(): 0 = permitted, 1 = on the denylist, 2 = not on a
/// non-empty allowlist, 3 = on the global deny list (2.5.7, checked first), over the entries of one scope of the client's
/// family.  An address that does not parse is refused whenever either list
/// has entries: policy that cannot be evaluated is policy that failed.
pub fn ip_acl_verdict(state: &HubState, ip: &str, console: bool) -> i32 {
    let parsed = ip_parse(ip).map(|(f, a)| unmap(f, a)); // never stored mapped; be sure
    // 2.5.7: a live global deny wins over everything local (plan D4); never
    // over this hub's own peers or 127.0.0.1 / ::1 (D3).  3 = refused by it.
    if let Some((f, a)) = parsed
        && gacl_first_match(state, f, &a, console).is_some()
        && !crate::gacl::exempt(state, ip)
    {
        return 3;
    }
    let hit = |l: &[IpAcl]| parsed.is_some_and(|(f, a)| ip_acl_match(l, f, &a, console));
    if ip_acl_scope_count(&state.ip_deny, console) > 0 && (parsed.is_none() || hit(&state.ip_deny))
    {
        return 1;
    }
    if ip_acl_scope_count(&state.ip_allow, console) > 0
        && (parsed.is_none() || !hit(&state.ip_allow))
    {
        return 2;
    }
    0
}

/// hub_ip_acl_check() (2.5.6): [`ip_acl_verdict`] for a connection being
/// decided: the entry that decided it (the deny entry that matched, or the
/// allow entry that let it in) takes a hit -- last_hit, hits,
/// acl_hits_dirty.  Only the accept-time check and the console admission
/// call it.
pub fn ip_acl_check(state: &mut HubState, ip: &str, console: bool) -> i32 {
    let v = ip_acl_verdict(state, ip, console);
    if v == 2 {
        return v; // not in the allow list: no entry
    }
    let Some((f, a)) = ip_parse(ip).map(|(f, a)| unmap(f, a)) else {
        return v;
    };
    if v == 3 {
        if let Some(g) = gacl_first_match(state, f, &a, console) {
            let e = &mut state.gacl[g].e;
            e.last_hit = crate::cstr::now();
            e.hits = e.hits.saturating_add(1);
            state.acl_hits_dirty = true;
        }
        return v;
    }
    let l = if v == 1 {
        &mut state.ip_deny
    } else {
        &mut state.ip_allow
    };
    let Some(i) = ip_acl_first_match(l, f, &a, console) else {
        return v; // passed with no allow list in scope
    };
    l[i].last_hit = crate::cstr::now();
    l[i].hits = l[i].hits.saturating_add(1);
    state.acl_hits_dirty = true;
    v
}

/// hub_ip_acl_permits(): the silent decision.  Deny wins; a non-empty
/// allowlist must match.
pub fn ip_acl_permits(state: &HubState, ip: &str) -> bool {
    ip_acl_verdict(state, ip, false) == 0
}

/// hub_ip_acl_permits_console(): the same decision over the entries written
/// with the `console` word (D27).
pub fn ip_acl_permits_console(state: &HubState, ip: &str) -> bool {
    ip_acl_verdict(state, ip, true) == 0
}

fn ip_acl_list(state: &mut HubState, list: char) -> Option<&mut Vec<IpAcl>> {
    match list {
        'w' => Some(&mut state.ip_allow),
        'x' => Some(&mut state.ip_deny),
        _ => None,
    }
}

/// hub_ip_acl_add(): refuses a duplicate (same family, network, prefix and
/// scope) or a full list.
pub fn ip_acl_add(state: &mut HubState, list: char, e: &IpAcl) -> IpAclAdd {
    let Some(l) = ip_acl_list(state, list) else {
        return IpAclAdd::BadList;
    };
    if l.iter().any(|x| x.same_net(e)) {
        return IpAclAdd::Duplicate;
    }
    if l.len() >= MAX_IP_ACL_ENTRIES {
        return IpAclAdd::Full;
    }
    l.push(e.clone());
    IpAclAdd::Added
}

/// hub_ip_acl_remove(): matches the same way add refuses a duplicate.
pub fn ip_acl_remove(state: &mut HubState, list: char, e: &IpAcl) -> bool {
    let Some(l) = ip_acl_list(state, list) else {
        return false;
    };
    match l.iter().position(|x| x.same_net(e)) {
        Some(i) => {
            l.remove(i);
            true
        }
        None => false,
    }
}

/// reply_acl_size(): how many addresses the entry covers, as the size= text.
/// A number while it fits in 63 bits (every IPv4 entry, IPv6 /65../128); a
/// wider IPv6 network says "2^N" (N host bits) instead, which the console
/// renders as is.
pub fn acl_size_text(e: &IpAcl) -> String {
    let host_bits = e.family.bits() - u32::from(e.prefix);
    if host_bits < 64 {
        (1u64 << host_bits).to_string()
    } else {
        format!("2^{host_bits}")
    }
}

#[cfg(test)]
mod tests {
    //! The cases of the C unit probe (h4probe/probe.c), case for case.
    use super::*;

    fn acl_ok(input: &str, canon: &str) {
        let e = ip_acl_parse(input).unwrap_or_else(|| panic!("parse '{input}' should pass"));
        assert_eq!(e.pattern(), canon, "'{input}'");
    }

    fn acl_bad(input: &str) {
        assert!(ip_acl_parse(input).is_none(), "parse '{input}' should fail");
    }

    fn add(s: &mut HubState, list: char, pat: &str, console: bool) {
        let mut e = ip_acl_parse(pat).unwrap();
        e.console = console;
        assert_eq!(ip_acl_add(s, list, &e), IpAclAdd::Added, "add {pat}");
    }

    #[test]
    fn limit_key_per_64() {
        assert_eq!(limit_key("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::/64");
        assert_eq!(limit_key("2001:db8:1:2::"), "2001:db8:1:2::/64");
        assert_eq!(limit_key("2001:DB8:0:0:ffff::1"), "2001:db8::/64");
        assert_eq!(limit_key("::1"), "::/64");
        assert_eq!(limit_key("fe80::1:2"), "fe80::/64");
        assert_eq!(limit_key("1.2.3.4"), "1.2.3.4");
        assert_eq!(limit_key("::ffff:1.2.3.4"), "::ffff:1.2.3.4");
        assert_eq!(limit_key(""), "");
        assert_eq!(limit_key("host.example"), "host.example");
    }

    fn reset(s: &mut HubState) {
        s.ip_allow.clear();
        s.ip_deny.clear();
    }

    fn hp(input: &str, defport: i32, want: Option<(&str, i32)>) {
        let got = hostport_parse(input, 64, defport);
        assert_eq!(
            got.as_ref().map(|(h, p)| (h.as_str(), *p)),
            want,
            "hostport '{input}' def {defport}"
        );
    }

    #[test]
    fn acl_parser() {
        acl_ok("1.2.3.4", "1.2.3.4");
        acl_ok("1.2.3.4/32", "1.2.3.4");
        acl_ok("1.2.3.4/24", "1.2.3.0/24");
        acl_ok("1.2.3.4/0", "0.0.0.0/0");
        acl_ok("10.255.255.255/9", "10.128.0.0/9");
        acl_ok("2001:db8::1", "2001:db8::1");
        acl_ok("2001:DB8:0:0:0:0:0:1", "2001:db8::1");
        acl_ok("2001:db8::1/128", "2001:db8::1");
        acl_ok("2001:db8::1/64", "2001:db8::/64");
        acl_ok("2001:db8:ffff:ffff::/33", "2001:db8:8000::/33");
        acl_ok("::/0", "::/0");
        acl_ok("::1", "::1");
        acl_ok("fe80::1/10", "fe80::/10");
        acl_ok("1:0:0:1:0:0:0:1", "1:0:0:1::1"); // longest run wins
        acl_ok("1:0:0:1:0:0:1:1", "1::1:0:0:1:1"); // tie: first run
        acl_ok("1:2:3:4:5:6:7:0", "1:2:3:4:5:6:7:0"); // single zero kept
        acl_ok("::102:304", "::102:304"); // no dotted tail
        acl_ok("::1.2.3.4", "::102:304");
        acl_ok(
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/127",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127",
        );
        acl_ok("1:2:3:4:5:6:1.2.3.4/128", "1:2:3:4:5:6:102:304");
        for b in [
            "1.2.3.4/33",
            "1.2.3.4/01",
            "1.2.3.4/",
            "1.2.3.4/+8",
            "1.2.3.4/ 8",
            "1.2.3.4/100",
            "2001:db8::/129",
            "2001:db8::/064",
            "2001:db8::/1000",
            "2001:db8::/",
            "/",
            "/24",
            "",
            "01.2.3.4",
            "1.2.3",
            "1.2.3.4 ",
            "host.example",
            "::ffff:1.2.3.4",
            "::ffff:1.2.3.0/120",
            "::ffff:0:0/96",
            "fe80::1%eth0",
            "[::1]",
            "1.2.3.4/24/8",
            "1:2:3:4:5:6:7:8:9",
        ] {
            acl_bad(b);
        }
        // a 49-character input
        acl_ok(
            "0000:0000:0000:0000:0000:0000:255.255.255.255/128",
            "::ffff:ffff",
        );
        acl_bad(&"1".repeat(199));
        // the longest canonical pattern fits IP_ACL_PATTERN_MAX - 1
        let e = ip_acl_parse("1111:2222:3333:4444:5555:6666:7777:8888/127").unwrap();
        assert_eq!(e.pattern().len(), 43);
        assert!(e.pattern().len() < IP_ACL_PATTERN_MAX);
    }

    #[test]
    fn acl_matcher() {
        let mut s = HubState::new();
        assert!(ip_acl_permits(&s, "1.2.3.4") && ip_acl_permits(&s, "::1"));
        assert!(
            ip_acl_permits(&s, "garbage"),
            "empty lists permit an unparsed ip"
        );
        add(&mut s, 'w', "10.0.0.0/8", false);
        assert!(ip_acl_permits(&s, "10.9.9.9"));
        assert!(!ip_acl_permits(&s, "11.0.0.1"));
        assert!(!ip_acl_permits(&s, "2001:db8::1"), "v6 vs v4-only allow");
        assert!(
            ip_acl_permits(&s, "::ffff:10.1.2.3"),
            "mapped client matched as v4"
        );
        assert!(!ip_acl_permits(&s, "?"), "unparsed ip with a list");
        assert_eq!(ip_acl_verdict(&s, "11.0.0.1", false), 2);
        add(&mut s, 'w', "2001:db8::/32", false);
        assert!(ip_acl_permits(&s, "2001:db8:1234::5"));
        assert!(!ip_acl_permits(&s, "2001:db9::1"));
        assert!(
            ip_acl_permits_console(&s, "11.0.0.1"),
            "console scope empty"
        );
        add(&mut s, 'x', "2001:db8:1234::/48", false);
        assert_eq!(
            ip_acl_verdict(&s, "2001:db8:1234::5", false),
            1,
            "deny wins"
        );
        assert!(ip_acl_permits(&s, "2001:db8:1235::5"));
        add(&mut s, 'x', "0.0.0.0/0", true);
        assert!(!ip_acl_permits_console(&s, "10.0.0.1") && ip_acl_permits_console(&s, "::1"));
        assert!(
            ip_acl_permits(&s, "10.0.0.1"),
            "console entry leaves bots alone"
        );
        reset(&mut s);
        add(&mut s, 'x', "::/0", false);
        assert!(
            !ip_acl_permits(&s, "::1")
                && ip_acl_permits(&s, "127.0.0.1")
                && ip_acl_permits(&s, "::ffff:127.0.0.1"),
            "v6 /0 deny does not cover v4 / mapped"
        );
        reset(&mut s);
        add(&mut s, 'x', "2001:db8::7", false);
        assert!(
            !ip_acl_permits(&s, "2001:DB8:0::7"),
            "non-canonical client text"
        );
        assert!(ip_acl_permits(&s, "2001:db8::8"), "/128 exact");
        let e = ip_acl_parse("2001:db8:0::7/128").unwrap();
        assert_eq!(ip_acl_add(&mut s, 'x', &e), IpAclAdd::Duplicate);
        assert!(ip_acl_remove(&mut s, 'x', &e) && s.ip_deny.is_empty());
        let e = ip_acl_parse("10.0.0.0/8").unwrap();
        assert_eq!(ip_acl_add(&mut s, 'x', &e), IpAclAdd::Added);
        let f = ip_acl_parse("::a00:0/104").unwrap(); // same 4 bytes, other family
        assert_eq!(ip_acl_add(&mut s, 'x', &f), IpAclAdd::Added);
        assert!(!ip_acl_permits(&s, "::a00:1") && ip_acl_verdict(&s, "::b00:1", false) == 0);
        reset(&mut s);
        for i in 0..MAX_IP_ACL_ENTRIES {
            add(&mut s, 'w', &format!("2001:db8::{:x}", i + 1), false);
        }
        let e = ip_acl_parse("1.1.1.1").unwrap();
        assert_eq!(ip_acl_add(&mut s, 'w', &e), IpAclAdd::Full);
        assert_eq!(ip_acl_add(&mut s, 'q', &e), IpAclAdd::BadList);
    }

    #[test]
    fn acl_size_text_powers() {
        let t = |p: &str| acl_size_text(&ip_acl_parse(p).unwrap());
        assert_eq!(t("1.2.3.4"), "1");
        assert_eq!(t("0.0.0.0/0"), "4294967296");
        assert_eq!(t("2001:db8::/65"), "9223372036854775808");
        assert_eq!(t("2001:db8::/64"), "2^64");
        assert_eq!(t("::/0"), "2^128");
    }

    #[test]
    fn canon_wild_sockaddr() {
        assert_eq!(
            ip_canon("::ffff:192.0.2.1"),
            Some((IpFam::V4, "192.0.2.1".into()))
        );
        assert_eq!(
            ip_canon("2001:0DB8::0001"),
            Some((IpFam::V6, "2001:db8::1".into()))
        );
        assert_eq!(ip_canon("example.com"), None, "dns refused");
        assert_eq!(ip_canon(""), None);
        assert!(
            ip_is_wild("") && ip_is_wild("0.0.0.0") && ip_is_wild("::") && ip_is_wild("0:0::0")
        );
        assert!(!ip_is_wild("::1") && !ip_is_wild("1.2.3.4"));
        for lo in ["127.0.0.1", "127.255.0.9", "::1", "0:0::1"] {
            assert!(ip_is_loopback(lo), "{lo}");
        }
        for not in [
            "",
            "128.0.0.1",
            "10.0.0.1",
            "::",
            "::2",
            "::ffff:127.0.0.1",
            "localhost",
        ] {
            assert!(!ip_is_loopback(not), "{not}");
        }
        let sa = sockaddr_from_ip("::1", 6000).unwrap();
        assert!(sa.is_ipv6());
        assert_eq!(sockaddr_ip(&sa), "::1");
        let sa = sockaddr_from_ip("::ffff:10.0.0.1", 1).unwrap();
        assert!(sa.is_ipv6(), "mapped stays AF_INET6 for the socket");
        assert_eq!(sockaddr_ip(&sa), "10.0.0.1", "accept unmaps");
        assert_eq!(
            ip_text(&sa.ip()),
            "::ffff:a00:1",
            "listen_ip keeps the family"
        );
        assert!(sockaddr_from_ip("1.2.3.4", 65535).unwrap().is_ipv4());
        assert!(sockaddr_from_ip("1.2.3.4", 65536).is_none());
        assert!(sockaddr_from_ip("h.example", 1).is_none());
    }

    #[test]
    fn format_matches_the_c_formatter() {
        // Display differs for these: Rust prints ::ffff:1.2.3.4 (and older
        // glibc ::1.2.3.4); the hub's text never has a dotted tail.
        let f = |s: &str| {
            let (fam, a) = ip_parse(s).unwrap();
            ip_format(fam, &a)
        };
        assert_eq!(f("::ffff:1.2.3.4"), "::ffff:102:304");
        assert_eq!(f("::1.2.3.4"), "::102:304");
        assert_eq!(f("::"), "::");
        assert_eq!(f("1::"), "1::");
        assert_eq!(f("0:1:0:0:0:0:0:0"), "0:1::");
        assert_eq!(f("1:2:3:4:5:6:7::"), "1:2:3:4:5:6:7:0");
        assert_eq!(f("::2:3:4:5:6:7:8"), "0:2:3:4:5:6:7:8");
        assert_eq!(f("1:2:3:4:5:6:7:8"), "1:2:3:4:5:6:7:8");
        // inet_pton's rules, not FromStr's
        assert!(ip_parse(":1::").is_none());
        assert!(ip_parse("1:2:3:4:5:6:7:8::").is_none());
        assert!(ip_parse("::1:2:3:4:5:6:1.2.3.4").is_none());
        assert!(ip_parse("12345::").is_none());
        assert!(ip_parse("1.2.3.4.").is_none());
        assert!(ip_parse("::1.2.3.04").is_none());
    }

    #[test]
    fn hostport_text() {
        hp("1.2.3.4:6000", 0, Some(("1.2.3.4", 6000)));
        hp("[::1]:6000", 0, Some(("::1", 6000)));
        hp("[2001:DB8::1]:1", 0, Some(("2001:DB8::1", 1)));
        hp("[::ffff:1.2.3.4]:80", 0, Some(("::ffff:1.2.3.4", 80)));
        hp("host.example:65535", 0, Some(("host.example", 65535)));
        hp("1.2.3.4", 6667, Some(("1.2.3.4", 6667)));
        hp("[::1]", 6667, Some(("::1", 6667)));
        for (s, d) in [
            ("1.2.3.4", 0),
            ("[::1]", 0),
            ("[::1", 6667),
            ("[::1]x", 6667),
            ("[::1]:", 6667),
            ("[::1]:x", 0),
            ("::1:80", 6667), // ambiguous: refused
            ("::1", 6667),
            ("[]:80", 0),
            ("[1.2.3.4]:80", 0),
            ("[::1]:0", 0),
            ("[::1]:65536", 0),
            ("[::1]:080", 0),
            ("[::1]:+80", 0),
            ("[::1]:123456", 0),
            ("1.2.3.4:", 0),
            (":80", 0),
            ("", 6667),
            ("a b:80", 0),
            ("a|b:80", 0),
            ("[::1]]:80", 0),
            ("[[::1]:80", 0),
            ("[fe80::1%eth0]:80", 0),
        ] {
            hp(s, d, None);
        }
        assert!(hostport_parse("[::1234]:80", 4, 0).is_none(), "host cap");
        assert!(
            hostport_parse(&"a".repeat(299), 512, 1).is_none(),
            "input cap"
        );
        assert_eq!(hostport("1.2.3.4", 6000), "1.2.3.4:6000");
        assert_eq!(hostport("::1", 6000), "[::1]:6000");
        assert_eq!(hostport_bytes(None, 0), b"?:0");
        assert_eq!(hostport_bytes(Some(b"1.2.3.4"), 70000), b"1.2.3.4:0");
        let h63 = ":".repeat(63);
        assert_eq!(hostport(&h63, 65535).len(), 71, "the longest fits");
        let o = hostport("2001:db8::1", 443);
        assert_eq!(
            hostport_parse(&o, 64, 0),
            Some(("2001:db8::1".to_string(), 443)),
            "round trip"
        );
    }

    /// The probe's random fuzz: the parsers never panic, and canonical
    /// output re-parses to itself.
    #[test]
    fn random_inputs_are_stable() {
        let mut s = HubState::new();
        add(&mut s, 'w', "10.0.0.0/8", false);
        let alpha = b"0123456789abcdefABCDEF:./[]x% -+";
        let mut seed: u32 = 12345;
        // Miri runs each round ~1000x slower: fewer rounds, same paths
        let rounds = if cfg!(miri) { 200 } else { 300_000 };
        for _ in 0..rounds {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            let n = ((seed >> 16) % 60) as usize;
            let mut v = Vec::with_capacity(n);
            for _ in 0..n {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                v.push(alpha[((seed >> 16) as usize) % alpha.len()]);
            }
            let input = String::from_utf8(v).unwrap();
            if let Some(e) = ip_acl_parse(&input) {
                let e2 = ip_acl_parse(e.pattern()).unwrap();
                assert_eq!(e, e2, "canonical stable for '{input}'");
            }
            let _ = hostport_parse(&input, 64, 6667);
            if let Some((_, o)) = ip_canon(&input) {
                assert_eq!(ip_canon(&o).map(|x| x.1), Some(o.clone()), "{input}");
            }
            let _ = ip_acl_permits(&s, &input);
        }
    }
}
