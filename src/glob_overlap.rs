//! Glob pattern overlap (glob_overlap.c).  Byte-identical in ircbot.rs and
//! irchub.rs (docs/modes.md §6.2), and the same rules as the C copies.

/// Longest pattern [`glob_overlap`] examines.  A longer one is reported as
/// overlapping (fail closed: it is only ever used to REFUSE a ban).
pub const GLOB_OVERLAP_MAX: usize = 256;

/// ASCII-only fold: a locale must never change what a ban mask protects.
fn gfold(c: u8) -> u8 {
    c.to_ascii_lowercase()
}

/// Pattern-vs-pattern glob overlap: true when at least one string exists that
/// BOTH patterns match.  '*' matches any run (possibly empty), '?' exactly one
/// character, everything else compares ASCII case-insensitively.  Pure: no
/// state, O(len(a) * len(b)) time, memory bounded by GLOB_OVERLAP_MAX.
/// Over-long input -> true (fail closed).
pub fn glob_overlap(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (la, lb) = (a.len(), b.len());
    if la > GLOB_OVERLAP_MAX || lb > GLOB_OVERLAP_MAX {
        return true;
    }

    // ov[i][j]: do a[i..] and b[j..] share a string?  Filled from the ends
    // backwards; only the row below (i+1) and the current row are needed.
    let mut next = [0u8; GLOB_OVERLAP_MAX + 2];
    let mut cur = [0u8; GLOB_OVERLAP_MAX + 2];

    for i in (0..=la).rev() {
        for j in (0..=lb).rev() {
            let mut r = 0u8;
            if i == la && j == lb {
                r = 1;
            } else {
                let sa = i < la && a[i] == b'*';
                let sb = j < lb && b[j] == b'*';
                if sa {
                    // a's star takes nothing, or swallows b[j] (any element of b).
                    if next[j] != 0 || (j < lb && cur[j + 1] != 0) {
                        r = 1;
                    }
                }
                if r == 0 && sb && (cur[j + 1] != 0 || (i < la && next[j] != 0)) {
                    r = 1;
                }
                if r == 0 && i < la && j < lb && !sa && !sb {
                    let (x, y) = (a[i], b[j]);
                    if (x == b'?' || y == b'?' || gfold(x) == gfold(y)) && next[j + 1] != 0 {
                        r = 1;
                    }
                }
            }
            cur[j] = r;
        }
        std::mem::swap(&mut next, &mut cur);
    }
    // The last row filled (i == 0) was swapped into `next`.
    next[0] != 0
}

/// [`glob_overlap`] for nick!user@host ban masks: each pattern is split at
/// its first '!' and the first '@' after it, and the masks overlap only when
/// the nick, user and host parts all do.  A plain [`glob_overlap`] lets a '*'
/// run across '!' and '@' (so "*!*@aol.com" and "*!*@149.76.*.*" share
/// "a!b@149.76.x!y@aol.com"), which no real hostmask can be.  A pattern not
/// of that shape falls back to [`glob_overlap`] of the whole string.
/// Host parts are typed first: one with a ':' (IPv6), or of only digits, '.',
/// '*' and '?' that starts with a digit and holds a '.' (IPv4 shape), is an
/// address; one with any other symbol (a letter, '-', '/') is a name; an
/// address pattern never overlaps a name pattern ("*aol.com" vs
/// "149.76.*.*"), since no admin writes a name host as bare digits.
/// Everything else ("*", "*1*", "*.5*", "2?") overlaps both.
/// A CIDR host ("10.0.0.0/8", "2001:db8::/32") is compared by its real prefix
/// with a literal address or another CIDR on the other side: different families
/// never overlap, an IPv4-mapped IPv6 one (prefix >= 96) counts as IPv4.  A
/// wildcard host, or a prefix that is not 1-3 digits within 32 / 128, makes it
/// unknown and it overlaps (fails closed); a name never overlaps a CIDR.
/// A CIDR host: an address part (hex digits, '.', ':' and wildcards, with a dot
/// or a colon) then '/'.  A cloak like "user/*" is a name, not a range.
fn host_is_cidr(h: &str) -> bool {
    let Some((addr, _)) = h.split_once('/') else {
        return false;
    };
    !addr.is_empty()
        && addr.contains(['.', ':'])
        && addr
            .bytes()
            .all(|c| c.is_ascii_hexdigit() || b".:*?".contains(&c))
}

/// A literal address or CIDR host as (family, address bytes, prefix length);
/// an IPv4-mapped IPv6 one with a prefix of at least 96 bits counts as the
/// IPv4 one.  A wildcard, a prefix that is not 1-3 digits within 32 / 128 or
/// text that is no address is `None`: the caller fails closed.
/// An address mask with a wildcard ("71.23.*", "2001:db8:1:2:*") as the network
/// of its whole leading part, so a ban CIDR is compared with it by prefix:
/// IPv4: the whole octets before the first wildcard (a half-written one, as in
/// "71.2*", is dropped); IPv6: the whole groups before it, and only when no "::"
/// stands before it.  Whatever else, a prefix that could hold an IPv4-mapped
/// address, or nothing before the wildcard, stays unknown (`None`: the caller
/// fails closed).  A mask such as "71.23.*" may also match a host name; that
/// cannot lie in a CIDR.
fn wild_net(addr: &str) -> Option<(u8, [u8; 16], u32)> {
    let w = addr.find(['*', '?'])?;
    let head = &addr.as_bytes()[..w];
    let mut ad = [0u8; 16];
    if !addr.contains(':') {
        let mut k = 0usize;
        let mut p = 0usize;
        while k < 4 {
            let mut q = p;
            let mut v = 0u32;
            while q < w && head[q].is_ascii_digit() && q - p < 4 {
                v = v * 10 + u32::from(head[q] - b'0');
                q += 1;
            }
            let dg = q - p;
            if !(1..=3).contains(&dg)
                || v > 255
                || (dg > 1 && head[p] == b'0')
                || q >= w
                || head[q] != b'.'
            {
                break;
            }
            ad[k] = v as u8;
            k += 1;
            p = q + 1;
        }
        return if k > 0 {
            Some((4, ad, 8 * k as u32))
        } else {
            None
        };
    }
    let mut k = 0usize;
    let mut p = 0usize;
    while k < 8 {
        let mut q = p;
        let mut v = 0u32;
        while q < w && head[q].is_ascii_hexdigit() && q - p < 5 {
            v = v * 16 + char::from(head[q]).to_digit(16).unwrap_or(0);
            q += 1;
        }
        let dg = q - p;
        if !(1..=4).contains(&dg) || q >= w || head[q] != b':' {
            break;
        }
        ad[2 * k] = (v >> 8) as u8;
        ad[2 * k + 1] = v as u8;
        k += 1;
        p = q + 1;
    }
    if k == 0 {
        return None;
    }
    let n = (6, ad, 16 * k as u32);
    // the leading part may also be text of an IPv4-mapped address
    let mut m = [0u8; 16];
    m[10] = 0xff;
    m[11] = 0xff;
    if net_overlap(n, (6, m, 96)) {
        return None;
    }
    Some(n)
}

fn host_net(h: &str) -> Option<(u8, [u8; 16], u32)> {
    if h.len() > GLOB_OVERLAP_MAX {
        return None;
    }
    let (addr, plen) = match h.split_once('/') {
        Some((ad, pl)) => {
            if pl.is_empty() || pl.len() > 3 || !pl.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            (ad, Some(pl.parse::<u32>().ok()?))
        }
        None => (h, None),
    };
    if addr.contains(['*', '?']) {
        return if plen.is_some() { None } else { wild_net(addr) };
    }
    let mut ad = [0u8; 16];
    if addr.contains(':') {
        let ip: std::net::Ipv6Addr = addr.parse().ok()?;
        ad = ip.octets();
        let len = plen.unwrap_or(128);
        if len > 128 {
            return None;
        }
        if len >= 96 && ad[..10] == [0u8; 10] && ad[10] == 0xff && ad[11] == 0xff {
            let mut v4 = [0u8; 16];
            v4[..4].copy_from_slice(&ad[12..]);
            return Some((4, v4, len - 96));
        }
        Some((6, ad, len))
    } else {
        let ip: std::net::Ipv4Addr = addr.parse().ok()?;
        ad[..4].copy_from_slice(&ip.octets());
        let len = plen.unwrap_or(32);
        if len > 32 {
            return None;
        }
        Some((4, ad, len))
    }
}

/// Do two networks share an address: same family and the first min(len) bits equal.
fn net_overlap(x: (u8, [u8; 16], u32), y: (u8, [u8; 16], u32)) -> bool {
    if x.0 != y.0 {
        // the families differ, but an IPv6 prefix shorter than 96 bits that holds
        // ::ffff:0:0/96 holds every IPv4 address as well ("::/0", "::/4")
        let v6 = if x.0 == 6 { x } else { y };
        if v6.2 >= 96 {
            return false;
        }
        let mut mapped = [0u8; 16];
        mapped[10] = 0xff;
        mapped[11] = 0xff;
        let mut i = 0;
        while i < v6.2 {
            let left = v6.2 - i;
            let mask: u8 = if left >= 8 {
                0xff
            } else {
                0xffu8 << (8 - left)
            };
            if (v6.1[(i / 8) as usize] & mask) != (mapped[(i / 8) as usize] & mask) {
                return false;
            }
            i += 8;
        }
        return true;
    }
    let bits = x.2.min(y.2);
    let mut i = 0;
    while i < bits {
        let left = bits - i;
        let mask: u8 = if left >= 8 {
            0xff
        } else {
            0xffu8 << (8 - left)
        };
        if (x.1[(i / 8) as usize] & mask) != (y.1[(i / 8) as usize] & mask) {
            return false;
        }
        i += 8;
    }
    true
}

pub fn hostmask_overlap(a: &str, b: &str) -> bool {
    fn split(m: &str) -> Option<(&str, &str, &str)> {
        let (nick, rest) = m.split_once('!')?;
        let (user, host) = rest.split_once('@')?;
        Some((nick, user, host))
    }
    /// 'i' address, 'n' name, 'a' unknown (either).  Digits and wildcards
    /// alone make an address only in dotted shape -- a digit first and a dot
    /// somewhere ("149.76.*.*") and no label mixes a wildcard with digits
    /// ("1*.*", "12*" match "123-45-67-89.dyn.isp.net", so they stay 'a');
    /// "*1*", "*.5*" or "2?" also match names ("host1.example.com"), so they
    /// stay 'a' and overlap both.
    fn host_kind(h: &str) -> u8 {
        if h.contains(':') {
            return b'i';
        }
        // "2a02*" is the start of an IPv6 address as well as of a name: unknown
        if !h.contains('.')
            && h.bytes().any(|c| c == b'*' || c == b'?')
            && h.bytes()
                .all(|c| c.is_ascii_hexdigit() || c == b'*' || c == b'?')
        {
            return b'a';
        }
        let other = h
            .bytes()
            .any(|c| !c.is_ascii_digit() && !b".*?".contains(&c));
        if other {
            b'n'
        } else if h.bytes().any(|c| c.is_ascii_digit())
            && !h.split('.').any(|l| {
                l.bytes().any(|c| c.is_ascii_digit()) && l.bytes().any(|c| c == b'*' || c == b'?')
            })
            && h.contains('.')
            && h.as_bytes()[0].is_ascii_digit()
        {
            b'i'
        } else {
            b'a'
        }
    }
    match (split(a), split(b)) {
        (Some((an, au, ah)), Some((bn, bu, bh)))
            if a.len() <= GLOB_OVERLAP_MAX && b.len() <= GLOB_OVERLAP_MAX =>
        {
            // A CIDR host ("1.2.0.0/16") is not compared as text: a literal address
            // or CIDR on the other side is compared by its real prefix (families
            // never overlap); a wildcard (or an invalid prefix) makes it unknown
            // and it overlaps (fails closed); a plain name cannot.
            let (ca, cb) = (host_is_cidr(ah), host_is_cidr(bh));
            if ca || cb {
                let other = if ca { bh } else { ah };
                if !(ca && cb) && host_kind(other) == b'n' {
                    return false;
                }
                if !glob_overlap(an, bn) || !glob_overlap(au, bu) {
                    return false;
                }
                return match (host_net(ah), host_net(bh)) {
                    (Some(x), Some(y)) => net_overlap(x, y),
                    _ => true,
                };
            }
            let (ka, kb) = (host_kind(ah), host_kind(bh));
            (ka == b'a' || kb == b'a' || ka == kb)
                && glob_overlap(an, bn)
                && glob_overlap(au, bu)
                && glob_overlap(ah, bh)
        }
        _ => glob_overlap(a, b),
    }
}

#[cfg(test)]
mod tests {
    use super::glob_overlap as ov;

    #[test]
    fn overlap() {
        assert!(ov("*!*@*", "nick!u@h"));
        assert!(ov("a*", "*b"));
        assert!(ov("n?ck!*@*.example.com", "N*!u@h.example.com"));
        assert!(!ov("nick!*@a", "nick!*@b"));
        assert!(!ov("abc", "abd"));
        assert!(ov("", "*"));
        assert!(!ov("", "a"));
        assert!(ov(&"a".repeat(300), "b"));
    }

    #[test]
    fn hostmask() {
        use super::hostmask_overlap as hm;
        assert!(!hm("*!*@aol.com", "*!*@149.76.*.*"));
        assert!(!hm("aol*!*aol@aol.com", "*!*@149.76.*.*"));
        assert!(hm("*!*@*.aol.com", "nick!u@h.aol.com"));
        assert!(hm("*!*@*", "*!*@149.76.*.*"));
        assert!(hm("*@aol.com", "*!*@aol.com"));
        assert!(!hm("a!*@*", "b!*@*"));
        assert!(!hm("*!*@*aol.com", "*!*@149.76.*.*"));
        assert!(!hm("aol*!*aol@*aol.com", "*!*@149.76.*.*"));
        assert!(hm("*!*@*aol.com", "*!*@149.76.*.aol.com"));
        assert!(hm("*!*@149.*", "*!*@149.76.1.2"));
        assert!(hm("*!*@1*.*", "bot!b@123-45-67-89.dyn.isp.net"));
        assert!(!hm("*!*@149.76.*.*", "bot!b@123-45-67-89.dyn.isp.net"));
        assert!(hm("*!*@123.45.*.*", "bot!b@123.45.67.89"));
        assert!(hm("*!*@*", "*!*@2001:db8::*"));
        assert!(!hm("*!*@*.example", "*!*@2001:db8::*"));
        assert!(!hm("*!*@user/*", "*!*@1.2.*"));
        // GO-1: digits and wildcards without a dotted shape stay unknown
        assert!(hm("*!*@*1*", "*!*@host1.example.com"));
        assert!(hm("*!*@*.5*", "*!*@h.5x.example"));
        assert!(hm("*!*@2?", "*!*@2x"));
        assert!(!hm("*!*@149.76.*.*", "*!*@host1.example.com"));
    }
}

#[cfg(test)]
mod fix1224b_store_tests {
    use super::hostmask_overlap as ov;

    /// CH-051: a CIDR host fails closed against an address-like host, not a name.
    #[test]
    fn short_hex_patterns() {
        // BC-4: both directions
        assert!(ov("*!*@2a02*", "adm!*@2a02:1234:5678::9"));
        assert!(ov("*!*@2a0?*", "adm!*@2a02:1234:5678::9"));
        assert!(ov("*!*@2a02:*", "adm!*@2a02:1234:5678::9"));
        assert!(ov("*!*@2a02*", "n!u@2a02x.example.com")); // may be a name too
        assert!(!ov("*!*@bad*", "adm!*@2a02:1234:5678::9"));
        assert!(!ov("*!*@*.example.com", "adm!*@2a02:1234:5678::9"));
        assert!(!ov("*!*@2a02*", "adm!*@10.0.0.1"));
    }

    #[test]
    fn cidr_hosts() {
        assert!(ov("*!*@10.0.0.0/8", "n!u@10.1.2.3"));
        assert!(ov("*!*@10.0.0.0/8", "n!u@*"));
        assert!(!ov("*!*@10.0.0.0/8", "n!u@host.example.com"));
        assert!(!ov("a!*@10.0.0.0/8", "b!u@10.1.2.3"));
    }
}

#[cfg(test)]
mod fix1224c_cidr_tests {
    use super::hostmask_overlap as hm;

    /// CH-051 (round 2): a CIDR ban is compared by its real prefix with a literal address or
    /// CIDR; wildcards and invalid prefixes fail closed.  Same table as the C probe (both ways).
    #[test]
    fn cidr_prefix_table() {
        let rows: &[(&str, &str, bool)] = &[
            ("*!*@10.0.0.0/8", "n!u@10.1.2.3", true),
            ("*!*@10.0.0.0/8", "n!u@11.1.2.3", false),
            ("*!*@10.0.0.0/8", "*!*@10.5.0.0/16", true),
            ("*!*@10.5.0.0/16", "*!*@10.6.0.0/16", false),
            ("*!*@1.2.3.4/32", "*!*@10.0.*", false),
            ("*!*@1.2.3.4/32", "*!*@1.2.3.4", true),
            ("*!*@1.2.3.4/32", "*!*@1.2.3.5", false),
            ("*!*@203.0.113.0/24", "adm!*@2001:db8::1", false),
            ("*!*@2001:db8::/32", "adm!*@203.0.113.9", false),
            ("*!*@2001:db8::/32", "adm!*@2001:db8:1::5", true),
            ("*!*@2001:db8::/32", "adm!*@2001:db9::5", false),
            ("*!*@2001:db8::/32", "*!*@2001:db8:ffff::/48", true),
            ("*!*@2001:db8:1::/48", "*!*@2001:db8:2::/48", false),
            ("*!*@2001:db8::1/128", "*!*@2001:db8::1", true),
            ("*!*@2001:db8::1/128", "*!*@2001:db8::2", false),
            ("*!*@::ffff:10.1.2.3", "*!*@10.0.0.0/8", true),
            ("*!*@::ffff:10.0.0.0/104", "n!u@10.1.2.3", true),
            ("*!*@::ffff:10.0.0.0/104", "n!u@11.1.2.3", false),
            ("*!*@10.0.0.0/8", "n!u@::ffff:10.9.9.9", true),
            ("*!*@10.0.0.0/8", "n!u@::ffff:11.9.9.9", false),
            ("*!*@10.0.0.0/33", "n!u@11.1.2.3", true),
            ("*!*@2001:db8::/129", "n!u@203.0.113.9", true),
            ("*!*@10.0.0.0/x", "n!u@11.1.2.3", true),
            ("*!*@10.0.0.0/", "n!u@11.1.2.3", true),
            ("*!*@10.0.0.0/8", "*!*@*", true),
            ("*!*@10.0.0.0/8", "n!u@host.example.com", false),
            ("*!*@10.0.0.0/8", "n!u@user/cloak", false),
            ("*!*@10.0.0.0/8", "n!u@gateway/web/irccloud.com/x-1", false),
            ("a!*@10.0.0.0/8", "b!u@10.1.2.3", false),
            ("*!*@0.0.0.0/0", "n!u@203.0.113.9", true),
            ("*!*@0.0.0.0/0", "n!u@2001:db8::1", false),
            ("*!*@::/0", "n!u@203.0.113.9", true),
            ("*!*@::/0", "n!u@2001:db8::1", true),
            ("*!*@10.0.0.0/8", "*!*@10.0.0.0/8", true),
            ("*!*@172.16.0.0/12", "*!*@172.31.255.255", true),
            ("*!*@172.16.0.0/12", "*!*@172.32.0.1", false),
            ("*!*@2001:DB8::/32", "n!u@2001:db8::9", true),
            ("*!*@10.0.0.0/8", "n!u@10.0.0.256", true),
            ("*!*@10.0.0.0/8", "*!*@10.0.*", true),
            ("*!*@10.0.0.0/16", "*!*@10.1.*", false),
            ("*!*@10.0.0.0/8", "*!*@7*", true),
            ("*!*@71.23.0.0/16", "*!*@71.23.*", true),
            ("*!*@71.24.0.0/16", "*!*@71.23.*", false),
            ("*!*@71.0.0.0/8", "*!*@71.2*", true),
            ("*!*@72.0.0.0/8", "*!*@71.2*", false),
            ("*!*@1.2.3.0/24", "*!*@1.2.3.4*", true),
            ("*!*@1.2.4.0/24", "*!*@1.2.3.4*", false),
            ("*!*@2001:db8:1:2::/64", "*!*@2001:db8:1:2:*", true),
            ("*!*@2001:db8:1:3::/64", "*!*@2001:db8:1:2:*", false),
            ("*!*@2001:db8::/32", "*!*@2001:db8:*", true),
            ("*!*@2001:db9::/32", "*!*@2001:db8:*", false),
            ("*!*@203.0.113.0/24", "*!*@2001:db8:*", false),
            ("*!*@10.0.0.0/8", "*!*@2a02:*", false),
            ("*!*@2001:db8::/32", "*!*@::1:*", true),
            ("*!*@10.0.0.0/8", "*!*@0:0:0:0:*", true),
            ("*!*@2001:db8::/32", "*!*@2001:db8::*", true),
            ("*!*@2001:db9::/32", "*!*@2001:db8::*", false),
            ("*!*@10.0.0.0/8", "*!*@10.0.*/8", true),
            ("*!*@11.0.0.0/8", "*!*@10.0.*/8", true),
        ];
        for (a, b, want) in rows {
            assert_eq!(hm(a, b), *want, "{a} | {b}");
            assert_eq!(hm(b, a), *want, "{b} | {a}");
        }
    }

    // F1 brute force: the same generator and hash as the C probe (brute_glob).
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545F4914F6CDD1D)
        }
        fn dom6(&mut self) -> u32 {
            let r = (self.next() % 4) as u32;
            if r == 3 { 0xffff } else { r }
        }
        fn gen_x(&mut self) -> [u32; 8] {
            let mut g = [0u32; 8];
            if self.next() % 2 == 1 {
                g[5] = 0xffff;
                g[6] = ((self.next() % 3) as u32) << 8 | (self.next() % 3) as u32;
                g[7] = ((self.next() % 3) as u32) << 8 | (self.next() % 3) as u32;
            } else {
                for v in g.iter_mut() {
                    *v = self.dom6();
                }
                if self.next().is_multiple_of(4) {
                    for v in g.iter_mut().take(5) {
                        *v = 0;
                    }
                    g[5] = 0xffff;
                }
            }
            g
        }
    }
    fn is_mapped(x: &[u32; 8]) -> bool {
        x[..5].iter().all(|&v| v == 0) && x[5] == 0xffff
    }
    fn x_texts(x: &[u32; 8]) -> Vec<String> {
        let hex: Vec<String> = x.iter().map(|v| format!("{v:x}")).collect();
        let mut out = vec![hex.join(":")];
        if is_mapped(x) {
            let d = format!("{}.{}.{}.{}", x[6] >> 8, x[6] & 255, x[7] >> 8, x[7] & 255);
            out.push(d.clone());
            out.push(format!("::ffff:{d}"));
        }
        out
    }
    fn tglob(p: &[u8], t: &[u8]) -> bool {
        match p.first() {
            None => t.is_empty(),
            Some(b'*') => tglob(&p[1..], t) || (!t.is_empty() && tglob(p, &t[1..])),
            Some(&c) => {
                !t.is_empty()
                    && (c == b'?' || c.eq_ignore_ascii_case(&t[0]))
                    && tglob(&p[1..], &t[1..])
            }
        }
    }
    fn in_cidr(x: &[u32; 8], b: &[u32; 8], mut bits: i32) -> bool {
        let mut i = 0;
        while i < 8 && bits > 0 {
            let m: u32 = if bits >= 16 {
                0xffff
            } else {
                (0xffffu32 << (16 - bits)) & 0xffff
            };
            if (x[i] & m) != (b[i] & m) {
                return false;
            }
            i += 1;
            bits -= 16;
        }
        true
    }

    /// F1: a wildcard address mask is never "no overlap" with a CIDR holding an address it
    /// matches; the results hash equal to the C probe's.
    #[test]
    fn wildcard_mask_brute_force() {
        let mut r = Rng(0x9E3779B97F4A7C15);
        let mut h: u64 = 1469598103934665603;
        let (mut must, mut total) = (0, 0);
        for _ in 0..30000 {
            let a = r.gen_x();
            let at = x_texts(&a);
            let pick = (r.next() % at.len() as u64) as usize;
            let tl = at[pick].len();
            let cut = (r.next() % (tl as u64 + 1)) as usize;
            let mut mask = at[pick].as_bytes()[..cut].to_vec();
            mask.push(b'*');
            if cut > 0 && r.next().is_multiple_of(3) {
                let k = (r.next() % cut as u64) as usize;
                mask[k] = b'?';
            }
            let b = if r.next() % 2 == 1 { a } else { r.gen_x() };
            let bt = x_texts(&b);
            let bp = (r.next() % bt.len() as u64) as usize;
            let (len, bits) = if bp == 1 {
                let l = (r.next() % 33) as i32;
                (l, 96 + l)
            } else {
                let l = (r.next() % 129) as i32;
                (l, l)
            };
            let cidr = format!("{}/{}", bt[bp], len);
            let mut cand = vec![a, b];
            for _ in 0..6 {
                let mut c = a;
                let i = (r.next() % 8) as usize;
                c[i] = r.dom6();
                cand.push(c);
            }
            for _ in 0..6 {
                let mut c = b;
                let i = (r.next() % 8) as usize;
                c[i] = r.dom6();
                cand.push(c);
            }
            let want = cand.iter().any(|c| {
                x_texts(c).iter().any(|t| tglob(&mask, t.as_bytes())) && in_cidr(c, &b, bits)
            });
            let ma = format!("*!*@{}", String::from_utf8_lossy(&mask));
            let mb = format!("*!*@{cidr}");
            let (r1, r2) = (hm(&ma, &mb), hm(&mb, &ma));
            assert!(!want || (r1 && r2), "hole: {ma} | {mb}");
            assert_eq!(r1, r2, "{ma} | {mb}");
            must += i32::from(want);
            total += 1;
            h = (h ^ u64::from(r1)).wrapping_mul(1099511628211);
        }
        assert_eq!(total, 30000);
        assert!(must > 3000);
        assert_eq!(h, 8986052565289629162);
    }
}
