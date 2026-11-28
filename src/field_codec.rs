//! '|' inside one record field (field_codec.c / field_codec.h, 2.5.5 plan H3).
//!
//! IRC allows '|' in nicks and channel names; our records are '|'-separated.
//! A name is written with '|' as "%7C", and '%' as "%25" only where it would
//! otherwise read as an escape (before 7C, 7c or 25).  Decoding turns %7C,
//! %7c and %25 back and keeps every other '%' as it is (never an error).  A
//! value with no '|' and no such '%' sequence is byte-identical either way,
//! so older nodes and stored values read the same.  Byte-identical to the C
//! codec in irchub and ircbot.

use std::borrow::Cow;

/// is_esc(): `p` starts with %7C, %7c or %25.
fn is_esc(p: &[u8]) -> bool {
    p.len() >= 3
        && p[0] == b'%'
        && ((p[1] == b'7' && (p[2] == b'C' || p[2] == b'c')) || (p[1] == b'2' && p[2] == b'5'))
}

/// field_needs_escape(): `s` holds something [`escape`] would change.
pub fn needs_escape_bytes(s: &[u8]) -> bool {
    (0..s.len()).any(|i| s[i] == b'|' || is_esc(&s[i..]))
}

/// field_needs_escape() on text.
pub fn needs_escape(s: &str) -> bool {
    needs_escape_bytes(s.as_bytes())
}

/// field_escape(): raw -> field.
pub fn escape_bytes(s: &[u8]) -> Cow<'_, [u8]> {
    if !needs_escape_bytes(s) {
        return Cow::Borrowed(s);
    }
    let mut o = Vec::with_capacity(s.len() + 8);
    for i in 0..s.len() {
        if s[i] == b'|' {
            o.extend_from_slice(b"%7C");
        } else if is_esc(&s[i..]) {
            o.extend_from_slice(b"%25");
        } else {
            o.push(s[i]);
        }
    }
    Cow::Owned(o)
}

/// field_unescape(): field -> raw; never longer than the input.
pub fn unescape_bytes(s: &[u8]) -> Cow<'_, [u8]> {
    if !s.contains(&b'%') {
        return Cow::Borrowed(s);
    }
    let mut o = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if is_esc(&s[i..]) {
            o.push(if s[i + 1] == b'7' { b'|' } else { b'%' });
            i += 3;
        } else {
            o.push(s[i]);
            i += 1;
        }
    }
    Cow::Owned(o)
}

/// Only ASCII bytes are ever replaced by ASCII bytes, so UTF-8 stays UTF-8.
fn to_str(b: Cow<'_, [u8]>) -> Cow<'_, str> {
    match b {
        Cow::Borrowed(b) => String::from_utf8_lossy(b),
        Cow::Owned(v) => Cow::Owned(String::from_utf8(v).unwrap_or_default()),
    }
}

/// field_escape() / field_esc_tmp() on text.
pub fn escape(s: &str) -> Cow<'_, str> {
    to_str(escape_bytes(s.as_bytes()))
}

/// field_unescape() / field_unescape_inplace() on text.
pub fn unescape(s: &str) -> Cow<'_, str> {
    to_str(unescape_bytes(s.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CASES: [(&str, &str); 11] = [
        ("", ""),
        ("tn|bot", "tn%7Cbot"),
        ("%", "%"),
        ("%7C", "%257C"),
        ("%7c", "%257c"),
        ("%25", "%2525"),
        ("%2525", "%252525"),
        ("a%%7C", "a%%257C"),
        ("%|", "%%7C"),
        ("#100%", "#100%"),
        ("|%7C|", "%7C%257C%7C"),
    ];

    #[test]
    fn escape_cases_and_round_trip() {
        for (raw, enc) in CASES {
            assert_eq!(escape(raw), enc, "escape {raw:?}");
            assert!(!escape(raw).contains('|'));
            assert_eq!(unescape(enc), raw, "unescape {enc:?}");
            assert_eq!(needs_escape(raw), raw != enc);
            assert!(unescape(enc).len() <= enc.len());
        }
    }

    #[test]
    fn identity_and_lenient_decode() {
        for s in ["plain", "#chan", "*!*@host", "100%", "%41", "%7", "%2"] {
            assert!(matches!(escape(s), Cow::Borrowed(_)));
            assert_eq!(unescape(s), s);
        }
        assert_eq!(unescape("a%7cb%25c%zz"), "a|b%c%zz");
        assert_eq!(unescape("%%7C"), "%|");
        assert_eq!(escape("ü|é"), "ü%7Cé");
        // every byte string round-trips
        for a in *b"%|7Cc25x" {
            for b in *b"%|7Cc25" {
                for c in *b"%|7C25" {
                    for d in *b"%7c5" {
                        let s = [a, b, c, d];
                        let e = escape_bytes(&s);
                        assert!(!e.contains(&b'|'));
                        assert_eq!(&*unescape_bytes(&e), &s);
                    }
                }
            }
        }
    }
}
