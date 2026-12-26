//! SSH admin console — the output renderer (docs/console.md §3.5); mirrors
//! irchub `hub_console_fmt.c` function for function.
//!
//! The hub answers every admin command with records (`crate::reply`); this
//! module parses them and lays them out for the view: title rules, aligned
//! tables that go wide → stacked → cards as the width shrinks (never dropping
//! a field), key/value cards, ✓/✗ results with their effects, UTC times,
//! 1024-based sizes.  Pure functions of (records, width, glyphs, clock), so
//! the C console produces the same bytes: no locale, no floating point, no
//! time zone.  Text is bytes throughout — a C `char buf[N]` that truncates
//! (`snp`) may cut a character in half, and the Rust side must cut the same.

use super::ui::{next_char, sanitize, str_width, uprec, utf8_cut, utf8_len};

/// Line mode's output width unless "display width" says otherwise.
pub const CONSOLE_LINE_WIDTH: i32 = 100;
pub const CONSOLE_WIDTH_MIN: i32 = 60;
pub const CONSOLE_WIDTH_MAX: i32 = 250;

// Line roles (the full screen colours them; line mode ignores them).
pub const RL_NORMAL: u8 = 0;
pub const RL_CMD: u8 = 1;
pub const RL_ERR: u8 = 2;
pub const RL_OK: u8 = 3;
pub const RL_TITLE: u8 = 4;
pub const RL_WARN: u8 = 5;
pub const RL_DIM: u8 = 6;
pub const RL_HEAD: u8 = 7;
pub const RL_RULE: u8 = 8;
pub const RL_SEL: u8 = 9;

pub const FMT_MODE_NORMAL: i32 = 0;
/// "hub set" alone: the settings table.
pub const FMT_MODE_HUB_SETTINGS: i32 = 1;
/// Full-screen views 4/5.
pub const FMT_MODE_VIEW: i32 = 2;
/// "hub set ssh|conn" alone: the limits table.
pub const FMT_MODE_LIMITS: i32 = 3;

// ===========================================================================
// Small byte-string helpers (the C printf family, byte for byte)
// ===========================================================================

/// Concatenate byte strings.
pub fn cat(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

/// What `usnprintf(buf, cap, …)` keeps: the first cap-1 bytes, backed off so
/// no UTF-8 character is split (C `utf8_cut.c`).
pub fn snp(cap: usize, mut v: Vec<u8>) -> Vec<u8> {
    if cap == 0 {
        v.clear();
    } else if v.len() >= cap {
        let n = utf8_cut(&v, cap - 1);
        v.truncate(n);
    }
    v
}

/// Decimal text of a number (`%d`, `%lld`, `%llu`).
pub fn num<T: std::fmt::Display>(x: T) -> Vec<u8> {
    x.to_string().into_bytes()
}

/// `%s` of a pointer that may be NULL: glibc prints "(null)".
fn nul(o: Option<&[u8]>) -> &[u8] {
    o.unwrap_or(b"(null)")
}

fn s(x: &str) -> &[u8] {
    x.as_bytes()
}

/// C `isspace` (the "C" locale).
fn is_space(b: u8) -> bool {
    b == b' ' || (9..=13).contains(&b)
}

/// C `strtoll(s, &end, 10)`: (value, bytes consumed; 0 = no conversion).
/// Saturates on overflow like glibc.
pub fn strtoll(s: &[u8]) -> (i64, usize) {
    let mut i = 0;
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    let neg = i < s.len() && s[i] == b'-';
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') {
        i += 1;
    }
    let d0 = i;
    let mut v: i128 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        if v < i128::from(i64::MAX) + 2 {
            v = v * 10 + i128::from(s[i] - b'0');
        }
        i += 1;
    }
    if i == d0 {
        return (0, 0);
    }
    let v = if neg { -v } else { v };
    let v = v.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
    (v, i)
}

/// C `atoll`.
pub fn atoll(s: &[u8]) -> i64 {
    strtoll(s).0
}

/// C `atoi`: (int)strtol — the long saturates, the int cast wraps.
pub fn atoi(s: &[u8]) -> i32 {
    strtoll(s).0 as i32
}

/// C `strtoull(s, NULL, base)` (base 10 or 16; 16 takes an optional 0x).
pub fn strtoull(s: &[u8], base: u32) -> u64 {
    let mut i = 0;
    while i < s.len() && is_space(s[i]) {
        i += 1;
    }
    let neg = i < s.len() && s[i] == b'-';
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') {
        i += 1;
    }
    if base == 16
        && i + 1 < s.len()
        && s[i] == b'0'
        && (s[i + 1] == b'x' || s[i + 1] == b'X')
        && i + 2 < s.len()
        && s[i + 2].is_ascii_hexdigit()
    {
        i += 2;
    }
    let mut v: u64 = 0;
    let mut over = false;
    let d0 = i;
    while i < s.len() {
        let Some(d) = (s[i] as char).to_digit(base) else {
            break;
        };
        match v
            .checked_mul(u64::from(base))
            .and_then(|x| x.checked_add(u64::from(d)))
        {
            Some(x) => v = x,
            None => over = true,
        }
        i += 1;
    }
    if i == d0 {
        return 0;
    }
    if over {
        return u64::MAX;
    }
    if neg { v.wrapping_neg() } else { v }
}

// ===========================================================================
// Parsing (docs/console.md §3.1)
// ===========================================================================

/// One record: its type ("bot", "peer", …; tree rows "H", "B", "D") and its
/// fields, un-escaped and sanitized; `line` is the whole record, sanitized.
#[derive(Default, Clone)]
pub struct Crec {
    pub typ: Vec<u8>,
    pub k: Vec<Vec<u8>>,
    pub v: Vec<Vec<u8>>,
    pub line: Vec<u8>,
}

/// A parsed reply.  Neither ok nor err: not a record reply (shown as text).
#[derive(Default, Clone)]
pub struct Creply {
    pub ok: bool,
    pub err: bool,
    pub code: Vec<u8>,
    /// The result line's k=v (msg, hint, …).
    pub res: Crec,
    /// Data records.
    pub r: Vec<Crec>,
}

impl Crec {
    /// The value of `key`, None if absent.
    pub fn rv(&self, key: &str) -> Option<&[u8]> {
        let key = key.as_bytes();
        self.k
            .iter()
            .position(|k| k.as_slice() == key)
            .map(|i| self.v[i].as_slice())
    }

    /// The value as a number (the whole value must be one), else `dflt`.
    pub fn rvi(&self, key: &str, dflt: i64) -> i64 {
        match self.rv(key) {
            Some(v) if !v.is_empty() => {
                let (x, end) = strtoll(v);
                if end == v.len() { x } else { dflt }
            }
            _ => dflt,
        }
    }

    pub fn rvb(&self, key: &str) -> bool {
        self.rvi(key, 0) != 0
    }

    /// A value that is present and not empty.
    pub fn rvs(&self, key: &str) -> Option<&[u8]> {
        self.rv(key).filter(|v| !v.is_empty())
    }

    fn rvu(&self, key: &str) -> u64 {
        self.rv(key).map_or(0, |v| strtoull(v, 10))
    }

    fn is(&self, t: &str) -> bool {
        self.typ == t.as_bytes()
    }

    fn add(&mut self, k: Vec<u8>, v: Vec<u8>) {
        self.k.push(k);
        self.v.push(v);
    }
}

/// %25 %7C %0A %0D back to their bytes, then the sanitizer (§5).
fn unescape_clean(s: &[u8]) -> Vec<u8> {
    let n = s.len();
    let mut u = Vec::with_capacity(n);
    let mut i = 0;
    while i < n {
        if s[i] == b'%' && i + 2 < n {
            let (a, b) = (s[i + 1], s[i + 2]);
            let c = match (a, b) {
                (b'2', b'5') => b'%',
                (b'7', b'C' | b'c') => b'|',
                (b'0', b'A' | b'a') => b'\n',
                (b'0', b'D' | b'd') => b'\r',
                _ => 0,
            };
            if c != 0 {
                u.push(c);
                i += 3;
                continue;
            }
        }
        u.push(s[i]);
        i += 1;
    }
    let cap = u.len() + 1;
    sanitize(&u, cap)
}

fn clean_dup(s: &[u8]) -> Vec<u8> {
    sanitize(s, s.len() + 1)
}

/// One "type|k=v|k=v" line; `kv` false keeps the fields positional (the
/// tree rows), stored as keys "0", "1", ….
fn parse_rec(s: &[u8], kv: bool) -> Crec {
    let mut r = Crec {
        line: clean_dup(s),
        ..Crec::default()
    };
    let n = s.len();
    let (mut start, mut field) = (0usize, 0usize);
    let mut i = 0;
    loop {
        if i < n && s[i] != b'|' {
            i += 1;
            continue;
        }
        let f = &s[start..i];
        if field == 0 {
            r.typ = clean_dup(f);
        } else if kv {
            match f.iter().position(|&b| b == b'=') {
                Some(eq) => r.add(clean_dup(&f[..eq]), unescape_clean(&f[eq + 1..])),
                None => r.add(clean_dup(f), Vec::new()),
            }
        } else {
            r.add(num(field - 1), clean_dup(f));
        }
        field += 1;
        if i >= n {
            break;
        }
        start = i + 1;
        i += 1;
    }
    r
}

pub fn creply_parse(text: &[u8]) -> Creply {
    let mut out = Creply::default();
    let mut end = text.len();
    while end > 0 && (text[end - 1] == b'\n' || text[end - 1] == b'\r') {
        end -= 1;
    }
    let (mut first, mut rows) = (true, false);
    let mut i = 0;
    while i < end {
        let mut j = i;
        while j < end && text[j] != b'\n' {
            j += 1;
        }
        let mut n = j - i;
        if n > 0 && text[i + n - 1] == b'\r' {
            n -= 1;
        }
        let line = &text[i..i + n];
        if first {
            first = false;
            if line.starts_with(b"ok|") || line.starts_with(b"err|") {
                out.res = parse_rec(line, true);
                out.ok = out.res.typ.first() == Some(&b'o');
                out.err = !out.ok;
                // the code is the first field after the type: it was parsed
                // as a key without '='
                if !out.res.k.is_empty() && out.res.v[0].is_empty() {
                    out.code = std::mem::take(&mut out.res.k[0]);
                }
                rows = out.code == b"network.tree";
                i = j + 1;
                continue;
            }
        }
        out.r.push(parse_rec(line, !rows));
        i = j + 1;
    }
    out
}

// ===========================================================================
// Output lines and the line builder
// ===========================================================================
#[derive(Clone)]
pub struct Fline {
    pub text: Vec<u8>,
    pub role: u8,
}

pub type Flines = Vec<Fline>;

pub fn flines_add(o: &mut Flines, role: u8, text: &[u8]) {
    // A long name cut into a fixed buffer can end mid-character: the terminal
    // only ever gets whole ones.
    let mut t = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        let k = utf8_len(&text[i..]);
        if k == 0 {
            i += 1;
            continue;
        }
        t.extend_from_slice(&text[i..i + k]);
        i += k;
    }
    // trailing blanks never reach the screen
    while t.last() == Some(&b' ') {
        t.pop();
    }
    o.push(Fline { text: t, role });
}

/// The line builder: bytes and the display cells they take (each chunk is
/// measured on its own, as C's sb_addn does).
#[derive(Default)]
struct Sb {
    p: Vec<u8>,
    w: i32,
    /// C's p: NULL until the first add.
    used: bool,
}

impl Sb {
    fn addn(&mut self, s: &[u8]) {
        self.used = true;
        self.p.extend_from_slice(s);
        self.w += width_n(s);
    }
    /// None adds nothing (a record that lacks the key a card line shows).
    fn add(&mut self, s: Option<&[u8]>) {
        if let Some(s) = s {
            self.addn(s);
        }
    }
    fn a(&mut self, s: &[u8]) {
        self.addn(s);
    }
    fn pad(&mut self, col: i32) {
        while self.w < col {
            self.addn(b" ");
        }
    }
    fn rep(&mut self, g: &[u8], n: i32) {
        for _ in 0..n.max(0) {
            self.addn(g);
        }
    }
    fn reset(&mut self) {
        self.p.clear();
        self.w = 0;
    }
    fn emit(&mut self, out: &mut Flines, role: u8) {
        flines_add(out, role, &self.p);
        self.reset();
    }
    /// C's `b.p` as a `%s` / value: None while nothing was ever added.
    fn opt(&self) -> Option<&[u8]> {
        self.used.then_some(self.p.as_slice())
    }
}

fn width_n(s: &[u8]) -> i32 {
    let mut w = 0;
    let mut i = 0;
    while i < s.len() {
        let (ul, _, cw) = next_char(&s[i..]);
        w += cw;
        i += ul;
    }
    w
}

// ===========================================================================
// Glyphs and value formats
// ===========================================================================
pub const G_RULE: usize = 0;
pub const G_ON: usize = 1;
pub const G_OFF: usize = 2;
pub const G_PEND: usize = 3;
pub const G_OK: usize = 4;
pub const G_ERR: usize = 5;
pub const G_WARN: usize = 6;
pub const G_BULLET: usize = 7;
pub const G_ELL: usize = 8;
pub const G_DOT: usize = 9;
pub const G_ARROW: usize = 10;
pub const G_TMID: usize = 11;
pub const G_TEND: usize = 12;
pub const G_TV: usize = 13;
pub const G_DASH: usize = 14;
pub const G_TIMES: usize = 15;
pub const G_FULL: usize = 16;
pub const G_EMPTY: usize = 17;
pub const G_OPEN: usize = 18;
pub const G_UNKNOWN: usize = 19;
pub const G_MID: usize = 20;
const G_COUNT: usize = 21;

const GLYPH_U: [&str; G_COUNT] = [
    "─", "●", "○", "◐", "✓", "✗", "▲", "•", "…", "·", "→", "├", "└", "│", "—", "×", "█", "░", "▾",
    "?", "▓",
];
const GLYPH_A: [&str; G_COUNT] = [
    "-", "*", "o", "~", "+", "x", "!", "-", "~", "|", "->", "|", "`", "|", "-", "x", "#", ".", "v",
    "?", "+",
];

/// What a renderer needs to know about the session.
pub struct Ctx<'a> {
    /// cells
    pub width: i32,
    /// rows a view shows at once; 0 = unbounded (line mode)
    pub height: i32,
    pub ascii: bool,
    /// Unix seconds
    pub now: i64,
    pub admin: &'a [u8],
    pub ip: &'a [u8],
    pub hubname: &'a [u8],
    /// FMT_MODE_*: how a reply is to be shown
    pub mode: i32,
    /// log show: this session's log subscription
    pub session_log: &'a [u8],
    /// view 4: the history run picked; empty = none
    pub upg_sel: &'a [u8],
}

pub fn glyph(ctx: &Ctx, g: usize) -> &'static [u8] {
    if g >= G_COUNT {
        return b"?";
    }
    if ctx.ascii {
        GLYPH_A[g].as_bytes()
    } else {
        GLYPH_U[g].as_bytes()
    }
}

/// The ASCII stand-in for the character at s (display ascii): a glyph of
/// GLYPH_U becomes its GLYPH_A ("←" "<-"); any other non-ASCII character
/// becomes one '?' per cell, a zero-width one nothing.  Returns (stand-in,
/// bytes of s it covers); None = s[0] is ASCII, keep it.
pub fn ascii_char(s: &[u8]) -> (Option<&'static [u8]>, usize) {
    const Q: [&str; 3] = ["", "?", "??"];
    let (len, _, w) = next_char(s);
    if s[0] < 0x80 {
        return (None, len);
    }
    for g in 0..G_COUNT {
        if GLYPH_U[g].len() == len && GLYPH_U[g].as_bytes() == &s[..len] {
            return (Some(GLYPH_A[g].as_bytes()), len);
        }
    }
    if len == 3 && &s[..3] == "←".as_bytes() {
        return (Some(b"<-"), len);
    }
    (Some(Q[w.clamp(0, 2) as usize].as_bytes()), len)
}

/// A whole line through ascii_char.
pub fn ascii(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let (r, l) = ascii_char(&s[i..]);
        match r {
            None => out.push(s[i]),
            Some(r) => out.extend_from_slice(r),
        }
        i += l.max(1);
    }
    out
}

/// Days since 1970-01-01 to a civil date (proleptic Gregorian).
fn civil(days: i64) -> (i32, i32, i32) {
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let yy = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as i32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as i32;
    let y = (yy + i64::from(m <= 2)) as i32;
    (y, m, d)
}

fn floordiv(a: i64, b: i64) -> i64 {
    let q = a / b;
    if a % b != 0 && ((a < 0) != (b < 0)) {
        q - 1
    } else {
        q
    }
}

const MONTH: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// 14:02:11Z today, Oct 02 14:02Z this year, 2025-12-30 before; never for 0.
pub fn when(ts: i64, now: i64) -> Vec<u8> {
    if ts <= 0 {
        return b"never".to_vec();
    }
    let day = floordiv(ts, 86400);
    let sec = ts - day * 86400;
    let nday = floordiv(now, 86400);
    let (y, m, d) = civil(day);
    let (ny, _, _) = civil(nday);
    let (hh, mm, ss) = (sec / 3600, sec / 60 % 60, sec % 60);
    if day == nday {
        format!("{hh:02}:{mm:02}:{ss:02}Z").into_bytes()
    } else if y == ny {
        format!("{} {d:02} {hh:02}:{mm:02}Z", MONTH[(m - 1) as usize]).into_bytes()
    } else {
        format!("{y:04}-{m:02}-{d:02}").into_bytes()
    }
}

/// Nov 08 14:02Z this year, 2025-12-30 14:02Z before; never for 0.  Always
/// dated: upgrade runs span days and "today" in UTC is not the admin's day.
pub fn when_dated(ts: i64, now: i64) -> Vec<u8> {
    if ts <= 0 {
        return b"never".to_vec();
    }
    let day = floordiv(ts, 86400);
    let sec = ts - day * 86400;
    let (y, m, d) = civil(day);
    let (ny, _, _) = civil(floordiv(now, 86400));
    let (hh, mm) = (sec / 3600, sec / 60 % 60);
    if y == ny {
        format!("{} {d:02} {hh:02}:{mm:02}Z", MONTH[(m - 1) as usize]).into_bytes()
    } else {
        format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}Z").into_bytes()
    }
}

/// 42s, 7m, 3h 12m, 5d 03h
pub fn span(s: i64) -> Vec<u8> {
    let s = s.max(0);
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m", s / 60)
    } else if s < 86400 {
        format!("{}h {:02}m", s / 3600, s / 60 % 60)
    } else {
        format!("{}d {:02}h", s / 86400, s / 3600 % 24)
    }
    .into_bytes()
}

/// 3d 04h 12m — an uptime with one more unit
fn dur3(s: i64) -> Vec<u8> {
    let s = s.max(0);
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m {:02}s", s / 60, s % 60)
    } else if s < 86400 {
        format!("{}h {:02}m", s / 3600, s / 60 % 60)
    } else {
        format!("{}d {:02}h {:02}m", s / 86400, s / 3600 % 24, s / 60 % 60)
    }
    .into_bytes()
}

/// 512 B, 86.2 KiB, 12.0 MiB, 1.31 GiB
pub fn bytes(n: u64) -> Vec<u8> {
    bytes_wide(n.into())
}

fn bytes_wide(n: u128) -> Vec<u8> {
    const U: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if n < 1024 {
        return format!("{n} B").into_bytes();
    }
    let mut u = 0;
    let mut d: u128 = 1024;
    while u < 3 && n >= d * 1024 {
        d *= 1024;
        u += 1;
    }
    if u >= 2 {
        let v = n / d * 100 + ((n % d) * 100 + d / 2) / d;
        format!("{}.{:02} {}", v / 100, v % 100, U[u]).into_bytes()
    } else {
        let v = n / d * 10 + ((n % d) * 10 + d / 2) / d;
        format!("{}.{} {}", v / 10, v % 10, U[u]).into_bytes()
    }
}

/// 1,402,881
pub fn count(n: u64) -> Vec<u8> {
    count_cap(n, 32)
}

/// count() into a C buffer of `cap` bytes (fmt_count's cut: a comma and its
/// digit may both land while two bytes are left).
pub fn count_cap(n: u64, cap: usize) -> Vec<u8> {
    count_wide(n.into(), cap)
}

fn count_wide(n: u128, cap: usize) -> Vec<u8> {
    let d = n.to_string().into_bytes();
    let l = d.len();
    let mut out = Vec::with_capacity(l + l / 3);
    for (i, &c) in d.iter().enumerate() {
        if out.len() + 2 >= cap {
            break;
        }
        if i > 0 && (l - i).is_multiple_of(3) {
            out.push(b',');
        }
        out.push(c);
    }
    out
}

const LEVEL_NAME: [&str; 5] = ["none", "error", "warning", "info", "debug"];
fn level_name(l: i64) -> &'static [u8] {
    if (0..=4).contains(&l) {
        LEVEL_NAME[l as usize].as_bytes()
    } else {
        b"?"
    }
}

fn pl(n: i64) -> &'static [u8] {
    if n == 1 { b"" } else { b"s" }
}

/// "1 hub link" / "3 hub links"
fn plural(n: i64, one: &str, many: &str) -> Vec<u8> {
    cat(&[&num(n), b" ", s(if n == 1 { one } else { many })])
}

/// Case-insensitive ASCII order, then bytes (C: until the first NUL).
fn ci_cmp(a: &[u8], b: &[u8]) -> i32 {
    let mut i = 0;
    loop {
        let ca = i32::from(a.get(i).copied().unwrap_or(0).to_ascii_lowercase());
        let cb = i32::from(b.get(i).copied().unwrap_or(0).to_ascii_lowercase());
        if ca != cb || ca == 0 {
            return ca - cb;
        }
        i += 1;
    }
}

/// C strcmp sign.
fn cmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.cmp(b)
}

// ===========================================================================
// Blocks: title rule, result, note, card line (§3.5 building blocks)
// ===========================================================================
pub fn title(ctx: &Ctx, out: &mut Flines, title: &[u8], right: Option<&[u8]>) {
    let mut b = Sb::default();
    let w = ctx.width;
    let tw = str_width(title);
    let right = right.filter(|r| !r.is_empty());
    let rw = right.map_or(0, str_width);
    b.a(b" ");
    b.a(title);
    b.a(b" ");
    let fill = w - (tw + 2) - if rw != 0 { rw + 1 } else { 0 };
    if fill >= 3 {
        b.rep(glyph(ctx, G_RULE), fill);
        if rw != 0 {
            b.a(b" ");
            b.add(right);
        }
        b.emit(out, RL_TITLE);
    } else {
        let n = if w - (tw + 2) >= 3 { w - (tw + 2) } else { 3 };
        b.rep(glyph(ctx, G_RULE), n);
        b.emit(out, RL_TITLE);
        if rw != 0 {
            b.a(b"  ");
            b.add(right);
            b.emit(out, RL_DIM);
        }
    }
}

fn rule_line(ctx: &Ctx, out: &mut Flines) {
    let mut b = Sb::default();
    b.a(b" ");
    b.rep(
        glyph(ctx, G_RULE),
        if ctx.width - 1 > 3 { ctx.width - 1 } else { 3 },
    );
    b.emit(out, RL_RULE);
}

fn line(out: &mut Flines, role: u8, parts: &[&[u8]]) {
    flines_add(out, role, &cat(parts));
}

/// " ✓ What   subject"
pub fn ok(ctx: &Ctx, what: &[u8], subject: Option<&[u8]>, out: &mut Flines) {
    match subject.filter(|x| !x.is_empty()) {
        Some(sub) => line(
            out,
            RL_OK,
            &[b" ", glyph(ctx, G_OK), b" ", what, b"   ", sub],
        ),
        None => line(out, RL_OK, &[b" ", glyph(ctx, G_OK), b" ", what]),
    }
}

/// A console-side refusal or note in the same shape as a hub's.
pub fn error(ctx: &Ctx, msg: Option<&[u8]>, hint_text: Option<&[u8]>, out: &mut Flines) {
    let m = msg.filter(|m| !m.is_empty()).unwrap_or(b"failed");
    line(out, RL_ERR, &[b" ", glyph(ctx, G_ERR), b" ", m]);
    if let Some(h) = hint_text.filter(|h| !h.is_empty()) {
        line(out, RL_DIM, &[b"   hint  ", h]);
    }
}

fn effect(ctx: &Ctx, out: &mut Flines, text: &[u8]) {
    line(out, RL_NORMAL, &[b"   ", glyph(ctx, G_BULLET), b" ", text]);
}

fn warn(ctx: &Ctx, out: &mut Flines, text: &[u8]) {
    line(out, RL_WARN, &[b"   ", glyph(ctx, G_WARN), b" ", text]);
}

fn hint(out: &mut Flines, text: &[u8]) {
    line(out, RL_DIM, &[b"   hint  ", text]);
}

/// "  label   value", labels padded to label_w
pub fn card_line(out: &mut Flines, label_w: i32, label: &[u8], value: Option<&[u8]>, role: u8) {
    let mut b = Sb::default();
    b.a(b"  ");
    b.a(label);
    b.pad(2 + label_w + 2);
    b.add(value);
    b.emit(out, role);
}

fn card(out: &mut Flines, label_w: i32, label: &str, value: &[u8], role: u8) {
    card_line(out, label_w, label.as_bytes(), Some(value), role);
}

/// A result's own card lines: "   key         value"
fn res_kv(out: &mut Flines, label: &str, value: &[u8]) {
    let mut b = Sb::default();
    b.a(b"   ");
    b.a(label.as_bytes());
    b.pad(15);
    b.a(value);
    b.emit(out, RL_NORMAL);
}

fn empty_note(out: &mut Flines, text: &str, hint_text: Option<&str>) {
    line(out, RL_DIM, &[b"  (", s(text), b")"]);
    if let Some(h) = hint_text {
        hint(out, s(h));
    }
}

/// Keys a renderer already showed; any other key of the record is shown
/// after them as "key  value" (rule 11: a newer hub never hides data).
fn unknown_keys(ctx: &Ctx, out: &mut Flines, r: &Crec, known: &[&str], label_w: i32) {
    for i in 0..r.k.len() {
        let k = r.k[i].is_empty() || known.iter().any(|x| x.as_bytes() == r.k[i].as_slice());
        if !k {
            let v: &[u8] = if r.v[i].is_empty() {
                glyph(ctx, G_DASH)
            } else {
                &r.v[i]
            };
            card_line(out, label_w, &r.k[i], Some(v), RL_NORMAL);
        }
    }
}

// ===========================================================================
// Tables: wide → stacked → cards (§1.4; every layout has every field)
// ===========================================================================
const TBL_MAX_COLS: usize = 16;

#[derive(Clone, Copy)]
struct Col {
    head: &'static str,
    /// b'L' or b'R'
    align: u8,
    /// 1 or 2: where it goes when the table is stacked
    line: i32,
}

const fn col(head: &'static str, align: u8, line: i32) -> Col {
    Col { head, align, line }
}

struct Tbl {
    cols: Vec<Col>,
    cells: Vec<Vec<Vec<u8>>>,
    roles: Vec<u8>,
    /// cards: the text on a row's title rule
    right: Vec<Option<Vec<u8>>>,
    indent: i32,
    /// column holding a status glyph, -1 = none
    badge: i32,
    /// column that names the object (cards)
    title: i32,
    /// stacked: line 2 starts under this column
    l2_at: i32,
    /// the UUID column: cut to fit one line, -1 = none
    shrink: i32,
}

/// A UUID cut to fit is never shorter than 5 + ellipsis + 5.
const TBL_UUID_KEEP_MIN: i32 = 10;

#[allow(clippy::needless_range_loop)] // index-parallel arrays, as in C
impl Tbl {
    fn new(cols: &[Col], badge: i32, title: i32, l2_at: i32) -> Tbl {
        Tbl {
            cols: cols.to_vec(),
            cells: Vec::new(),
            roles: Vec::new(),
            right: Vec::new(),
            indent: 2,
            badge,
            title,
            l2_at,
            shrink: cols
                .iter()
                .rposition(|c| c.head == "UUID")
                .map_or(-1, |c| c as i32),
        }
    }

    fn nc(&self) -> usize {
        self.cols.len()
    }

    fn nr(&self) -> usize {
        self.cells.len()
    }

    /// Append a row; None or "" become the dash.
    fn row(&mut self, ctx: &Ctx, role: u8, right: Option<&[u8]>, cells: &[Option<&[u8]>]) {
        let row: Vec<Vec<u8>> = (0..self.nc())
            .map(|c| match cells[c] {
                Some(x) if !x.is_empty() => x.to_vec(),
                _ => glyph(ctx, G_DASH).to_vec(),
            })
            .collect();
        self.cells.push(row);
        self.roles.push(role);
        self.right.push(right.map(<[u8]>::to_vec));
    }

    fn gap(&self, prev: usize) -> i32 {
        if prev as i32 == self.badge { 1 } else { 2 }
    }

    /// One line of the given columns (which: line 1 or 2, 0 = all).
    fn line_width(&self, w: &[i32], which: i32, x0: i32) -> i32 {
        let mut x = x0;
        let mut prev: Option<usize> = None;
        for c in 0..self.nc() {
            if which != 0 && self.cols[c].line != which {
                continue;
            }
            if let Some(p) = prev {
                x += self.gap(p);
            }
            x += w[c];
            prev = Some(c);
        }
        x
    }

    fn put(&self, b: &mut Sb, w: &[i32], which: i32, x0: i32, cells: &[&[u8]]) {
        let mut prev: Option<usize> = None;
        b.pad(x0);
        for c in 0..self.nc() {
            if which != 0 && self.cols[c].line != which {
                continue;
            }
            if let Some(p) = prev {
                b.rep(b" ", self.gap(p));
            }
            let start = b.w;
            let cs = cells[c];
            if self.cols[c].align == b'R' {
                b.pad(start + w[c] - str_width(cs));
                b.a(cs);
            } else {
                b.a(cs);
                b.pad(start + w[c]);
            }
            prev = Some(c);
        }
    }

    /// x of column `col` in a line-1 layout
    fn x_of(&self, w: &[i32], col: i32) -> i32 {
        let mut x = self.indent;
        let mut prev: Option<usize> = None;
        for c in 0..self.nc() {
            if self.cols[c].line != 1 {
                continue;
            }
            if let Some(p) = prev {
                x += self.gap(p);
            }
            if c as i32 == col {
                return x;
            }
            x += w[c];
            prev = Some(c);
        }
        self.indent
    }

    fn render(&self, ctx: &Ctx, out: &mut Flines) {
        let ww = ctx.width;
        let heads: Vec<&[u8]> = self.cols.iter().map(|c| c.head.as_bytes()).collect();
        let mut w: Vec<i32> = vec![0; self.nc()];
        for c in 0..self.nc() {
            w[c] = str_width(heads[c]);
            for r in &self.cells {
                w[c] = w[c].max(str_width(&r[c]));
            }
        }
        // Too wide for one line: cut every UUID to the same head…tail shape,
        // only as far as the line needs; if even the shortest cut does not
        // fit, the table stacks with UUIDs whole.  show commands always print
        // them whole.
        let mut cut: Vec<Option<Vec<u8>>> = vec![None; self.nr()];
        let need = self.line_width(&w, 0, self.indent) - ww;
        let ell = glyph(ctx, G_ELL);
        let ew = str_width(ell);
        if self.shrink >= 0 {
            let s = self.shrink as usize;
            if need > 0 && ww >= CONSOLE_WIDTH_MIN && w[s] - need >= TBL_UUID_KEEP_MIN + ew {
                let keep = w[s] - need - ew;
                let hd = ((keep + 1) / 2) as usize;
                let tl = keep as usize - hd;
                let mut nw = str_width(heads[s]);
                for r in 0..self.nr() {
                    let u = &self.cells[r][s];
                    if u.is_ascii() && u.len() as i32 > keep + ew {
                        cut[r] = Some(cat(&[&u[..hd], ell, &u[u.len() - tl..]]));
                    }
                    nw = nw.max(str_width(cut[r].as_deref().unwrap_or(u)));
                }
                w[s] = nw;
            }
        }
        let shrink = self.shrink;
        let cell_of = |r: usize, c: usize| -> &[u8] {
            match &cut[r] {
                Some(x) if c as i32 == shrink => x.as_slice(),
                _ => self.cells[r][c].as_slice(),
            }
        };
        let mut b = Sb::default();
        let wide = self.line_width(&w, 0, self.indent);
        let l2x = self.x_of(&w, self.l2_at);
        let st1 = self.line_width(&w, 1, self.indent);
        let st2 = self.line_width(&w, 2, l2x);
        let has2 = self.cols.iter().any(|c| c.line == 2);
        let row_cells =
            |r: usize| -> Vec<&[u8]> { (0..self.nc()).map(|c| cell_of(r, c)).collect() };
        if wide <= ww || (!has2 && ww >= CONSOLE_WIDTH_MIN) {
            self.put(&mut b, &w, 0, self.indent, &heads);
            b.emit(out, RL_HEAD);
            for r in 0..self.nr() {
                self.put(&mut b, &w, 0, self.indent, &row_cells(r));
                b.emit(out, self.roles[r]);
            }
        } else if ww >= CONSOLE_WIDTH_MIN && st1 <= ww && st2 <= ww {
            self.put(&mut b, &w, 1, self.indent, &heads);
            b.emit(out, RL_HEAD);
            self.put(&mut b, &w, 2, l2x, &heads);
            b.emit(out, RL_HEAD);
            for r in 0..self.nr() {
                self.put(&mut b, &w, 1, self.indent, &row_cells(r));
                b.emit(out, self.roles[r]);
                self.put(&mut b, &w, 2, l2x, &row_cells(r));
                b.emit(out, self.roles[r]);
            }
        } else {
            // cards: one block per row, every column a "label value" line
            let mut lw = 0;
            let mut low: Vec<Vec<u8>> = Vec::new();
            for c in 0..self.nc().min(TBL_MAX_COLS) {
                let h = self.cols[c].head.as_bytes();
                let l: Vec<u8> = h[..h.len().min(39)].to_ascii_lowercase();
                if c as i32 != self.badge && c as i32 != self.title && str_width(&l) > lw {
                    lw = str_width(&l);
                }
                low.push(l);
            }
            for r in 0..self.nr() {
                let cells = row_cells(r);
                b.reset();
                if self.badge >= 0 {
                    b.a(cells[self.badge as usize]);
                    b.a(b" ");
                }
                b.a(cells[self.title as usize]);
                let t = b.p.clone();
                title(ctx, out, &t, self.right[r].as_deref());
                b.reset();
                for c in 0..self.nc() {
                    if c as i32 == self.badge || c as i32 == self.title {
                        continue;
                    }
                    let role = if self.roles[r] == RL_DIM {
                        RL_DIM
                    } else {
                        RL_NORMAL
                    };
                    card_line(out, lw, &low[c], Some(cells[c]), role);
                }
            }
        }
    }
}

// ===========================================================================
// Shared value phrases
// ===========================================================================
/// "synced to N other hub(s)"; with none linked the brief form (inside a
/// longer phrase) or the full sentence (an effect line of its own).
fn peers_phrase(peers: i64, brief: bool) -> Vec<u8> {
    if peers > 0 {
        snp(
            96,
            cat(&[b"synced to ", &num(peers), b" other hub", pl(peers)]),
        )
    } else if brief {
        b"no other hub linked".to_vec()
    } else {
        b"no other hub is linked now; they catch up on their next sync".to_vec()
    }
}

fn sync_push_phrase(cap: usize, peers: i64, bots: i64) -> Vec<u8> {
    let p = peers_phrase(peers, true);
    snp(
        cap,
        cat(&[&p, b"; pushed to ", &num(bots), b" bot", pl(bots)]),
    )
}

/// "Oct 03 22:10Z · 15h"
fn when_ago(ctx: &Ctx, ts: i64, cap: usize) -> Vec<u8> {
    if ts <= 0 {
        return b"never".to_vec();
    }
    let w = when(ts, ctx.now);
    let sp = span(ctx.now.wrapping_sub(ts));
    snp(cap, cat(&[&w, b" ", glyph(ctx, G_DOT), b" ", &sp]))
}

fn span_since(ctx: &Ctx, ts: i64) -> Vec<u8> {
    if ts <= 0 {
        glyph(ctx, G_DASH).to_vec()
    } else {
        span(ctx.now.wrapping_sub(ts))
    }
}

fn flags_phrase(f: Option<&[u8]>, cap: usize) -> Vec<u8> {
    snp(cap, f.filter(|f| !f.is_empty()).unwrap_or(b"none").to_vec())
}

// ===========================================================================
// Bots
// ===========================================================================
struct SortRow<'a> {
    r: &'a Crec,
    on: bool,
    name: &'a [u8],
    uuid: &'a [u8],
    idx: usize,
}

/// online first, then name (any case), then uuid, then arrival
fn row_before(a: &SortRow, b: &SortRow) -> bool {
    if a.on != b.on {
        return a.on && !b.on;
    }
    let c = ci_cmp(a.name, b.name);
    if c != 0 {
        return c < 0;
    }
    match cmp(a.name, b.name) {
        std::cmp::Ordering::Equal => {}
        o => return o.is_lt(),
    }
    match cmp(a.uuid, b.uuid) {
        std::cmp::Ordering::Equal => {}
        o => return o.is_lt(),
    }
    a.idx < b.idx
}

/// Records of one type, sorted.
fn collect<'a>(
    rep: &'a Creply,
    typ: &str,
    name_key: &str,
    on_key: Option<&str>,
) -> Vec<SortRow<'a>> {
    let mut v: Vec<SortRow> = Vec::new();
    for (i, r) in rep.r.iter().enumerate() {
        if !r.is(typ) {
            continue;
        }
        v.push(SortRow {
            r,
            on: on_key.is_some_and(|k| r.rvb(k)),
            name: r.rv(name_key).unwrap_or(b""),
            uuid: r.rv("uuid").unwrap_or(b""),
            idx: i,
        });
    }
    // insertion sort, as C
    for i in 1..v.len() {
        let mut j = i;
        while j > 0 && row_before(&v[j], &v[j - 1]) {
            v.swap(j, j - 1);
            j -= 1;
        }
    }
    v
}

fn bot_last_seen(ctx: &Ctx, r: &Crec, cap: usize) -> Vec<u8> {
    if r.rvb("online") {
        b"now".to_vec()
    } else {
        when_ago(ctx, r.rvi("seen", 0), cap)
    }
}

/// The CRON column: the status without its reason; show has the whole of it.
fn cron_word(r: &Crec) -> Vec<u8> {
    let v: &[u8] = r.rvs("cron").unwrap_or(b"-");
    let end = v.iter().position(|b| *b == b':').unwrap_or(v.len());
    v[..end].to_vec()
}

fn render_bot_list(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let total = rep.res.rvi("total", 0);
    let online = rep.res.rvi("online", 0);
    let dot = glyph(ctx, G_DOT);
    let right = snp(
        96,
        cat(&[
            &num(total),
            b" registered ",
            dot,
            b" ",
            &num(online),
            b" online ",
            dot,
            b" ",
            &num(total.wrapping_sub(online)),
            b" offline",
        ]),
    );
    title(ctx, out, b"Bots", Some(&right));
    let v = collect(rep, "bot", "nick", Some("online"));
    if v.is_empty() {
        empty_note(
            out,
            "no bots registered",
            Some("bot add <nick> <uuid> <key>"),
        );
        return;
    }
    const COLS: [Col; 12] = [
        col("", b'L', 1),
        col("NICK", b'L', 1),
        col("UUID", b'L', 1),
        col("VERSION", b'L', 1),
        col("CODE", b'L', 1),
        col("UPTIME", b'L', 1),
        col("CRON", b'L', 1),
        col("SERVER", b'L', 2),
        col("HUB", b'L', 2),
        col("ADDRESS", b'L', 2),
        col("SINCE", b'L', 2),
        col("LAST SEEN", b'L', 1),
    ];
    let mut t = Tbl::new(&COLS, 0, 1, 1);
    let (mut here, mut via) = (0, 0);
    // version and code-base breakdowns, in first-seen order then sorted
    let mut vers: Vec<Vec<u8>> = Vec::new();
    let mut vcnt: Vec<i32> = Vec::new();
    let (mut cc, mut crs) = (0, 0);
    for sr in &v {
        let r = sr.r;
        let on = r.rvb("online");
        let up = span_since(ctx, if on { r.rvi("started", 0) } else { 0 });
        let since = span_since(ctx, if on { r.rvi("since", 0) } else { 0 });
        let seen = bot_last_seen(ctx, r, 64);
        let cron = cron_word(r);
        let cells: [Option<&[u8]>; 12] = [
            Some(glyph(ctx, if on { G_ON } else { G_OFF })),
            r.rv("nick"),
            r.rv("uuid"),
            r.rv("ver"),
            r.rv("base"),
            Some(&up),
            Some(&cron),
            r.rv("server"),
            r.rv("hub_name"),
            r.rv("ip"),
            Some(&since),
            Some(&seen),
        ];
        let right: &[u8] = if on { b"online" } else { b"offline" };
        t.row(
            ctx,
            if on { RL_NORMAL } else { RL_DIM },
            Some(right),
            &cells,
        );
        if on {
            if r.rv("hub") == Some(b"local") {
                here += 1;
            } else {
                via += 1;
            }
            if let Some(ver) = r.rvs("ver") {
                let mut k = 0;
                while k < vers.len() && vers[k].as_slice() != ver {
                    k += 1;
                }
                if k == vers.len() && vers.len() < crate::consts::MAX_BOTS {
                    vers.push(ver.to_vec());
                    vcnt.push(0);
                }
                if k < vers.len() {
                    vcnt[k] += 1;
                }
            }
            match r.rvs("base") {
                Some(b"c") => cc += 1,
                Some(b"rs") => crs += 1,
                _ => {}
            }
        }
    }
    t.render(ctx, out);
    rule_line(ctx, out);
    // most common version first, then the higher string
    for i in 1..vers.len() {
        let mut j = i;
        while j > 0
            && (vcnt[j] > vcnt[j - 1]
                || (vcnt[j] == vcnt[j - 1] && cmp(&vers[j], &vers[j - 1]).is_gt()))
        {
            vers.swap(j, j - 1);
            vcnt.swap(j, j - 1);
            j -= 1;
        }
    }
    let mut b = Sb::default();
    b.a(&cat(&[
        b"  online ",
        &num(online),
        b" ",
        dot,
        b" offline ",
        &num(total.wrapping_sub(online)),
        b" ",
        dot,
        b" on this hub ",
        &num(here),
        b" ",
        dot,
        b" via other hubs ",
        &num(via),
    ]));
    for i in 0..vers.len() {
        b.a(&cat(&[
            b" ",
            dot,
            b" ",
            &vers[i][..uprec(&vers[i], 23)],
            b" ",
            glyph(ctx, G_TIMES),
            &num(vcnt[i]),
        ]));
    }
    if cc != 0 {
        b.a(&cat(&[b" ", dot, b" c ", &num(cc)]));
    }
    if crs != 0 {
        b.a(&cat(&[b" ", dot, b" rs ", &num(crs)]));
    }
    b.emit(out, RL_DIM);
    hint(out, b"bot show <uuid|nick> for one bot in detail");
}

/// "1st", "2nd", "3rd", "4th", "11th" ...
fn ordinal(n: i64) -> Vec<u8> {
    let (t, u) = (n % 100, n % 10);
    let sfx = if (11..=13).contains(&t) {
        "th"
    } else if u == 1 {
        "st"
    } else if u == 2 {
        "nd"
    } else if u == 3 {
        "rd"
    } else {
        "th"
    };
    format!("{n}{sfx}").into_bytes()
}

/// bot show's channels: the j| tokens drawn as "@#a  #b  #c (out: banned)",
/// wrapped at the card's value column.
fn bot_chans_lines(ctx: &Ctx, out: &mut Flines, label_w: i32, list: &[u8]) {
    let col = 2 + label_w + 2;
    let room = (ctx.width - col).max(20);
    let mut b = Sb::default();
    let (mut first_line, mut any) = (true, false);
    for tok in list.split(|&c| c == b',') {
        if tok.is_empty() || tok.len() >= crate::consts::CHAN_STATE_MAX {
            break;
        }
        let cell: Vec<u8> = if tok[0] == b'~' {
            cat(&[b"+", &tok[1..], b" more"])
        } else if tok[0] == b'-' {
            match tok.iter().position(|&c| c == b':') {
                Some(i) => cat(&[&tok[1..i], b" (out: ", &tok[i + 1..], b")"]),
                None => cat(&[&tok[1..], b" (out: ?)"]),
            }
        } else {
            tok.to_vec()
        };
        let cw = str_width(&cell);
        if any && b.w - col + 2 + cw > room {
            b.emit(out, RL_NORMAL);
            first_line = false;
            any = false;
        }
        if !any {
            if b.w == 0 {
                b.a(b"  ");
                if first_line {
                    b.a(b"channels");
                }
                b.pad(col);
            }
        } else {
            b.a(b"  ");
        }
        b.a(&cell);
        any = true;
    }
    if any {
        b.emit(out, RL_NORMAL);
    }
}

fn render_bot_show(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = rep.r.iter().find(|x| x.is("bot"));
    let u = rep.r.iter().find(|x| x.is("upg"));
    let Some(r) = r else { return };
    let on = r.rvb("online");
    let dot = glyph(ctx, G_DOT);
    let name = if r.rvs("nick").is_some() {
        r.rv("nick")
    } else {
        r.rv("uuid")
    };
    let t = snp(128, cat(&[b"Bot ", nul(name)]));
    let right = snp(
        48,
        cat(&[
            glyph(ctx, if on { G_ON } else { G_OFF }),
            b" ",
            if on { b"online" } else { b"offline" },
        ]),
    );
    title(ctx, out, &t, Some(&right));
    const L: i32 = 12;
    card_line(out, L, b"uuid", r.rv("uuid"), RL_NORMAL);
    if let Some(mask) = r.rvs("mask") {
        let v = snp(512, cat(&[mask, if on { b"" } else { b" (last known)" }]));
        card(out, L, "usermask", &v, if on { RL_NORMAL } else { RL_DIM });
    } else {
        card(
            out,
            L,
            "usermask",
            b"not known yet (the bot has not been on IRC)",
            RL_DIM,
        );
    }
    if on {
        let mut sb = Sb::default();
        sb.a(r.rvs("ver").unwrap_or(b"unknown version"));
        if let Some(base) = r.rvs("base") {
            sb.a(&cat(&[b" ", dot, b" code ", base]));
        }
        let st = r.rvi("started", 0);
        if st > 0 {
            let a = dur3(ctx.now.wrapping_sub(st));
            let b = when(st, ctx.now);
            sb.a(&cat(&[b" ", dot, b" up ", &a, b" (started ", &b, b")"]));
        }
        card(out, L, "version", &sb.p, RL_NORMAL);
        let mut is = Sb::default();
        is.a(r.rvs("server").unwrap_or(glyph(ctx, G_DASH)));
        if let Some(net) = r.rvs("network") {
            is.a(&cat(&[b" (", net, b")"]));
        }
        if let Some(link) = r.rvs("link") {
            is.a(&cat(&[b" ", dot, b" ", link]));
        }
        let (place, of) = (r.rvi("place", 0), r.rvi("of", 0));
        if place > 0 && of > 0 {
            is.a(&cat(&[
                b" ",
                dot,
                b" ",
                &ordinal(place),
                b" of ",
                &num(of),
                b" in its order",
            ]));
        }
        card(out, L, "irc server", &is.p, RL_NORMAL);
        if let Some(chans) = r.rvs("chans") {
            bot_chans_lines(ctx, out, L, chans);
        } else {
            card(out, L, "channels", b"not reported yet", RL_DIM);
        }
        sb.reset();
        let local = r.rv("hub") == Some(b"local");
        sb.a(&cat(&[
            r.rvs("hub_name").unwrap_or(glyph(ctx, G_DASH)),
            if local { b" (this hub)" } else { b"" },
        ]));
        let since = r.rvi("since", 0);
        if since > 0 {
            let a = when(since, ctx.now);
            let b = span(ctx.now.wrapping_sub(since));
            sb.a(&cat(&[b" ", dot, b" connected ", &a, b" ", dot, b" ", &b]));
        }
        if let Some(ip) = r.rvs("ip") {
            sb.a(&cat(&[b" ", dot, b" from ", ip]));
        }
        card(out, L, "hub", &sb.p, RL_NORMAL);
    } else {
        card(out, L, "hub", b"not connected to any hub", RL_DIM);
    }
    card(
        out,
        L,
        "fingerprint",
        r.rvs("fp").unwrap_or(b"(no key)"),
        RL_NORMAL,
    );
    if let Some(cron) = r.rvs("cron") {
        card(out, L, "cron", cron, RL_NORMAL);
    }
    let v = bot_last_seen(ctx, r, 512);
    card(out, L, "last seen", &v, RL_NORMAL);
    if let Some(u) = u {
        let a = snp(64, when(u.rvi("started", 0), ctx.now));
        let v = snp(
            512,
            cat(&[
                b"run ",
                u.rv("id").unwrap_or(b"?"),
                b": ",
                u.rv("state").unwrap_or(b"?"),
                b" ",
                u.rvs("from").unwrap_or(b"?"),
                b" ",
                glyph(ctx, G_ARROW),
                b" ",
                u.rvs("to").unwrap_or(b"?"),
                b" (started ",
                &a,
                b")",
            ]),
        );
        card(out, L, "upgrade", &v, RL_NORMAL);
    }
    const KNOWN: &[&str] = &[
        "uuid", "nick", "online", "ver", "base", "started", "server", "hub", "hub_uuid",
        "hub_name", "ip", "since", "fp", "seen", "mask", "network", "link", "place", "of", "chans",
        "cron",
    ];
    unknown_keys(ctx, out, r, KNOWN, L);
    if let Some(hu) = r.rvs("hub_uuid") {
        card(out, L, "hub uuid", hu, RL_DIM);
    }
}

fn render_bot_summary(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let right = snp(48, cat(&[&num(rep.res.rvi("total", 0)), b" registered"]));
    title(ctx, out, b"Bots", Some(&right));
    let v = collect(rep, "bot", "nick", None);
    if v.is_empty() {
        empty_note(
            out,
            "no bots registered",
            Some("bot add <nick> <uuid> <key>"),
        );
        return;
    }
    let dash = glyph(ctx, G_DASH);
    let nm = |x: &SortRow| -> Vec<u8> {
        if x.name.is_empty() {
            dash.to_vec()
        } else {
            x.name.to_vec()
        }
    };
    let mut nw = 4;
    for x in &v {
        nw = nw.max(str_width(&nm(x)));
    }
    let n = v.len() as i32;
    let entry = 2 + nw + 2 + 36;
    let per = if ctx.width >= 2 * entry + 3 { 2 } else { 1 };
    let rows = (n + per - 1) / per;
    let mut b = Sb::default();
    for row in 0..rows {
        for c in 0..per {
            let i = c * rows + row;
            if i >= n {
                break;
            }
            let x = &v[i as usize];
            b.pad(c * (entry + 3));
            b.a(b"  ");
            let x0 = b.w;
            b.a(&nm(x));
            b.pad(x0 + nw + 2);
            b.a(x.uuid);
        }
        b.emit(out, RL_NORMAL);
    }
}

fn render_bot_revoked(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let right = snp(
        48,
        cat(&[
            &num(rep.res.rvi("count", 0)),
            b" of ",
            &num(rep.res.rvi("max", 0)),
        ]),
    );
    title(ctx, out, b"Revoked bots", Some(&right));
    const COLS: [Col; 4] = [
        col("NICK", b'L', 1),
        col("UUID", b'L', 1),
        col("DELETED", b'L', 1),
        col("WIPED", b'L', 1),
    ];
    let mut t = Tbl::new(&COLS, -1, 1, 1);
    for r in rep.r.iter().filter(|r| r.is("revoked")) {
        let del = snp(48, when(r.rvi("deleted", 0), ctx.now));
        let wiped = if r.rvi("wiped", 0) > 0 {
            snp(48, when(r.rvi("wiped", 0), ctx.now))
        } else {
            glyph(ctx, G_DASH).to_vec()
        };
        let cells = [
            Some(r.rvs("nick").unwrap_or(glyph(ctx, G_DASH))),
            r.rv("uuid"),
            Some(del.as_slice()),
            Some(wiped.as_slice()),
        ];
        t.row(ctx, RL_NORMAL, None, &cells);
    }
    if t.nr() == 0 {
        empty_note(out, "no deleted bots", None);
        return;
    }
    t.render(ctx, out);
    rule_line(ctx, out);
    line(
        out,
        RL_DIM,
        &[b"  one that ever connects to any hub is told to wipe its config and exit"],
    );
}

/// flood list (2.5.7, BF-3): every bot-wide ignore the bots reported.  C
/// `render_flood_list`.
fn render_flood_list(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    const COLS: [Col; 6] = [
        col("BOT", b'L', 1),
        col("KIND", b'L', 1),
        col("SOURCE", b'L', 1),
        col("LIMIT", b'R', 1),
        col("SINCE", b'L', 1),
        col("UNTIL", b'L', 1),
    ];
    let mut t = Tbl::new(&COLS, -1, 1, 1);
    for r in rep.r.iter().filter(|r| r.is("flood")) {
        let lim = snp(48, cat(&[&num(r.rvi("n", 0)), b":", &num(r.rvi("s", 0))]));
        let since = snp(48, when(r.rvi("since", 0), ctx.now));
        let until = snp(48, when(r.rvi("until", 0), ctx.now));
        let cells = [
            Some(r.rvs("nick").or(r.rvs("uuid")).unwrap_or(b"?")),
            Some(r.rvs("kind").unwrap_or(b"?")),
            Some(r.rvs("source").unwrap_or(b"?")),
            Some(lim.as_slice()),
            Some(since.as_slice()),
            Some(until.as_slice()),
        ];
        t.row(ctx, RL_NORMAL, None, &cells);
    }
    let right = snp(48, cat(&[&num(t.nr() as i64), b" live"]));
    title(ctx, out, b"Bot flood ignores", Some(&right));
    if t.nr() == 0 {
        empty_note(
            out,
            if rep.res.rvs("bot").is_some() {
                "that bot holds no ignore now"
            } else {
                "no bot holds an ignore now"
            },
            None,
        );
        return;
    }
    t.render(ctx, out);
    rule_line(ctx, out);
    line(
        out,
        RL_DIM,
        &[b"  flood clear <bot> <host|user|all> has a bot drop them"],
    );
}

/// flood clear (2.5.7, BF-3): sent to the bot, here or through the other
/// hubs.  C `render_flood_clear`.
fn render_flood_clear(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let subj = snp(
        200,
        cat(&[
            r.rvs("nick").unwrap_or(b"?"),
            b"  ",
            r.rvs("uuid").unwrap_or(b"?"),
        ]),
    );
    let hubs = r.rvi("hubs", 0);
    if !r.rvb("here") && hubs == 0 {
        line(
            out,
            RL_WARN,
            &[b" ", glyph(ctx, G_WARN), b" Flood clear not sent   ", &subj],
        );
        warn(
            ctx,
            out,
            b"it is not on this hub and no other hub could be asked: nothing was sent",
        );
        return;
    }
    ok(ctx, b"Flood clear sent", Some(&subj), out);
    let src = r.rvs("source").unwrap_or(b"?");
    let e = if src == b"all" {
        b"every ignore, and quiet mode ends".to_vec()
    } else {
        snp(200, cat(&[b"the ignores of ", src]))
    };
    effect(ctx, out, &e);
    let e = if r.rvb("here") {
        "it is connected to this hub: it drops them now and reports back".to_string()
    } else {
        format!(
            "it is not on this hub: {hubs} other hub{} asked to pass it on",
            if hubs == 1 { "" } else { "s" }
        )
    };
    effect(ctx, out, &snp(200, e.into_bytes()));
}

// ===========================================================================
// Peers and the mesh
// ===========================================================================
/// hub_hostport_format() into a `char[cap]`: "[v6]:port" when the host
/// holds a ':', else "host:port"; no host prints "?" (2.5.5 H4).
fn hostport(cap: usize, host: Option<&[u8]>, port: i64) -> Vec<u8> {
    snp(cap, crate::addr::hostport_bytes(host, port))
}

/// ip:port of a peer record, "[v6]:port" for IPv6 (2.5.5 H4).
fn addr_of(r: &Crec, cap: usize) -> Vec<u8> {
    hostport(cap, r.rv("ip"), r.rvi("port", 0))
}

fn peer_name(r: &Crec) -> &[u8] {
    r.rvs("name")
        .or_else(|| r.rvs("ip"))
        .or_else(|| r.rvs("uuid"))
        .unwrap_or(b"?")
}

fn peer_link(ctx: &Ctx, r: &Crec) -> Vec<u8> {
    let since = r.rvi("since", 0);
    let v = if r.rvb("up") {
        let sp = snp(32, span_since(ctx, since));
        cat(&[glyph(ctx, G_ON), b" up ", &sp])
    } else if since > 0 {
        let w = when(since, ctx.now);
        let sp = span(ctx.now.wrapping_sub(since));
        cat(&[
            glyph(ctx, G_ERR),
            b" down since ",
            &w,
            b" ",
            glyph(ctx, G_DOT),
            b" ",
            &sp,
        ])
    } else {
        cat(&[glyph(ctx, G_ERR), b" down"])
    };
    snp(96, v)
}

/// A hub's short name for a matrix column: the first 5 characters.
/// A mesh column head: the first `head` and the last `tail` characters of
/// `name`, or all of it when it has no more than head + tail.
fn mesh_head(name: &[u8], head: usize, tail: usize, cap: usize) -> Vec<u8> {
    let mut nc = 0;
    let mut i = 0;
    while i < name.len() {
        i += next_char(&name[i..]).0;
        nc += 1;
    }
    let head = if nc <= head + tail { nc } else { head };
    let mut out = Vec::new();
    let (mut i, mut c) = (0usize, 0usize);
    while i < name.len() {
        let l = next_char(&name[i..]).0;
        if (c < head || c + tail >= nc) && out.len() + l < cap {
            out.extend_from_slice(&name[i..i + l]);
        }
        i += l;
        c += 1;
    }
    out
}

struct MNode<'a> {
    uuid: &'a [u8],
    name: &'a [u8],
    shrt: Vec<u8>,
}

fn mesh_find(nodes: &[MNode], uuid: Option<&[u8]>) -> i32 {
    match uuid {
        Some(u) => nodes
            .iter()
            .position(|n| n.uuid == u)
            .map_or(-1, |p| p as i32),
        None => -1,
    }
}

/// Every hub a reply names: self / peer / hub records, then hubs only a
/// link names (at most 64).  C `mesh_nodes`.
fn mesh_nodes(rep: &Creply) -> Vec<MNode<'_>> {
    let mut nodes: Vec<MNode> = Vec::new();
    for r in &rep.r {
        if nodes.len() >= 64 {
            break;
        }
        if !r.is("self") && !r.is("peer") && !r.is("hub") {
            continue;
        }
        let Some(u) = r.rvs("uuid") else { continue };
        if mesh_find(&nodes, Some(u)) >= 0 {
            continue;
        }
        nodes.push(MNode {
            uuid: u,
            name: peer_name(r),
            shrt: Vec::new(),
        });
    }
    // hubs only a link names
    for r in &rep.r {
        if nodes.len() >= 64 {
            break;
        }
        if !r.is("link") {
            continue;
        }
        let Some(b) = r.rvs("b") else { continue };
        if mesh_find(&nodes, Some(b)) >= 0 {
            continue;
        }
        nodes.push(MNode {
            uuid: b,
            name: r.rvs("b_name").unwrap_or(b),
            shrt: Vec::new(),
        });
    }
    nodes
}

/// C usnprintf at `o` into a `cap`-byte buffer: what fits is written (whole
/// characters), the buffer ends there, the full length comes back.
fn csn_at(buf: &mut Vec<u8>, o: usize, cap: usize, text: &[u8]) -> usize {
    buf.truncate(o);
    let room = cap.saturating_sub(o).saturating_sub(1);
    let n = text.len().min(room);
    buf.extend_from_slice(&text[..if n < text.len() { utf8_cut(text, n) } else { n }]);
    text.len()
}

/// The hub layout as configured (every gossiped link, up or down) and how it
/// stands now (the up links): (parts the up links leave, layout, split,
/// partial).  C `mesh_topology`.
#[allow(clippy::needless_range_loop)] // the matrices are indexed both ways
fn mesh_topology(rep: &Creply) -> (usize, Vec<u8>, Vec<u8>, Vec<u8>, usize) {
    let nodes = mesh_nodes(rep);
    let nn = nodes.len();
    let mut conf = vec![[false; 64]; 64];
    let mut up = vec![[false; 64]; 64];
    let mut reported = [false; 64];
    for r in rep.r.iter().filter(|r| r.is("link")) {
        let (a, b) = (mesh_find(&nodes, r.rv("a")), mesh_find(&nodes, r.rv("b")));
        if a < 0 || b < 0 || a == b {
            continue;
        }
        let (a, b) = (a as usize, b as usize);
        reported[a] = true;
        conf[a][b] = true;
        conf[b][a] = true;
        if r.rv("state") == Some(b"up".as_slice()) {
            up[a][b] = true;
            up[b][a] = true;
        }
    }
    let mut deg = [0usize; 64];
    for a in 0..nn {
        for b in 0..nn {
            if conf[a][b] {
                deg[a] += 1;
            }
        }
    }
    let edges: usize = deg[..nn].iter().sum::<usize>() / 2;
    // configured links no end reports up (the matrix shows them down)
    let mut down = 0usize;
    for a in 0..nn {
        for b in a + 1..nn {
            down += usize::from(conf[a][b] && !up[a][b]);
        }
    }
    let comps = |g: &Vec<[bool; 64]>| -> (usize, [i32; 64]) {
        let mut seen = [-1i32; 64];
        let mut n = 0;
        for s0 in 0..nn {
            if seen[s0] >= 0 {
                continue;
            }
            let mut q = vec![s0];
            seen[s0] = n as i32;
            let mut qh = 0;
            while qh < q.len() {
                let x = q[qh];
                qh += 1;
                for y in 0..nn {
                    if seen[y] < 0 && g[x][y] {
                        seen[y] = n as i32;
                        q.push(y);
                    }
                }
            }
            n += 1;
        }
        (n, seen)
    };
    let (cparts, _) = comps(&conf);
    let (parts, comp) = comps(&up);
    let mut center: Option<usize> = None;
    let (mut d1, mut d2) = (0, 0);
    for a in 0..nn {
        if nn > 0 && deg[a] == nn - 1 {
            center = Some(a);
        }
        d1 += usize::from(deg[a] == 1);
        d2 += usize::from(deg[a] == 2);
    }
    let layout: Vec<u8> = if nn < 2 {
        b"a single hub".to_vec()
    } else if cparts > 1 {
        format!("{nn} hubs, not all linked as configured").into_bytes()
    } else if nn == 2 {
        b"a pair of hubs".to_vec()
    } else if edges == nn * (nn - 1) / 2 {
        format!("full mesh of {nn} hubs").into_bytes()
    } else if let (true, Some(c)) = (edges == nn - 1, center) {
        cat(&[b"star around ", nodes[c].name])
    } else if edges == nn - 1 && d1 == 2 && d2 == nn - 2 {
        format!("chain of {nn} hubs").into_bytes()
    } else if edges == nn - 1 {
        format!("tree of {nn} hubs").into_bytes()
    } else if edges == nn && d2 == nn {
        format!("ring of {nn} hubs").into_bytes()
    } else {
        format!("partial mesh of {nn} hubs").into_bytes()
    };
    let layout = snp(96, layout);
    const PCAP: usize = 96;
    let mut partial: Vec<u8> = Vec::new();
    let mut o = 0usize;
    let mut miss = 0;
    let mut listed = 0;
    for a in 0..nn {
        if reported[a] {
            continue;
        }
        if miss < 2 {
            // a name that does not fit whole (5 bytes stay free for " +64") is
            // left out and counted in the suffix, never cut
            let txt = cat(&[if miss > 0 { b", ".as_slice() } else { b"" }, nodes[a].name]);
            let w = csn_at(&mut partial, o, PCAP, &txt);
            if w + 5 <= PCAP - o {
                o += w;
                listed += 1;
            } else {
                partial.truncate(o);
            }
        }
        miss += 1;
    }
    if miss > listed {
        csn_at(
            &mut partial,
            o,
            PCAP,
            format!(" +{}", miss - listed).as_bytes(),
        );
    }
    const SCAP: usize = 256;
    let mut split: Vec<u8> = Vec::new();
    if parts > 1 {
        let mut o = csn_at(
            &mut split,
            0,
            SCAP,
            format!("split into {parts} parts:").as_bytes(),
        );
        // FM1-5: the first hub that does not fit ends the list, and " +N"
        // says how many were left out -- never a cut name, never a skipped
        // middle.  5 bytes stay free for " +64".
        let mut shown = 0usize;
        let mut full = o + 5 >= SCAP;
        'out: for c in 0..parts {
            let mut first = true;
            for a in 0..nn {
                if full {
                    break 'out;
                }
                if comp[a] != c as i32 {
                    continue;
                }
                let sep: &[u8] = if first {
                    if c > 0 { b" | " } else { b" " }
                } else {
                    b" "
                };
                let w = csn_at(&mut split, o, SCAP, &cat(&[sep, nodes[a].name]));
                if o + w + 5 >= SCAP {
                    split.truncate(o);
                    full = true;
                    break 'out;
                }
                o += w;
                first = false;
                shown += 1;
            }
        }
        // every hub is in exactly one part
        if full && nn > shown {
            csn_at(&mut split, o, SCAP, format!(" +{}", nn - shown).as_bytes());
        }
    }
    (parts, layout, split, partial, down)
}

#[allow(clippy::needless_range_loop)] // the matrix is indexed both ways
fn render_mesh(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let mut nodes = mesh_nodes(rep);
    let nn = nodes.len();
    if nn < 2 {
        return;
    }
    // Column heads: the first 5 characters of each name ("hub-" dropped: it
    // says nothing).  Names whose heads clash get their start plus their end,
    // with the shortest end that tells that group apart ("tnhub1".."tnhub5"
    // -> "tnhu1".."tnhu5"); if no end does, the group is numbered in list
    // order.
    let nm: Vec<&[u8]> = nodes
        .iter()
        .map(|n| {
            if n.name.len() > 4 && n.name[..4].eq_ignore_ascii_case(b"hub-") {
                &n.name[4..]
            } else {
                n.name
            }
        })
        .collect();
    let base: Vec<Vec<u8>> = nm.iter().map(|n| mesh_head(n, 5, 0, 32)).collect();
    let clash: Vec<bool> = (0..nn)
        .map(|i| (0..nn).any(|j| j != i && base[i] == base[j]))
        .collect();
    for i in 0..nn {
        nodes[i].shrt = base[i].clone();
    }
    let mut done = vec![false; nn];
    for i in 0..nn {
        if !clash[i] || done[i] {
            continue;
        }
        // the group of names whose heads are base[i]
        let grp: Vec<bool> = (0..nn).map(|j| clash[j] && base[j] == base[i]).collect();
        let pick = (1..=4).find_map(|k| {
            let cand: Vec<Vec<u8>> = (0..nn)
                .map(|j| {
                    if grp[j] {
                        mesh_head(nm[j], 5 - k, k, 32)
                    } else {
                        Vec::new()
                    }
                })
                .collect();
            let ok = (0..nn).filter(|&j| grp[j]).all(|j| {
                (0..nn).filter(|&m| m != j).all(|m| {
                    if grp[m] {
                        cand[j] != cand[m]
                    } else if !clash[m] {
                        cand[j] != base[m]
                    } else {
                        // FM1-2: another clash group's head: its settled short
                        // head when it is done, else its (unsettled) base
                        cand[j] != *if done[m] { &nodes[m].shrt } else { &base[m] }
                    }
                })
            });
            ok.then_some(cand)
        });
        let mut ord = 0;
        for j in (0..nn).filter(|&j| grp[j]) {
            done[j] = true;
            ord += 1;
            nodes[j].shrt = match &pick {
                Some(cand) => cand[j].clone(),
                None => loop {
                    let suffix = num(ord as i64);
                    let mut h = mesh_head(&base[j], 5usize.saturating_sub(suffix.len()), 0, 20);
                    h.extend_from_slice(&suffix);
                    if (0..nn)
                        .all(|m| m == j || &h != if done[m] { &nodes[m].shrt } else { &base[m] })
                    {
                        break h;
                    }
                    ord += 1;
                },
            };
        }
    }
    // cell[a][b]: 0 unknown, 1 up, 2 down
    let mut cell = vec![vec![0u8; nn]; nn];
    for r in rep.r.iter().filter(|r| r.is("link")) {
        let a = mesh_find(&nodes, r.rv("a"));
        let b = mesh_find(&nodes, r.rv("b"));
        if a < 0 || b < 0 {
            continue;
        }
        cell[a as usize][b as usize] = if r.rv("state") == Some(b"up") { 1 } else { 2 };
    }
    title(ctx, out, b"Mesh links", Some(b"as gossiped"));
    let nw = nodes
        .iter()
        .map(|n| str_width(n.name))
        .max()
        .unwrap_or(0)
        .max(0);
    // Whole names head the columns when they fit (each glyph centred under
    // its name); the short heads only when the terminal is too narrow.
    let fw = (nw + 2).max(6);
    let full = 3 + nw + 2 + fw * nn as i32 <= ctx.width;
    // a short head can be wider than 5 cells (CJK): its column grows to fit
    let cw: Vec<i32> = nodes
        .iter()
        .map(|n| {
            if full {
                fw
            } else {
                (str_width(&n.shrt) + 1).max(6)
            }
        })
        .collect();
    let tot: i32 = cw.iter().sum();
    let mut b = Sb::default();
    if 3 + nw + 2 + tot <= ctx.width {
        b.pad(3 + nw + 2);
        for (i, n) in nodes.iter().enumerate() {
            let x = b.w;
            b.a(if full { n.name } else { &n.shrt });
            b.pad(x + cw[i]);
        }
        b.emit(out, RL_HEAD);
        for a in 0..nn {
            b.a(b"   ");
            b.a(nodes[a].name);
            b.pad(3 + nw + 2);
            for c in 0..nn {
                let x = b.w;
                let w = str_width(nodes[c].name);
                b.pad(x + if full && w > 0 { (w - 1) / 2 } else { 2 });
                let g = if a == c {
                    G_DOT
                } else if cell[a][c] == 1 {
                    G_ON
                } else if cell[a][c] == 2 {
                    G_ERR
                } else {
                    G_UNKNOWN
                };
                b.a(glyph(ctx, g));
                b.pad(x + cw[c]);
            }
            b.emit(out, RL_NORMAL);
        }
        line(
            out,
            RL_DIM,
            &[
                b"  ",
                glyph(ctx, G_ON),
                b" link up   ",
                glyph(ctx, G_ERR),
                b" link down   ",
                glyph(ctx, G_UNKNOWN),
                b" not reported   ",
                glyph(ctx, G_DOT),
                b" self",
            ],
        );
    } else {
        for a in 0..nn {
            b.a(b"   ");
            b.a(nodes[a].name);
            b.pad(3 + nw + 2);
            let mut any = false;
            for pass in 1..=2u8 {
                let mut first = true;
                for c in 0..nn {
                    if c == a || cell[a][c] != pass {
                        continue;
                    }
                    let pre: &[u8] = if first {
                        if pass == 1 {
                            b"up: "
                        } else if any {
                            b"  down: "
                        } else {
                            b"down: "
                        }
                    } else {
                        b" "
                    };
                    b.a(&cat(&[pre, &nodes[c].shrt]));
                    first = false;
                    any = true;
                }
            }
            if !any {
                b.a(b"(not reported)");
            }
            b.emit(out, RL_NORMAL);
        }
    }
}

fn render_peer_list(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let conf = rep.res.rvi("configured", 0);
    let up = rep.res.rvi("up", 0);
    let dot = glyph(ctx, G_DOT);
    let right = snp(
        96,
        cat(&[
            &num(conf),
            b" configured ",
            dot,
            b" ",
            &num(up),
            b" up ",
            dot,
            b" ",
            &num(conf.wrapping_sub(up)),
            b" down",
        ]),
    );
    title(ctx, out, b"Linked hubs", Some(&right));
    const COLS: [Col; 11] = [
        col("#", b'R', 1),
        col("NAME", b'L', 1),
        col("ADDRESS", b'L', 1),
        col("UUID", b'L', 2),
        col("CODE", b'L', 2),
        col("VERSION", b'L', 2),
        col("UPTIME", b'L', 2),
        col("CRON", b'L', 1),
        col("BOTS", b'R', 1),
        col("LINK", b'L', 1),
        col("FROM", b'L', 2),
    ];
    let mut t = Tbl::new(&COLS, -1, 1, 1);
    let mut peers = 0;
    // The hub this console is on: first, in the same columns, its LINK saying so.
    if let Some(r) = rep.r.iter().find(|r| r.is("self")) {
        // the address others dial: the looked-up public one before a bind
        let ip = r.rvs("public").or_else(|| r.rv("bind_ip"));
        let addr = hostport(96, ip, r.rvi("port", 0));
        let bots = snp(16, num(r.rvi("bots", 0)));
        let link = snp(64, cat(&[glyph(ctx, G_DOT), b" this hub"]));
        let upt = snp(32, span_since(ctx, r.rvi("started", 0)));
        let cron = cron_word(r);
        let cells = [
            Some(&b""[..]),
            Some(peer_name(r)),
            Some(&addr),
            r.rv("uuid"),
            r.rv("base"),
            r.rv("ver"),
            Some(&upt),
            Some(&cron),
            Some(&bots),
            Some(&link),
            None,
        ];
        t.row(ctx, RL_NORMAL, Some(b"self"), &cells);
    }
    for r in &rep.r {
        if !r.is("peer") {
            continue;
        }
        peers += 1;
        let nn = snp(16, num(r.rvi("n", 0)));
        let addr = addr_of(r, 96);
        let bots = if r.rv("bots").is_some() {
            snp(16, num(r.rvi("bots", 0)))
        } else {
            Vec::new()
        };
        let link = peer_link(ctx, r);
        let upt = snp(32, span_since(ctx, r.rvi("started", 0)));
        let from = match (r.rvs("remote_ip"), r.rvs("ip")) {
            (Some(a), Some(b)) if a != b => Some(a),
            _ => None,
        };
        let cron = cron_word(r);
        let cells = [
            Some(nn.as_slice()),
            r.rvs("name"),
            Some(&addr),
            r.rv("uuid"),
            r.rv("base"),
            r.rv("ver"),
            Some(&upt),
            Some(&cron),
            Some(&bots),
            Some(&link),
            from,
        ];
        let isup = r.rvb("up");
        let right: &[u8] = if isup { b"up" } else { b"down" };
        t.row(
            ctx,
            if isup { RL_NORMAL } else { RL_WARN },
            Some(right),
            &cells,
        );
    }
    if t.nr() > 0 {
        t.render(ctx, out);
    }
    if peers == 0 {
        empty_note(
            out,
            "no other hubs linked: this hub runs alone",
            Some("hub add <ip|host> <port> <uuid> <name|-> <key>"),
        );
    }
    if conf == 0 {
        return;
    }
    flines_add(out, RL_NORMAL, b"");
    render_mesh(ctx, rep, out);
    // health: the layout, whether the up links hold it together, the issues
    let mut issues = rep.r.iter().filter(|r| r.is("issue")).count();
    let (parts, layout, split, partial, down) = mesh_topology(rep);
    if parts > 1 {
        issues += 1;
    }
    // a direct outage is an issue record already; one between other hubs is not
    let far_down = issues == 0 && down > 0;
    if far_down {
        issues += 1;
    }
    flines_add(out, RL_NORMAL, b"");
    if issues == 0 {
        let h = snp(
            192,
            cat(&[
                glyph(ctx, G_ON),
                b" healthy ",
                glyph(ctx, G_DASH),
                b" ",
                &layout,
                b", every configured link up, no unknown hubs",
            ]),
        );
        title(ctx, out, b"Health", Some(&h));
        if !partial.is_empty() {
            line(
                out,
                RL_DIM,
                &[b"  partial view: ", &partial, b" reported no links yet"],
            );
        }
        return;
    }
    let h = snp(
        160,
        cat(&[
            glyph(ctx, G_WARN),
            b" ",
            &num(issues),
            b" issue",
            pl(issues as i64),
            b" ",
            glyph(ctx, G_DOT),
            b" ",
            &layout,
        ]),
    );
    title(ctx, out, b"Health", Some(&h));
    if parts > 1 {
        line(out, RL_WARN, &[b"  ", glyph(ctx, G_WARN), b" ", &split]);
    }
    if far_down {
        line(
            out,
            RL_WARN,
            &[
                b"  ",
                glyph(ctx, G_WARN),
                b" ",
                &num(down),
                b" configured link",
                if down == 1 { b" is" } else { b"s are" },
                b" down between other hubs ",
                glyph(ctx, G_DASH),
                b" see the matrix above",
            ],
        );
    }
    if !partial.is_empty() {
        line(
            out,
            RL_DIM,
            &[b"  partial view: ", &partial, b" reported no links yet"],
        );
    }
    let wg = glyph(ctx, G_WARN);
    for r in rep.r.iter().filter(|r| r.is("issue")) {
        let kind = r.rv("kind").unwrap_or(b"");
        if kind == b"peer_down" {
            let since = r.rvi("since", 0);
            if since > 0 {
                let w = when(since, ctx.now);
                line(
                    out,
                    RL_WARN,
                    &[
                        b"  ",
                        wg,
                        b" ",
                        peer_name(r),
                        b" is down ",
                        glyph(ctx, G_DASH),
                        b" no link from this hub since ",
                        &w,
                    ],
                );
            } else {
                line(
                    out,
                    RL_WARN,
                    &[
                        b"  ",
                        wg,
                        b" ",
                        peer_name(r),
                        b" is down ",
                        glyph(ctx, G_DASH),
                        b" no link from this hub since it started",
                    ],
                );
            }
        } else if kind == b"clock_skew" {
            let ms = r.rvi("skew_ms", 0);
            let secs = num(ms.saturating_abs() / 1000);
            line(
                out,
                RL_WARN,
                &[
                    b"  ",
                    wg,
                    b" ",
                    peer_name(r),
                    b"'s clock is ",
                    &secs,
                    b" s ",
                    if ms > 0 { b"ahead of" } else { b"behind" },
                    b" this hub's ",
                    glyph(ctx, G_DASH),
                    b" check the host clock of the one that is wrong",
                ],
            );
        } else if kind == b"unknown_hub" {
            line(
                out,
                RL_WARN,
                &[
                    b"  ",
                    wg,
                    b" ",
                    r.rvs("via_name").or_else(|| r.rv("via")).unwrap_or(b"?"),
                    b" links to ",
                    r.rvs("name").or_else(|| r.rv("uuid")).unwrap_or(b"?"),
                    b", which this hub has not configured",
                ],
            );
        } else {
            line(out, RL_WARN, &[b"  ", wg, b" ", &r.line]);
        }
    }
}

/// The pieces of a comma list as C's `for (p = ol; *p;)` walk sees them: a
/// trailing empty piece is not one.
fn comma_pieces(ol: &[u8]) -> Vec<&[u8]> {
    let mut v: Vec<&[u8]> = ol.split(|&b| b == b',').collect();
    if ol.is_empty() || ol.ends_with(b",") {
        v.pop();
    }
    v
}

/// hub del's preview (peer.refs): the hub, the hubs that link to it, the bots
/// whose hub list holds it, and what to run where.  ui.rs asks the question
/// after it.
fn render_peer_refs(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let Some(t) = rep.r.iter().find(|x| x.is("peer")) else {
        return;
    };
    let tn = peer_name(t);
    let up = t.rvb("up");
    let ttl = snp(160, cat(&[b"Hub ", tn]));
    let v = snp(
        160,
        cat(&[
            glyph(ctx, if up { G_ON } else { G_ERR }),
            b" link ",
            if up { b"up" } else { b"down" },
        ]),
    );
    title(ctx, out, &ttl, Some(&v));
    const L: i32 = 12;
    card(
        out,
        L,
        "uuid",
        t.rvs("uuid").unwrap_or(glyph(ctx, G_DASH)),
        RL_NORMAL,
    );
    // a 253-byte name and its port do not fit 160 bytes
    card(
        out,
        L,
        "address",
        &addr_of(t, crate::consts::HUB_HOSTPORT_MAX),
        RL_NORMAL,
    );
    card(
        out,
        L,
        "fingerprint",
        t.rvs("fp").unwrap_or(b"(no key)"),
        RL_NORMAL,
    );

    let (mut hrefs, mut hunrep, mut brefs, mut bunrep) = (0i64, 0i64, 0i64, 0i64);
    for r in &rep.r {
        if r.is("hubref") && !r.rvb("self") {
            hrefs += 1;
        } else if r.is("hubunrep") {
            hunrep += 1;
        } else if r.is("botref") {
            brefs += 1;
        } else if r.is("botunrep") {
            bunrep += 1;
        }
    }
    line(out, RL_NORMAL, &[b""]);
    if hrefs == 0 && hunrep == 0 && brefs == 0 && bunrep == 0 {
        line(
            out,
            RL_NORMAL,
            &[b"  No other hub links to ", tn, b" and no bot lists it."],
        );
        return;
    }
    let dot = glyph(ctx, G_DOT);

    // hubs
    let ttl = snp(160, cat(&[b"Hubs that link to ", tn]));
    let mut v = format!("{} of {} hubs", hrefs + 1, rep.res.rvi("hubs", 0)).into_bytes();
    if hunrep > 0 {
        v = cat(&[&v, b" ", dot, format!(" {hunrep} not reported").as_bytes()]);
    }
    let v = snp(160, v);
    title(ctx, out, &ttl, Some(&v));
    const HCOLS: [Col; 3] = [
        col("HUB", b'L', 1),
        col("LINK", b'L', 1),
        col("TO DO", b'L', 2),
    ];
    let mut ht = Tbl::new(&HCOLS, -1, 0, 2);
    for r in rep.r.iter().filter(|r| r.is("hubref")) {
        let up = r.rvs("state") == Some(b"up");
        let lk = snp(
            32,
            cat(&[
                glyph(ctx, if up { G_ON } else { G_ERR }),
                b" ",
                if up { b"up" } else { b"down" },
            ]),
        );
        let todo = if r.rvb("self") {
            snp(256, b"this hub: unlinked when you answer y".to_vec())
        } else {
            snp(
                256,
                cat(&[
                    b"hub del ",
                    tn,
                    b" on ",
                    r.rv("name").unwrap_or(b"?"),
                    if up {
                        b""
                    } else {
                        b" (link configured, down now)"
                    },
                ]),
            )
        };
        let cells = [r.rv("name"), Some(lk.as_slice()), Some(todo.as_slice())];
        ht.row(ctx, if up { RL_NORMAL } else { RL_WARN }, None, &cells);
    }
    ht.render(ctx, out);
    if hunrep > 0 {
        let mut o: Vec<u8> = Vec::new();
        for r in rep.r.iter().filter(|r| r.is("hubunrep")) {
            if !o.is_empty() {
                o.extend_from_slice(b", ");
            }
            o.extend_from_slice(r.rv("name").unwrap_or(b"?"));
        }
        line(
            out,
            RL_DIM,
            &[
                b"  not reported: ",
                &o,
                b" (their links never reached this hub)",
            ],
        );
    }

    // bots
    line(out, RL_NORMAL, &[b""]);
    let ttl = snp(160, cat(&[b"Bots that list ", tn]));
    let mut v = format!("{brefs} of {} bots", rep.res.rvi("bots", 0)).into_bytes();
    if bunrep > 0 {
        v = cat(&[&v, b" ", dot, format!(" {bunrep} not reported").as_bytes()]);
    }
    let v = snp(160, v);
    title(ctx, out, &ttl, Some(&v));
    const BCOLS: [Col; 4] = [
        col("BOT", b'L', 1),
        col("NOW", b'L', 1),
        col("ITS OTHER HUBS", b'L', 2),
        col("TO DO", b'L', 2),
    ];
    let mut bt = Tbl::new(&BCOLS, -1, 0, 2);
    let mut unknown = false;
    for r in rep.r.iter().filter(|r| r.is("botref")) {
        let now = if r.rvs("on").is_some() {
            snp(
                96,
                cat(&[glyph(ctx, G_ON), b" on ", r.rv("on_name").unwrap_or(b"?")]),
            )
        } else if r.rvi("seen", 0) > 0 {
            let sp = snp(32, span(ctx.now - r.rvi("seen", 0)));
            snp(96, cat(&[glyph(ctx, G_OFF), b" offline ", &sp]))
        } else {
            snp(96, cat(&[glyph(ctx, G_OFF), b" offline"]))
        };
        let ol = r.rvs("others").unwrap_or(b"");
        let mut o: Vec<u8> = Vec::new();
        for p in comma_pieces(ol) {
            if !o.is_empty() {
                o.push(b' ');
            }
            if p.first() == Some(&b'?') {
                o.extend_from_slice(&p[1..]);
                o.extend_from_slice(b" (?)");
                unknown = true;
            } else {
                o.extend_from_slice(p);
            }
        }
        let stranded = ol.is_empty();
        let todo = if stranded {
            snp(
                160,
                cat(&[glyph(ctx, G_ERR), b" add another hub first (+hub)"]),
            )
        } else {
            snp(
                160,
                cat(&[b"-hub ", r.rvs("addr").unwrap_or(b"<its address for it>")]),
            )
        };
        let nk = r.rvs("nick").or_else(|| r.rv("uuid"));
        let others: &[u8] = if stranded { b"none" } else { &o };
        let cells = [
            nk,
            Some(now.as_slice()),
            Some(others),
            Some(todo.as_slice()),
        ];
        bt.row(
            ctx,
            if stranded { RL_WARN } else { RL_NORMAL },
            None,
            &cells,
        );
    }
    if bt.nr() > 0 {
        bt.render(ctx, out);
    } else {
        line(out, RL_NORMAL, &[b"  (no bot lists it)"]);
    }
    if bunrep > 0 {
        let mut o: Vec<u8> = Vec::new();
        for r in rep.r.iter().filter(|r| r.is("botunrep")) {
            if !o.is_empty() {
                o.extend_from_slice(b", ");
            }
            o.extend_from_slice(r.rvs("nick").or_else(|| r.rv("uuid")).unwrap_or(b"?"));
        }
        line(
            out,
            RL_DIM,
            &[
                b"  not reported: ",
                &o,
                b" (no hub list from them: an older build, or not connected since)",
            ],
        );
    }
    let warn = glyph(ctx, G_WARN);
    for r in rep.r.iter().filter(|r| r.is("botref")) {
        let nk = r.rvs("nick").or_else(|| r.rv("uuid")).unwrap_or(b"?");
        match r.rvs("others") {
            None => line(
                out,
                RL_WARN,
                &[
                    b"  ",
                    warn,
                    b" ",
                    nk,
                    b" lists no other hub: without ",
                    tn,
                    b" it cannot connect at all.",
                ],
            ),
            Some(ol)
                if r.rvs("on_uuid").is_some()
                    && t.rvs("uuid").is_some()
                    && r.rv("on_uuid") == t.rv("uuid") =>
            {
                let cnt = ol.iter().filter(|&&b| b == b',').count() + 1;
                let mut o: Vec<u8> = Vec::new();
                for (i, p) in comma_pieces(ol).into_iter().enumerate() {
                    let k = i + 1;
                    o.extend_from_slice(if k == 1 {
                        b"".as_slice()
                    } else if k == cnt {
                        b" or "
                    } else {
                        b", "
                    });
                    o.extend_from_slice(if p.first() == Some(&b'?') { &p[1..] } else { p });
                }
                line(
                    out,
                    RL_WARN,
                    &[
                        b"  ",
                        warn,
                        b" ",
                        nk,
                        b" is on ",
                        tn,
                        b" now: after its -hub it moves to ",
                        &o,
                        b".",
                    ],
                );
            }
            Some(_) => {}
        }
    }
    if unknown {
        line(
            out,
            RL_DIM,
            &[b"  (?) a hub this hub has no key for, shown by the address the bot uses"],
        );
    }
}

fn render_peer_show(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let Some(r) = rep.r.iter().find(|x| x.is("peer")) else {
        return;
    };
    let dot = glyph(ctx, G_DOT);
    let t = snp(96, cat(&[b"Hub ", peer_name(r)]));
    let link = peer_link(ctx, r);
    title(ctx, out, &t, Some(&link));
    const L: i32 = 12;
    card(out, L, "#", &snp(512, num(r.rvi("n", 0))), RL_NORMAL);
    card(
        out,
        L,
        "uuid",
        r.rvs("uuid").unwrap_or(glyph(ctx, G_DASH)),
        RL_NORMAL,
    );
    let a = addr_of(r, crate::consts::HUB_HOSTPORT_MAX);
    let v = match r.rvs("remote_ip") {
        Some(ri) => cat(&[&a, b" (configured) ", dot, b" seen from ", ri]),
        None => cat(&[&a, b" (configured)"]),
    };
    card(out, L, "address", &snp(512, v), RL_NORMAL);
    // 2.5.6: a host name's last lookup (looked up again on every dial)
    if r.rvb("named") {
        let res = r.rvs("resolved");
        if let Some(res) = res {
            let mut q = Vec::new();
            for &ch in res {
                if ch == b',' {
                    q.extend_from_slice(b", ");
                } else {
                    q.push(ch);
                }
            }
            let w = snp(48, when(r.rvi("resolved_at", 0), ctx.now));
            let v = cat(&[&q, b" ", dot, b" ", &w]);
            card(out, L, "resolved", &snp(512, v), RL_NORMAL);
        }
        if let Some(e) = r.rvs("resolve_err") {
            let w = snp(48, when(r.rvi("resolve_err_at", 0), ctx.now));
            let v = cat(&[e, b" ", dot, b" ", &w]);
            card(
                out,
                L,
                if res.is_some() { "" } else { "resolved" },
                &snp(512, v),
                RL_WARN,
            );
        } else if res.is_none() {
            card(
                out,
                L,
                "resolved",
                b"not looked up yet (at the next connection attempt)",
                RL_DIM,
            );
        }
    }
    let mut sb = Sb::default();
    sb.a(r.rvs("ver").unwrap_or(b"unknown version"));
    if let Some(base) = r.rvs("base") {
        sb.a(&cat(&[b" ", dot, b" code ", base]));
    }
    if r.rvi("started", 0) > 0 {
        let a = snp(48, dur3(ctx.now.wrapping_sub(r.rvi("started", 0))));
        sb.a(&cat(&[b" ", dot, b" up ", &a]));
    }
    card(out, L, "version", &sb.p, RL_NORMAL);
    sb.reset();
    // the 88-character key on one unbroken line, as the self card (D10)
    if let Some(k) = r.rvs("key") {
        card(out, L, "public key", k, RL_NORMAL);
    }
    card(
        out,
        L,
        "fingerprint",
        r.rvs("fp").unwrap_or(b"(no key)"),
        RL_NORMAL,
    );
    if let Some(nid) = r.rvs("net_id") {
        let sealed = r.rvs("net_state") == Some(b"sealed".as_slice());
        let st: &[u8] = if sealed { b"sealed" } else { b"provisional" };
        let v = cat(&[nid, b" ", glyph(ctx, G_DOT), b" ", st]);
        card(out, L, "network id", &snp(512, v), RL_NORMAL);
    } else {
        card(
            out,
            L,
            "network id",
            b"not reported (it reports one on its link)",
            RL_DIM,
        );
    }
    let since = r.rvi("since", 0);
    if r.rvb("up") {
        let a = when(since, ctx.now);
        let b = span(ctx.now.wrapping_sub(since));
        sb.a(&cat(&[b"up since ", &a, b" ", dot, b" ", &b]));
    } else if since > 0 {
        let a = when(since, ctx.now);
        sb.a(&cat(&[b"down since ", &a]));
    } else {
        sb.a(b"down");
    }
    if r.rvi("gossip", 0) > 0 {
        let a = span(ctx.now.wrapping_sub(r.rvi("gossip", 0)));
        sb.a(&cat(&[b" ", dot, b" last gossip ", &a, b" ago"]));
    }
    card(
        out,
        L,
        "link",
        &sb.p,
        if r.rvb("up") { RL_NORMAL } else { RL_WARN },
    );
    sb.reset();
    if r.rv("skew_ms").is_some() {
        // 2.5.7: its clock against this hub's
        let ms = r.rvi("skew_ms", 0);
        let a = ms.saturating_abs();
        let mut v = cat(&[
            if ms < 0 { b"-" } else { b"+" },
            &num(a / 1000),
            b".",
            &num((a % 1000) / 100),
            b" s ",
            if a < 1000 {
                b"in step".as_slice()
            } else if ms > 0 {
                b"ahead of this hub"
            } else {
                b"behind this hub"
            },
        ]);
        if r.rvb("skew_warn") {
            v.extend_from_slice(&cat(&[
                b" ",
                glyph(ctx, G_DOT),
                b" warning above 30 s, clears below 20 s",
            ]));
        }
        card(
            out,
            L,
            "clock",
            &snp(512, v),
            if r.rvb("skew_warn") {
                RL_WARN
            } else {
                RL_NORMAL
            },
        );
    }
    if r.rv("bots").is_some() {
        sb.a(&num(r.rvi("bots", 0)));
        if let Some(bl) = r.rvs("bots_list") {
            sb.a(b" (");
            for &ch in bl {
                if ch == b',' {
                    sb.a(b", ");
                } else {
                    sb.a(&[ch]);
                }
            }
            sb.a(b")");
        }
        card(out, L, "bots", &sb.p, RL_NORMAL);
        sb.reset();
    }
    for l in rep.r.iter().filter(|x| x.is("link")) {
        if !sb.p.is_empty() {
            sb.a(&cat(&[b" ", dot, b" "]));
        }
        let lu = l.rv("state") == Some(b"up");
        sb.a(&cat(&[
            l.rvs("b_name").or_else(|| l.rv("b")).unwrap_or(b"?"),
            b" ",
            glyph(ctx, if lu { G_ON } else { G_ERR }),
        ]));
    }
    let its: &[u8] = if sb.p.is_empty() {
        b"(not reported)"
    } else {
        &sb.p
    };
    card(out, L, "its links", its, RL_NORMAL);
    const KNOWN: &[&str] = &[
        "n",
        "uuid",
        "name",
        "ip",
        "port",
        "remote_ip",
        "up",
        "since",
        "base",
        "ver",
        "started",
        "bots",
        "fp",
        "bots_list",
        "gossip",
        "key",
        "net_id",
        "net_state",
        "skew_ms",
        "skew_warn",
        "named",
        "resolved",
        "resolved_at",
        "resolve_err",
        "resolve_err_at",
    ];
    unknown_keys(ctx, out, r, KNOWN, L);
}

// ===========================================================================
// This hub
// ===========================================================================
fn render_hub_show(ctx: &Ctx, h: &Crec, out: &mut Flines) {
    let dot = glyph(ctx, G_DOT);
    let arrow = glyph(ctx, G_ARROW);
    let t = snp(96, cat(&[b"Hub ", h.rv("name").unwrap_or(b"?")]));
    let a = snp(48, dur3(ctx.now.wrapping_sub(h.rvi("started", ctx.now))));
    let right = snp(64, cat(&[glyph(ctx, G_ON), b" up ", &a]));
    title(ctx, out, &t, Some(&right));
    const L: i32 = 12;
    card(
        out,
        L,
        "uuid",
        h.rvs("uuid").unwrap_or(glyph(ctx, G_DASH)),
        RL_NORMAL,
    );
    let a = when(h.rvi("started", 0), ctx.now);
    let v = cat(&[
        h.rv("ver").unwrap_or(b"?"),
        b" ",
        dot,
        b" code ",
        h.rv("base").unwrap_or(b"?"),
        b" ",
        dot,
        b" started ",
        &a,
    ]);
    card(out, L, "version", &snp(512, v), RL_NORMAL);
    // host:port as "[v6]:port" for IPv6 (2.5.5 H4)
    let hp = hostport(
        crate::consts::HUB_HOSTPORT_MAX,
        h.rv("bind_ip"),
        h.rvi("port", 0),
    );
    let v = if h.rvs("pending_bind_ip").is_some() || h.rvs("pending_port").is_some() {
        let hp2 = hostport(
            crate::consts::HUB_HOSTPORT_MAX,
            h.rvs("pending_bind_ip").or_else(|| h.rv("bind_ip")),
            h.rvi("pending_port", h.rvi("port", 0)),
        );
        cat(&[&hp, b" ", arrow, b" ", &hp2, b" after restart"])
    } else {
        hp
    };
    let mut v = snp(512, v);
    if let Some(b6) = h.rvs("bind_ip6") {
        // the second, IPv6-only listener (2.5.5 H4)
        let hp2 = hostport(crate::consts::HUB_HOSTPORT_MAX, Some(b6), h.rvi("port", 0));
        v = snp(512, cat(&[&v, b" ", dot, b" ", &hp2]));
    }
    if let Some(p6) = h.rvs("pending_bind_ip6") {
        v = snp(512, cat(&[&v, b" (bindip6 ", p6, b" after restart)"]));
    }
    card(out, L, "listening", &v, RL_NORMAL);
    if let Some(p) = h.rvs("public") {
        let a2 = when(h.rvi("public_at", 0), ctx.now);
        let hp = hostport(crate::consts::HUB_HOSTPORT_MAX, Some(p), h.rvi("port", 0));
        let v = cat(&[&hp, b" ", dot, b" looked up ", &a2]);
        card(out, L, "public", &snp(512, v), RL_NORMAL);
    }
    // the 88-character key on one unbroken line (D10)
    card(
        out,
        L,
        "public key",
        h.rvs("key").unwrap_or(glyph(ctx, G_DASH)),
        RL_NORMAL,
    );
    card(
        out,
        L,
        "fingerprint",
        h.rvs("fp").unwrap_or(glyph(ctx, G_DASH)),
        RL_NORMAL,
    );
    let v = cat(&[b"ssh-ed25519 ", h.rvs("ssh_fp").unwrap_or(b"?")]);
    card(out, L, "ssh host key", &snp(512, v), RL_NORMAL);
    if let Some(nid) = h.rvs("net_id") {
        // 2.5.5: sealed never changes; provisional waits on every hub
        let sealed = h.rvs("net_state") == Some(b"sealed".as_slice());
        let st: &[u8] = if sealed {
            b"sealed"
        } else {
            b"provisional (seals once every linked hub agrees)"
        };
        let v = cat(&[nid, b" ", dot, b" ", st]);
        card(out, L, "network id", &snp(512, v), RL_NORMAL);
    } else {
        card(
            out,
            L,
            "network id",
            b"none yet (set when the first bot or hub links)",
            RL_DIM,
        );
    }
    // direct links (with the total only when some are down), then the mesh
    let (pu, pt) = (h.rvi("peers_up", 0), h.rvi("peers", 0));
    let mut v = if pu == pt {
        cat(&[&num(pu), b" linked"])
    } else {
        cat(&[&num(pu), b" / ", &num(pt), b" linked"])
    };
    if h.rv("hubs").is_some() {
        v.extend_from_slice(&cat(&[
            b" ",
            dot,
            b" ",
            &num(h.rvi("hubs_up", 0)),
            b" / ",
            &num(h.rvi("hubs", 0)),
            b" on the network",
        ]));
    }
    card(out, L, "hubs", &v, RL_NORMAL);
    let v = cat(&[
        &num(h.rvi("bots_here", 0)),
        b" here ",
        dot,
        b" ",
        &num(h.rvi("bots_online", 0)),
        b" / ",
        &num(h.rvi("bots", 0)),
        b" on the network",
    ]);
    card(out, L, "bots", &v, RL_NORMAL);
    if h.rvi("bots_held", 0) > 0 {
        let v = cat(&[
            &num(h.rvi("bots_held", 0)),
            b" here dial a hub this network does not know: config held",
        ]);
        card(out, L, "held", &v, RL_NORMAL);
    }
    let ap = h.rvi("autopurge", 0);
    let v = if ap > 0 {
        cat(&[b"tombstones older than ", &num(ap), b" days, daily"])
    } else {
        b"off (hub purge clears tombstones by hand)".to_vec()
    };
    card(out, L, "autopurge", &v, RL_NORMAL);
    let b = bytes(h.rvi("log_size", 0) as u64);
    let v = cat(&[
        b"file ",
        level_name(h.rvi("log_file", 0)),
        b" (limit ",
        &b,
        b") ",
        dot,
        b" console ",
        level_name(h.rvi("log_console", 0)),
    ]);
    card(out, L, "log", &v, RL_NORMAL);
    let v = cat(&[
        b"hubs: hub add ",
        glyph(ctx, G_ELL),
        b" <key>   ",
        dot,
        b"   bots: +hub host:port <key>",
    ]);
    card(out, L, "give to", &v, RL_DIM);
    // 2.5.7: standing warnings, only while true
    if !h.rvb("opt_h") {
        card(
            out,
            L,
            "warning",
            b"option h is off: any single bot can create admins, opers, usermasks and channels \
              for the whole network (option set h)",
            RL_WARN,
        );
    }
    if h.rv("clock_off_ms").is_some() {
        let ms = h.rvi("clock_off_ms", 0);
        let v = cat(&[
            b"this hub's clock is about ",
            &num(ms.saturating_abs() / 1000),
            b" s ",
            if ms > 0 { b"ahead of" } else { b"behind" },
            b" most linked hubs: console changes are refused until it is fixed (hub stats)",
        ]);
        card(out, L, "warning", &snp(512, v), RL_WARN);
    }
    const KNOWN: &[&str] = &[
        "opt_h",
        "clock_off_ms",
        "name",
        "uuid",
        "ver",
        "base",
        "started",
        "bind_ip",
        "bind_ip6",
        "pending_bind_ip6",
        "port",
        "pending_bind_ip",
        "pending_port",
        "public",
        "public_at",
        "key",
        "fp",
        "ssh_fp",
        "net_id",
        "net_state",
        "bots_held",
        "peers_up",
        "peers",
        "hubs_up",
        "hubs",
        "bots_here",
        "bots_online",
        "bots",
        "autopurge",
        "log_file",
        "log_console",
        "log_size",
    ];
    unknown_keys(ctx, out, h, KNOWN, L);
}

fn render_hub_settings(ctx: &Ctx, h: &Crec, out: &mut Flines) {
    title(
        ctx,
        out,
        b"Hub settings",
        Some(b"hub set <setting> <value>"),
    );
    const COLS: [Col; 3] = [
        col("SETTING", b'L', 1),
        col("CURRENT", b'L', 1),
        col("MEANING", b'L', 2),
    ];
    let mut t = Tbl::new(&COLS, -1, 0, 1);
    let port = snp(16, num(h.rvi("pending_port", h.rvi("port", 0))));
    let d = h.rvi("autopurge", 0);
    let ap = if d > 0 {
        snp(32, cat(&[&num(d), b" days"]))
    } else {
        b"off".to_vec()
    };
    let bindip = h.rvs("pending_bind_ip").or_else(|| h.rv("bind_ip"));
    let b6: &[u8] = h
        .rvs("pending_bind_ip6")
        .or_else(|| h.rvs("bind_ip6"))
        .unwrap_or(b"off");
    let rows: [[Option<&[u8]>; 3]; 6] = [
        [
            Some(b"name"),
            h.rv("name"),
            Some(b"this hub's name (A-Z a-z 0-9 . _ -, 1-63)"),
        ],
        [
            Some(b"bindip"),
            bindip,
            Some(b"address to listen on (restart)"),
        ],
        [
            Some(b"bindip6"),
            Some(b6),
            Some(b"a second, IPv6-only address beside an IPv4 bindip (restart)"),
        ],
        [
            Some(b"port"),
            Some(&port),
            Some(b"port to listen on (restart)"),
        ],
        [
            Some(b"pubkey"),
            h.rv("fp"),
            Some(b"re-store the public key (must match the private key)"),
        ],
        [
            Some(b"autopurge"),
            Some(&ap),
            Some(b"purge tombstones older than <days> daily (0 = off)"),
        ],
    ];
    for r in &rows {
        t.row(ctx, RL_NORMAL, None, r);
    }
    t.render(ctx, out);
    line(
        out,
        RL_DIM,
        &[b"  cron: each hub's keepalive crontab line (hub list CRON column); help hub set"],
    );
    hint(
        out,
        b"hub set ssh | hub set conn \xc2\xb7 hub set <#|uuid|name> key <key> \xc2\xb7 hub set <#|uuid|name> address <ip|host> [<port>] \xc2\xb7 hub set cron <global|#|uuid|name> <on|off>",
    );
}

/// hub set ssh / hub set conn: this hub's connection limits.  ok|hub.show
/// with group=ssh|conn and, per setting, <name>=<value> and
/// <name>_def=<built-in>.
const LIMIT_ROWS: [(&str, &str, &str); 14] = [
    (
        "ssh",
        "preauth",
        "SSH logins in progress, all addresses (1-64)",
    ),
    (
        "ssh",
        "preauthip",
        "SSH logins in progress from one address (1 to preauth)",
    ),
    ("ssh", "sessions", "open consoles (1-32)"),
    (
        "ssh",
        "grace",
        "seconds from connect to a running console (5-120)",
    ),
    (
        "ssh",
        "authtries",
        "refused keys before a connection is dropped (1-6)",
    ),
    (
        "ssh",
        "idle",
        "seconds without a keystroke before the console closes (60-86400)",
    ),
    (
        "ssh",
        "authfail",
        "refused SSH logins per address, N:S, then blocked",
    ),
    (
        "ssh",
        "connect",
        "new SSH connections per address, N:S, then blocked",
    ),
    (
        "ssh",
        "block",
        "seconds blocked; doubles per repeat within 24 h, up to 24 h (30-86400)",
    ),
    (
        "ssh",
        "cmdrate",
        "console commands per session, N:S; more are queued, not dropped",
    ),
    (
        "conn",
        "perip",
        "connections at once from one address, bots, hubs and SSH (2-64)",
    ),
    (
        "conn",
        "churn",
        "new connections per address, N:S[:B], then blocked B seconds",
    ),
    (
        "conn",
        "authfail",
        "failed logins per address, N:S[:B], then blocked B seconds",
    ),
    (
        "conn",
        "startups",
        "logins in progress, S:R[:F]: from S, unknown addresses refused R%, rising to all at F",
    ),
];

fn render_limits(ctx: &Ctx, h: &Crec, out: &mut Flines) {
    let group = h.rv("group").unwrap_or(b"ssh");
    let conn = group == b"conn";
    const COLS: [Col; 4] = [
        col("SETTING", b'L', 1),
        col("VALUE", b'L', 1),
        col("FROM", b'L', 1),
        col("MEANING", b'L', 2),
    ];
    let mut t = Tbl::new(&COLS, -1, 0, 1);
    let mut changed = 0;
    for (g, name, meaning) in &LIMIT_ROWS {
        if g.as_bytes() != group {
            continue;
        }
        let key = format!("{name}_def");
        let v = h.rv(name).unwrap_or(glyph(ctx, G_DASH));
        let d = h.rv(&key).unwrap_or(b"");
        let set = v != d;
        if set {
            changed += 1;
        }
        let cells: [Option<&[u8]>; 4] = [
            Some(name.as_bytes()),
            Some(v),
            Some(if set { b"set here" } else { b"built-in" }),
            Some(meaning.as_bytes()),
        ];
        t.row(ctx, RL_NORMAL, None, &cells);
    }
    let right = snp(
        96,
        cat(&[
            b"this hub only ",
            glyph(ctx, G_DOT),
            b" ",
            &num(changed),
            b" changed",
        ]),
    );
    title(
        ctx,
        out,
        if conn {
            b"Connection limits"
        } else {
            b"SSH limits"
        },
        Some(&right),
    );
    t.render(ctx, out);
    rule_line(ctx, out);
    line(
        out,
        RL_DIM,
        &[b"  a change applies to the next connection; logins in progress keep theirs"],
    );
    hint(
        out,
        if conn {
            b"hub set conn <perip|churn|authfail|startups> <value|default>"
        } else {
            "hub set ssh <name> <value|default> \u{b7} hub set conn shows the shared limits"
                .as_bytes()
        },
    );
}

fn render_hub_set(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let arrow = glyph(ctx, G_ARROW);
    let setting = r.rv("setting").unwrap_or(b"?");
    let old = r.rvs("old").unwrap_or(glyph(ctx, G_DASH));
    let val = r.rvs("value").unwrap_or(glyph(ctx, G_DASH));
    if r.rvs("group").is_some() {
        // hub set ssh|conn
        let what: &[u8] = if r.rv("group") == Some(b"conn") {
            b"Connection limits"
        } else {
            b"SSH limits"
        };
        let subj = snp(512, cat(&[setting, b"   ", old, b" ", arrow, b" ", val]));
        ok(ctx, &snp(160, what.to_vec()), Some(&subj), out);
        if !r.rvb("written") {
            effect(ctx, out, b"no change: it already had that value");
        } else {
            effect(
                ctx,
                out,
                if r.rvb("reset") {
                    b"built-in value restored"
                } else {
                    b"saved on this hub"
                },
            );
            effect(
                ctx,
                out,
                b"applies to the next connection; logins in progress keep theirs",
            );
        }
        return;
    }
    let hn: &[u8] = if setting == b"name" {
        old
    } else if !ctx.hubname.is_empty() {
        ctx.hubname
    } else {
        b"hub"
    };
    let what = snp(160, cat(&[b"Hub ", hn]));
    let subj = if setting == b"pubkey" {
        cat(&[b"pubkey   re-stored ", val, b" (matches the private key)"])
    } else if setting == b"autopurge" {
        let ov = r.rvi("old", 0);
        let nv = r.rvi("value", 0);
        let o = if ov > 0 {
            cat(&[&num(ov), b" days"])
        } else {
            b"off".to_vec()
        };
        let n = if nv > 0 {
            cat(&[&num(nv), b" days"])
        } else {
            b"off".to_vec()
        };
        if nv > 0 {
            cat(&[
                b"autopurge   ",
                &o,
                b" ",
                arrow,
                b" ",
                &n,
                b"   (tombstones older than ",
                &num(nv),
                b" days, checked daily)",
            ])
        } else {
            cat(&[b"autopurge   ", &o, b" ", arrow, b" ", &n])
        }
    } else {
        cat(&[
            setting,
            b"   ",
            old,
            b" ",
            arrow,
            b" ",
            val,
            if r.rvb("restart") {
                b"   (restart needed)"
            } else {
                b""
            },
        ])
    };
    ok(ctx, &what, Some(&snp(512, subj)), out);
    if setting == b"name" {
        effect(
            ctx,
            out,
            b"other hubs learn the new name with the next mesh gossip (now)",
        );
    }
    if setting == b"autopurge" {
        effect(
            ctx,
            out,
            b"every hub uses it; the hub with the lowest uuid runs the purge",
        );
    }
    if r.rvb("restart") {
        // "[v6]:port" for IPv6 (2.5.5 H4)
        let lhp = if r.rv("listen_port").is_some() {
            hostport(
                crate::consts::HUB_HOSTPORT_MAX,
                r.rv("listen_ip"),
                r.rvi("listen_port", 0),
            )
        } else {
            snp(
                crate::consts::HUB_HOSTPORT_MAX,
                cat(&[r.rv("listen_ip").unwrap_or(b"?"), b":?"]),
            )
        };
        let ph = cat(&[
            b"takes effect when the hub restarts; it listens on ",
            &lhp,
            b" until then",
        ]);
        effect(ctx, out, &snp(160, ph));
        if setting == b"port" {
            let ph = cat(&[
                b"after the restart, admins connect with ssh -p ",
                val,
                b"; other hubs and bots must use :",
                val,
            ]);
            effect(ctx, out, &snp(160, ph));
        }
    }
    if r.rv("peers").is_some() && setting != b"name" {
        effect(ctx, out, &snp(160, peers_phrase(r.rvi("peers", 0), false)));
    }
}

fn render_hub_rekeyed(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let t = snp(64, cat(&[glyph(ctx, G_OK), b" Hub keypair replaced"]));
    title(ctx, out, &t, r.rv("name"));
    const L: i32 = 12;
    card(out, L, "new key", r.rvs("key").unwrap_or(b"?"), RL_NORMAL);
    let v = cat(&[
        r.rvs("old_fp").unwrap_or(glyph(ctx, G_DASH)),
        b" ",
        glyph(ctx, G_ARROW),
        b" ",
        r.rvs("fp").unwrap_or(b"?"),
    ]);
    card(out, L, "fingerprint", &snp(256, v), RL_NORMAL);
    let v = cat(&[
        b"now ",
        r.rvs("ssh_fp").unwrap_or(b"?"),
        b"  (admins: ssh-keygen -R '[host]:",
        &num(r.rvi("port", 0)),
        b"')",
    ]);
    card(out, L, "ssh host key", &snp(256, v), RL_NORMAL);
    card(
        out,
        L,
        "saved to",
        r.rvs("file").unwrap_or(b"(not written)"),
        if r.rvs("file").is_some() {
            RL_NORMAL
        } else {
            RL_WARN
        },
    );
    let p = snp(48, plural(r.rvi("peers", 0), "hub link", "hub links"));
    let b = snp(48, plural(r.rvi("bots", 0), "bot", "bots"));
    card(out, L, "dropped", &cat(&[&p, b", ", &b]), RL_NORMAL);
    line(out, RL_HEAD, &[b" Next steps"]);
    line(
        out,
        RL_NORMAL,
        &[
            b"  1. on each other hub:  hub set ",
            r.rvs("uuid").unwrap_or(b"<this hub's uuid>"),
            b" key <new key>",
        ],
    );
    // the display name is not the host the bots dial
    let port = num(r.rvi("port", 0));
    line(
        out,
        RL_NORMAL,
        &[
            b"  2. on each bot here:   -hub <host>:",
            &port,
            b"  then  +hub <host>:",
            &port,
            b" <new key>",
        ],
    );
}

fn render_tomb_purged(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let count = r.rvi("count", 0);
    let days = r.rvi("days", 0);
    let age = if days > 0 {
        cat(&[b"older than ", &num(days), b" days"])
    } else {
        Vec::new()
    };
    if count > 0 {
        let what = cat(&[
            b"Purged ",
            &num(count),
            b" tombstone",
            pl(count),
            b" on this hub",
        ]);
        if !age.is_empty() {
            let a2 = cat(&[b"(", &age, b")"]);
            ok(ctx, &what, Some(&a2), out);
        } else {
            ok(ctx, &what, None, out);
        }
        const COLS: [Col; 3] = [
            col("KIND", b'L', 1),
            col("NAME / ID", b'L', 1),
            col("DELETED", b'L', 1),
        ];
        let mut t = Tbl::new(&COLS, -1, 1, 1);
        t.indent = 3;
        for x in rep.r.iter().filter(|x| x.is("tomb")) {
            let nm = match (x.rvs("name"), x.rvs("id")) {
                (Some(n), Some(i)) => cat(&[n, b"  ", i]),
                (n, i) => n.or(i).unwrap_or(b"").to_vec(),
            };
            let nm = snp(256, nm);
            let del = when_ago(ctx, x.rvi("ts", 0), 64);
            let cells = [x.rv("kind"), Some(nm.as_slice()), Some(&del)];
            t.row(ctx, RL_NORMAL, None, &cells);
        }
        if t.nr() > 0 {
            t.render(ctx, out);
        }
    } else {
        let what = cat(&[
            b"No tombstones",
            if age.is_empty() { b"" } else { b" " },
            &age,
            b" on this hub",
        ]);
        ok(ctx, &what, None, out);
    }
    let peers = r.rvi("peers", 0);
    // "queued" / "held" come from a hub that counts them; an older one only
    // said "peers"
    let (q, h) = (r.rvi("queued", 0), r.rvi("held", 0));
    let p = if peers > 0 && r.rvs("queued").is_some() && q < peers {
        cat(&[
            b"purge sent to ",
            &num(q),
            b" of ",
            &num(peers),
            b" linked hubs; ",
            &num(peers - q),
            b" not yet (",
            &num(h),
            b" wait for their version and get it then, ",
            &num(peers - q - h),
            b" not queued: run it again)",
        ])
    } else if peers > 0 {
        cat(&[
            b"purge sent to ",
            &num(peers),
            b" other hub",
            pl(peers),
            b" (they purge on their own)",
        ])
    } else {
        b"no other hub is linked now to send the purge to".to_vec()
    };
    effect(ctx, out, &p);
}

// ===========================================================================
// Statistics (view 5 renders the same)
// ===========================================================================
fn opname(op: u64) -> Option<&'static str> {
    Some(match op {
        0x01 => "CMD_PING",
        0x02 => "CMD_CONFIG_PUSH",
        0x03 => "CMD_CONFIG_PULL",
        0x04 => "CMD_CONFIG_DATA",
        0x05 => "CMD_UPDATE_PUBKEY",
        0x06 => "CMD_PEER_SYNC",
        0x07 => "CMD_MESH_STATE",
        0x08 => "CMD_SYNC_REQUEST",
        0x10 => "CMD_ADMIN_AUTH",
        0x11 => "CMD_ADMIN_LIST_FULL",
        0x13 => "CMD_ADMIN_DEL",
        0x14 => "CMD_ADMIN_REGEN_KEYS",
        0x15 => "CMD_ADMIN_LIST_SUMMARY",
        0x18 => "CMD_ADMIN_ADD_PEER",
        0x19 => "CMD_ADMIN_LIST_PEERS",
        0x1A => "CMD_ADMIN_DEL_PEER",
        0x1B => "CMD_ADMIN_GET_PUBKEY",
        0x1E => "CMD_ADMIN_SET_PUBKEY",
        0x1F => "CMD_ADMIN_SYNC_MESH",
        0x20 => "CMD_ADMIN_REKEY_BOT",
        0x22 => "CMD_ADMIN_BOT_STATUS",
        0x23 => "CMD_ADMIN_LIST_CHANNELS",
        0x24 => "CMD_ADMIN_ADD_CHANNEL",
        0x25 => "CMD_ADMIN_DEL_CHANNEL",
        0x26 => "CMD_ADMIN_LIST_MASKS",
        0x27 => "CMD_ADMIN_ADD_MASK",
        0x28 => "CMD_OP_REQUEST",
        0x29 => "CMD_OP_GRANT",
        0x2A => "CMD_OP_FAILED",
        0x2B => "CMD_ADMIN_DEL_MASK",
        0x2C => "CMD_ADMIN_LIST_OPERS",
        0x2D => "CMD_ADMIN_ADD_OPER",
        0x2E => "CMD_ADMIN_DEL_OPER",
        0x31 => "CMD_ADMIN_OP_USER",
        0x32 => "CMD_ADMIN_CREATE_BOT",
        0x33 => "CMD_OP_FORWARD_REQUEST",
        0x34 => "CMD_OP_FORWARD_GRANT",
        0x35 => "CMD_OP_FORWARD_FAILED",
        0x36 => "CMD_ADMIN_PURGE_TOMBSTONES",
        0x37 => "CMD_ADMIN_SET_BIND_IP",
        0x38 => "CMD_ADMIN_LIST_ALLOWLIST",
        0x39 => "CMD_ADMIN_ADD_ALLOWLIST",
        0x3A => "CMD_ADMIN_DEL_ALLOWLIST",
        0x3B => "CMD_ADMIN_LIST_DENYLIST",
        0x3C => "CMD_ADMIN_ADD_DENYLIST",
        0x3D => "CMD_ADMIN_DEL_DENYLIST",
        0x3E => "CMD_ADMIN_SET_HUB_NAME",
        0x3F => "CMD_ADMIN_SET_BIND_PORT",
        0x40 => "CMD_BOT_KEY_UPDATE",
        0x41 => "CMD_ADMIN_SET_PURGE_DAYS",
        0x42 => "CMD_PEER_REKEY_BOT",
        0x43 => "CMD_ADMIN_SET_LOG_LEVEL",
        0x44 => "CMD_ADMIN_SET_LOG_SIZE",
        0x45 => "CMD_BOT_DELTA",
        0x46 => "CMD_ADMIN_ADD_ADMIN",
        0x47 => "CMD_ADMIN_DEL_ADMIN",
        0x48 => "CMD_ADMIN_ADD_OPER_RECORD",
        0x49 => "CMD_ADMIN_DEL_OPER_RECORD",
        0x4A => "CMD_ADMIN_ADD_USERMASK",
        0x4B => "CMD_ADMIN_DEL_USERMASK",
        0x4D => "CMD_ADMIN_MATCH",
        0x4E => "CMD_ADMIN_LIST_ADMINS",
        0x4F => "CMD_ADMIN_LIST_OPERS_V2",
        0x50 => "CMD_BOT_RELAY",
        0x51 => "CMD_BOT_MSG",
        0x52 => "CMD_ADMIN_SET_PEER_PUBKEY",
        0x53 => "CMD_ADMIN_SET_OPT_FLAGS",
        0x54 => "CMD_ADMIN_GET_OPT_FLAGS",
        0x55 => "CMD_ADMIN_SET_USERKEY",
        0x56 => "CMD_BOT_PRESENCE",
        0x57 => "CMD_BOT_ROSTER",
        0x58 => "CMD_BOT_TREE",
        0x59 => "CMD_CHAN_REQUEST",
        0x5A => "CMD_CHAN_ACTION",
        0x5B => "CMD_CHAN_REPLY",
        0x5C => "CMD_CHAN_FWD_REQUEST",
        0x5D => "CMD_CHAN_FWD_REPLY",
        0x5E => "CMD_UPGRADE_PREPARE",
        0x5F => "CMD_UPGRADE_READY",
        0x60 => "CMD_UPGRADE_COMMIT",
        0x61 => "CMD_UPGRADE_RESULT",
        0x62 => "CMD_UPGRADE_ABORT",
        0x63 => "CMD_ADMIN_UPGRADE_NET",
        0x64 => "CMD_ADMIN_UPGRADE_STATUS",
        0x65 => "CMD_BOT_RELAY_FWD",
        0x66 => "CMD_UPGRADE_FORGET",
        0x67 => "CMD_PEER_BCAST",
        0x68 => "CMD_ADMIN_STATS",
        0x69 => "CMD_ACTIVITY",
        0x6A => "CMD_ACTIVITY_QUERY",
        0x6B => "CMD_ACTIVITY_REPLY",
        0x6C => "CMD_CONSOLE",
        0x6D => "CMD_CHAN_PROBE",
        0x6E => "CMD_CHAN_PROBE_ACK",
        0x6F => "CMD_CHAN_DO",
        0x70 => "CMD_CHAN_DONE",
        0x71 => "CMD_CHAN_ELECT_FWD",
        0x72 => "CMD_CHAN_ELECT_ACK",
        0x73 => "CMD_CHAN_ELECT_DO",
        0x74 => "CMD_CHAN_ELECT_DONE",
        0x75 => "CMD_ADMIN_INVITE_USER",
        0x76 => "CMD_ADMIN_CHAN_MODE",
        0x77 => "CMD_ADMIN_CHAN_SET",
        0x78 => "CMD_ADMIN_BAN",
        0x79 => "CMD_ADMIN_NET_SET",
        0x7A => "CMD_ADMIN_SET_SSH",
        0x7B => "CMD_CHAN_EVENT",
        0x7C => "CMD_ADMIN_USER_ACCESS",
        0x7D => "CMD_USER_CHAN_REQUEST",
        0x7E => "CMD_USER_CHAN_RESULT",
        0x7F => "CMD_BOT_RETIRE",
        0x80 => "CMD_BOT_RETIRE_ACK",
        0x81 => "CMD_ADMIN_LIST_REVOKED",
        0x82 => "CMD_ADMIN_PEER_REFS",
        0x83 => "CMD_LINK_SEQ",
        0x84 => "CMD_ADMIN_KICK_USER",
        0x86 => "CMD_SERVER_REPORT",
        0x87 => "CMD_UPGRADE_HISTORY",
        0x88 => "CMD_UPGRADE_STAGE",
        0x89 => "CMD_UPGRADE_PROGRESS",
        0x8A => "CMD_UPGRADE_PLAN",
        0x8B => "CMD_CRON_SET",
        0x8C => "CMD_HUB_ROLLCALL",
        0x8D => "CMD_HUB_ROLLCALL_ACK",
        0x8E => "CMD_PRESENCE2",
        0x8F => "CMD_BOT_TREE_DELTA",
        0x90 => "CMD_BOT_TREE_PULL",
        0x91 => "CMD_CONFIG_DELTA",
        0x92 => "CMD_CFG_RESYNC",
        0x93 => "CMD_ADMIN_BOT_RESYNC",
        0x94 => "CMD_SYNC_DIGEST",
        0x95 => "CMD_CHAN_WHO",
        0x96 => "CMD_BOT_IRC_LINK",
        0x97 => "CMD_ADMIN_POOL",
        0x98 => "CMD_BOT_MOVE",
        0x99 => "CMD_CHAN_ELECT_END",
        0x9A => "CMD_BOT_CHAN_STATE",
        0x9B => "CMD_BOT_HUB_MOVE",
        0x9C => "CMD_ADMIN_BOT_MOVE",
        0x9D => "CMD_BOT_MOVE_REQ",
        0x9E => "CMD_BOT_MOVE_ANS",
        0xA0 => "CMD_PEER_NETID",
        0xA1 => "CMD_NET_ID",
        0xA2 => "CMD_NET_HELD",
        0x9F => "CMD_ADMIN_ACL_UNBLOCK",
        0xA3 => "CMD_ADMIN_NETWORK",
        0xA5 => "CMD_ADMIN_SET_PEER_ADDR",
        0xA4 => "CMD_BOT_IRC_SRC",
        0xA6 => "CMD_REKEY_ACK",
        0xA7 => "CMD_BOT_FLOOD",
        0xA8 => "CMD_FLOOD_CLEAR",
        0xA9 => "CMD_ADMIN_FLOOD",
        _ => return None,
    })
}

fn count_kv(b: &mut Sb, label: &str, n: u64, colx: i32) {
    let c = count(n);
    b.pad(colx);
    b.a(&cat(&[s(label), b"  ", &c]));
}

fn delta_share(full: u64, delta: u64) -> u128 {
    (u128::from(delta) * 100)
        .checked_div(u128::from(full) + u128::from(delta))
        .unwrap_or(0)
}

/// "delta share  N%" and "saved  <bytes>" for a cfg / tree stats record: the
/// share of pushes sent as deltas, and the full bytes they stood in for less
/// what they took.  C `delta_kv`.
fn delta_kv(b: &mut Sb, r: &Crec) {
    let (full, delta) = (r.rvu("full"), r.rvu("delta"));
    let (of, db) = (r.rvu("delta_of"), r.rvu("delta_bytes"));
    let share = delta_share(full, delta);
    b.pad(24);
    b.a(format!("delta share  {share}%").as_bytes());
    b.pad(48);
    b.a(&cat(&[b"saved  ", &bytes(of.saturating_sub(db))]));
}

/// The maintenance countdowns of a stats reply ("timer" records).
fn render_timers(ctx: &Ctx, rep: &Creply, ld: Option<&Crec>, out: &mut Flines) {
    const NAMES: [(&str, &str); 11] = [
        ("gossip", "mesh gossip"),
        ("entropy", "anti-entropy sync"),
        ("scan", "client scan"),
        ("ipclean", "ip limit cleanup"),
        ("peers", "hub reconnect"),
        ("purge", "tombstone purge"),
        ("p2digest", "presence v2 digest"),
        ("p2record", "presence v2 record"),
        ("bansweep", "ban expiry sweep"),
        ("cron", "crontab line check"),
        ("tidy", "upgrade leftovers cleanup"),
    ];
    const COLS: [Col; 3] = [
        col("JOB", b'L', 1),
        col("EVERY", b'R', 1),
        col("NEXT RUN", b'R', 1),
    ];
    let mut t = Tbl::new(&COLS, -1, 1, 1);
    for r in rep.r.iter().filter(|x| x.is("timer")) {
        let k = r.rv("name").unwrap_or(b"?");
        let label = NAMES
            .iter()
            .find(|(n, _)| n.as_bytes() == k)
            .map_or(k, |(_, l)| l.as_bytes());
        let every = snp(48, dur3(r.rvi("every", 0)));
        let next = if r.rv("in") == Some(b"off".as_slice()) {
            b"off".to_vec()
        } else {
            snp(48, dur3(r.rvi("in", 0)))
        };
        t.row(
            ctx,
            RL_NORMAL,
            None,
            &[Some(label), Some(&every), Some(&next)],
        );
    }
    if t.cells.is_empty() {
        return;
    }
    flines_add(out, RL_NORMAL, b"");
    let right: Option<&[u8]> = ld.map(|l| {
        if l.rvi("dirty", 0) != 0 {
            b"config unsaved".as_slice()
        } else {
            b"config saved".as_slice()
        }
    });
    title(ctx, out, b"Maintenance timers", right);
    // As many JOB / EVERY / NEXT RUN blocks side by side as the width takes
    // (TIMER_COLS_MAX), rows filled down each block first; one block is the
    // plain table.
    let mut w = [0i32; 3];
    for c in 0..3 {
        w[c] = width_n(COLS[c].head.as_bytes());
        for r in &t.cells {
            w[c] = w[c].max(width_n(&r[c]));
        }
    }
    let bw = w[0] + 2 + w[1] + 2 + w[2];
    let nr = t.nr() as i32;
    let mut k = 1i32;
    while k < TIMER_COLS_MAX && k < nr && t.indent + (k + 1) * bw + k * TIMER_COL_GAP <= ctx.width {
        k += 1;
    }
    if k == 1 {
        t.render(ctx, out);
        return;
    }
    let rows = (nr + k - 1) / k;
    let heads: [&[u8]; 3] = [
        COLS[0].head.as_bytes(),
        COLS[1].head.as_bytes(),
        COLS[2].head.as_bytes(),
    ];
    let mut b = Sb::default();
    for r in -1..rows {
        for blk in 0..k {
            let idx = blk * rows + r;
            if r >= 0 && idx >= nr {
                break;
            }
            let x = t.indent + blk * (bw + TIMER_COL_GAP);
            let cells: [&[u8]; 3] = if r < 0 {
                heads
            } else {
                let row = &t.cells[idx as usize];
                [&row[0], &row[1], &row[2]]
            };
            b.pad(x);
            b.a(cells[0]);
            b.pad(x + w[0] + 2 + w[1] - width_n(cells[1]));
            b.a(cells[1]);
            b.pad(x + w[0] + 2 + w[1] + 2 + w[2] - width_n(cells[2]));
            b.a(cells[2]);
        }
        b.emit(out, if r < 0 { RL_HEAD } else { RL_NORMAL });
    }
}

// ---- the stats sections, two side by side on a wide console -------------

/// Stats view (tab 5): from STATS_GRID_MIN cells the sections go two side by
/// side, each STATS_COL_W wide; the timers take up to TIMER_COLS_MAX blocks.
const STATS_GRID_MIN: i32 = 104;
const STATS_COL_W: i32 = 52;
const STATS_LABEL_W: i32 = 13;
const STATS_VALUE_W: i32 = 9;
const TIMER_COLS_MAX: i32 = 3;
const TIMER_COL_GAP: i32 = 4;

#[derive(Default)]
struct SSec {
    title: Vec<u8>,
    /// the rows' role (RL_WARN: pool unusable)
    warn: bool,
    items: Vec<(Vec<u8>, Vec<u8>)>,
}

impl SSec {
    fn new(title: &[u8]) -> SSec {
        SSec {
            title: snp(64, title.to_vec()),
            ..SSec::default()
        }
    }
    fn count(&mut self, label: &str, v: u64) {
        if self.items.len() < 12 {
            self.items
                .push((snp(16, label.as_bytes().to_vec()), count_cap(v, 24)));
        }
    }
    fn text(&mut self, label: &str, v: Vec<u8>) {
        if self.items.len() < 12 {
            self.items
                .push((snp(16, label.as_bytes().to_vec()), snp(24, v)));
        }
    }
    /// delta share and saved, as delta_kv.
    fn delta(&mut self, r: &Crec) {
        let (full, delta) = (r.rvu("full"), r.rvu("delta"));
        let (of, db) = (r.rvu("delta_of"), r.rvu("delta_bytes"));
        let share = delta_share(full, delta);
        self.text("delta share", format!("{share}%").into_bytes());
        self.text("saved", bytes(of.saturating_sub(db)));
    }
    /// Its title, then two "label  value" pairs a line, values right-aligned.
    fn lines(&self) -> Vec<Sb> {
        let mut out = Vec::new();
        let mut b = Sb::default();
        b.a(b" ");
        b.a(&self.title);
        out.push(b);
        for pair in self.items.chunks(2) {
            let mut b = Sb::default();
            for (j, (label, value)) in pair.iter().enumerate() {
                let x = 2 + j as i32 * (STATS_LABEL_W + STATS_VALUE_W + 4);
                b.pad(x);
                b.a(label);
                b.pad(x + STATS_LABEL_W + STATS_VALUE_W - width_n(value));
                b.a(value);
            }
            out.push(b);
        }
        out.truncate(8);
        out
    }
}

fn render_stats_grid(secs: &[SSec], out: &mut Flines) {
    for p in (0..secs.len()).step_by(2) {
        let l = secs[p].lines();
        let r = secs.get(p + 1).map(SSec::lines).unwrap_or_default();
        let rows = l.len().max(r.len());
        let mut b = Sb::default();
        for i in 0..rows {
            if let Some(x) = l.get(i) {
                b.a(&x.p);
            }
            if let Some(x) = r.get(i) {
                b.pad(STATS_COL_W);
                b.a(&x.p);
            }
            let role = if i == 0 {
                RL_HEAD
            } else if (i < l.len() && secs[p].warn) || (i < r.len() && secs[p + 1].warn) {
                RL_WARN
            } else {
                RL_NORMAL
            };
            b.emit(out, role);
        }
    }
}

/// 2.5.7: each linked hub's clock against this one's (clock.rs).
fn render_clocks(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let g = rep.r.iter().find(|x| x.is("clock"));
    let n = rep.r.iter().filter(|x| x.is("skew")).count();
    let Some(g) = g else {
        return;
    };
    if n == 0 {
        return;
    }
    flines_add(out, RL_NORMAL, b"");
    title(
        ctx,
        out,
        b"Peer clocks",
        Some(if g.rvb("refused") {
            b"this hub's clock is off: console changes refused".as_slice()
        } else {
            b"peer minus this hub (warn above 30 s, clear below 20 s)"
        }),
    );
    for r in rep.r.iter().filter(|x| x.is("skew")) {
        let v: Vec<u8> = if r.rvb("known") {
            let ms = r.rvi("ms", 0);
            let a = ms.saturating_abs();
            snp(
                96,
                cat(&[
                    if ms < 0 { b"-" } else { b"+" },
                    &num(a / 1000),
                    b".",
                    &num((a % 1000) / 100),
                    b" s",
                    if r.rvb("warn") {
                        b"  warning".as_slice()
                    } else {
                        b""
                    },
                ]),
            )
        } else {
            snp(
                96,
                cat(&[
                    b"measuring (",
                    &num(r.rvi("samples", 0)),
                    b" of ",
                    &num(crate::consts::SKEW_MIN_SAMPLES as i64),
                    b" samples)",
                ]),
            )
        };
        let who = r.rv("who").unwrap_or(b"?");
        let mut pad = who.to_vec();
        if pad.len() < 28 {
            pad.resize(28, b' ');
        }
        line(
            out,
            if r.rvb("warn") { RL_WARN } else { RL_NORMAL },
            &[b"  ", &pad, b" ", &v],
        );
    }
}

fn render_stats(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let up = snp(48, dur3(rep.res.rvi("up", 0)));
    let hn: &[u8] = if ctx.hubname.is_empty() {
        b"hub"
    } else {
        ctx.hubname
    };
    let right = snp(96, cat(&[hn, b" ", glyph(ctx, G_DOT), b" up ", &up]));
    title(ctx, out, b"Hub statistics", Some(&right));
    let cfg = rep.r.iter().rfind(|x| x.is("cfg"));
    let sy = rep.r.iter().rfind(|x| x.is("sync"));
    let ld = rep.r.iter().rfind(|x| x.is("load"));
    let p2 = rep.r.iter().rfind(|x| x.is("p2"));
    let p2d = rep.r.iter().rfind(|x| x.is("p2d"));
    let tr = rep.r.iter().rfind(|x| x.is("tree"));
    let pl = rep.r.iter().rfind(|x| x.is("pool"));
    let el = rep.r.iter().rfind(|x| x.is("elect"));
    if ctx.width >= STATS_GRID_MIN {
        let mut secs: Vec<SSec> = Vec::new();
        if let Some(cfg) = cfg {
            let mut s = SSec::new(b"Config pushes to bots");
            s.count("full", cfg.rvu("full"));
            s.count("delta", cfg.rvu("delta"));
            s.count("skipped", cfg.rvu("same"));
            s.count("lost", cfg.rvu("lost"));
            if cfg.rv("delta").is_some() {
                s.count("pulls", cfg.rvu("pull"));
                s.delta(cfg);
            }
            secs.push(s);
        }
        if let Some(tr) = tr {
            let mut s = SSec::new(b"Bot tree pushes");
            s.count("full", tr.rvu("full"));
            s.count("delta", tr.rvu("delta"));
            s.count("pulls", tr.rvu("pull"));
            s.delta(tr);
            secs.push(s);
        }
        if let Some(sy) = sy {
            let mut s = SSec::new(b"Sync frames from other hubs");
            s.count("frames", sy.rvu("frames"));
            s.count("no-op", sy.rvu("noop"));
            s.count("records", sy.rvu("records"));
            s.count("applied", sy.rvu("applied"));
            if sy.rv("digests").is_some() {
                s.count("digests", sy.rvu("digests"));
                s.count("received", sy.rvu("digests_in"));
                s.count("matched", sy.rvu("matched"));
                s.count("repaired", sy.rvu("repaired"));
                s.count("fallbacks", sy.rvu("fallbacks"));
            }
            secs.push(s);
        }
        if let Some(p2) = p2 {
            let mut s = SSec::new(if p2.rvi("ready", 0) != 0 {
                b"Presence v2".as_slice()
            } else {
                b"Presence v2 (waiting for a hub's record)"
            });
            s.count("deltas", p2.rvu("deltas"));
            s.count("snapshots", p2.rvu("snaps"));
            s.count("held", p2.rvu("held"));
            s.count("pulls", p2.rvu("pulls"));
            s.count("relays", p2.rvu("relays"));
            s.count("digest misses", p2.rvu("miss"));
            s.count("heals", p2.rvu("heals"));
            s.count("jumps", p2.rvu("jumps"));
            s.count("bad", p2.rvu("bad"));
            s.count("drops", p2.rvu("drops"));
            secs.push(s);
        }
        if let Some(d) = p2d {
            let mut s = SSec::new(b"Presence v2 detail");
            s.count("items", d.rvu("items"));
            s.count("applied", d.rvu("applied"));
            s.count("relays", d.rvu("relays"));
            s.count("snapshots", d.rvu("snaps"));
            s.count("complete", d.rvu("complete"));
            s.count("pulls", d.rvu("pulls"));
            s.count("digests", d.rvu("digests"));
            s.count("keys", d.rvu("keys"));
            s.count("heals", d.rvu("heals"));
            s.count("stale", d.rvu("stale"));
            s.count("bad", d.rvu("bad"));
            s.count("storms", d.rvu("storms"));
            secs.push(s);
        }
        if let Some(pl) = pl {
            let mut s = SSec::new(b"Server pool");
            s.count("servers", pl.rvu("servers"));
            s.count("usable", pl.rvu("usable"));
            s.count("wrong net", pl.rvu("wrongnet"));
            s.count("bots idle", pl.rvu("idle"));
            s.count("reports", pl.rvu("reports"));
            s.count("flagged", pl.rvu("flagged"));
            s.count("orders computed", pl.rvu("orders"));
            s.warn = !(pl.rvu("usable") != 0 || pl.rvu("servers") == 0);
            secs.push(s);
        }
        if let Some(el) = el {
            let mut s = SSec::new(b"Channel requests");
            s.count("in flight", el.rvu("in_flight"));
            s.count("slots", el.rvu("slots"));
            s.count("started", el.rvu("started"));
            s.count("batched", el.rvu("batched"));
            s.count("refused", el.rvu("refused"));
            s.count("ended early", el.rvu("ended"));
            secs.push(s);
        }
        if let Some(ld) = ld {
            let mut s = SSec::new(b"Connections");
            s.count("total", ld.rvu("clients"));
            s.count("bots", ld.rvu("bots"));
            s.count("hubs", ld.rvu("peers"));
            s.count("consoles", ld.rvu("consoles"));
            s.count("authing", ld.rvu("authing"));
            secs.push(s);
        }
        render_stats_grid(&secs, out);
    } else {
        let mut b = Sb::default();
        if let Some(cfg) = cfg {
            line(out, RL_HEAD, &[b" Config pushes to bots"]);
            count_kv(&mut b, "  full", cfg.rvu("full"), 0);
            count_kv(&mut b, "delta", cfg.rvu("delta"), 24);
            count_kv(&mut b, "skipped (unchanged)", cfg.rvu("same"), 40);
            count_kv(&mut b, "lost", cfg.rvu("lost"), 72);
            b.emit(out, RL_NORMAL);
            if cfg.rv("delta").is_some() {
                count_kv(&mut b, "  pulls", cfg.rvu("pull"), 0);
                delta_kv(&mut b, cfg);
                b.emit(out, RL_NORMAL);
            }
        }
        if let Some(tr) = tr {
            line(out, RL_HEAD, &[b" Bot tree pushes"]);
            count_kv(&mut b, "  full", tr.rvu("full"), 0);
            count_kv(&mut b, "delta", tr.rvu("delta"), 24);
            count_kv(&mut b, "pulls", tr.rvu("pull"), 40);
            b.emit(out, RL_NORMAL);
            b.a(b" ");
            delta_kv(&mut b, tr);
            b.emit(out, RL_NORMAL);
        }
        if let Some(sy) = sy {
            line(out, RL_HEAD, &[b" Sync frames from other hubs"]);
            count_kv(&mut b, "  frames", sy.rvu("frames"), 0);
            count_kv(&mut b, "no-op", sy.rvu("noop"), 24);
            count_kv(&mut b, "records", sy.rvu("records"), 40);
            count_kv(&mut b, "applied", sy.rvu("applied"), 60);
            b.emit(out, RL_NORMAL);
            if sy.rv("digests").is_some() {
                // 2.5.4 hash-first rounds: sent, received, nothing to repair,
                // kinds exchanged, whole-state fallbacks.
                count_kv(&mut b, "  digests", sy.rvu("digests"), 0);
                count_kv(&mut b, "received", sy.rvu("digests_in"), 24);
                count_kv(&mut b, "matched", sy.rvu("matched"), 40);
                count_kv(&mut b, "repaired", sy.rvu("repaired"), 60);
                count_kv(&mut b, "fallbacks", sy.rvu("fallbacks"), 80);
                b.emit(out, RL_NORMAL);
            }
        }
        if let Some(p2) = p2 {
            // Not ready: a linked hub's first record is not in yet (every hub runs v2).
            let head: &[u8] = if p2.rvi("ready", 0) != 0 {
                b" Presence v2"
            } else {
                b" Presence v2 (waiting for a hub's record)"
            };
            line(out, RL_HEAD, &[head]);
            count_kv(&mut b, "  deltas", p2.rvu("deltas"), 0);
            count_kv(&mut b, "snapshots", p2.rvu("snaps"), 24);
            count_kv(&mut b, "held", p2.rvu("held"), 40);
            count_kv(&mut b, "pulls", p2.rvu("pulls"), 60);
            count_kv(&mut b, "relays", p2.rvu("relays"), 80);
            b.emit(out, RL_NORMAL);
            count_kv(&mut b, "  digest misses", p2.rvu("miss"), 0);
            count_kv(&mut b, "heals", p2.rvu("heals"), 24);
            count_kv(&mut b, "jumps", p2.rvu("jumps"), 40);
            count_kv(&mut b, "bad", p2.rvu("bad"), 60);
            count_kv(&mut b, "drops", p2.rvu("drops"), 80);
            b.emit(out, RL_NORMAL);
        }
        if let Some(d) = p2d {
            line(out, RL_HEAD, &[b" Presence v2 detail"]);
            count_kv(&mut b, "  items", d.rvu("items"), 0);
            count_kv(&mut b, "applied", d.rvu("applied"), 24);
            count_kv(&mut b, "relays", d.rvu("relays"), 40);
            count_kv(&mut b, "snapshots", d.rvu("snaps"), 60);
            count_kv(&mut b, "complete", d.rvu("complete"), 80);
            b.emit(out, RL_NORMAL);
            count_kv(&mut b, "  pulls", d.rvu("pulls"), 0);
            count_kv(&mut b, "digests", d.rvu("digests"), 24);
            count_kv(&mut b, "keys", d.rvu("keys"), 40);
            count_kv(&mut b, "heals", d.rvu("heals"), 60);
            count_kv(&mut b, "stale", d.rvu("stale"), 80);
            b.emit(out, RL_NORMAL);
            count_kv(&mut b, "  bad", d.rvu("bad"), 0);
            count_kv(&mut b, "storms", d.rvu("storms"), 24);
            b.emit(out, RL_NORMAL);
        }
        if let Some(pl) = pl {
            // 2.5.4 server pool
            line(out, RL_HEAD, &[b" Server pool"]);
            count_kv(&mut b, "  servers", pl.rvu("servers"), 0);
            count_kv(&mut b, "usable", pl.rvu("usable"), 24);
            count_kv(&mut b, "wrong net", pl.rvu("wrongnet"), 40);
            count_kv(&mut b, "bots idle", pl.rvu("idle"), 60);
            b.emit(
                out,
                if pl.rvu("usable") != 0 || pl.rvu("servers") == 0 {
                    RL_NORMAL
                } else {
                    RL_WARN
                },
            );
            count_kv(&mut b, "  reports", pl.rvu("reports"), 0);
            count_kv(&mut b, "flagged", pl.rvu("flagged"), 24);
            count_kv(&mut b, "orders computed", pl.rvu("orders"), 40);
            b.emit(out, RL_NORMAL);
        }
        if let Some(el) = el {
            line(out, RL_HEAD, &[b" Channel requests"]);
            count_kv(&mut b, "  in flight", el.rvu("in_flight"), 0);
            count_kv(&mut b, "slots", el.rvu("slots"), 24);
            count_kv(&mut b, "started", el.rvu("started"), 40);
            b.emit(out, RL_NORMAL);
            count_kv(&mut b, "  batched", el.rvu("batched"), 0);
            count_kv(&mut b, "refused", el.rvu("refused"), 24);
            count_kv(&mut b, "ended early", el.rvu("ended"), 40);
            b.emit(out, RL_NORMAL);
        }
        if let Some(ld) = ld {
            line(out, RL_HEAD, &[b" Connections"]);
            count_kv(&mut b, "  total", ld.rvu("clients"), 0);
            count_kv(&mut b, "bots", ld.rvu("bots"), 24);
            count_kv(&mut b, "hubs", ld.rvu("peers"), 40);
            count_kv(&mut b, "consoles", ld.rvu("consoles"), 60);
            count_kv(&mut b, "authing", ld.rvu("authing"), 80);
            b.emit(out, RL_NORMAL);
        }
    }
    render_timers(ctx, rep, ld, out);
    render_clocks(ctx, rep, out);
    flines_add(out, RL_NORMAL, b"");
    title(ctx, out, b"Traffic by message", Some(b"sorted by bytes"));
    // FM2-6 (review 2026-12-13): each row's bytes and code read once, not
    // again for both sides of every comparison
    let mut ix: Vec<(usize, u128, Option<&[u8]>)> = (0..rep.r.len())
        .filter(|&i| rep.r[i].is("op"))
        .map(|i| {
            let r = &rep.r[i];
            (
                i,
                u128::from(r.rvu("rx_b")) + u128::from(r.rvu("tx_b")),
                r.rv("code"),
            )
        })
        .collect();
    // most bytes first, then the opcode
    for i in 1..ix.len() {
        let x = ix[i];
        let (bx, cx) = (x.1, x.2);
        let mut j = i;
        while j > 0 {
            let (bj, cj) = (ix[j - 1].1, ix[j - 1].2);
            let before = bx > bj
                || (bx == bj && matches!((cx, cj), (Some(a), Some(b)) if cmp(a, b).is_lt()));
            if before {
                ix[j] = ix[j - 1];
                j -= 1;
            } else {
                break;
            }
        }
        ix[j] = x;
    }
    const COLS: [Col; 6] = [
        col("OPCODE", b'L', 1),
        col("NAME", b'L', 1),
        col("IN FRAMES", b'R', 1),
        col("IN BYTES", b'R', 1),
        col("OUT FRAMES", b'R', 2),
        col("OUT BYTES", b'R', 2),
    ];
    if ix.is_empty() {
        empty_note(out, "no traffic yet", None);
        return;
    }
    let fmt4 = |v: &[u128; 4]| -> Vec<Vec<u8>> {
        (0..4)
            .map(|q| {
                if q % 2 == 1 {
                    bytes_wide(v[q])
                } else {
                    count_wide(v[q], 56)
                }
            })
            .collect()
    };
    // The rows once, as text: the table is laid out one-up or two-up below.
    let mut rows: Vec<[Vec<u8>; 6]> = Vec::with_capacity(ix.len() + 1);
    let mut tot = [0u128; 4];
    for &(k, _, _) in &ix {
        let r = &rep.r[k];
        let code = r.rv("code").unwrap_or(b"?");
        let v = [r.rvu("rx_f"), r.rvu("rx_b"), r.rvu("tx_f"), r.rvu("tx_b")].map(u128::from);
        for q in 0..4 {
            tot[q] += v[q];
        }
        let c = fmt4(&v);
        rows.push([
            // C keeps each cell in a char[40] (usnprintf cut)
            snp(40, code.to_vec()),
            stats_op_name(code).as_bytes().to_vec(),
            c[0].clone(),
            c[1].clone(),
            c[2].clone(),
            c[3].clone(),
        ]);
    }
    let c = fmt4(&tot);
    let total = [
        b"total".to_vec(),
        b" ".to_vec(),
        c[0].clone(),
        c[1].clone(),
        c[2].clone(),
        c[3].clone(),
    ];
    let n = rows.len();
    // Rows [a, b) as one table; with_total adds the total row.
    let table = |ctx: &Ctx, a: usize, b: usize, with_total: bool| -> Tbl {
        let mut t = Tbl::new(&COLS, -1, 1, 1);
        for r in &rows[a..b] {
            let cells = [
                Some(r[0].as_slice()),
                Some(&r[1]),
                Some(&r[2]),
                Some(&r[3]),
                Some(&r[4]),
                Some(&r[5]),
            ];
            t.row(ctx, RL_NORMAL, None, &cells);
        }
        if with_total {
            let cells = [
                Some(total[0].as_slice()),
                Some(&total[1]),
                Some(&total[2]),
                Some(&total[3]),
                Some(&total[4]),
                Some(&total[5]),
            ];
            t.row(ctx, RL_HEAD, None, &cells);
        }
        t
    };
    // One-up width: the widest line of the whole table laid out in one row.
    let t = table(ctx, 0, n, true);
    let wide_ctx = Ctx {
        width: 1 << 14,
        ..*ctx
    };
    let mut one = Flines::new();
    t.render(&wide_ctx, &mut one);
    let w1 = one.iter().map(|l| str_width(&l.text)).max().unwrap_or(0);
    // the page so far plus the one-up table: two-up only past the view
    let one_up = one.len() as i32;
    if n >= TRAFFIC_SPLIT_MIN
        && ctx.height > 0
        && out.len() as i32 + one_up > ctx.height
        && ctx.width >= 2 * w1 + TRAFFIC_COL_GAP
    {
        // Two-up: down the left half, then down the right; the total goes on
        // the line under the longer half, below the right one's columns
        // (2.5.6: it took a row of its own beside the left half, which split
        // that row in two).  Each half is laid out at its own one-up width.
        let h = n.div_ceil(2); // the left takes the odd row
        let half = Ctx { width: w1, ..*ctx };
        let (mut l, mut r) = (Flines::new(), Flines::new());
        table(&half, 0, h, false).render(&half, &mut l);
        table(&half, h, n, true).render(&half, &mut r);
        let total = r.pop();
        let lw = l.iter().map(|x| str_width(&x.text)).max().unwrap_or(0);
        let mut b = Sb::default();
        for i in 0..l.len().max(r.len()) {
            // a line has one style: a left row and a right row that differ go
            // on lines of their own, the right one under its column
            if let (Some(x), Some(y)) = (l.get(i), r.get(i))
                && x.role != y.role
            {
                b.a(&x.text);
                b.emit(out, x.role);
                b.pad(lw + TRAFFIC_COL_GAP);
                b.a(&y.text);
                b.emit(out, y.role);
                continue;
            }
            if let Some(x) = l.get(i) {
                b.a(&x.text);
            }
            if let Some(x) = r.get(i) {
                b.pad(lw + TRAFFIC_COL_GAP);
                b.a(&x.text);
            }
            let role = match (l.get(i), r.get(i)) {
                (Some(x), _) => x.role,
                (None, Some(y)) => y.role,
                _ => RL_NORMAL,
            };
            b.emit(out, role);
        }
        if let Some(t) = total {
            b.pad(lw + TRAFFIC_COL_GAP);
            b.a(&t.text);
            b.emit(out, t.role);
        }
    } else {
        t.render(ctx, out);
    }
}

/// Traffic by message: one column while the whole page fits the view's
/// height; two-up (TRAFFIC_COL_GAP apart) only when it would not, the view is
/// wide enough for two copies of the table and it has at least
/// TRAFFIC_SPLIT_MIN opcodes.  Line mode (height 0) always one column.
const TRAFFIC_SPLIT_MIN: usize = 8;
const TRAFFIC_COL_GAP: i32 = 4;

/// The NAME cell for a stats "code" ("0x%02X").  Every opcode a supported
/// version sends is in opname; anything else (a retired value, a test's
/// probe, a hostile peer) is "unknown": match it by its code.
fn stats_op_name(code: &[u8]) -> &'static str {
    let digits = code
        .strip_prefix(b"0x")
        .or_else(|| code.strip_prefix(b"0X"))
        .unwrap_or(code);
    if digits.is_empty() || digits.len() > 2 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return "unknown";
    }
    let op = strtoull(digits, 16);
    opname(op).unwrap_or("unknown")
}

// ===========================================================================
// Log
// ===========================================================================
/// `%-10s`
fn pad10(v: &[u8]) -> Vec<u8> {
    let mut x = v.to_vec();
    while x.len() < 10 {
        x.push(b' ');
    }
    x
}

fn render_log_show(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    title(ctx, out, b"Log", Some(ctx.hubname));
    const L: i32 = 13;
    let dot = glyph(ctx, G_DOT);
    let a = bytes(r.rvi("file_bytes", 0) as u64);
    let b = bytes(r.rvi("limit", 0) as u64);
    let v = cat(&[
        &pad10(level_name(r.rvi("file_level", 0))),
        b"  ",
        r.rv("file").unwrap_or(b"?"),
        b" ",
        dot,
        b" ",
        &a,
        b" of ",
        &b,
    ]);
    card(out, L, "file", &snp(256, v), RL_NORMAL);
    let c1 = count(r.rvi("ring_lines", 0) as u64);
    let c2 = count(r.rvi("ring_cap", 0) as u64);
    let lv = pad10(level_name(r.rvi("console_level", 0)));
    let v = if r.rvi("ring_oldest", 0) > 0 {
        let a = when(r.rvi("ring_oldest", 0), ctx.now);
        cat(&[
            &lv,
            b"  ",
            &c1,
            b" of ",
            &c2,
            b" lines ",
            dot,
            b" oldest ",
            &a,
        ])
    } else {
        cat(&[&lv, b"  ", &c1, b" of ", &c2, b" lines"])
    };
    card(out, L, "console ring", &snp(256, v), RL_NORMAL);
    card(out, L, "this session", ctx.session_log, RL_NORMAL);
}

fn render_log_set(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let arrow = glyph(ctx, G_ARROW);
    let setting = r.rv("setting").unwrap_or(b"?");
    if setting == b"size" {
        let a = bytes(r.rvi("old", 0) as u64);
        let b = bytes(r.rvi("value", 0) as u64);
        let asked = r.rvi("asked", 0);
        let val = r.rvi("value", 0);
        let subj = if asked != val {
            let q = bytes(asked as u64);
            cat(&[
                b"size   ",
                &a,
                b" ",
                arrow,
                b" ",
                &b,
                b" (the ",
                if asked > val { b"maximum" } else { b"minimum" },
                b"; ",
                &q,
                b" was asked)",
            ])
        } else {
            cat(&[b"size   ", &a, b" ", arrow, b" ", &b])
        };
        ok(ctx, b"Log", Some(&subj), out);
        if r.rvi("file_level", 1) == 0 {
            warn(
                ctx,
                out,
                b"the file level is none: nothing is written until log set file <level>",
            );
        }
        return;
    }
    let subj = cat(&[
        setting,
        b"   ",
        level_name(r.rvi("old", 0)),
        b" ",
        arrow,
        b" ",
        level_name(r.rvi("value", 0)),
    ]);
    ok(ctx, b"Log", Some(&snp(256, subj)), out);
    if setting == b"file" {
        if r.rvi("value", 0) == 0 {
            effect(ctx, out, b"the log file is off");
        } else {
            let b = bytes(r.rvi("limit", 0) as u64);
            let ph = cat(&[
                b"writes ",
                level_name(r.rvi("value", 0)),
                b" and worse to ",
                r.rv("file").unwrap_or(b"?"),
                b", limit ",
                &b,
            ]);
            effect(ctx, out, &snp(256, ph));
        }
    } else {
        let ph = cat(&[
            b"the console ring keeps ",
            level_name(r.rvi("value", 0)),
            b" and worse; F2 / log on <level> filter further per session",
        ]);
        effect(ctx, out, &ph);
    }
}

// ===========================================================================
// Access lists
// ===========================================================================
/// An IPv4 or IPv6 literal (inet_pton's rules: `addr::ip_parse_bytes`):
/// family and bytes.  A mapped ::ffff:a.b.c.d is IPv4, as the hub matches it.
fn acl_ip(s: &[u8]) -> Option<(crate::addr::IpFam, [u8; 16])> {
    use crate::addr::IpFam;
    let (fam, a) = crate::addr::ip_parse_bytes(s)?;
    if fam == IpFam::V6 && crate::addr::ip6_mapped(&a) {
        let mut b = [0u8; 16];
        b[..4].copy_from_slice(&a[12..16]);
        return Some((IpFam::V4, b));
    }
    Some((fam, a))
}

/// Does the (canonical) pattern cover ip?  The "<- you" mark of acl list;
/// only same-family entries can, as in the hub's matcher.
fn acl_covers(pattern: Option<&[u8]>, ip: Option<&[u8]>) -> bool {
    let (Some(pattern), Some(ip)) = (pattern, ip) else {
        return false;
    };
    // the C copies the address part into char p[64] and reads both with
    // inet_pton (no valid literal is longer than 45 bytes, so the parser's
    // 64-byte input bound changes nothing)
    let pattern = match pattern.iter().position(|&b| b == 0) {
        Some(i) => &pattern[..i],
        None => pattern,
    };
    let sl = pattern.iter().position(|&b| b == b'/');
    let pl = sl.unwrap_or(pattern.len());
    if pl == 0 || pl >= 64 {
        return false;
    }
    let Some((fam, net)) = acl_ip(&pattern[..pl]) else {
        return false;
    };
    let a = acl_ip(ip);
    let Some((afam, a)) = a else {
        return false;
    };
    if afam != fam {
        return false;
    }
    let max: i64 = if fam == crate::addr::IpFam::V4 {
        32
    } else {
        128
    };
    let mut bits = max;
    if let Some(sl) = sl {
        // the prefix length must be a nonempty run of decimal digits
        let suf = &pattern[sl + 1..];
        if suf.is_empty() {
            return false;
        }
        bits = 0;
        for &d in suf {
            if !d.is_ascii_digit() {
                return false;
            }
            bits = bits * 10 + i64::from(d - b'0');
            if bits > max {
                return false;
            }
        }
    }
    let whole = (bits / 8) as usize;
    let rem = bits % 8;
    if a[..whole] != net[..whole] {
        return false;
    }
    if rem == 0 {
        return true;
    }
    let m = ((0xFFu32 << (8 - rem)) & 0xFF) as u8;
    (a[whole] & m) == (net[whole] & m)
}

/// COVERS: "N address(es)" from size=, or "2^N addresses" when the hub sent
/// the power (an IPv6 network wider than 63 host bits, 2.5.5 H4).
fn acl_covers_text(size: Option<&[u8]>) -> Vec<u8> {
    if let Some(sz) = size
        && sz.starts_with(b"2^")
    {
        return snp(48, cat(&[&sz[..uprec(sz, 8)], b" addresses"]));
    }
    let sz = strtoull(size.unwrap_or(b"0"), 10);
    let c = count(sz);
    snp(
        48,
        cat(&[&c, b" address", if sz == 1 { b"" } else { b"es" }]),
    )
}

fn render_acl_list(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let dot = glyph(ctx, G_DOT);
    let selfv = r.rv("self").unwrap_or(b"?");
    let right = cat(&[
        b"allow ",
        &num(r.rvi("allow", 0)),
        b" ",
        dot,
        b" deny ",
        &num(r.rvi("deny", 0)),
        b" ",
        dot,
        b" global ",
        &num(r.rvi("global", 0)),
        b" ",
        dot,
        b" blocked ",
        &num(r.rvi("blocked", 0)),
        b" ",
        dot,
        b" you: ",
        r.rv("self_ip").unwrap_or(b"?"),
        b" ",
        glyph(ctx, if selfv == b"denied" { G_ERR } else { G_ON }),
        b" ",
        selfv,
    ]);
    title(ctx, out, b"Access lists", Some(&snp(160, right)));
    // pass 2 (2.5.7): the global deny list, the same on every hub
    for pass in 0..3 {
        let list: &[u8] = if pass == 0 { b"allow" } else { b"deny" };
        let gpass = pass == 2;
        title(
            ctx,
            out,
            match pass {
                0 => b"Allow".as_slice(),
                1 => b"Deny",
                _ => b"Global deny",
            },
            Some(match pass {
                0 => b"only these addresses may connect".as_slice(),
                1 => b"these addresses are refused",
                _ => b"refused on every hub, before the lists above",
            }),
        );
        // 2.5.7: BY (the admin who added it) and REASON go to line 2 when
        // the table is stacked
        const COLS: [Col; 10] = [
            col("#", b'R', 1),
            col("PATTERN", b'L', 1),
            col("COVERS", b'L', 1),
            col("SCOPE", b'L', 1),
            col("ADDED", b'L', 1),
            col("LAST HIT", b'L', 1),
            col("HITS", b'R', 1),
            col("", b'L', 1),
            col("BY", b'L', 2),
            col("REASON", b'L', 2),
        ];
        let mut t = Tbl::new(&COLS, -1, 1, 1);
        for x in &rep.r {
            if !x.is("acl") || x.rv("list") != Some(list) {
                continue;
            }
            if (x.rv("where") == Some(b"global")) != gpass {
                continue;
            }
            let nn = snp(16, num(x.rvi("n", 0)));
            let cov = acl_covers_text(x.rv("size"));
            let added = when_ago(ctx, x.rvi("ts", 0), 64);
            // 2.5.6: the last connection this entry decided, and how many
            let last = when_ago(ctx, x.rvi("last", 0), 64);
            let hits = count(x.rvi("hits", 0) as u64);
            let you: &[u8] = if ctx.ascii {
                b"<- you"
            } else {
                "← you".as_bytes()
            };
            let cov_you: &[u8] = if acl_covers(x.rv("pattern"), r.rv("self_ip")) {
                you
            } else {
                b" "
            };
            let cells = [
                Some(nn.as_slice()),
                x.rv("pattern"),
                Some(&cov),
                Some(x.rv("scope").unwrap_or(b"all")),
                Some(&added),
                Some(&last),
                Some(&hits),
                Some(cov_you),
                x.rv("by"),
                x.rv("reason"),
            ];
            t.row(ctx, RL_NORMAL, None, &cells);
        }
        if t.nr() > 0 {
            t.render(ctx, out);
        } else if pass == 0 {
            line(
                out,
                RL_DIM,
                &[
                    b"  (empty ",
                    glyph(ctx, G_DASH),
                    b" every address may connect, subject to the deny list)",
                ],
            );
        } else {
            line(out, RL_DIM, &[b"  (empty)"]);
        }
        if gpass && let Some(n) = r.rv("not_on") {
            let w = snp(320, cat(&[b"not enforced on hubs before 2.5.7: ", n]));
            warn(ctx, out, &w);
        }
    }
    // 2.5.5: temporary blocks (rate limits and strikes), never in the lists
    title(
        ctx,
        out,
        b"Blocked",
        Some(b"temporary: lifted when the time is up"),
    );
    const BCOLS: [Col; 7] = [
        col("ADDRESS", b'L', 1),
        col("SCOPE", b'L', 1),
        col("REASON", b'L', 1),
        col("STRIKES", b'R', 1),
        col("SINCE", b'L', 1),
        col("ENDS", b'L', 1),
        col("REFUSED", b'R', 1),
    ];
    let mut b = Tbl::new(&BCOLS, -1, 1, 1);
    for x in &rep.r {
        if !x.is("blk") {
            continue;
        }
        let reason = x.rv("reason").unwrap_or(b"?");
        let reason = &reason[..uprec(reason, 48)];
        let repeat = x.rvi("repeat", 0);
        let why = if repeat > 1 {
            snp(96, cat(&[reason, b" (block ", &num(repeat), b" in 24 h)"]))
        } else {
            reason.to_vec()
        };
        let strikes = snp(16, num(x.rvi("strikes", 0)));
        let since = span_since(ctx, x.rvi("start", 0));
        let until = x.rvi("until", 0);
        let w = when(until, ctx.now);
        let s = span(if until > ctx.now { until - ctx.now } else { 0 });
        let ends = snp(64, cat(&[&w, b" ", glyph(ctx, G_DOT), b" in ", &s]));
        let refused = snp(16, num(x.rvi("dropped", 0)));
        let scope: &[u8] = if x.rv("on") == Some(b"ssh") {
            b"console"
        } else {
            b"all"
        };
        let cells = [
            x.rv("ip"),
            Some(scope),
            Some(why.as_slice()),
            Some(strikes.as_slice()),
            Some(since.as_slice()),
            Some(ends.as_slice()),
            Some(refused.as_slice()),
        ];
        b.row(ctx, RL_NORMAL, None, &cells);
    }
    if b.nr() > 0 {
        b.render(ctx, out);
    } else {
        line(out, RL_DIM, &[b"  (none)"]);
    }
}

fn render_acl_unblock(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let scope = r.rv("scope").unwrap_or(b"all");
    let subj = cat(&[
        b"lifted   ",
        r.rv("ip").unwrap_or(b"?"),
        b"  (",
        r.rv("reason").unwrap_or(b"?"),
        b")",
    ]);
    ok(ctx, b"Block", Some(&snp(160, subj)), out);
    let n = r.rvi("dropped", 0);
    let p = cat(&[
        &num(n),
        if n == 1 {
            b" connect was refused during it".as_slice()
        } else {
            b" connects were refused during it"
        },
    ]);
    effect(ctx, out, &snp(128, p));
    effect(
        ctx,
        out,
        if scope == b"console" {
            b"the console accepts it again".as_slice()
        } else if scope == b"all" {
            b"it may connect again"
        } else {
            b"it may connect again, the console too"
        },
    );
    effect(
        ctx,
        out,
        b"its repeats are forgotten: a next block starts from the base length",
    );
}

fn render_acl_change(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let add = rep.code == b"acl.added";
    let list = r.rv("list").unwrap_or(b"?");
    let cscope = r.rv("scope") == Some(b"console");
    let global = r.rv("where") == Some(b"global");
    let what = cat(&[
        if global {
            b"Global deny".as_slice()
        } else if list == b"allow" {
            b"Allow"
        } else {
            b"Deny"
        },
        b" list",
        if cscope { b" (console)" } else { b"" },
    ]);
    let cov = acl_covers_text(r.rv("size"));
    let subj = cat(&[
        if add { b"added" } else { b"removed" },
        b"   ",
        r.rv("pattern").unwrap_or(b"?"),
        b"  (",
        &cov,
        b")",
    ]);
    ok(ctx, &what, Some(&snp(160, subj)), out);
    if let Some(why) = r.rv("reason") {
        effect(
            ctx,
            out,
            &snp(crate::consts::ACL_REASON_MAX + 16, cat(&[b"reason: ", why])),
        );
    }
    if global {
        let n = r.rvi("hubs", 0);
        let e = cat(&[
            b"every hub of the network: sent to ",
            &num(n),
            b" linked hub",
            pl(n),
        ]);
        effect(ctx, out, &snp(96, e));
        if let Some(nw) = r.rv("not_on") {
            let w = snp(320, cat(&[b"not enforced on hubs before 2.5.7: ", nw]));
            warn(ctx, out, &w);
        }
    } else {
        effect(ctx, out, b"local to this hub (the lists are not synced)");
    }
    if cscope {
        effect(
            ctx,
            out,
            if global {
                b"console scope: applies to SSH logins only, bots and hub links are not affected"
                    .as_slice()
            } else {
                b"console scope: applies to SSH logins only, bots and other hubs are not affected"
            },
        );
    }
    if r.rvb("first") {
        warn(
            ctx,
            out,
            if cscope {
                b"the console allow list was empty: from now on only listed addresses can open the console".as_slice()
            } else {
                b"the allow list was empty: from now on only listed addresses can connect"
            },
        );
    }
    if r.rvb("empty") {
        warn(
            ctx,
            out,
            if cscope {
                b"the console allow list is empty now: every address may open the console"
                    .as_slice()
            } else {
                b"the allow list is empty now: every address may connect"
            },
        );
    }
    let closing = r.rvi("closing", 0);
    if closing > 0 {
        let p = cat(&[
            b"closing ",
            &num(closing),
            b" connection",
            pl(closing),
            b" it no longer permits",
        ]);
        effect(ctx, out, &p);
    }
}

// ===========================================================================
// Options
// ===========================================================================
const OPT_FLAGS: [(u8, &str); 2] = [
    (
        b'h',
        "hub-only mutation: bots refuse config changes not coming from a hub",
    ),
    (
        b'F',
        "config frozen (an upgrade is running, or was left frozen)",
    ),
];

fn render_option_list(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let flags = rep.res.rv("flags").unwrap_or(b"");
    // the state reads without colour too: a mark and a word per row, and a
    // line saying which flags are set (or that none is)
    let right = if flags.is_empty() {
        snp(64, b"no flags set".to_vec())
    } else {
        snp(64, cat(&[b"set: ", flags]))
    };
    title(ctx, out, b"Network options", Some(&right));
    const COLS: [Col; 3] = [
        col("FLAG", b'L', 1),
        col("STATE", b'L', 1),
        col("MEANING", b'L', 2),
    ];
    let mut t = Tbl::new(&COLS, -1, 0, 1);
    let st_on = snp(24, cat(&[glyph(ctx, G_ON), b" on"]));
    let st_off = snp(24, cat(&[glyph(ctx, G_OFF), b" off"]));
    for (f, meaning) in OPT_FLAGS {
        let on = flags.contains(&f);
        let fb = [f];
        let cells = [
            Some(fb.as_slice()),
            Some(if on {
                st_on.as_slice()
            } else {
                st_off.as_slice()
            }),
            Some(s(meaning)),
        ];
        t.row(ctx, if on { RL_NORMAL } else { RL_DIM }, None, &cells);
    }
    for &p in flags {
        if OPT_FLAGS.iter().any(|(f, _)| *f == p) {
            continue;
        }
        let pb = [p];
        let cells = [
            Some(pb.as_slice()),
            Some(st_on.as_slice()),
            Some(b"(unknown flag)".as_slice()),
        ];
        t.row(ctx, RL_WARN, None, &cells);
    }
    t.render(ctx, out);
    if flags.is_empty() {
        effect(ctx, out, b"no flags are set: every option above is off");
    } else {
        let ph = snp(96, cat(&[b"set: ", flags, b"   (every other flag is off)"]));
        effect(ctx, out, &ph);
    }
    line(
        out,
        RL_DIM,
        &[
            b"  change with option set <flags>   ",
            glyph(ctx, G_DOT),
            b"   clear with option set -",
        ],
    );
    // 2.5.7: one standing line while h is off
    if !flags.contains(&b'h') {
        line(
            out,
            RL_WARN,
            &[
                b"  ",
                glyph(ctx, G_WARN),
                b" option h is off: any single bot can create admins, opers, usermasks and \
                  channels for the whole network (option set h)",
            ],
        );
    }
}

fn render_option_set(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let o = flags_phrase(r.rv("old"), 40);
    let n = flags_phrase(r.rv("value"), 40);
    let subj = cat(&[b"flags   ", &o, b" ", glyph(ctx, G_ARROW), b" ", &n]);
    ok(ctx, b"Network options", Some(&snp(128, subj)), out);
    let ph = sync_push_phrase(128, r.rvi("peers", 0), r.rvi("bots", 0));
    effect(ctx, out, &ph);
}

// ===========================================================================
// Users
// ===========================================================================
fn user_seen(ctx: &Ctx, u: &Crec, with_ip: bool, cap: usize) -> Vec<u8> {
    if let Some(name) = u.rv("name")
        && name.eq_ignore_ascii_case(ctx.admin)
    {
        return if with_ip {
            snp(cap, cat(&[b"now (this session, from ", ctx.ip, b")"]))
        } else {
            b"now (this session)".to_vec()
        };
    }
    when_ago(ctx, u.rvi("seen", 0), cap)
}

/// An admin's flags or an oper's channels for the user tables (plan U9).
fn user_access(ctx: &Ctx, u: &Crec) -> Vec<u8> {
    if u.rv("flags").is_some() {
        match u.rvs("flags") {
            Some(f) => snp(512, cat(&[b"+", f])),
            None => b"(none)".to_vec(),
        }
    } else if u.rv("chans").is_some() {
        snp(512, u.rvs("chans").unwrap_or(b"(none)").to_vec())
    } else {
        glyph(ctx, G_DASH).to_vec()
    }
}

#[test]
fn flags_words_small_cap_matches_c() {
    // C flags_words uses usnprintf with room for the terminating NUL.
    for flags in [None, Some(b"".as_slice()), Some(b"?".as_slice())] {
        assert_eq!(flags_words(flags, 1), b"");
        assert_eq!(flags_words(flags, 5), b"no f");
    }
}

/// "chu" -> "channels, opers, upgrades"; "a" -> "full admin".  C
/// `flags_words` (cap bytes with the NUL).
fn flags_words(flags: Option<&[u8]>, cap: usize) -> Vec<u8> {
    const W: [(u8, &str); 7] = [
        (b'a', "full admin"),
        (b'b', "bots"),
        (b'c', "channels"),
        (b'h', "hub"),
        (b'o', "opers"),
        (b's', "servers"),
        (b'u', "upgrades"),
    ];
    let mut out: Vec<u8> = Vec::new();
    for &p in flags.unwrap_or(b"") {
        for (f, w) in W {
            if f == p && out.len() + 1 < cap {
                let piece = cat(&[if out.is_empty() { b"" } else { b", " }, w.as_bytes()]);
                let room = cap - out.len() - 1;
                out.extend_from_slice(&piece[..piece.len().min(room)]);
            }
        }
    }
    if out.is_empty() {
        out = snp(cap, b"no flags: views only".to_vec());
    }
    out
}

fn render_user_list(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let dot = glyph(ctx, G_DOT);
    let t = match r.rvs("role") {
        Some(role) => snp(48, cat(&[b"Users ", dot, b" ", role])),
        None => b"Users".to_vec(),
    };
    let (a, o, m) = (r.rvi("admins", 0), r.rvi("opers", 0), r.rvi("masks", 0));
    let right = cat(&[
        &num(a),
        b" admin",
        pl(a),
        b" ",
        dot,
        b" ",
        &num(o),
        b" oper",
        pl(o),
        b" ",
        dot,
        b" ",
        &num(m),
        b" mask",
        pl(m),
    ]);
    title(ctx, out, &t, Some(&snp(96, right)));
    const COLS: [Col; 7] = [
        col("ROLE", b'L', 1),
        col("NAME", b'L', 1),
        col("ACCESS", b'L', 1),
        col("FINGERPRINT", b'L', 1),
        col("LAST SEEN", b'L', 1),
        col("MASKS", b'R', 1),
        col("CONSOLES", b'R', 1),
    ];
    let mut tb = Tbl::new(&COLS, -1, 1, 1);
    for u in rep.r.iter().filter(|u| u.is("user")) {
        let acc = user_access(ctx, u);
        let seen = user_seen(ctx, u, false, 96);
        let masks = snp(16, num(u.rvi("masks", 0)));
        let cons = if u.rv("sessions").is_some() {
            snp(16, num(u.rvi("sessions", 0)))
        } else {
            Vec::new()
        };
        let fp: &[u8] = if u.rvs("fp").is_some() {
            u.rv("fp").unwrap_or(b"")
        } else {
            b"(no key)"
        };
        let cells = [
            u.rv("role"),
            u.rv("name"),
            Some(acc.as_slice()),
            Some(fp),
            Some(&seen),
            Some(&masks),
            Some(&cons),
        ];
        tb.row(ctx, RL_NORMAL, u.rv("role"), &cells);
    }
    if tb.nr() == 0 {
        empty_note(out, "no users", Some("user add admin <name> <key> <mask>"));
        return;
    }
    tb.render(ctx, out);
    rule_line(ctx, out);
    line(
        out,
        RL_DIM,
        &[
            b"  user show <name> for masks and their last use ",
            glyph(ctx, G_DOT),
            b" ACCESS: an admin's flags, an oper's channels",
        ],
    );
}

fn render_user_show(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let mut any = false;
    for i in 0..rep.r.len() {
        let u = &rep.r[i];
        if !u.is("user") {
            continue;
        }
        if any {
            flines_add(out, RL_NORMAL, b"");
        }
        any = true;
        let t = snp(96, cat(&[b"User ", u.rv("name").unwrap_or(b"?")]));
        title(ctx, out, &t, u.rv("role"));
        const L: i32 = 10;
        if u.rv("flags").is_some() {
            let fw = flags_words(u.rv("flags"), 96);
            let v = snp(
                160,
                cat(&[
                    if u.rvs("flags").is_some() { b"+" } else { b"" },
                    u.rvs("flags").unwrap_or(b"(none)"),
                    b"  (",
                    &fw,
                    b")",
                ]),
            );
            let lv = if u.rvs("flags").is_some() {
                RL_NORMAL
            } else {
                RL_WARN
            };
            card(out, L, "flags", &v, lv);
        } else if u.rv("chans").is_some() {
            let v: &[u8] = match u.rvs("chans") {
                None => b"(none: no channel access)",
                Some(b"*") => b"* (every channel)",
                Some(c) => c,
            };
            // the list itself, not a copy cut to 160 bytes
            let lv = if u.rvs("chans").is_some() {
                RL_NORMAL
            } else {
                RL_WARN
            };
            card(out, L, "channels", v, lv);
        }
        card(
            out,
            L,
            "fingerprint",
            u.rvs("fp").unwrap_or(b"(no key)"),
            RL_NORMAL,
        );
        let v = user_seen(ctx, u, true, 160);
        card(out, L, "last seen", &v, RL_NORMAL);
        if u.rv("sessions").is_some() {
            let sn = u.rvi("sessions", 0);
            let v = cat(&[&num(sn), b" open session", pl(sn)]);
            card(out, L, "console", &v, RL_NORMAL);
        }
        const KNOWN: &[&str] = &[
            "name", "role", "fp", "seen", "masks", "sessions", "flags", "chans",
        ];
        unknown_keys(ctx, out, u, KNOWN, L);
        const COLS: [Col; 2] = [col("MASK", b'L', 1), col("LAST USED", b'L', 1)];
        let mut t = Tbl::new(&COLS, -1, 0, 0);
        t.indent = 3;
        // this user's mask| records follow its user| record
        for m in rep.r[i + 1..].iter().take_while(|x| !x.is("user")) {
            if !m.is("mask") {
                continue;
            }
            let used = when_ago(ctx, m.rvi("used", 0), 64);
            let cells = [m.rv("mask"), Some(used.as_slice())];
            t.row(ctx, RL_NORMAL, None, &cells);
        }
        if t.nr() > 0 {
            t.render(ctx, out);
        } else {
            line(
                out,
                RL_DIM,
                &[b"   (no masks: no bot recognises this user on IRC)"],
            );
        }
    }
    if !any {
        empty_note(out, "no users", Some("user add admin <name> <key> <mask>"));
    }
}

fn render_user_change(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let code = rep.code.as_slice();
    let name = r.rv("name").unwrap_or(b"?");
    let ph = sync_push_phrase(160, r.rvi("peers", 0), r.rvi("bots", 0));
    if code == b"user.added" {
        let subj = snp(256, cat(&[name, b"   ", r.rv("role").unwrap_or(b"?")]));
        ok(ctx, b"User added", Some(&subj), out);
        res_kv(out, "fingerprint", r.rvs("fp").unwrap_or(b"?"));
        res_kv(out, "mask", r.rvs("mask").unwrap_or(b"?"));
        if r.rv("flags").is_some() {
            let fw = flags_words(r.rv("flags"), 160);
            let subj = snp(
                256,
                cat(&[b"+", r.rv("flags").unwrap_or(b""), b"  (", &fw, b")"]),
            );
            res_kv(out, "flags", &subj);
        }
        if let Some(c) = r.rvs("chans") {
            res_kv(
                out,
                "channels",
                if c == b"*" { b"* (every channel)" } else { c },
            );
        }
        effect(ctx, out, &ph);
        let subj = if r.rv("role") == Some(b"admin") {
            cat(&[
                name,
                b" logs in with: ssh -i <their>_ed25519 -p ",
                &num(r.rvi("port", 0)),
                b" ",
                name,
                b"@<this hub>",
            ])
        } else {
            cat(&[name, b" authenticates to bots from IRC with their key"])
        };
        res_kv(out, "next", &snp(256, subj));
    } else if code == b"user.removed" {
        let m = r.rvi("masks", 0);
        let subj = cat(&[
            name,
            b"   ",
            r.rv("role").unwrap_or(b"?"),
            b", with ",
            &num(m),
            b" mask",
            pl(m),
        ]);
        ok(ctx, b"User removed", Some(&snp(256, subj)), out);
        effect(ctx, out, &ph);
        let sn = r.rvi("sessions", 0);
        if sn > 0 {
            let subj = cat(&[
                &num(sn),
                b" open console session",
                pl(sn),
                b" of ",
                name,
                b" closed",
            ]);
            effect(ctx, out, &snp(256, subj));
        }
    } else if code == b"user.set" {
        let what = snp(96, cat(&[b"User ", name]));
        let subj = cat(&[
            b"fingerprint   ",
            r.rvs("old").unwrap_or(b"(none)"),
            b" ",
            glyph(ctx, G_ARROW),
            b" ",
            r.rvs("value").unwrap_or(b"?"),
        ]);
        ok(ctx, &what, Some(&snp(256, subj)), out);
        effect(ctx, out, &ph);
        if r.rv("role") == Some(b"admin") {
            let sn = r.rvi("sessions", 0);
            let subj = cat(&[&num(sn), b" open console session", pl(sn), b" closed"]);
            effect(ctx, out, &subj);
        }
    } else if code == b"user.flags" {
        let what = snp(96, cat(&[b"User ", name]));
        let subj = cat(&[
            b"flags   +",
            r.rvs("old").unwrap_or(b""),
            b" ",
            glyph(ctx, G_ARROW),
            b" +",
            r.rvs("flags").unwrap_or(b""),
        ]);
        ok(ctx, &what, Some(&snp(256, subj)), out);
        let fw = flags_words(r.rv("flags"), 160);
        res_kv(out, "can", &snp(256, cat(&[b"now: ", &fw])));
        if !r.rvb("written") {
            effect(ctx, out, b"no change: they already had those flags");
        } else {
            effect(ctx, out, &ph);
        }
    } else if code == b"user.chan" {
        let what = snp(96, cat(&[b"User ", name]));
        let add = r.rv("action") == Some(b"add");
        let ch = r.rv("chan").unwrap_or(b"?");
        let subj = if ch == b"*" {
            if add {
                b"every channel (*)".to_vec()
            } else {
                b"every channel removed".to_vec()
            }
        } else {
            cat(&[
                b"channel ",
                if add { b"added" } else { b"removed" },
                b"   ",
                ch,
            ])
        };
        ok(ctx, &what, Some(&snp(256, subj)), out);
        let chans: &[u8] = match r.rvs("chans") {
            None => b"(none: no channel access)",
            Some(b"*") => b"* (every channel)",
            Some(c) => c,
        };
        res_kv(out, "channels", chans);
        if !r.rvb("written") {
            effect(ctx, out, b"no change: they already had that");
        } else {
            effect(ctx, out, &ph);
        }
    } else {
        let add = code == b"user.mask_added";
        let m = r.rvi("masks", 0);
        let what = snp(96, cat(&[b"User ", name]));
        let mask = r.rv("mask").unwrap_or(b"?");
        let subj = if add {
            cat(&[
                b"mask added   ",
                mask,
                b"   (",
                &num(m),
                b" mask",
                pl(m),
                b" now)",
            ])
        } else {
            cat(&[b"mask removed   ", mask, b"   (", &num(m), b" left)"])
        };
        ok(ctx, &what, Some(&snp(256, subj)), out);
        effect(ctx, out, &ph);
        if !add && m == 0 {
            let subj = cat(&[
                name,
                b" has no masks left: the console still works, but no bot will recognise them on IRC",
            ]);
            warn(ctx, out, &snp(256, subj));
        }
    }
}

// ===========================================================================
// Channels (the CHAN_SETTINGS registry: a new setting is one row here)
// ===========================================================================
/// (key, head, label)
const CHAN_SETTINGS: [(&str, &str, &str); 2] = [("key", "KEY", "key"), ("modes", "MODES", "modes")];

fn chan_value(key: &str, v: Option<&[u8]>, cap: usize) -> Vec<u8> {
    match v {
        Some(v) if key == "modes" && !v.is_empty() => snp(cap, cat(&[b"+", v])),
        v => snp(cap, v.unwrap_or(b"").to_vec()),
    }
}

fn chan_known(k: &[u8]) -> bool {
    k == b"name" || k == b"ts" || CHAN_SETTINGS.iter().any(|c| c.0.as_bytes() == k)
}

fn render_channel_list(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let cnt = rep.res.rvi("count", 0);
    let dot = glyph(ctx, G_DOT);
    let right = cat(&[
        &num(cnt),
        b" channel",
        pl(cnt),
        b" ",
        dot,
        b" ",
        &num(rep.res.rvi("bots_online", 0)),
        b" bots online",
    ]);
    title(ctx, out, b"Channels", Some(&snp(96, right)));
    // CHANNEL, the registry's settings, MODIFIED, OTHER (unknown set.*)
    let mut cols: Vec<Col> = vec![col("CHANNEL", b'L', 1)];
    for cs in CHAN_SETTINGS {
        cols.push(col(cs.1, b'L', 2));
    }
    cols.push(col("MODIFIED", b'L', 1));
    let other = rep
        .r
        .iter()
        .filter(|c| c.is("chan"))
        .any(|c| c.k.iter().any(|k| !chan_known(k)));
    if other {
        cols.push(col("OTHER", b'L', 2));
    }
    let mut t = Tbl::new(&cols, -1, 0, 0);
    let v = collect(rep, "chan", "name", None);
    let mut keyed = 0;
    for sr in &v {
        let c = sr.r;
        let vals: Vec<Vec<u8>> = CHAN_SETTINGS
            .iter()
            .map(|cs| chan_value(cs.0, c.rv(cs.0), 128))
            .collect();
        let w = when_ago(ctx, c.rvi("ts", 0), 64);
        let mut o = Sb::default();
        if other {
            for q in 0..c.k.len() {
                if !chan_known(&c.k[q]) {
                    let sep: &[u8] = if o.p.is_empty() { b"" } else { b" " };
                    o.a(&cat(&[sep, &c.k[q], b"=", &c.v[q]]));
                }
            }
        }
        let mut cells: Vec<Option<&[u8]>> = vec![c.rv("name")];
        for x in &vals {
            cells.push(Some(x));
        }
        cells.push(Some(&w));
        if other {
            cells.push(Some(o.opt().unwrap_or(b"")));
        }
        if c.rvs("key").is_some() {
            keyed += 1;
        }
        t.row(ctx, RL_NORMAL, None, &cells);
    }
    if t.nr() == 0 {
        empty_note(
            out,
            "no channels configured",
            Some("channel add <#chan> [key]"),
        );
        return;
    }
    t.render(ctx, out);
    rule_line(ctx, out);
    let nr = v.len() as i32;
    line(
        out,
        RL_DIM,
        &[
            b"  ",
            &num(nr - keyed),
            b" open ",
            dot,
            b" ",
            &num(keyed),
            b" with a key      channel show <#chan> for detail",
        ],
    );
}

fn render_channel_show(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let Some(c) = rep.r.iter().find(|x| x.is("chan")) else {
        return;
    };
    let t = snp(96, cat(&[b"Channel ", c.rv("name").unwrap_or(b"?")]));
    title(ctx, out, &t, Some(b"managed"));
    const L: i32 = 12;
    if rep.res.rvs("want").is_some() {
        // 2.4.5: the key, the stored modes (and where they come from), the
        // live modes a bot last reported, the channel's own settings, its bans
        let res = &rep.res;
        let dash = glyph(ctx, G_DASH);
        card(
            out,
            L,
            "key",
            if c.rvs("key").is_some() {
                c.rv("key").unwrap_or(b"")
            } else {
                dash
            },
            RL_NORMAL,
        );
        match setting_on(rep, "enforcemodes") {
            None => {
                // a hub without the settings records: the stored modes as before
                let v = snp(
                    160,
                    cat(&[
                        res.rv("want").unwrap_or(b""),
                        b"   (",
                        modes_source_phrase(res.rv("want_src")),
                        b")",
                    ]),
                );
                card(out, L, "modes", &v, RL_NORMAL);
                let v = match c.rvs("modes") {
                    Some(m) => snp(
                        160,
                        cat(&[b"+", m, b"   (i and k as last reported by a bot)"]),
                    ),
                    None => b"not reported".to_vec(),
                };
                card(out, L, "live modes", &v, RL_NORMAL);
            }
            Some(true) => {
                // 2.5.4: the stored modes are shown only when the bots hold
                // the channel to them; otherwise the live ones are channel who's
                let v = snp(
                    160,
                    cat(&[
                        res.rv("want").unwrap_or(b""),
                        b"   enforced (",
                        modes_source_phrase(res.rv("want_src")),
                        b")",
                    ]),
                );
                card(out, L, "modes", &v, RL_NORMAL);
            }
            Some(false) => {
                let v = snp(
                    160,
                    cat(&[
                        b"not enforced ",
                        glyph(ctx, G_DOT),
                        b" live: channel who ",
                        c.rv("name").unwrap_or(b"<#chan>"),
                    ]),
                );
                card(out, L, "modes", &v, RL_NORMAL);
            }
        }
        if !settings_card(ctx, rep, out, L) {
            let ov = overrides_phrase(res.rv("overrides"), 512);
            card(
                out,
                L,
                "settings",
                if ov.is_empty() { b"all default" } else { &ov },
                RL_NORMAL,
            );
        }
        let v = snp(160, num(res.rvi("bans", 0)));
        card(out, L, "bans", &v, RL_NORMAL);
    } else {
        for cs in CHAN_SETTINGS {
            let v = chan_value(cs.0, c.rv(cs.0), 160);
            let v: &[u8] = if v.is_empty() { glyph(ctx, G_DASH) } else { &v };
            card(out, L, cs.2, v, RL_NORMAL);
        }
    }
    let v = when_ago(ctx, c.rvi("ts", 0), 160);
    card(out, L, "changed", &v, RL_NORMAL);
    const KNOWN: &[&str] = &["name", "ts", "key", "modes"];
    unknown_keys(ctx, out, c, KNOWN, L);
    line(
        out,
        RL_DIM,
        &[b"  bot presence per channel: not reported yet"],
    );
    if rep.res.rvs("want").is_some() {
        hint(
            out,
            "channel mode <#chan> \u{b7} channel set <#chan> \u{b7} ban list <#chan>".as_bytes(),
        );
    }
}

/// channel who: the topic, the modes, then the members as irssi's /names
/// lays them out -- "[@nick ]" cells, as many to a row as the width takes.
fn render_channel_who(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let chan = r.rv("chan").unwrap_or(b"?");
    let t = snp(96, cat(&[b"Channel ", chan]));
    let right = snp(
        160,
        cat(&[
            b"via ",
            r.rv("by").unwrap_or(b"?"),
            b" on ",
            r.rv("hub_name").unwrap_or(b"?"),
        ]),
    );
    title(ctx, out, &t, Some(&right));
    const L: i32 = 6;
    if !r.rvb("topic_known") {
        card(out, L, "topic", b"not known yet", RL_DIM);
    } else if r.rvs("topic").is_none() {
        card(out, L, "topic", b"(none)", RL_NORMAL);
    } else {
        card(out, L, "topic", r.rv("topic").unwrap_or(b""), RL_NORMAL);
        if r.rvs("topic_by").is_some() || r.rvi("topic_at", 0) > 0 {
            let w = when_ago(ctx, r.rvi("topic_at", 0), 96);
            let v = snp(
                1024,
                cat(&[
                    r.rvs("topic_by").unwrap_or(b"?"),
                    b" ",
                    glyph(ctx, G_DOT),
                    b" ",
                    &w,
                ]),
            );
            card(out, L, "set by", &v, RL_NORMAL);
        }
    }
    if !r.rvb("modes_known") {
        card(out, L, "modes", b"not known yet", RL_DIM);
    } else {
        let mut v = r.rvs("modes").unwrap_or(b"(none)").to_vec();
        if let Some(k) = r.rvs("key") {
            v = cat(&[&v, b"   key ", k]);
        }
        let lim = r.rvi("limit", 0);
        if lim > 0 {
            v = cat(&[&v, b"   limit ", &num(lim)]);
        }
        card(out, L, "modes", &snp(1024, v), RL_NORMAL);
    }
    line(out, RL_HEAD, &[b"  [Users ", chan, b"]"]);
    let nicks: Vec<&Crec> = rep
        .r
        .iter()
        .filter(|m| m.is("nick") && m.rv("n").is_some())
        .collect();
    let nw = nicks
        .iter()
        .map(|m| str_width(m.rv("n").unwrap_or(b"")))
        .fold(1, i32::max);
    let cell = nw + 3; // "[" prefix nick "]"
    let cols = ((ctx.width - 2 + 1) / (cell + 1)).max(1) as usize;
    let mut b = Sb::default();
    for (k, m) in nicks.iter().enumerate() {
        b.a(if k % cols == 0 { b"  " } else { b" " });
        let n = m.rv("n").unwrap_or(b"");
        b.a(b"[");
        b.a(m.rvs("p").unwrap_or(b" "));
        b.a(n);
        b.rep(b" ", nw - str_width(n));
        b.a(b"]");
        if (k + 1) % cols == 0 {
            b.emit(out, RL_NORMAL);
        }
    }
    if !nicks.len().is_multiple_of(cols) {
        b.emit(out, RL_NORMAL);
    }
    if nicks.is_empty() {
        line(out, RL_DIM, &[b"  (nobody)"]);
    }
    let total = r.rvi("total", 0);
    line(
        out,
        RL_NORMAL,
        &[
            b"  Total of ",
            &num(total),
            b" nick",
            if total == 1 { b"" } else { b"s" },
            b" [",
            &num(r.rvi("ops", 0)),
            b" ops, ",
            &num(r.rvi("halfops", 0)),
            b" halfops, ",
            &num(r.rvi("voices", 0)),
            b" voices, ",
            &num(r.rvi("normal", 0)),
            b" normal]",
        ],
    );
    if r.rvb("capped") {
        warn(
            ctx,
            out,
            b"the bot's member list is full; some members are not shown",
        );
    }
    hint(
        out,
        "channel show <#chan> \u{b7} channel mode <#chan>".as_bytes(),
    );
}

fn render_channel_change(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let code = rep.code.as_slice();
    let arrow = glyph(ctx, G_ARROW);
    let name = r.rv("name").unwrap_or(b"?");
    let bots = r.rvi("bots", 0);
    let peers = r.rvi("peers", 0);
    let pp = peers_phrase(peers, true);
    if code == b"channel.added" {
        if r.rvb("existed") {
            let subj = cat(&[
                name,
                b"   key ",
                r.rvs("old_key").unwrap_or(b"(none)"),
                b" ",
                arrow,
                b" ",
                r.rvs("key").unwrap_or(b"(none)"),
            ]);
            ok(ctx, b"Channel updated", Some(&snp(256, subj)), out);
        } else {
            let subj = match r.rvs("key") {
                Some(k) => cat(&[name, b"   key ", k]),
                None => name.to_vec(),
            };
            ok(ctx, b"Channel added", Some(&snp(256, subj)), out);
        }
        let ph = cat(&[
            b"pushed to ",
            &num(bots),
            b" bot",
            pl(bots),
            b" (they join now); ",
            &pp,
        ]);
        effect(ctx, out, &snp(160, ph));
        if let Some(m) = r.rvs("modes") {
            effect(
                ctx,
                out,
                &snp(160, cat(&[b"recorded modes +", m, b" kept"])),
            );
        }
    } else if code == b"channel.removed" {
        ok(ctx, b"Channel removed", Some(name), out);
        if !r.rvb("existed") {
            warn(
                ctx,
                out,
                b"it was not a managed channel here; the removal still syncs",
            );
        }
        let ph = cat(&[&num(bots), b" bot", pl(bots), b" told to part; ", &pp]);
        effect(ctx, out, &snp(160, ph));
        let d = r.rvi("purge_days", 0);
        let ph = if d > 0 {
            cat(&[b"tombstone kept ", &num(d), b" days (hub set autopurge)"])
        } else {
            b"the tombstone stays until hub purge (autopurge is off)".to_vec()
        };
        effect(ctx, out, &ph);
    } else {
        let inv = code == b"channel.invite";
        let kick = code == b"channel.kick";
        let nick = r.rv("nick").unwrap_or(b"?");
        let chan = r.rv("chan").unwrap_or(b"?");
        let subj = snp(256, cat(&[nick, b" on ", chan]));
        let asked = r.rvi("asked", 0);
        let hubs = r.rvi("hubs", 0);
        if let Some(by) = r.rvs("by") {
            // one bot was picked and did it
            ok(
                ctx,
                if kick {
                    b"Kicked"
                } else if inv {
                    b"Invited"
                } else {
                    b"Opped"
                },
                Some(&subj),
                out,
            );
            let detail = r.rvs("detail");
            let ph = cat(&[
                by,
                b" on ",
                r.rv("hub_name").unwrap_or(b"?"),
                b" did it",
                if detail.is_some() { b" (" } else { b"" },
                detail.unwrap_or(b""),
                if detail.is_some() { b")" } else { b"" },
            ]);
            effect(ctx, out, &snp(160, ph));
            if kick {
                let reason = r.rvs("reason").unwrap_or(b"kicked");
                effect(ctx, out, &snp(160, cat(&[b"reason: ", reason])));
            }
            let ph = cat(&[
                &num(asked),
                b" bot",
                pl(asked),
                b" asked on ",
                &num(hubs),
                b" hub",
                pl(hubs),
                b"; one acted",
            ]);
            effect(ctx, out, &snp(160, ph));
            return;
        }
        let title: &[u8] = if inv {
            b"Invite request sent"
        } else {
            b"Op request sent"
        };
        ok(ctx, title, Some(&subj), out);
        let local = r.rvi("local", 0);
        let ph = if local > 0 {
            cat(&[
                &num(local),
                b" bot",
                pl(local),
                b" on this hub asked; forwarded to ",
                &num(peers),
                b" other hub",
                pl(peers),
            ])
        } else {
            cat(&[
                b"no bots on this hub; forwarded to ",
                &num(peers),
                b" other hub",
                pl(peers),
            ])
        };
        effect(ctx, out, &snp(160, ph));
        let ph = cat(&[
            b"a bot that is opped on ",
            chan,
            if inv {
                b" will invite them"
            } else {
                b" and sees them will op them"
            },
        ]);
        effect(ctx, out, &snp(160, ph));
    }
}

// ===========================================================================
// Modes, settings, bans (docs/modes.md §5.1)
// ===========================================================================
/// The on/off options: a setting not in this list is valued (a number or a
/// flood limit).  A new on/off option is one word here.
const FLAG_SETTINGS: &[&str] = &[
    "enforcemodes",
    "bitch",
    "protectops",
    "revenge",
    "stopnethack",
    "enforcebans",
    "dynamicbans",
    "dontkickops",
    "cycle",
    "dynamiclimit",
];

fn is_flag_setting(name: &[u8]) -> bool {
    FLAG_SETTINGS.iter().any(|f| f.as_bytes() == name)
}

/// A channel setting that is on/off (+name / -name), not valued.
pub fn setting_is_flag(name: &[u8]) -> bool {
    is_flag_setting(name)
}

/// The i-th hub connection limit: (group ssh|conn, name, meaning).
pub fn limit_info(i: usize) -> Option<(&'static str, &'static str, &'static str)> {
    LIMIT_ROWS.get(i).copied()
}

/// What each setting does and its built-in value, as people read them: help
/// channel set / help network set, the settings tables, channel show.  Names
/// as those show them; the bot floods (net) are flood cmd|msg|ctcp, the words
/// network set takes.  docs/modes.md §4, §8.1, §9.1.  (name, def, what, net)
const SET_INFO: &[(&str, &str, &str, bool)] = &[
    (
        "enforcemodes",
        "off",
        "put back any change away from the stored modes",
        false,
    ),
    (
        "bitch",
        "off",
        "only authorised users and bots may hold ops",
        false,
    ),
    (
        "protectops",
        "on",
        "re-op an authorised member someone deopped; lift bans on one",
        false,
    ),
    (
        "revenge",
        "off",
        "deop whoever deops, kicks or bans an authorised member; again: kick + ban",
        false,
    ),
    (
        "stopnethack",
        "off",
        "take back ops a netsplit rejoin gave to unauthorised members",
        false,
    ),
    (
        "enforcebans",
        "off",
        "kick the unauthorised members a new ban matches",
        false,
    ),
    (
        "dynamicbans",
        "on",
        "set a listed ban only while someone it matches is in the channel",
        false,
    ),
    (
        "dontkickops",
        "on",
        "ops are never acted on for chan, ctcp, join and nick floods",
        false,
    ),
    (
        "cycle",
        "on",
        "a bot alone in a channel with no ops parts and rejoins for ops",
        false,
    ),
    (
        "dynamiclimit",
        "off",
        "keep +l at the member count plus limitgap",
        false,
    ),
    (
        "bantime",
        "120 min",
        "how long an automatic ban (flood, revenge) lasts; 0 = permanent",
        false,
    ),
    (
        "bantype",
        "2",
        "ban mask shape 0-9: 2 = *!*@host, 4 = *!*@*.host, 7 = nick!*@host",
        false,
    ),
    (
        "banidle",
        "60 min",
        "dynamicbans: a listed ban with no match this long is lifted",
        false,
    ),
    (
        "limitgap",
        "5",
        "dynamiclimit: free places above the member count",
        false,
    ),
    (
        "limitdelay",
        "60 s",
        "dynamiclimit: time between limit changes",
        false,
    ),
    (
        "flood chan",
        "15:60",
        "messages to the channel per host: kick, again: ban",
        false,
    ),
    (
        "flood ctcp",
        "3:60",
        "CTCPs to the channel per host: kick, again: ban",
        false,
    ),
    (
        "flood join",
        "5:60",
        "joins per host (join/part cycling): ban + kick",
        false,
    ),
    (
        "flood nick",
        "5:60",
        "nick changes per host: kick, again: ban",
        false,
    ),
    (
        "flood deop",
        "3:10",
        "deops by an unauthorised op: deop them, re-op the victims",
        false,
    ),
    (
        "flood kick",
        "3:10",
        "kicks by an unauthorised op: deop them, again: kick + ban",
        false,
    ),
    (
        "flood ban",
        "3:10",
        "bans by an unauthorised op: deop them, lift bans on authorised",
        false,
    ),
    (
        "flood cmd",
        "10:30",
        "commands per user: extras dropped; 3x the rate ignores the user",
        true,
    ),
    (
        "flood msg",
        "5:60",
        "other messages to a bot per host: the host is ignored",
        true,
    ),
    (
        "flood ctcp",
        "3:60",
        "CTCPs to a bot per host: the host is ignored",
        true,
    ),
    (
        "ignoretime",
        "10 min",
        "how long a flooding host or user stays ignored",
        true,
    ),
    (
        "sendq",
        "10:100",
        "a bot's IRC output: B lines at once, then one every I ms",
        true,
    ),
    (
        "cron",
        "off",
        "keepalive crontab line on each bot's host: global, or one bot",
        true,
    ),
];

/// fmt_setting_info(): the i-th channel (net false) or bot network (net
/// true) setting as (name, built-in value, what it does); None past the last.
pub fn setting_info(i: usize, net: bool) -> Option<(&'static str, &'static str, &'static str)> {
    SET_INFO
        .iter()
        .filter(|s| s.3 == net)
        .nth(i)
        .map(|s| (s.0, s.1, s.2))
}

/// (what it does, built-in value) of a setting by its shown name.
fn setting_what(name: &[u8], net: bool) -> (Option<&'static [u8]>, Option<&'static [u8]>) {
    match SET_INFO
        .iter()
        .find(|s| s.3 == net && s.0.as_bytes() == name)
    {
        Some(s) => (Some(s.2.as_bytes()), Some(s.1.as_bytes())),
        None => (None, None),
    }
}

/// A setting's value as a person reads it: on / off, minutes, seconds,
/// permanent; floods stay N:S or off.
fn setting_value(name: &[u8], kind: Option<&[u8]>, v: Option<&[u8]>, cap: usize) -> Vec<u8> {
    let v = v.unwrap_or(b"");
    let out = if kind == Some(b"flag") {
        if v == b"1" {
            b"on".to_vec()
        } else {
            b"off".to_vec()
        }
    } else if name == b"bantime" && v == b"0" {
        b"permanent".to_vec()
    } else if name == b"bantime" || name == b"banidle" || name == b"ignoretime" {
        cat(&[v, b" min"])
    } else if name == b"limitdelay" {
        cat(&[v, b" s"])
    } else {
        v.to_vec()
    };
    snp(cap, out)
}

fn src_phrase(src: Option<&[u8]>) -> &'static [u8] {
    match src {
        None => b"?",
        Some(b"chan") => b"channel",
        Some(b"net") => b"network",
        Some(_) => b"built-in",
    }
}

fn modes_source_phrase(src: Option<&[u8]>) -> &'static [u8] {
    match src {
        None => b"",
        Some(b"chan") => b"set on this channel",
        Some(b"net") => b"network default",
        Some(_) => b"built-in default",
    }
}

fn push_effects(ctx: &Ctx, r: &Crec, out: &mut Flines) {
    let bots = r.rvi("bots", 0);
    let peers = r.rvi("peers", 0);
    let pp = peers_phrase(peers, true);
    let ph = snp(
        160,
        cat(&[b"pushed to ", &num(bots), b" bot", pl(bots), b"; ", &pp]),
    );
    effect(ctx, out, &ph);
}

/// channel.mode: the view (view=1) or the answer to a store-and-apply.
fn render_channel_mode(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let chan = r.rv("chan").unwrap_or(b"?");
    let eff = r.rv("effective");
    if r.rvb("view") {
        let title_s = snp(96, cat(&[b"Modes ", chan]));
        title(ctx, out, &title_s, Some(b"managed"));
        const L: i32 = 8;
        let v = snp(
            256,
            cat(&[
                eff.unwrap_or(b"?"),
                b"   (",
                modes_source_phrase(r.rv("source")),
                b")",
            ]),
        );
        card(out, L, "stored", &v, RL_NORMAL);
        card(
            out,
            L,
            "key",
            if r.rvb("key_set") {
                b"set (channel show has it)"
            } else {
                b"none"
            },
            RL_NORMAL,
        );
        let v = match r.rvs("live") {
            Some(l) => snp(
                256,
                cat(&[b"+", l, b"   (i and k as last reported by a bot)"]),
            ),
            None => b"not reported".to_vec(),
        };
        card(out, L, "live", &v, RL_NORMAL);
        if r.rvb("dynlimit") {
            warn(
                ctx,
                out,
                b"+l is stored but +dynamiclimit is on: the dynamic limit wins",
            );
        }
        hint(
            out,
            b"channel mode <#chan> <+modes> [key] [limit]  stores and applies \xc2\xb7 channel mode <#chan> -  network default",
        );
        return;
    }
    let v = snp(256, cat(&[chan, b"   ", eff.unwrap_or(b"?")]));
    ok(ctx, b"Modes applied", Some(&v), out);
    let ph = snp(
        200,
        cat(&[
            b"stored on every hub and bot (",
            modes_source_phrase(r.rv("source")),
            b")",
        ]),
    );
    effect(ctx, out, &ph);
    if let Some(by) = r.rvs("by") {
        let detail = r.rvs("detail");
        let ph = snp(
            200,
            cat(&[
                by,
                b" on ",
                r.rv("hub_name").unwrap_or(b"?"),
                b" applied them",
                if detail.is_some() { b" (" } else { b"" },
                detail.unwrap_or(b""),
                if detail.is_some() { b")" } else { b"" },
            ]),
        );
        effect(ctx, out, &ph);
        let asked = r.rvi("asked", 0);
        let hubs = r.rvi("hubs", 0);
        let ph = snp(
            200,
            cat(&[
                &num(asked),
                b" bot",
                pl(asked),
                b" asked on ",
                &num(hubs),
                b" hub",
                pl(hubs),
                b"; one acted",
            ]),
        );
        effect(ctx, out, &ph);
    }
    if r.rvb("dynlimit") {
        warn(
            ctx,
            out,
            b"+l is stored but +dynamiclimit is on: the dynamic limit wins",
        );
    }
}

/// channel.settings / network.settings: every setting, its value, where it
/// comes from.
fn render_settings_table(ctx: &Ctx, rep: &Creply, out: &mut Flines, network: bool) {
    let r = &rep.res;
    let net_target = !network && r.rv("name") == Some(b"default");
    let mut overrides = 0;
    let mut rows = 0;
    for c in rep.r.iter().filter(|c| c.is("setting")) {
        rows += 1;
        // a channel counts its own values; the network default and the bot
        // floods count what the network changed
        let want: &[u8] = if net_target || network {
            b"net"
        } else {
            b"chan"
        };
        if c.rv("src") == Some(want) {
            overrides += 1;
        }
    }
    let (title_s, right) = if network {
        (
            b"Bot settings".to_vec(),
            snp(
                160,
                cat(&[
                    b"network-wide ",
                    glyph(ctx, G_DOT),
                    b" ",
                    &num(overrides),
                    b" changed",
                ]),
            ),
        )
    } else {
        (
            snp(96, cat(&[b"Settings ", r.rv("name").unwrap_or(b"?")])),
            snp(
                160,
                cat(&[
                    &num(overrides),
                    b" ",
                    if net_target {
                        b"changed"
                    } else {
                        b"of its own"
                    },
                ]),
            ),
        )
    };
    title(ctx, out, &title_s, Some(&right));
    const COLS: [Col; 5] = [
        col("SETTING", b'L', 1),
        col("VALUE", b'L', 1),
        col("FROM", b'L', 1),
        col("DEFAULT", b'L', 1),
        col("WHAT IT DOES", b'L', 2),
    ];
    let mut t = Tbl::new(&COLS, -1, 0, 1);
    for c in rep.r.iter().filter(|c| c.is("setting")) {
        let name = c.rv("name").unwrap_or(b"?");
        let (what, def) = setting_what(name, network);
        let val = setting_value(name, c.rv("kind"), c.rv("value"), 48);
        let from = src_phrase(c.rv("src"));
        t.row(
            ctx,
            RL_NORMAL,
            None,
            &[Some(name), Some(&val), Some(from), def, what],
        );
    }
    if rows == 0 {
        empty_note(out, "no settings", None);
        return;
    }
    t.render(ctx, out);
    rule_line(ctx, out);
    if network {
        line(
            out,
            RL_DIM,
            &[b"  cmd counts per user, msg and ctcp per host; a flooding host is ignored for ignoretime"],
        );
        line(
            out,
            RL_DIM,
            &[b"  sendq paces what a bot says: B lines at once, then one every I ms (I 0 = no delay)"],
        );
        line(
            out,
            RL_DIM,
            &[b"  cron: each bot's keepalive crontab line (bot list CRON column); help bot set"],
        );
        hint(
            out,
            b"bot set flood <cmd|msg|ctcp> <N:S|off|default> \xc2\xb7 bot set ignoretime <min|default> \xc2\xb7 bot set sendq <B:I|default> \xc2\xb7 bot set cron <global|nick|uuid> <on|off>",
        );
    } else {
        let eff = r.rv("effective");
        let v = snp(
            200,
            cat(&[
                b"  modes ",
                eff.unwrap_or(b"?"),
                b" (",
                modes_source_phrase(r.rv("source")),
                b")",
            ]),
        );
        line(out, RL_DIM, &[&v]);
        hint(
            out,
            if net_target {
                b"channel set default +opt|-opt|<name> <value|default>"
            } else {
                b"channel set <#chan> +opt|-opt|<name> <value|default> \xc2\xb7 flood <type> <N:S|off|default>"
            },
        );
    }
}

/// channel.set / network.set: what changed, old -> new.
fn render_settings_change(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let network = rep.code == b"network.set";
    let name = r.rv("name").unwrap_or(b"?");
    let net_target = !network && name == b"default";
    let arrow = glyph(ctx, G_ARROW);
    if network {
        let st = r.rv("setting").unwrap_or(b"?");
        let a = setting_value(st, r.rv("kind"), r.rv("old"), 48);
        let b = setting_value(st, r.rv("kind"), r.rv("value"), 48);
        let subj = snp(160, cat(&[st, b"   ", &a, b" ", arrow, b" ", &b]));
        ok(ctx, b"Bot settings", Some(&subj), out);
        if !r.rvb("written") {
            effect(ctx, out, b"no change: it already had that value");
        } else {
            let ph = snp(
                200,
                cat(&[b"now ", &b, b" (", src_phrase(r.rv("src")), b")"]),
            );
            effect(ctx, out, &ph);
            push_effects(ctx, r, out);
        }
        return;
    }
    let what = if net_target {
        b"Network default".to_vec()
    } else {
        snp(96, cat(&[b"Channel ", name]))
    };
    let n = r.rvi("changes", 0);
    let subj = snp(160, cat(&[&num(n), b" setting", pl(n)]));
    ok(ctx, &what, Some(&subj), out);
    for c in rep.r.iter().filter(|c| c.is("chg")) {
        let st = c.rv("setting").unwrap_or(b"?");
        let a = setting_value(st, c.rv("kind"), c.rv("old"), 48);
        let b = setting_value(st, c.rv("kind"), c.rv("value"), 48);
        let how: &[u8] = if c.rvb("reset") {
            b"default restored"
        } else {
            src_phrase(c.rv("src"))
        };
        let ph = snp(
            200,
            cat(&[st, b"   ", &a, b" ", arrow, b" ", &b, b"   (", how, b")"]),
        );
        effect(ctx, out, &ph);
    }
    if !r.rvb("written") {
        effect(ctx, out, b"no change: it already had these values");
    } else {
        push_effects(ctx, r, out);
    }
}

/// ban.*
fn ban_expiry(ctx: &Ctx, expires: i64, cap: usize) -> Vec<u8> {
    if expires <= 0 {
        b"permanent".to_vec()
    } else if expires <= ctx.now {
        b"expired".to_vec()
    } else {
        let w = when(expires, ctx.now);
        let sp = span(expires.saturating_sub(ctx.now));
        snp(cap, cat(&[&w, b" ", glyph(ctx, G_DOT), b" in ", &sp]))
    }
}

fn ban_row_cmp(a: &&Crec, b: &&Crec) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let ca = a.rv("chan").unwrap_or(b"");
    let cb = b.rv("chan").unwrap_or(b"");
    // "*" (every channel) first, then channel, mask, added
    let (ga, gb) = (ca == b"*", cb == b"*");
    if ga != gb {
        return if ga {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    let c = ci_cmp(ca, cb);
    if c != 0 {
        return c.cmp(&0);
    }
    let c = cmp(ca, cb);
    if c != Ordering::Equal {
        return c;
    }
    let ma = a.rv("mask").unwrap_or(b"");
    let mb = b.rv("mask").unwrap_or(b"");
    let c = ci_cmp(ma, mb);
    if c != 0 {
        return c.cmp(&0);
    }
    let c = cmp(ma, mb);
    if c != Ordering::Equal {
        return c;
    }
    a.rvi("ts", 0).cmp(&b.rvi("ts", 0))
}

// ===========================================================================
// Server pool (server list / network show, 2.5.4)
// ===========================================================================
fn pool_row_cmp(x: &&Crec, y: &&Crec) -> std::cmp::Ordering {
    let c = ci_cmp(x.rv("host").unwrap_or(b""), y.rv("host").unwrap_or(b""));
    if c != 0 {
        return c.cmp(&0);
    }
    x.rvi("port", 0).cmp(&y.rvi("port", 0))
}

fn pool_state_text(c: &Crec) -> Vec<u8> {
    let st = c.rv("state").unwrap_or(b"?");
    if st == b"wrongnet" {
        snp(
            96,
            cat(&[
                b"wrong network (",
                if c.rvs("seen").is_some() {
                    c.rv("seen").unwrap_or(b"")
                } else {
                    b"none named"
                },
                b")",
            ]),
        )
    } else if st == b"disabled" {
        b"disabled".to_vec()
    } else if st == b"ok" {
        b"ok".to_vec()
    } else {
        b"unknown".to_vec()
    }
}

/// The TLS column of a server row (2.5.7): verify, noverify, off, checking (no
/// record yet, on the TLS port) or NEEDS TLS (off, but a bot's plain connect
/// got a TLS alert).  A hub older than 2.5.7 sends no tls key: a dash.
fn pool_tls_cell(c: &Crec) -> Vec<u8> {
    let t = c.rvs("tls");
    snp(
        24,
        match t {
            None => b"-".to_vec(),
            Some(_) if c.rvb("needs_tls") => b"NEEDS TLS".to_vec(),
            Some(t) => t.to_vec(),
        },
    )
}

/// The warnings under the table that go with a row's TLS state (2.5.7).
fn pool_tls_notes(ctx: &Ctx, c: &Crec, out: &mut Flines) {
    let Some(tls) = c.rvs("tls") else {
        return;
    };
    let host: &[u8] = c.rv("host").unwrap_or(b"?");
    let last: &[u8] = c.rvs("tls_last").unwrap_or(b"");
    let why = c.rvs("tls_reason");
    let sub = snp(300, cat(&[host, b":", &num(c.rvi("port", 0))]));
    let failed = last == b"bad" || last == b"err";
    let paren = |lead: &[u8]| -> Vec<u8> {
        match why {
            Some(w) => cat(&[lead, b" (", w, b")"]),
            None => lead.to_vec(),
        }
    };
    if c.rvb("needs_tls") {
        let w = snp(
            480,
            cat(&[&sub, b" expects TLS, but tls is off: bots cannot connect"]),
        );
        warn(ctx, out, &w);
        hint(out, &snp(200, cat(&[b"server set ", &sub, b" tls=verify"])));
    } else if tls == b"noverify" && c.rv("tls_by").filter(|v| !v.is_empty()) == Some(b"auto") {
        if last == b"ok" {
            // the warning becomes a note: the certificate checks out now
            let w = snp(
                480,
                cat(&[
                    b"note: the certificate of ",
                    &sub,
                    b" now checks out; verify is safe",
                ]),
            );
            line(out, RL_DIM, &[b"   ", &w]);
        } else {
            let w = snp(480, cat(&[&sub, &paren(b": certificate not verified")]));
            warn(ctx, out, &w);
            if let Some(n) = c.rvs("tls_names") {
                let w = snp(480, cat(&[b"certificate names: ", n]));
                line(out, RL_WARN, &[b"     ", &w]);
            }
            line(
                out,
                RL_WARN,
                &[b"     set to noverify by the 2.5.7 upgrade: encrypted, but the server's identity is unchecked"],
            );
        }
        hint(out, &snp(200, cat(&[b"server set ", &sub, b" tls=verify"])));
    } else if tls == b"verify" && failed {
        let w = snp(
            480,
            cat(&[
                &sub,
                &paren(b": certificate refused"),
                b": bots cannot connect",
            ]),
        );
        warn(ctx, out, &w);
        if let Some(n) = c.rvs("tls_names") {
            let w = snp(480, cat(&[b"certificate names: ", n]));
            line(out, RL_WARN, &[b"     ", &w]);
        }
        hint(
            out,
            &snp(
                200,
                cat(&[
                    b"server set ",
                    &sub,
                    b" tls=noverify   (or fix the certificate)",
                ]),
            ),
        );
    } else if tls == b"checking" {
        let w = snp(
            480,
            cat(&[
                &sub,
                b": checking: bots use TLS and any certificate while they test it; verify is set after a day of good checks, noverify at once on a bad one",
            ]),
        );
        line(out, RL_DIM, &[b"   ", &w]);
    }
}

fn render_pool_list(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let (count, usable, idle) = (r.rvi("count", 0), r.rvi("usable", 0), r.rvi("idle", 0));
    let mph = r.rvi("maxperhost", 0);
    let mphs = if mph != 0 { num(mph) } else { b"off".to_vec() };
    let right = snp(
        200,
        cat(&[
            &num(count),
            b" server",
            pl(count),
            b" ",
            glyph(ctx, G_DOT),
            b" ",
            &num(usable),
            b" usable ",
            glyph(ctx, G_DOT),
            b" maxperhost ",
            &mphs,
            b" ",
            glyph(ctx, G_DOT),
            b" network ",
            if r.rvs("name").is_some() {
                r.rv("name").unwrap_or(b"")
            } else {
                b"(name not learned yet)"
            },
        ]),
    );
    title(ctx, out, b"Servers", Some(&right));
    let mut rows: Vec<&Crec> = rep.r.iter().filter(|c| c.is("server")).collect();
    if rows.is_empty() {
        empty_note(
            out,
            "no servers: hub-managed bots cannot connect to IRC",
            Some("server add <host[:port]>"),
        );
        return;
    }
    rows.sort_by(pool_row_cmp);
    const COLS: [Col; 10] = [
        col("HOST", b'L', 1),
        col("PORT", b'R', 1),
        col("TLS", b'L', 1),
        col("NETWORK", b'L', 1),
        col("STATE", b'L', 1),
        col("BOTS", b'R', 1),
        col("ASSIGNED", b'R', 1),
        col("WEIGHT", b'R', 2),
        col("MAX", b'R', 2),
        col("MODIFIED", b'L', 2),
    ];
    let mut t = Tbl::new(&COLS, -1, 1, 1);
    for &c in &rows {
        let port = num(c.rvi("port", 0));
        let st = pool_state_text(c);
        let (up, conn) = (c.rvi("up", 0), c.rvi("connecting", 0));
        let bots = if conn != 0 {
            cat(&[&num(up), b" +", &num(conn)])
        } else {
            num(up)
        };
        let first = num(c.rvi("assigned", 0));
        let netn: &[u8] = match c.rv("network") {
            Some(v) if !v.is_empty() => v,
            _ => glyph(ctx, G_DASH),
        };
        let wt = num(c.rvi("weight", 1));
        let mx = if c.rvi("max", 0) != 0 {
            num(c.rvi("max", 0))
        } else {
            glyph(ctx, G_DASH).to_vec()
        };
        let when_s = when_ago(ctx, c.rvi("ts", 0), 64);
        let tls = pool_tls_cell(c);
        let bad = c.rv("state") != Some(b"ok".as_slice());
        let over = c.rvi("max", 0) > 0 && c.rvi("assigned", 0) > c.rvi("max", 0);
        t.row(
            ctx,
            if bad || over { RL_WARN } else { RL_NORMAL },
            None,
            &[
                c.rv("host"),
                Some(&port),
                Some(&tls),
                Some(netn),
                Some(&st),
                Some(&bots),
                Some(&first),
                Some(&wt),
                Some(&mx),
                Some(&when_s),
            ],
        );
    }
    t.render(ctx, out);
    for &c in &rows {
        pool_tls_notes(ctx, c, out);
    }
    if usable == 0 {
        warn(
            ctx,
            out,
            b"no usable server: bots that disconnect cannot reconnect",
        );
    }
    // the caps (plan §12)
    if r.rvi("over", 0) > 0 {
        let w = snp(
            160,
            cat(&[
                b"over capacity: ",
                &num(r.rvi("orderbots", 0)),
                b" bots, room for ",
                &num(r.rvi("room", 0)),
                b" (",
                &num(r.rvi("over", 0)),
                b" past a server's max)",
            ]),
        );
        warn(ctx, out, &w);
    }
    for h in rep.r.iter().filter(|c| c.is("host")) {
        let origin = h.rv("origin").unwrap_or(b"?");
        let (hb, hs, hu) = (h.rvi("bots", 0), h.rvi("servers", 0), h.rvi("unplaced", 0));
        let w = if hu != 0 {
            snp(
                400,
                cat(&[
                    b"host ",
                    origin,
                    b": ",
                    &num(hu),
                    b" of ",
                    &num(hb),
                    b" bots unplaced (maxperhost ",
                    &num(mph),
                    b" on every server)",
                ]),
            )
        } else {
            snp(
                400,
                cat(&[
                    b"host ",
                    origin,
                    b": ",
                    &num(hb),
                    b" bots, ",
                    &num(hs),
                    b" server",
                    pl(hs),
                ]),
            )
        };
        warn(ctx, out, &w);
    }
    if r.rvi("unplaced", 0) > 0 {
        hint(
            out,
            b"server add <host[:port]>   or   server network set maxperhost=<n>",
        );
    }
    if idle > 0 {
        let w = snp(
            96,
            cat(&[
                &num(idle),
                b" bot",
                pl(idle),
                b" waiting for a usable server",
            ]),
        );
        warn(ctx, out, &w);
    }
}

fn render_pool_net(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    title(
        ctx,
        out,
        b"IRC network",
        Some(r.rv("net").unwrap_or(b"main")),
    );
    const L: i32 = 10;
    let ircup = r.rvi("ircup", 0);
    let onpool = r.rvi("onpool", 0);
    let nm: Vec<u8> = if r.rvs("name").is_some() {
        r.rv("name").unwrap_or(b"").to_vec()
    } else if ircup > 0 && onpool == 0 {
        format!(
            "(not learned yet: {ircup} bot{} on IRC, none on a pool server)",
            if ircup == 1 { "" } else { "s" }
        )
        .into_bytes()
    } else {
        b"(not learned yet: the first bot names it)".to_vec()
    };
    card_line(
        out,
        L,
        b"name",
        Some(&nm),
        if r.rvs("name").is_some() || ircup == 0 || onpool != 0 {
            RL_NORMAL
        } else {
            RL_WARN
        },
    );
    card_line(
        out,
        L,
        b"aliases",
        Some(if r.rvs("aliases").is_some() {
            r.rv("aliases").unwrap_or(b"")
        } else {
            glyph(ctx, G_DASH)
        }),
        RL_NORMAL,
    );
    let pace = r.rvi("pace", 0);
    let v = if pace > 0 {
        snp(
            96,
            cat(&[
                &num(pace),
                b" s between two dials of one server from one host",
            ]),
        )
    } else {
        b"off".to_vec()
    };
    card_line(out, L, b"pace", Some(&v), RL_NORMAL);
    let mph = r.rvi("maxperhost", 0);
    let v = if mph != 0 {
        snp(
            96,
            cat(&[
                &num(mph),
                b" bot",
                pl(mph),
                b" of one host per server",
                if r.rvb("mph_set") {
                    b""
                } else {
                    b" (not set yet: what places every bot)"
                },
            ]),
        )
    } else {
        b"off".to_vec()
    };
    card_line(out, L, b"maxperhost", Some(&v), RL_NORMAL);
    let (usable, idle) = (r.rvi("usable", 0), r.rvi("idle", 0));
    let v = snp(96, cat(&[&num(usable), b" usable"]));
    card_line(
        out,
        L,
        b"servers",
        Some(&v),
        if usable != 0 { RL_NORMAL } else { RL_WARN },
    );
    let v = snp(96, cat(&[&num(idle), b" waiting for a server"]));
    card_line(
        out,
        L,
        b"idle",
        Some(&v),
        if idle != 0 { RL_WARN } else { RL_NORMAL },
    );
}

/// server order: one row per bot, its assigned server and where it is now.
fn render_pool_order(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let rows: Vec<&Crec> = rep.r.iter().filter(|c| c.is("order")).collect();
    let nr = rows.len() as i64;
    let off = rows.iter().filter(|c| c.rvb("off")).count() as i64;
    let pace = rep.res.rvi("pace", 0);
    let mut parts: Vec<&[u8]> = Vec::new();
    let (nrs, offs, paces) = (num(nr), num(off), num(pace));
    parts.extend_from_slice(&[
        &nrs,
        b" bot",
        pl(nr),
        b" ",
        glyph(ctx, G_DOT),
        b" ",
        &offs,
        b" off their assigned ",
        glyph(ctx, G_DOT),
    ]);
    if pace > 0 {
        parts.extend_from_slice(&[b" pace ", &paces, b" s"]);
    } else {
        parts.push(b" pace off");
    }
    let right = snp(160, cat(&parts));
    title(ctx, out, b"Server order", Some(&right));
    if rows.is_empty() {
        empty_note(
            out,
            "no orders yet: the hubs give every bot one once the pool has a server",
            Some("server add <host[:port]>"),
        );
        return;
    }
    const COLS: [Col; 5] = [
        col("BOT", b'L', 1),
        col("ASSIGNED", b'L', 1),
        col("SLOT", b'R', 2),
        col("NOW ON", b'L', 1),
        col("UUID", b'L', 3),
    ];
    let mut t = Tbl::new(&COLS, -1, 1, 1);
    for c in rows {
        let first = if c.rvb("unplaced") {
            b"unplaced".to_vec()
        } else {
            match c.rvs("first") {
                Some(f) => snp(300, cat(&[f, b":", &num(c.rvi("first_port", 0))])),
                None => glyph(ctx, G_DASH).to_vec(),
            }
        };
        let slot = if c.rvi("slots", 1) > 1 && (0..c.rvi("slots", 1)).contains(&c.rvi("slot", 0)) {
            snp(
                32,
                cat(&[&num(c.rvi("slot", 0) + 1), b" of ", &num(c.rvi("slots", 1))]),
            )
        } else {
            glyph(ctx, G_DASH).to_vec()
        };
        let link = c.rv("link").unwrap_or(b"");
        let mut on = match c.rvs("on") {
            Some(o) if link == b"up" => snp(300, cat(&[o, b":", &num(c.rvi("on_port", 0))])),
            _ if !link.is_empty() => link.to_vec(),
            _ => b"not linked here".to_vec(),
        };
        if let Some(why) = order_why_text(c.rv("why")) {
            on = snp(300, cat(&[&on, b" (", why, b")"]));
        }
        let nick: &[u8] = c.rvs("nick").unwrap_or(glyph(ctx, G_DASH));
        t.row(
            ctx,
            if c.rvb("off") || c.rvb("unplaced") {
                RL_WARN
            } else {
                RL_NORMAL
            },
            None,
            &[
                Some(nick),
                Some(&first),
                Some(&slot),
                Some(&on),
                c.rv("uuid"),
            ],
        );
    }
    t.render(ctx, out);
    render_pool_order_list(ctx, rep, out);
}

/// server order: why a bot is off its assigned server, from the record's
/// why word (the bot's CMD_BOT_IRC_LINK field 5, or the hub's maxperhost).
fn order_why_text(w: Option<&[u8]>) -> Option<&'static [u8]> {
    match w? {
        b"order" => Some(b"order changed"),
        b"banned" => Some(b"assigned banned"),
        b"throttled" => Some(b"assigned throttled"),
        b"wrongnet" => Some(b"assigned wrong network"),
        b"failed" => Some(b"assigned failed"),
        b"paced" => Some(b"assigned paced"),
        b"jump" => Some(b"jump"),
        b"move" => Some(b"bot move"),
        b"maxperhost" => Some(b"maxperhost"),
        _ => None,
    }
}

/// server order <bot>: its whole order after its row ("oent" records), and
/// which of it the bot is sent now: not a server where its host is at
/// maxperhost.
fn render_pool_order_list(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let Some(row) = rep.r.iter().find(|c| c.is("order")) else {
        return;
    };
    let ents: Vec<&Crec> = rep.r.iter().filter(|c| c.is("oent")).collect();
    if ents.is_empty() {
        return;
    }
    let n = ents.len() as i64;
    let sent = ents.iter().filter(|c| c.rvb("sent")).count() as i64;
    let who: &[u8] = row.rvs("nick").or(row.rv("uuid")).unwrap_or(b"?");
    let ttl = snp(160, cat(&[b"Order of ", who]));
    let (ns, ss) = (num(n), num(sent));
    let right = snp(
        160,
        cat(&[
            &ns,
            b" server",
            pl(n),
            b" ",
            glyph(ctx, G_DOT),
            b" ",
            &ss,
            b" sent to the bot",
        ]),
    );
    title(ctx, out, &ttl, Some(&right));
    const COLS: [Col; 4] = [
        col("#", b'R', 1),
        col("SERVER", b'L', 1),
        col("SENT", b'L', 1),
        col("NOTE", b'L', 2),
    ];
    let mut t = Tbl::new(&COLS, -1, 1, 1);
    for c in ents {
        let rank = num(c.rvi("rank", 0));
        let srv = snp(
            300,
            cat(&[c.rv("host").unwrap_or(b"?"), b":", &num(c.rvi("port", 0))]),
        );
        let mut note: Vec<u8> = Vec::new();
        if c.rvb("assigned") {
            note.extend_from_slice(b"assigned");
        }
        if c.rvb("now") {
            if !note.is_empty() {
                note.push(b' ');
                note.extend_from_slice(glyph(ctx, G_DOT));
                note.push(b' ');
            }
            note.extend_from_slice(b"now on");
        }
        if c.rvb("held") {
            if !note.is_empty() {
                note.extend_from_slice(b", ");
            }
            note.extend_from_slice(b"host at maxperhost here");
        }
        if note.is_empty() {
            note.extend_from_slice(glyph(ctx, G_DASH));
        }
        let sent: &[u8] = if c.rvb("sent") { b"yes" } else { b"no" };
        t.row(
            ctx,
            if c.rvb("held") { RL_DIM } else { RL_NORMAL },
            None,
            &[Some(&rank), Some(&srv), Some(sent), Some(&note)],
        );
    }
    t.render(ctx, out);
}

fn render_pool_rebalance(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let st = r.rv("state").unwrap_or(b"");
    let (off, bots) = (r.rvi("off", 0), r.rvi("bots", 0));
    let leave = r.rvi("leave", 0);
    let line = if leave != 0 {
        snp(
            200,
            cat(&[
                &num(off),
                b" of ",
                &num(bots),
                b" bot",
                pl(bots),
                b" off their assigned server (",
                &num(leave),
                b" unplaced: they leave IRC)",
            ]),
        )
    } else {
        snp(
            200,
            cat(&[
                &num(off),
                b" of ",
                &num(bots),
                b" bot",
                pl(bots),
                b" off their assigned server",
            ]),
        )
    };
    if st == b"started" {
        ok(ctx, b"Rebalance started", Some(&line), out);
        effect(
            ctx,
            out,
            b"moving them in waves: at most 5 bots and a quarter of those up at once, one per host",
        );
    } else if st == b"balanced" {
        ok(
            ctx,
            b"Nothing to move",
            Some(b"every bot up is on its assigned server"),
            out,
        );
    } else if st == b"stopped" {
        ok(ctx, b"Rebalance stopped", Some(&line), out);
    } else if st == b"idle" {
        ok(ctx, b"No rebalance running", Some(&line), out);
    } else {
        let running = st == b"running";
        title(
            ctx,
            out,
            b"Rebalance",
            Some(if running { b"running" } else { b"preview" }),
        );
        const L: i32 = 7;
        card_line(
            out,
            L,
            b"off",
            Some(&line),
            if off != 0 { RL_WARN } else { RL_NORMAL },
        );
        if running {
            let waves = r.rvi("waves", 0);
            let m = snp(
                96,
                cat(&[
                    &num(r.rvi("moved", 0)),
                    b" of ",
                    &num(r.rvi("queued", r.rvi("moved", 0))),
                    b" queued moves confirmed in ",
                    &num(waves),
                    b" wave",
                    pl(waves),
                ]),
            );
            card_line(out, L, b"so far", Some(&m), RL_NORMAL);
        } else if off != 0 {
            hint(out, b"server rebalance force");
        }
    }
}

/// network show (2.5.5): this hub's network id, the known-hub set, held
/// bots.  C `render_network_show`.
fn render_network_show(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let st: &[u8] = r.rv("state").unwrap_or(b"none");
    title(ctx, out, b"Network", Some(st));
    const L: i32 = 10;
    if let Some(id) = r.rvs("id") {
        card_line(out, L, b"network id", Some(id), RL_NORMAL);
        let when = when_ago(ctx, r.rvi("id_ts", 0), 64);
        let v = if st == b"sealed" {
            cat(&[b"sealed: it never changes (since ", &when, b")"])
        } else {
            b"provisional: it seals once every hub this one links to agrees".to_vec()
        };
        card_line(out, L, b"state", Some(&v), RL_NORMAL);
    } else if let Some(j) = r.rvs("join") {
        let when = when_ago(ctx, r.rvi("join_ts", 0), 64);
        let v = cat(&[
            j,
            b": taken on the first link to one of its hubs (since ",
            &when,
            b")",
        ]);
        card_line(out, L, b"joining", Some(&v), RL_WARN);
    } else {
        card_line(
            out,
            L,
            b"network id",
            Some(b"none yet (set when the first bot or hub links)"),
            RL_DIM,
        );
    }
    let (peers, bots, held) = (r.rvi("peers", 0), r.rvi("bots", 0), r.rvi("held", 0));
    // peers = the other hubs this one is configured with, bots = every bot in
    // the network's store: the hub count includes this hub
    let peers = peers.max(0);
    let hubs = peers.saturating_add(1);
    let v = cat(&[
        &num(hubs),
        b" hub",
        pl(hubs),
        b", ",
        &num(bots),
        b" bot",
        pl(bots),
    ]);
    card_line(out, L, b"links", Some(&v), RL_NORMAL);
    if peers == 0 && bots == 0 && r.rvi("revoked", 0) == 0 {
        card_line(
            out,
            L,
            b"",
            Some(b"empty: network join <netid> ... can move it"),
            RL_DIM,
        );
    }
    let v = cat(&[&num(held), b" bot", pl(held), b" held"]);
    card_line(
        out,
        L,
        b"held",
        Some(&v),
        if held != 0 { RL_WARN } else { RL_NORMAL },
    );
    if rep.r.iter().any(|x| x.typ == b"hub") {
        const COLS: [Col; 4] = [
            col("HUB", b'L', 1),
            col("FINGERPRINT", b'L', 1),
            col("UUID", b'L', 2),
            col("ANNOUNCED", b'L', 2),
        ];
        let mut t = Tbl::new(&COLS, -1, 1, 1);
        for c in rep.r.iter().filter(|x| x.typ == b"hub") {
            let nm = cat(&[
                c.rvs("name").unwrap_or(b"?"),
                if c.rvb("self") { b" (this hub)" } else { b"" },
            ]);
            let when = when_ago(ctx, c.rvi("ts", 0), 64);
            let uuid: &[u8] = c.rvs("uuid").unwrap_or(glyph(ctx, G_DASH));
            t.row(
                ctx,
                RL_NORMAL,
                None,
                &[Some(&nm), c.rv("fp"), Some(uuid), Some(&when)],
            );
        }
        t.render(ctx, out);
    }
    for c in rep.r.iter().filter(|x| x.typ == b"held") {
        let v = cat(&[
            c.rv("who").unwrap_or(b"?"),
            b": ",
            c.rv("why").unwrap_or(b"?"),
        ]);
        warn(ctx, out, &v);
    }
}

fn render_network_join(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let id = r.rv("id").unwrap_or(b"?");
    let subj = cat(&[
        &id[..uprec(id, 8)],
        b" through ",
        r.rv("via").unwrap_or(b"?"),
    ]);
    ok(ctx, b"Joining network", Some(&subj), out);
    effect(
        ctx,
        out,
        b"synced config dropped; the network's arrives on the first link",
    );
}

fn render_pool_change(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let code = rep.code.as_slice();
    if code == b"pool.netset" {
        ok(
            ctx,
            b"IRC network set",
            Some(if r.rvs("name").is_some() {
                r.rv("name").unwrap_or(b"")
            } else {
                b"(name not learned)"
            }),
            out,
        );
        if let Some(a) = r.rvs("aliases") {
            effect(ctx, out, &snp(600, cat(&[b"also accepted: ", a])));
        }
        let pace = r.rvi("pace", 0);
        let pc = if pace > 0 {
            snp(80, cat(&[b"pace ", &num(pace), b" s"]))
        } else {
            b"pace off".to_vec()
        };
        effect(ctx, out, &pc);
        let mph = r.rvi("maxperhost", 0);
        let pc = if mph != 0 {
            snp(80, cat(&[b"maxperhost ", &num(mph)]))
        } else {
            b"maxperhost off".to_vec()
        };
        effect(ctx, out, &pc);
        push_effects(ctx, r, out);
        return;
    }
    let subj = snp(
        300,
        cat(&[r.rv("host").unwrap_or(b"?"), b":", &num(r.rvi("port", 0))]),
    );
    let moved = r.rvs("was_port").is_some();
    let what: &[u8] = if code == b"pool.added" {
        if r.rvb("revived") {
            b"Server back"
        } else {
            b"Server added"
        }
    } else if code == b"pool.removed" {
        b"Server removed"
    } else if code == b"pool.cleared" {
        b"Wrong-network flag cleared"
    } else if moved {
        b"Server moved"
    } else {
        b"Server set"
    };
    ok(ctx, what, Some(&subj), out);
    if moved {
        let np = r.rvi("port", 0);
        let op = r.rvi("was_port", 0);
        let mv = cat(&[
            b"was port ",
            &num(op),
            b" ",
            glyph(ctx, G_DOT),
            b" bots on it stay until they disconnect, then dial ",
            &num(np),
        ]);
        effect(ctx, out, &mv);
    }
    if code == b"pool.removed" {
        effect(
            ctx,
            out,
            if r.rvb("last") {
                b"it was the last usable server: no bot can reconnect until one is added"
            } else {
                b"bots on it stay until they disconnect"
            },
        );
    } else {
        let st = pool_state_text(r);
        let d = glyph(ctx, G_DOT);
        let ph = if r.rvi("max", 0) != 0 {
            cat(&[
                b"weight ",
                &num(r.rvi("weight", 1)),
                b" ",
                d,
                b" max ",
                &num(r.rvi("max", 0)),
                b" ",
                d,
                b" ",
                &st,
            ])
        } else {
            cat(&[
                b"weight ",
                &num(r.rvi("weight", 1)),
                b" ",
                d,
                b" no cap ",
                d,
                b" ",
                &st,
            ])
        };
        effect(ctx, out, &snp(160, ph));
        if let Some(t) = r.rvs("tls") {
            // 2.5.7: the reply says which TLS setting is in force, and when it is
            // the default because none was typed
            let tl = if r.rvb("tls_default") {
                cat(&[
                    b"tls ",
                    t,
                    b": no tls= given, so plain text on every port (server set ",
                    &subj,
                    b" tls=verify)",
                ])
            } else if t == b"checking" {
                b"tls checking: TLS with any certificate while the bots check it".to_vec()
            } else {
                cat(&[
                    b"tls ",
                    t,
                    if t == b"noverify" {
                        b": encrypted, but the server's identity is unchecked".as_slice()
                    } else {
                        b""
                    },
                ])
            };
            effect(ctx, out, &snp(200, tl));
        }
    }
    push_effects(ctx, r, out);
}

fn render_ban_list(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let count = r.rvi("count", 0);
    let right = if let Some(ch) = r.rvs("chan") {
        snp(
            120,
            cat(&[
                &num(count),
                b" ban",
                pl(count),
                b" ",
                glyph(ctx, G_DOT),
                b" ",
                if ch == b"*" { b"global" } else { ch },
            ]),
        )
    } else {
        snp(120, cat(&[&num(count), b" ban", pl(count)]))
    };
    title(ctx, out, b"Bans", Some(&right));
    let mut rows: Vec<&Crec> = rep.r.iter().filter(|c| c.is("ban")).collect();
    if rows.is_empty() {
        empty_note(
            out,
            "no bans listed",
            Some("ban add <#chan|*> <mask> [<min>|perm] [sticky] [reason]"),
        );
        return;
    }
    rows.sort_by(ban_row_cmp);
    const COLS: [Col; 8] = [
        col("CHANNEL", b'L', 1),
        col("MASK", b'L', 1),
        col("EXPIRES", b'L', 1),
        col("LAST USED", b'L', 1),
        col("STICKY", b'L', 2),
        col("BY", b'L', 2),
        col("REASON", b'L', 2),
        col("MODIFIED", b'L', 2),
    ];
    let mut t = Tbl::new(&COLS, -1, 1, 1);
    for c in rows {
        let ex = ban_expiry(ctx, c.rvi("expires", 0), 96);
        let when_s = when_ago(ctx, c.rvi("ts", 0), 64);
        let sticky: &[u8] = if c.rvb("sticky") { b"yes" } else { b"no" };
        // a sticky ban is always on the channel: no match is ever seen
        let used = if c.rvb("sticky") {
            b"always".to_vec()
        } else {
            when_ago(ctx, c.rvi("used", 0), 64)
        };
        t.row(
            ctx,
            RL_NORMAL,
            None,
            &[
                c.rv("chan"),
                c.rv("mask"),
                Some(&ex),
                Some(&used),
                Some(sticky),
                c.rv("setter"),
                c.rv("reason"),
                Some(&when_s),
            ],
        );
    }
    t.render(ctx, out);
    if r.rvb("truncated") {
        warn(
            ctx,
            out,
            b"only the first bans are shown; name a channel to narrow the list",
        );
    }
}

fn render_ban_change(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let chan = r.rv("chan").unwrap_or(b"?");
    let mask = r.rv("mask").unwrap_or(b"?");
    let subj = snp(
        256,
        cat(&[
            if chan == b"*" { b"every channel" } else { chan },
            b"   ",
            mask,
        ]),
    );
    if rep.code == b"ban.removed" {
        ok(ctx, b"Ban removed", Some(&subj), out);
        push_effects(ctx, r, out);
        return;
    }
    ok(
        ctx,
        if r.rvb("existed") {
            b"Ban updated"
        } else {
            b"Ban added"
        },
        Some(&subj),
        out,
    );
    let ex = ban_expiry(ctx, r.rvi("expires", 0), 96);
    effect(ctx, out, &snp(256, cat(&[b"lasts: ", &ex])));
    if r.rvb("sticky") {
        effect(
            ctx,
            out,
            b"sticky: the bots put it back at once if an op removes it",
        );
    }
    if let Some(reason) = r.rvs("reason") {
        effect(ctx, out, &snp(256, cat(&[b"reason: ", reason])));
    }
    push_effects(ctx, r, out);
    // one channel: whether one elected bot set it now (hub 2.5.3)
    if r.rv("placed").is_some() && r.rvb("placed") {
        let detail = r.rvs("detail");
        let ph = cat(&[
            b"set on ",
            chan,
            b" now by ",
            r.rvs("by").unwrap_or(b"?"),
            b" on ",
            r.rvs("hub_name").unwrap_or(b"?"),
            if detail.is_some() { b" (" } else { b"" },
            detail.unwrap_or(b""),
            if detail.is_some() { b")" } else { b"" },
        ]);
        effect(ctx, out, &snp(256, ph));
    } else if r.rv("placed").is_some() && r.rvb("dynamic") {
        let ph = cat(&[
            b"not on ",
            chan,
            b" now: +dynamicbans sets it only while someone it matches is there",
        ]);
        effect(ctx, out, &snp(256, ph));
    } else if r.rv("placed").is_some() {
        let ph = cat(&[
            b"not set on ",
            chan,
            b" yet: ",
            r.rvs("why").unwrap_or(b"no bot could"),
            b"; the bots set it once one is opped there",
        ]);
        warn(ctx, out, &snp(256, ph));
    }
}

/// The settings a channel overrides ("bitch=1,flood join=5:60") as a person
/// would type them: +bitch, flood join 5:60.
/// channel show: every setting's value from its setting records, on lines
/// (options on, options off, values, message floods, op floods), the
/// channel's own marked '*',
/// then whether it is all default.  False: no setting records (an older hub).
/// An on/off setting's effective value from the reply's setting records;
/// None when the reply has none (an older hub).
fn setting_on(rep: &Creply, name: &str) -> Option<bool> {
    rep.r
        .iter()
        .find(|c| c.is("setting") && c.rv("name") == Some(name.as_bytes()))
        .map(|c| setting_value(name.as_bytes(), c.rv("kind"), c.rv("value"), 48) == b"on")
}

fn settings_card(ctx: &Ctx, rep: &Creply, out: &mut Flines, l: i32) -> bool {
    let mut ln: [Vec<u8>; 5] = Default::default();
    let (mut own, mut rows) = (0, 0);
    let dot = glyph(ctx, G_DOT);
    for c in rep.r.iter().filter(|c| c.is("setting")) {
        let name = c.rv("name").unwrap_or(b"?");
        let mark: &[u8] = if c.rv("src") == Some(b"chan") {
            own += 1;
            b"*"
        } else {
            b""
        };
        rows += 1;
        let val = setting_value(name, c.rv("kind"), c.rv("value"), 48);
        if is_flag_setting(name) {
            let on = val == b"on";
            let b = &mut ln[if on { 0 } else { 1 }];
            if !b.is_empty() {
                b.push(b' ');
            }
            b.push(if on { b'+' } else { b'-' });
            b.extend_from_slice(name);
            b.extend_from_slice(mark);
        } else if let Some(kind) = name.strip_prefix(b"flood ") {
            // the message floods, then the op floods (deop kick ban)
            let op = matches!(kind, b"deop" | b"kick" | b"ban");
            let b = &mut ln[if op { 4 } else { 3 }];
            if b.is_empty() {
                b.extend_from_slice(b"flood ");
            } else {
                b.extend_from_slice(&cat(&[b" ", dot, b" "]));
            }
            b.extend_from_slice(&cat(&[kind, b" ", &val, mark]));
        } else {
            let b = &mut ln[2];
            if !b.is_empty() {
                b.extend_from_slice(&cat(&[b" ", dot, b" "]));
            }
            b.extend_from_slice(&cat(&[name, b" ", &val, mark]));
        }
    }
    if rows > 0 {
        let mut label = "settings";
        for b in ln.iter().filter(|b| !b.is_empty()) {
            card(out, l, label, b, RL_NORMAL);
            label = "";
        }
        let tail: &[u8] = if own > 0 {
            b"(* set on this channel, the rest default settings)"
        } else {
            b"(default settings)"
        };
        card(out, l, "", tail, RL_DIM);
    }
    rows > 0
}

fn overrides_phrase(ov: Option<&[u8]>, cap: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut p = ov.unwrap_or(b"");
    while !p.is_empty() {
        let tl = p.iter().position(|&c| c == b',').unwrap_or(p.len());
        let tok = &p[..tl];
        if let Some(eq) = tok.iter().position(|&c| c == b'=')
            && eq < 48
            && tl - eq - 1 < 48
        {
            let (name, val) = (&tok[..eq], &tok[eq + 1..]);
            let one = if is_flag_setting(name) {
                snp(112, cat(&[if val == b"1" { b"+" } else { b"-" }, name]))
            } else {
                snp(112, cat(&[name, b" ", val]))
            };
            let sep: &[u8] = if out.is_empty() { b"" } else { b", " };
            let piece = cat(&[sep, &one]);
            let room = cap - out.len();
            if piece.len() >= room {
                // snprintf leaves the cut-off text
                out.extend_from_slice(&piece[..room - 1]);
                return out;
            }
            out.extend_from_slice(&piece);
        }
        p = &p[tl..];
        if let Some(r) = p.strip_prefix(b",") {
            p = r;
        }
    }
    out
}

// ===========================================================================
// Upgrades (view 4 renders the same)
// ===========================================================================
fn node_rank(st: Option<&[u8]>) -> i32 {
    match st {
        None => 9,
        Some(b"committing") => 0,
        Some(b"failed" | b"unable") => 1,
        Some(b"pending" | b"ready") => 2,
        Some(b"done") => 3,
        Some(_) => 4,
    }
}

/// A status row's group: a node already on the target sits with the done.
fn upg_row_rank(n: &Crec) -> i32 {
    if n.rvb("already") {
        3
    } else {
        node_rank(n.rv("state"))
    }
}

/// "2.4.8 → 2.5.0 → 2.5.1" from a plan record's `<p>_from` / `<p>_path`.
fn plan_path_line(ctx: &Ctx, pl: &Crec, p: &str) -> Vec<u8> {
    let mut out = pl.rv(&format!("{p}_from")).unwrap_or(b"").to_vec();
    let path = pl.rv(&format!("{p}_path")).unwrap_or(b"");
    for t in path.split(|&c| c == b',').filter(|t| !t.is_empty()) {
        if !out.is_empty() {
            out.push(b' ');
        }
        out.extend_from_slice(glyph(ctx, G_ARROW));
        out.push(b' ');
        out.extend_from_slice(t);
    }
    out
}

/// Every failure code has one next step.
fn upg_code_hint(code: &[u8]) -> Option<&'static str> {
    Some(match code {
        b"disk" => "free some space, then upgrade start again",
        b"dir" => "make the instance directory writable, then upgrade start again",
        b"exe" => "the binary must belong to this user and not be immutable",
        b"exec" => "remount the instance directory without noexec",
        b"tool" => "install the missing tool on that host",
        b"net" => "check that host can reach the release site",
        b"build" => "see the build error on that host, or use a prebuilt",
        b"selftest" => "this build cannot run on that host: try the other variant",
        b"sig" => "the release is not what was signed: do not retry; check the release",
        b"hash" => "the artifact does not match its manifest: do not retry; check the release",
        b"late" => "see that host's log; it may still come back",
        _ => return None,
    })
}

fn upg_hints(rep: &Creply, out: &mut Flines) {
    let mut seen: Vec<&[u8]> = Vec::new();
    for n in rep.r.iter().filter(|x| x.is("node")) {
        let Some(code) = n.rvs("code") else {
            continue;
        };
        let Some(hint) = upg_code_hint(code) else {
            continue;
        };
        if seen.contains(&code) || seen.len() >= 16 {
            continue;
        }
        seen.push(code);
        line(out, RL_DIM, &[b"  ", code, b": ", hint.as_bytes()]);
    }
}

/// Roll-ups are outside history: each node's last one, here.
fn upg_rolled(ctx: &Ctx, rep: &Creply, l: i32, out: &mut Flines) {
    for n in rep.r.iter().filter(|x| x.is("rolled")) {
        let a = when_dated(n.rvi("when", 0), ctx.now);
        let v = cat(&[
            n.rv("name").unwrap_or(b"?"),
            b" to ",
            n.rv("step").unwrap_or(b"?"),
            b", ",
            &a,
            b", ",
            &num(n.rvi("tries", 0)),
            b" tries: ",
            n.rv("note").unwrap_or(b""),
        ]);
        card(out, l, "roll-up", &snp(320, v), RL_DIM);
    }
}

/// The multi-step plan card lines (view 4 and `upgrade status`).
fn upgrade_span(end: i64, start: i64) -> Vec<u8> {
    if end <= 0 || start <= 0 {
        return b"n/a".to_vec();
    }
    span(end.saturating_sub(start).max(0))
}
fn render_upg_plan(ctx: &Ctx, pl: &Crec, l: i32, out: &mut Flines) {
    let (step, steps) = (pl.rvi("step", 0), pl.rvi("steps", 0));
    let active = pl.rvb("active");
    let v = if active && pl.rv("state") == Some(b"held") {
        format!("on hold at step {step}/{steps}").into_bytes()
    } else if active && pl.rv("state") == Some(b"running") {
        format!("step {step}/{steps} running").into_bytes()
    } else if active {
        let nx = pl.rvi("next", 0);
        cat(&[
            format!("step {step}/{steps} starts in ").as_bytes(),
            &upgrade_span(nx, ctx.now),
        ])
    } else {
        format!("stopped at step {step}/{steps}").into_bytes()
    };
    card(
        out,
        l,
        "multi-step",
        &v,
        if active { RL_NORMAL } else { RL_DIM },
    );
    if let Some(d) = pl.rvs("driver_name") {
        let b = upgrade_span(ctx.now, pl.rvi("heard", 0));
        card(
            out,
            l,
            "  driver",
            &cat(&[d, b", last heard ", &b, b" ago"]),
            RL_NORMAL,
        );
    }
    if let Some(h) = pl.rvs("hold") {
        card(out, l, "  why", h, RL_WARN);
    }
    let v = plan_path_line(ctx, pl, "bot");
    if !v.is_empty() {
        card(out, l, "  bots", &snp(512, v), RL_NORMAL);
    }
    if let Some(hf) = pl.rvs("hub_final") {
        let mut v = plan_path_line(ctx, pl, "hub");
        if v.is_empty() {
            v = cat(&[b"already on ", hf]);
        }
        card(out, l, "  hubs", &snp(512, v), RL_NORMAL);
    }
    let a = when_dated(pl.rvi("started", 0), ctx.now);
    let b = upgrade_span(ctx.now, pl.rvi("started", 0));
    let dot = glyph(ctx, G_DOT);
    card(
        out,
        l,
        "  started",
        &cat(&[&a, b" ", dot, b" ", &b, b" ago"]),
        RL_DIM,
    );
    if let Some(s) = pl.rvs("summary") {
        card(out, l, "  ended", s, RL_DIM);
    }
    if active && pl.rv("state") == Some(b"held") {
        card(
            out,
            l,
            "",
            b"fix it and it resumes by itself; upgrade continue goes on without it",
            RL_DIM,
        );
    }
    if active {
        card(
            out,
            l,
            "",
            b"upgrade abort stops the rest and rolls back only the step running",
            RL_DIM,
        );
    }
}

fn upg_run_result(r: &Crec) -> &[u8] {
    if r.rvb("stale") {
        return b"no result";
    }
    r.rv("result").unwrap_or(b"?")
}

fn upg_target_cell(ctx: &Ctx, r: &Crec, key: &str) -> Vec<u8> {
    match r.rvs(key) {
        Some(v) => cat(&[glyph(ctx, G_ARROW), b" ", v]),
        None => b"-".to_vec(),
    }
}

/// "13 ok, 1 failed": what the nodes of a run came to.
fn upg_nodes_cell(r: &Crec) -> Vec<u8> {
    let aborted = r.rv("result") == Some(b"aborted");
    let parts: [(&str, &[u8]); 5] = [
        ("done", if aborted { b"rollback" } else { b"ok" }),
        ("failed", b"failed"),
        ("unable", b"unable"),
        ("already", b"on target"),
        ("open", b"open"),
    ];
    let mut o = Vec::new();
    for (key, label) in parts {
        let n = r.rvi(key, 0);
        if n == 0 {
            continue;
        }
        if !o.is_empty() {
            o.extend_from_slice(b", ");
        }
        o.extend_from_slice(&cat(&[&num(n), b" ", label]));
    }
    if o.is_empty() {
        o.extend_from_slice(b"-");
    }
    snp(128, o)
}

fn render_upg_runs(ctx: &Ctx, rep: &Creply, keep: i64, out: &mut Flines) {
    const COLS: [Col; 9] = [
        col("WHEN", b'L', 1),
        col("RUN", b'L', 1),
        col("RESULT", b'L', 1),
        col("BOTS", b'L', 1),
        col("HUBS", b'L', 1),
        col("NODES", b'L', 1),
        col("STEP", b'L', 2),
        col("BY", b'L', 2),
        col("DRIVER", b'L', 2),
    ];
    let mut t = Tbl::new(&COLS, -1, 1, 1);
    for r in rep.r.iter().filter(|x| x.is("run")) {
        let w = when_dated(r.rvi("started", 0), ctx.now);
        let id = r.rv("id").unwrap_or(b"?");
        let run = &id[..uprec(id, 8)];
        let bots = upg_target_cell(ctx, r, "bot_ver");
        let hubs = upg_target_cell(ctx, r, "hub_ver");
        let nodes = upg_nodes_cell(r);
        let step = if r.rvi("steps", 0) > 0 {
            cat(&[&num(r.rvi("step", 0)), b"/", &num(r.rvi("steps", 0))])
        } else {
            Vec::new()
        };
        let res = upg_run_result(r);
        let cells = [
            Some(w.as_slice()),
            Some(run),
            Some(res),
            Some(bots.as_slice()),
            Some(hubs.as_slice()),
            Some(nodes.as_slice()),
            Some(step.as_slice()),
            r.rv("by"),
            r.rv("driver"),
        ];
        let bad = [
            &b"failed"[..],
            b"partial",
            b"aborted",
            b"interrupted",
            b"no result",
        ]
        .contains(&res);
        let picked = !ctx.upg_sel.is_empty() && r.rv("id") == Some(ctx.upg_sel);
        let role = if picked {
            RL_SEL
        } else if bad {
            RL_WARN
        } else {
            RL_NORMAL
        };
        t.row(ctx, role, Some(res), &cells);
    }
    if t.nr() > 0 {
        let right = cat(&[b"keeping ", &num(keep)]);
        flines_add(out, RL_NORMAL, b"");
        title(ctx, out, b"History", Some(&right));
        t.render(ctx, out);
        hint(
            out,
            if ctx.upg_sel.is_empty() {
                b"upgrade history <run> shows every node"
            } else {
                b"up/down picks a run; its details are below"
            },
        );
    }
}

fn render_upg_status(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    render_upg_current(ctx, rep, out);
    render_upg_runs(ctx, rep, rep.res.rvi("keep", 0), out);
}

fn render_upg_history(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let keep = rep.res.rvi("keep", 0);
    if rep.r.iter().any(|x| x.is("run")) {
        render_upg_runs(ctx, rep, keep, out);
        return;
    }
    let right = cat(&[b"keeping ", &num(keep)]);
    title(ctx, out, b"History", Some(&right));
    line(out, RL_DIM, &[b"  (no upgrade runs kept)"]);
}

fn render_upg_run(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    const L: i32 = 12;
    let dot = glyph(ctx, G_DOT);
    let arrow = glyph(ctx, G_ARROW);
    let head = cat(&[b"Upgrade ", r.rv("id").unwrap_or(b"?")]);
    let right = cat(&[
        b"bots ",
        &upg_target_cell(ctx, r, "bot_ver"),
        b" ",
        dot,
        b" hubs ",
        &upg_target_cell(ctx, r, "hub_ver"),
        b" ",
        dot,
        b" ",
        upg_run_result(r),
    ]);
    title(ctx, out, &head, Some(&right));
    let started = r.rvi("started", 0);
    let v = cat(&[
        &when_dated(started, ctx.now),
        b" ",
        dot,
        b" ",
        &upgrade_span(ctx.now, started),
        b" ago",
    ]);
    card(out, L, "started", &v, RL_NORMAL);
    if r.rvi("ended", 0) > 0 {
        card(
            out,
            L,
            "took",
            &upgrade_span(r.rvi("ended", 0), started),
            RL_NORMAL,
        );
    }
    let v = cat(&[
        r.rvs("by").unwrap_or(b"(not known)"),
        b" on ",
        r.rv("driver").unwrap_or(b"?"),
    ]);
    card(out, L, "by", &v, RL_NORMAL);
    card(
        out,
        L,
        "scope",
        r.rvs("sel").unwrap_or(b"whole network"),
        RL_NORMAL,
    );
    if r.rvi("steps", 0) > 0 {
        let v = cat(&[
            b"step ",
            &num(r.rvi("step", 0)),
            b" of ",
            &num(r.rvi("steps", 0)),
        ]);
        card(out, L, "plan", &v, RL_NORMAL);
    }
    if let Some(sm) = r.rvs("summary") {
        card(out, L, "outcome", sm, RL_NORMAL);
    }
    let aborted = r.rv("result") == Some(b"aborted");
    const COLS: [Col; 11] = [
        col("KIND", b'L', 1),
        col("NODE", b'L', 1),
        col("STATE", b'L', 1),
        col("FROM", b'L', 1),
        col("TO", b'L', 1),
        col("CODE", b'L', 2),
        col("ARCH", b'L', 2),
        col("LIBC", b'L', 2),
        col("TOOK", b'L', 2),
        col("NOTE", b'L', 2),
        col("UUID", b'L', 2),
    ];
    let mut t = Tbl::new(&COLS, -1, 1, 1);
    let mut hidden = 0i64;
    for n in rep.r.iter().filter(|x| x.is("node")) {
        let mut st: &[u8] = n.rv("state").unwrap_or(b"?");
        if st == b"idle" || st == b"skipped" {
            hidden += 1;
            continue;
        }
        if aborted && (st == b"done" || st == b"committing") {
            st = b"rollback";
        } else if st == b"already" {
            st = b"on target";
        }
        let code = match n.rvs("want") {
            Some(w) if n.rvs("base") != Some(w) => {
                cat(&[n.rvs("base").unwrap_or(b"?"), b" ", arrow, b" ", w])
            }
            _ => n.rvs("base").unwrap_or(b"").to_vec(),
        };
        let code = snp(32, code);
        let took = if n.rvi("done", 0) > 0 && n.rvi("committed", 0) > 0 {
            upgrade_span(n.rvi("done", 0), n.rvi("committed", 0))
        } else {
            Vec::new()
        };
        let cells = [
            n.rv("kind"),
            n.rvs("name").or_else(|| n.rv("uuid")),
            Some(st),
            n.rv("from"),
            n.rv("to"),
            Some(code.as_slice()),
            n.rv("arch"),
            n.rv("libc"),
            Some(took.as_slice()),
            n.rv("reason"),
            n.rv("uuid"),
        ];
        let role = if st == b"failed" { RL_WARN } else { RL_NORMAL };
        t.row(ctx, role, Some(st), &cells);
    }
    if t.nr() > 0 {
        flines_add(out, RL_NORMAL, b"");
        t.render(ctx, out);
    }
    if hidden > 0 {
        line(
            out,
            RL_DIM,
            &[
                b"  ",
                &num(hidden),
                b" node",
                pl(hidden),
                b" not moved by this run",
            ],
        );
    }
}

fn render_upg_current(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let ru = rep.r.iter().rfind(|x| x.is("rollup"));
    let plan_rec = rep.r.iter().rfind(|x| x.is("plan"));
    let dot = glyph(ctx, G_DOT);
    let arrow = glyph(ctx, G_ARROW);
    let plan = match ru {
        Some(ru) => {
            let v = match ru.rvs("hub_ver") {
                Some(hv) => cat(&[
                    b"bots ",
                    arrow,
                    b" ",
                    nul(ru.rv("bot_ver")),
                    b", hubs ",
                    arrow,
                    b" ",
                    hv,
                ]),
                None => cat(&[b"bots ", arrow, b" ", ru.rv("bot_ver").unwrap_or(b"?")]),
            };
            snp(160, v)
        }
        None => Vec::new(),
    };
    const L: i32 = 12;
    let Some(id) = r.rvs("id") else {
        title(ctx, out, b"Upgrades", Some(b"no run on this hub"));
        if let Some(p) = plan_rec {
            render_upg_plan(ctx, p, L, out);
        }
        if let Some(ru) = ru {
            let a = when_dated(ru.rvi("set", 0), ctx.now);
            let b = upgrade_span(ctx.now, ru.rvi("set", 0));
            let v = cat(&[&plan, b"  (set ", &a, b" ", dot, b" ", &b, b" ago)"]);
            card(out, L, "roll-up plan", &snp(512, v), RL_NORMAL);
            // Kept only for nodes that were down when the run went through.
            if ru.rvi("expires", 0) > 0 {
                let left = ru.rvi("expires", 0);
                let v = cat(&[
                    b"waiting for nodes that missed the run; dropped in ",
                    &upgrade_span(left, ctx.now),
                ]);
                card(out, L, "", &snp(512, v), RL_DIM);
            }
        } else {
            card(out, L, "roll-up plan", b"none", RL_NORMAL);
        }
        upg_rolled(ctx, rep, L, out); // roll-up outcomes do not need a run
        if r.rvb("frozen") {
            warn(
                ctx,
                out,
                b"config is frozen: clear option flag F to lift it",
            );
        }
        hint(out, b"upgrade releases lists what can be installed");
        return;
    };
    let t = snp(96, cat(&[b"Upgrade ", id]));
    let right = match r.rvs("hub_ver") {
        Some(hv) => cat(&[
            b"bots ",
            arrow,
            b" ",
            nul(r.rv("bot_ver")),
            b" ",
            dot,
            b" hubs ",
            arrow,
            b" ",
            hv,
            b" ",
            dot,
            b" ",
            r.rv("phase").unwrap_or(b"?"),
        ]),
        None => cat(&[
            b"bots ",
            arrow,
            b" ",
            r.rv("bot_ver").unwrap_or(b"?"),
            b" ",
            dot,
            b" ",
            r.rv("phase").unwrap_or(b"?"),
        ]),
    };
    title(ctx, out, &t, Some(&snp(160, right)));
    let a = when_dated(r.rvi("started", 0), ctx.now);
    let b = upgrade_span(ctx.now, r.rvi("started", 0));
    card(
        out,
        L,
        "started",
        &cat(&[&a, b" ", dot, b" ", &b, b" ago"]),
        RL_NORMAL,
    );
    if let Some(p) = plan_rec {
        render_upg_plan(ctx, p, L, out);
    }
    let sel = r.rvi("selective", 0);
    let v = if sel > 0 {
        cat(&[&num(sel), b" node", pl(sel), b" named"])
    } else {
        b"no (whole network)".to_vec()
    };
    card(out, L, "selective", &v, RL_NORMAL);
    // A hub a bots-only run never moves (idle) is not part of the count or
    // the table -- one line says how many relayed it; a node already on the
    // target (already) is a no-op, counted apart from the failures.
    let (mut done, mut failed, mut waiting, mut total) = (0i32, 0i32, 0i32, 0i32);
    let (mut already, mut idle) = (0i32, 0i32);
    let (mut staged, mut staging, mut left) = (0i32, 0i32, 0i32);
    for n in rep.r.iter().filter(|x| x.is("node")) {
        if n.rvb("idle") {
            idle += 1;
            continue;
        }
        let k = upg_row_rank(n);
        if k == 4 {
            continue;
        }
        total += 1;
        let ph = n.rvs("phase").unwrap_or(b"");
        if n.rvb("already") {
            already += 1;
        } else if k == 3 {
            done += 1;
        } else if ph == b"left" {
            left += 1;
        } else if k == 1 {
            failed += 1;
        } else if ph == b"staged" {
            staged += 1;
        } else if !ph.is_empty() {
            staging += 1;
        } else {
            waiting += 1;
        }
    }
    let mut sb = Sb::default();
    // Whole nodes only, so an estimate can never move it: done, then staged and ready
    // to swap.  A node that left the run stays empty, and the bar stops short of full.
    let bar = 24;
    let fill = if total != 0 { done * bar / total } else { 0 };
    let mid = if total != 0 { staged * bar / total } else { 0 };
    sb.rep(glyph(ctx, G_FULL), fill);
    sb.rep(glyph(ctx, G_MID), mid);
    sb.rep(glyph(ctx, G_EMPTY), bar - fill - mid);
    sb.a(&cat(&[b"  ", &num(done), b" / ", &num(total), b" done"]));
    if already > 0 {
        sb.a(&cat(&[b" ", dot, b" ", &num(already), b" already on it"]));
    }
    for (count, word) in [
        (staged, &b" staged"[..]),
        (staging, b" staging"),
        (left, b" left"),
        (failed, b" failed"),
        (waiting, b" waiting"),
    ] {
        if count > 0 {
            sb.a(&cat(&[b" ", dot, b" ", &num(count), word]));
        }
    }
    card(out, L, "progress", &sb.p, RL_NORMAL);
    if idle > 0 {
        let one = idle == 1;
        let v = cat(&[
            b"not moving: ",
            &num(idle),
            if one { b" hub" } else { b" hubs" },
            b" relayed the run to ",
            if one { b"its" } else { b"their" },
            b" bots",
        ]);
        card(out, L, "hubs", &v, RL_NORMAL);
    }
    if ru.is_some() {
        card(out, L, "roll-up", &plan, RL_NORMAL);
    }
    if let Some(sm) = r.rvs("summary") {
        card(out, L, "summary", sm, RL_NORMAL);
    }
    if r.rvb("frozen") {
        card(out, L, "frozen", b"yes (until the run ends)", RL_WARN);
    }
    const COLS: [Col; 9] = [
        col("KIND", b'L', 1),
        col("NODE", b'L', 1),
        col("STATE", b'L', 1),
        col("TIME", b'R', 1),
        col("FROM", b'L', 1),
        col("TO", b'L', 1),
        col("CODE", b'L', 2),
        col("UUID", b'L', 2),
        col("NOTE", b'L', 2),
    ];
    let mut t = Tbl::new(&COLS, -1, 1, 1);
    for rank in 0..=4 {
        for n in rep.r.iter() {
            if !n.is("node") || n.rvb("idle") || upg_row_rank(n) != rank {
                continue;
            }
            let code = match n.rvs("want") {
                Some(w) => cat(&[n.rvs("base").unwrap_or(b"?"), b" ", arrow, b" ", w]),
                None => n.rvs("base").unwrap_or(b"").to_vec(),
            };
            let code = snp(32, code);
            let st = if n.rvb("already") {
                Some(&b"on target"[..])
            } else {
                n.rvs("phase").or_else(|| n.rv("state"))
            };
            // How far a node has got belongs with what it is doing.
            let st_pct = match (st, n.rvs("pct")) {
                (Some(b"fetching"), Some(p)) => Some(snp(32, cat(&[b"download ", p]))),
                (Some(b"building"), Some(p)) => Some(snp(32, cat(&[b"build ", p]))),
                _ => None,
            };
            let st = st_pct.as_deref().or(st);
            let secs = if n.rv("secs").is_some() {
                format!("{}s", n.rvi("secs", 0)).into_bytes()
            } else {
                Vec::new()
            };
            let cells = [
                n.rv("kind"),
                n.rvs("name").or_else(|| n.rv("uuid")),
                st,
                Some(secs.as_slice()),
                n.rv("from"),
                n.rv("to"),
                Some(code.as_slice()),
                n.rv("uuid"),
                n.rvs("reason").or_else(|| n.rv("detail")),
            ];
            let role = if rank == 1 {
                RL_WARN
            } else if rank == 4 {
                RL_DIM
            } else {
                RL_NORMAL
            };
            t.row(ctx, role, st, &cells);
        }
    }
    if t.nr() > 0 {
        flines_add(out, RL_NORMAL, b"");
        t.render(ctx, out);
    }
    upg_hints(rep, out);
    upg_rolled(ctx, rep, L, out);
}

/// Version order for the releases list: a leading v is ignored, digit runs
/// compare as numbers, anything else byte by byte ("2.4.10" > "2.4.9").
fn ver_cmp(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let strip = |x: &[u8]| -> usize { usize::from(matches!(x.first(), Some(b'v' | b'V'))) };
    let (mut i, mut j) = (strip(a), strip(b));
    while i < a.len() || j < b.len() {
        let (ca, cb) = (a.get(i).copied(), b.get(j).copied());
        if ca.is_some_and(|c| c.is_ascii_digit()) && cb.is_some_and(|c| c.is_ascii_digit()) {
            while a.get(i) == Some(&b'0') {
                i += 1;
            }
            while b.get(j) == Some(&b'0') {
                j += 1;
            }
            let la = a[i..].iter().take_while(|c| c.is_ascii_digit()).count();
            let lb = b[j..].iter().take_while(|c| c.is_ascii_digit()).count();
            if la != lb {
                return la.cmp(&lb);
            }
            let o = a[i..i + la].cmp(&b[j..j + lb]);
            if o != Ordering::Equal {
                return o;
            }
            i += la;
            j += lb;
        } else {
            // C compares the terminating NUL as 0
            let (x, y) = (ca.unwrap_or(0), cb.unwrap_or(0));
            if x != y {
                return x.cmp(&y);
            }
            i += 1;
            j += 1;
        }
    }
    Ordering::Equal
}

/// Only the releases newer than the oldest version a node of that product
/// runs: those are the ones a run can still move a node to.  The nodes list
/// below shows what each node runs.
fn render_upg_releases(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    for prod in 0..2 {
        let p: &[u8] = if prod == 0 { b"bot" } else { b"hub" };
        let mut oldest: Option<&[u8]> = None;
        for nd in &rep.r {
            let kind = nd.rv("kind").unwrap_or(b"");
            let Some(v) = nd.rvs("ver") else { continue };
            if !nd.is("node") || (prod == 0) != (kind == b"bot") {
                continue;
            }
            if oldest.is_none_or(|o| ver_cmp(v, o).is_lt()) {
                oldest = Some(v);
            }
        }
        let right: &[u8] = if prod == 0 {
            b"ircbot-releases"
        } else {
            b"irchub-releases"
        };
        title(
            ctx,
            out,
            if prod == 0 {
                b"Bot releases"
            } else {
                b"Hub releases"
            },
            Some(right),
        );
        const COLS: [Col; 3] = [
            col("VERSION", b'L', 1),
            col("DATE", b'L', 1),
            col("CODE", b'L', 1),
        ];
        let mut t = Tbl::new(&COLS, -1, 0, 0);
        let mut listed = 0usize;
        for r in &rep.r {
            if !r.is("rel") || r.rv("product") != Some(p) {
                continue;
            }
            listed += 1;
            if let (Some(o), Some(v)) = (oldest, r.rv("ver"))
                && ver_cmp(v, o).is_lt()
            {
                continue;
            }
            let bases = snp(32, r.rv("bases").unwrap_or(b"").to_vec());
            let mut bb = Sb::default();
            for &q in &bases {
                if q == b',' {
                    bb.a(b", ");
                } else {
                    bb.a(&[q]);
                }
            }
            let cells = [r.rv("ver"), r.rv("date"), Some(bb.opt().unwrap_or(b""))];
            t.row(ctx, RL_NORMAL, None, &cells);
        }
        let shown = t.nr();
        let old = oldest.unwrap_or(b"");
        if shown > 0 {
            t.render(ctx, out);
        } else if listed > 0 {
            line(
                out,
                RL_DIM,
                &[
                    b"  (none at or above ",
                    old,
                    b", the oldest ",
                    p,
                    b" version running)",
                ],
            );
        } else {
            line(out, RL_DIM, &[b"  (no releases listed)"]);
        }
        if shown > 0 && listed > shown {
            let n = listed - shown;
            line(
                out,
                RL_DIM,
                &[
                    b"  ",
                    &num(n),
                    b" older release",
                    if n == 1 { b"" } else { b"s" },
                    b" not shown (every ",
                    p,
                    b" runs ",
                    old,
                    b" or later)",
                ],
            );
        }
        for r in &rep.r {
            if !r.is("relerr") || r.rv("product") != Some(p) {
                continue;
            }
            line(
                out,
                RL_WARN,
                &[
                    b"   ",
                    glyph(ctx, G_WARN),
                    b" ",
                    r.rv("base").unwrap_or(b"?"),
                    b" tree unreadable: ",
                    r.rv("msg").unwrap_or(b"?"),
                ],
            );
        }
    }
    flines_add(out, RL_NORMAL, b"");
    let (mut hubs, mut bots) = (0i64, 0i64);
    for r in rep.r.iter().filter(|r| r.is("node")) {
        if r.rv("kind") == Some(b"bot") {
            bots += 1;
        } else {
            hubs += 1;
        }
    }
    let right = cat(&[
        &num(hubs),
        b" hub",
        pl(hubs),
        b" ",
        glyph(ctx, G_DOT),
        b" ",
        &num(bots),
        b" bot",
        pl(bots),
        b" online",
    ]);
    title(ctx, out, b"Nodes", Some(&right));
    const NCOLS: [Col; 5] = [
        col("KIND", b'L', 1),
        col("NAME", b'L', 1),
        col("VERSION", b'L', 1),
        col("CODE", b'L', 1),
        col("UUID", b'L', 2),
    ];
    let mut t = Tbl::new(&NCOLS, -1, 1, 1);
    // self, then hubs, then bots, each by name (rule 4)
    let nodes = collect(rep, "node", "name", None);
    for pass in 0..3 {
        for sr in &nodes {
            let r = sr.r;
            let kind = r.rv("kind").unwrap_or(b"");
            let want = if kind == b"self" {
                0
            } else if kind == b"hub" {
                1
            } else {
                2
            };
            if want != pass {
                continue;
            }
            let cells = [
                Some(kind),
                r.rvs("name").or_else(|| r.rv("uuid")),
                r.rv("ver"),
                r.rv("base"),
                r.rv("uuid"),
            ];
            t.row(ctx, RL_NORMAL, Some(kind), &cells);
        }
    }
    t.render(ctx, out);
    line(
        out,
        RL_DIM,
        &[b"  start a run: upgrade start bot=<ver> [hub=<ver>] [nodes=<a,b=c>]"],
    );
    line(
        out,
        RL_DIM,
        &[b"  switch a node between the C and Rust builds: nodes=<name>=c or nodes=<name>=rs"],
    );
}

fn render_upg_change(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let arrow = glyph(ctx, G_ARROW);
    if rep.code == b"upg.started" {
        let what = snp(
            128,
            cat(&[b"Upgrade ", r.rv("id").unwrap_or(b"?"), b" started"]),
        );
        let subj = match r.rvs("hub_ver") {
            Some(hv) => cat(&[
                b"bots ",
                arrow,
                b" ",
                nul(r.rv("bot_ver")),
                b" ",
                glyph(ctx, G_DOT),
                b" hubs ",
                arrow,
                b" ",
                hv,
            ]),
            None => cat(&[b"bots ", arrow, b" ", r.rv("bot_ver").unwrap_or(b"?")]),
        };
        ok(ctx, &what, Some(&snp(160, subj)), out);
        let sel = r.rvi("selected", 0);
        let ph = if sel > 0 {
            cat(&[
                &num(sel),
                b" selected node",
                pl(sel),
                b"; progress: upgrade status, or Alt+4",
            ])
        } else {
            let (b, p) = (r.rvi("bots", 0), r.rvi("peers", 0));
            cat(&[
                &num(b),
                b" bot",
                pl(b),
                b" and ",
                &num(p),
                b" other hub",
                pl(p),
                b" asked to prepare, this hub last; progress: upgrade status, or Alt+4",
            ])
        };
        effect(ctx, out, &snp(160, ph));
        if r.rvi("steps", 0) > 1 {
            let (s, n) = (r.rvi("step", 0), r.rvi("steps", 0));
            let ph = match r.rvs("hub_final") {
                Some(hf) => cat(&[
                    format!("step {s} of {n} on the way to bots ").as_bytes(),
                    nul(r.rv("bot_final")),
                    b", hubs ",
                    hf,
                    b"; the next starts when this one is done",
                ]),
                None => cat(&[
                    format!("step {s} of {n} on the way to bots ").as_bytes(),
                    r.rv("bot_final").unwrap_or(b"?"),
                    b"; the next starts when this one is done",
                ]),
            };
            effect(ctx, out, &snp(160, ph));
        }
        effect(ctx, out, b"the config is frozen until it finishes");
    } else if rep.code == b"upg.aborted" {
        let what = match r.rvs("id") {
            Some(id) => snp(128, cat(&[b"Upgrade ", id, b" aborted"])),
            None => b"Multi-step upgrade aborted".to_vec(),
        };
        let n = r.rvi("rolled_back", 0);
        let subj = if r.rvs("id").is_some() {
            cat(&[b"rolling back ", &num(n), b" upgraded node", pl(n)])
        } else {
            b"between steps: nothing to roll back".to_vec()
        };
        ok(ctx, &what, Some(&subj), out);
        if r.rvi("steps", 0) > 0 {
            let ph = format!(
                "stopped at step {} of {}; no later step will start",
                r.rvi("step", 0),
                r.rvi("steps", 0)
            );
            effect(ctx, out, ph.as_bytes());
        }
    } else if rep.code == b"upg.continued" {
        ok(ctx, b"The upgrade on hold resumes", None, out);
    } else if rep.code == b"cron.set" {
        line(
            out,
            RL_NORMAL,
            &[
                b"Crontab line ",
                r.rv("value").unwrap_or(b"?"),
                b": ",
                r.rv("scope").unwrap_or(b"?"),
            ],
        );
    } else if rep.code == b"upg.keep" {
        line(
            out,
            RL_NORMAL,
            &[
                b"Upgrade history: keeping ",
                &num(r.rvi("new", 0)),
                b" runs (was ",
                &num(r.rvi("old", 0)),
                b")",
            ],
        );
    } else if rep.code == b"upg.abort_sent" {
        let peers = r.rvi("peers", 0);
        ok(ctx, b"No upgrade runs on this hub", None, out);
        let ph = cat(&[
            b"told ",
            &num(peers),
            b" other hub",
            pl(peers),
            b" to stop any upgrade they drive",
        ]);
        effect(ctx, out, &ph);
    } else {
        let peers = r.rvi("peers", 0);
        let ph = cat(&[
            b"told ",
            &num(peers),
            b" other hub",
            pl(peers),
            b" to drop theirs",
        ]);
        if r.rvb("had") {
            let subj = cat(&[b"bots ", arrow, b" ", r.rv("bot_ver").unwrap_or(b"?")]);
            ok(ctx, b"Roll-up plan forgotten", Some(&snp(160, subj)), out);
        } else {
            ok(ctx, b"No roll-up plan on this hub", None, out);
        }
        effect(ctx, out, &ph);
    }
}

// ===========================================================================
// Network (tree rows: H|depth|name|uuid|online|0|ver|var|started,
// B|depth|nick|uuid|ver|server|0|var|started, D|nick|uuid|last_seen)
// ===========================================================================
fn pos(r: &Crec, i: usize) -> &[u8] {
    match r.rv(&i.to_string()) {
        Some(v) if v != b"-" => v,
        _ => b"",
    }
}

fn render_network_tree(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let hubs = rep.r.iter().filter(|r| r.is("H")).count() as i64;
    let on = rep.r.iter().filter(|r| r.is("B")).count();
    let off = rep.r.iter().filter(|r| r.is("D")).count();
    let dot = glyph(ctx, G_DOT);
    let right = cat(&[
        &num(hubs),
        b" hub",
        pl(hubs),
        b" ",
        dot,
        b" ",
        &num(on),
        b" bots online ",
        dot,
        b" ",
        &num(off),
        b" offline",
    ]);
    title(ctx, out, b"Network", Some(&right));
    const COLS: [Col; 6] = [
        col("NODE", b'L', 1),
        col("VERSION", b'L', 1),
        col("CODE", b'L', 1),
        col("UPTIME", b'L', 1),
        col("SERVER", b'L', 1),
        col("UUID", b'L', 2),
    ];
    let mut t = Tbl::new(&COLS, -1, 0, 1);
    for i in 0..rep.r.len() {
        let r = &rep.r[i];
        let h = r.is("H");
        let b = r.is("B");
        if !h && !b {
            continue;
        }
        let raw = atoi(pos(r, 0));
        let depth = raw.clamp(0, 8);
        let mut n = Sb::default();
        n.rep(b"  ", depth);
        if h {
            let up = pos(r, 3).first() == Some(&b'1');
            n.a(&cat(&[
                glyph(ctx, if up { G_OPEN } else { G_ERR }),
                b" ",
                pos(r, 1),
            ]));
            if depth == 0 {
                n.a(b"  (this hub)");
            } else if !up {
                n.a(b"  (down)");
            }
        } else {
            let mut last = true;
            for x in &rep.r[i + 1..] {
                if x.is("B") && atoi(pos(x, 0)) == raw {
                    last = false;
                    break;
                }
                if !x.is("B") || atoi(pos(x, 0)) < raw {
                    break;
                }
            }
            n.a(&cat(&[
                glyph(ctx, if last { G_TEND } else { G_TMID }),
                b" ",
                pos(r, 1),
            ]));
        }
        let st = atoll(pos(r, 7));
        let down = h && pos(r, 3).first() != Some(&b'1');
        let up = snp(24, span_since(ctx, if down { 0 } else { st }));
        let cells = [
            Some(n.p.as_slice()),
            Some(if h { pos(r, 5) } else { pos(r, 3) }),
            Some(pos(r, 6)),
            Some(&up),
            Some(if b { pos(r, 4) } else { b"" }),
            Some(pos(r, 2)),
        ];
        t.row(ctx, if h { RL_HEAD } else { RL_NORMAL }, None, &cells);
    }
    t.render(ctx, out);
    if off == 0 {
        return;
    }
    const DCOLS: [Col; 3] = [
        col("NOT CONNECTED", b'L', 1),
        col("LAST SEEN", b'L', 1),
        col("UUID", b'L', 2),
    ];
    let mut d = Tbl::new(&DCOLS, -1, 0, 0);
    for r in rep.r.iter().filter(|r| r.is("D")) {
        let nm = snp(96, cat(&[glyph(ctx, G_OFF), b" ", pos(r, 0)]));
        let seen = when_ago(ctx, atoll(pos(r, 2)), 64);
        let cells = [Some(nm.as_slice()), Some(&seen), Some(pos(r, 1))];
        d.row(ctx, RL_DIM, None, &cells);
    }
    d.render(ctx, out);
}

// ===========================================================================
// Results of bot / peer changes
// ===========================================================================
fn render_bot_change(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let code = rep.code.as_slice();
    let uuid = r.rv("uuid").unwrap_or(b"?");
    if code == b"bot.added" {
        let subj = cat(&[r.rv("nick").unwrap_or(b"?"), b"  ", uuid]);
        ok(ctx, b"Bot registered", Some(&snp(256, subj)), out);
        res_kv(out, "fingerprint", r.rvs("fp").unwrap_or(b"?"));
        effect(
            ctx,
            out,
            b"saved to this hub's config; other hubs learn it on the next sync",
        );
        res_kv(
            out,
            "next",
            b"start the bot; it shows up in bot list when it connects",
        );
    } else if code == b"bot.deleted" {
        let subj = match r.rvs("nick") {
            Some(n) => cat(&[n, b"  ", uuid]),
            None => uuid.to_vec(),
        };
        ok(ctx, b"Bot deleted", Some(&snp(256, subj)), out);
        if r.rvb("was_online") {
            effect(
                ctx,
                out,
                b"connected here: told to wipe its config and exit",
            );
        }
        let (peers, bots) = (r.rvi("peers", 0), r.rvi("bots", 0));
        let ph = cat(&[
            b"synced to ",
            &num(peers),
            b" other hub",
            pl(peers),
            b" (one it is connected to does the same); ",
            &num(bots),
            b" bot",
            pl(bots),
            b" told to drop it from their trusted list",
        ]);
        effect(ctx, out, &snp(256, ph));
        effect(
            ctx,
            out,
            b"revoked for good: if it ever connects to any hub it is told to wipe its config and exit (bot revoked)",
        );
    } else if code == b"bot.kicked" {
        let sp = snp(32, span(ctx.now.wrapping_sub(r.rvi("since", ctx.now))));
        let subj = cat(&[
            r.rv("nick").unwrap_or(b"?"),
            b"  ",
            uuid,
            b"  (was connected ",
            &sp,
            b" from ",
            r.rv("ip").unwrap_or(b"?"),
            b")",
        ]);
        ok(ctx, b"Bot disconnected", Some(&snp(256, subj)), out);
        if let Some(h) = r.rvs("hub_name") {
            effect(ctx, out, &snp(160, cat(&[b"its link to ", h, b" dropped"])));
        }
        effect(
            ctx,
            out,
            b"it dials a hub of its list again (maybe the same one); use bot del to remove it for good",
        );
    } else if code == b"bot.resync" {
        let (here, hubs) = (r.rvi("here", 0), r.rvi("hubs", 0));
        let pl = |n: i64| if n == 1 { "" } else { "s" };
        let e = if uuid == b"all" {
            ok(ctx, b"Full config queued", Some(b"every bot"), out);
            format!(
                "{here} bot{} on this hub now; {hubs} other hub{} asked to do the same",
                pl(here),
                pl(hubs)
            )
        } else {
            let subj = snp(256, cat(&[r.rv("nick").unwrap_or(b"?"), b"  ", uuid]));
            if here == 0 && hubs == 0 {
                line(
                    out,
                    RL_WARN,
                    &[
                        b" ",
                        glyph(ctx, G_WARN),
                        b" Full config not queued   ",
                        &subj,
                    ],
                );
                "it is not on this hub, and no other hub is linked to ask: nothing was sent"
                    .to_string()
            } else {
                ok(ctx, b"Full config queued", Some(&subj), out);
                if here != 0 {
                    "it is connected to this hub: sent now".to_string()
                } else {
                    format!(
                        "it is not on this hub: {hubs} other hub{} asked to send it",
                        pl(hubs)
                    )
                }
            }
        };
        effect(ctx, out, &snp(192, e.into_bytes()));
    } else if code == b"bot.rekey_howto" {
        let nick = r.rvs("nick").unwrap_or(uuid);
        let on = r.rvb("online");
        let t = snp(96, cat(&[b"Rekey bot ", nick]));
        let right = snp(
            48,
            cat(&[
                glyph(ctx, if on { G_ON } else { G_OFF }),
                b" ",
                if on { b"online" } else { b"offline" },
            ]),
        );
        title(ctx, out, &t, Some(&right));
        line(
            out,
            RL_NORMAL,
            &[b"  Only the bot holds its private key, so the rekey runs on the bot:"],
        );
        if !on {
            let ph = cat(&[
                nick,
                b" is offline ",
                glyph(ctx, G_DASH),
                b" wait until it reconnects",
            ]);
            warn(ctx, out, &snp(256, ph));
        }
        line(
            out,
            RL_NORMAL,
            &[
                b"   1. in your IRC client, send ",
                nick,
                b" the sealed command:  rekey",
            ],
        );
        line(
            out,
            RL_NORMAL,
            &[b"   2. the bot makes a new key pair, sends its new public key here and reconnects"],
        );
        line(
            out,
            RL_NORMAL,
            &[
                b"   3. other hubs pick up the new key with the next sync ",
                glyph(ctx, G_DASH),
                b" nothing else to do",
            ],
        );
        card(
            out,
            12,
            "current key",
            r.rvs("fp").unwrap_or(b"(no key)"),
            RL_NORMAL,
        );
    } else if code == b"bot.moved" {
        // "<bot>  <from> -> <to>" (hub) or "<bot>  -> <to>" (server: no from)
        let bot = r.rvs("bot").unwrap_or(b"?");
        let to = r.rvs("to").unwrap_or(b"?");
        let subj = match r.rvs("from") {
            Some(from) => cat(&[bot, b"  ", from, b" ", glyph(ctx, G_ARROW), b" ", to]),
            None => cat(&[bot, b"  ", glyph(ctx, G_ARROW), b" ", to]),
        };
        ok(ctx, b"Bot moved", Some(&snp(256, subj)), out);
        if let Some(note) = r.rvs("note") {
            effect(ctx, out, note);
        }
    } else {
        render_generic(ctx, rep, out);
    }
}

fn render_peer_change(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let r = &rep.res;
    let addr = addr_of(r, 96);
    if rep.code == b"peer.added" {
        let subj = cat(&[
            peer_name(r),
            b"  ",
            &addr,
            b"  (#",
            &num(r.rvi("n", 0)),
            b")",
        ]);
        ok(ctx, b"Hub added", Some(&snp(256, subj)), out);
        res_kv(out, "uuid", r.rvs("uuid").unwrap_or(glyph(ctx, G_DASH)));
        res_kv(out, "fingerprint", r.rvs("fp").unwrap_or(b"?"));
        let subj = cat(&[
            b"the link comes up on the next dial (within 2 min) once ",
            peer_name(r),
            b" has added this hub too",
        ]);
        effect(ctx, out, &snp(256, subj));
    } else if rep.code == b"peer.removed" {
        let subj = cat(&[peer_name(r), b"  ", &addr]);
        ok(ctx, b"Hub unlinked", Some(&snp(256, subj)), out);
        effect(
            ctx,
            out,
            if r.rvb("was_up") {
                b"link closed"
            } else {
                b"it was down; there was no link to close"
            },
        );
        effect(
            ctx,
            out,
            b"bots and hubs it carried reach the mesh through the other hubs",
        );
        effect(
            ctx,
            out,
            b"on this hub only: run hub del on the other hubs, -hub on the bots that list it",
        );
    } else if rep.code == b"peer.set" {
        let what = snp(96, cat(&[b"Hub ", peer_name(r)]));
        let subj = cat(&[
            r.rv("setting").unwrap_or(b"?"),
            b"   ",
            r.rvs("old").unwrap_or(b"(none)"),
            b" ",
            glyph(ctx, G_ARROW),
            b" ",
            r.rvs("value").unwrap_or(b"?"),
        ]);
        ok(ctx, &what, Some(&snp(256, subj)), out);
        if r.rv("setting") == Some(b"address".as_slice()) {
            if r.rvb("unchanged") {
                effect(ctx, out, b"unchanged: it already had that address");
            } else {
                effect(
                    ctx,
                    out,
                    if r.rvb("relinked") {
                        b"the link this hub dialled was dropped; dialling the new address now"
                    } else {
                        b"dialling the new address now (a link it dialled in stays up)"
                    },
                );
                effect(
                    ctx,
                    out,
                    b"on this hub only: every hub that dials it needs the same",
                );
            }
        } else {
            effect(
                ctx,
                out,
                if r.rvb("relinked") {
                    b"the link was dropped and comes back with the new key"
                } else {
                    b"the next connection uses the new key"
                },
            );
        }
    } else {
        // the hubs the sync was queued for, not the linked ones
        let mut peers = 0i64;
        let mut names = Sb::default();
        let mut skipped = Sb::default();
        for p in rep.r.iter().filter(|p| p.is("peer")) {
            peers += i64::from(p.rvb("sent"));
            let b = if p.rvb("sent") {
                &mut names
            } else {
                &mut skipped
            };
            if !b.p.is_empty() {
                b.a(b", ");
            }
            b.a(peer_name(p));
        }
        let what = snp(
            96,
            cat(&[b"Full sync sent to ", &num(peers), b" other hub", pl(peers)]),
        );
        ok(ctx, &what, names.opt(), out);
        let sz = u64::try_from(r.rvi("bytes", 0)).map_or_else(|_| b"unavailable".to_vec(), bytes);
        let c = u64::try_from(r.rvi("records", 0)).map_or_else(|_| b"unavailable".to_vec(), count);
        effect(
            ctx,
            out,
            &cat(&[&c, b" records ", glyph(ctx, G_DOT), b" ", &sz]),
        );
        if !skipped.p.is_empty() {
            let many = skipped.p.contains(&b',');
            let subj = cat(&[
                &skipped.p,
                b" ",
                if many { b"are" } else { b"is" },
                b" down or not ready and ",
                if many { b"were" } else { b"was" },
                b" skipped",
            ]);
            warn(ctx, out, &snp(256, subj));
        }
    }
}

// ===========================================================================
// Wrapping: no line past the width (§3.5 acceptance).  Lines break at blanks
// only, so a key, a uuid or any other unbroken token stays whole (D10) even
// where it is wider than the view.  A continuation lines up with the value
// column of a "label   value" line, else just past a leading glyph.
// ===========================================================================
fn wrap_indent(t: &[u8], ww: i32) -> i32 {
    let n = t.len();
    let mut lead = 0;
    while lead < n && t[lead] == b' ' {
        lead += 1;
    }
    let mut e = lead;
    while e < n && t[e] != b' ' {
        e += 1;
    }
    let mut sp = e;
    while sp < n && t[sp] == b' ' {
        sp += 1;
    }
    let mut ind = if sp - e >= 2 && sp < n {
        width_n(&t[..sp])
    } else {
        lead as i32 + 2
    };
    if ind > ww / 2 {
        ind = lead as i32 + 2;
    }
    ind
}

/// Break lines wider than `ww` at blanks (tokens stay whole).
pub fn wrap(f: &mut Flines, ww: i32) {
    let mut o: Flines = Vec::with_capacity(f.len());
    let mut cur = Sb::default();
    for fl in f.iter() {
        let t = fl.text.as_slice();
        let role = fl.role;
        // a command line (an echo, a help example) stays whole: the terminal
        // wraps it visually and a copy runs as typed
        if ww <= 0 || role == RL_CMD || str_width(t) <= ww {
            flines_add(&mut o, role, t);
            continue;
        }
        let ind = wrap_indent(t, ww);
        let n = t.len();
        let mut i = 0;
        let mut word = false; // the current line has a word on it
        cur.reset();
        while i < n {
            let s0 = i;
            while i < n && t[i] == b' ' {
                i += 1;
            }
            let w0 = i;
            while i < n && t[i] != b' ' {
                i += 1;
            }
            if w0 == i {
                break; // trailing blanks
            }
            let sw = (w0 - s0) as i32;
            let wwid = width_n(&t[w0..i]);
            // a token no continuation could hold either (a key) stays where
            // it is: the terminal wraps it visually, the copy stays one line
            if !word || cur.w + sw + wwid <= ww || wwid > ww - ind {
                cur.addn(&t[s0..w0]);
            } else {
                cur.emit(&mut o, role);
                cur.rep(b" ", ind);
            }
            cur.addn(&t[w0..i]);
            word = true;
        }
        cur.emit(&mut o, role);
    }
    *f = o;
}

// ===========================================================================
// Dispatch
// ===========================================================================
fn render_generic(ctx: &Ctx, rep: &Creply, out: &mut Flines) {
    let code: &[u8] = if rep.code.is_empty() {
        b"done"
    } else {
        &rep.code
    };
    ok(ctx, code, None, out);
    unknown_keys(ctx, out, &rep.res, &[], 12);
    for r in &rep.r {
        if r.k.is_empty() {
            line(out, RL_NORMAL, &[b"  ", &r.line]);
            continue;
        }
        line(out, RL_HEAD, &[b"  ", &r.typ]);
        unknown_keys(ctx, out, r, &[], 12);
    }
}

/// Render a parsed reply.  `words` is the command ("bot list").
pub fn reply(ctx: &Ctx, rep: &Creply, _words: &[u8], out: &mut Flines) {
    let c = rep.code.as_slice();
    if rep.err {
        error(ctx, rep.res.rv("msg"), rep.res.rv("hint"), out);
        if c == b"bot.ambiguous" {
            const COLS: [Col; 3] = [
                col("UUID", b'L', 1),
                col("NICK", b'L', 1),
                col("STATE", b'L', 1),
            ];
            let mut t = Tbl::new(&COLS, -1, 0, 0);
            t.indent = 3;
            for r in rep.r.iter().filter(|r| r.is("bot")) {
                let st: &[u8] = if r.rvb("online") {
                    b"online"
                } else {
                    b"offline"
                };
                let cells = [r.rv("uuid"), r.rv("nick"), Some(st)];
                t.row(ctx, RL_NORMAL, None, &cells);
            }
            t.render(ctx, out);
        }
        wrap(out, ctx.width);
        return;
    }
    if !rep.ok {
        // not a record reply: show it as it came
        for r in &rep.r {
            flines_add(out, RL_NORMAL, &r.line);
        }
        return;
    }
    let has = |p: &[u8]| c.starts_with(p);
    if ctx.mode == FMT_MODE_HUB_SETTINGS && c == b"hub.show" {
        render_hub_settings(ctx, &rep.res, out);
    } else if ctx.mode == FMT_MODE_LIMITS && c == b"hub.show" {
        render_limits(ctx, &rep.res, out);
    } else if c == b"bot.list" {
        render_bot_list(ctx, rep, out);
    } else if c == b"bot.show" {
        render_bot_show(ctx, rep, out);
    } else if c == b"bot.summary" {
        render_bot_summary(ctx, rep, out);
    } else if c == b"bot.revoked" {
        render_bot_revoked(ctx, rep, out);
    } else if c == b"flood.list" {
        render_flood_list(ctx, rep, out);
    } else if c == b"flood.clear" {
        render_flood_clear(ctx, rep, out);
    } else if has(b"bot.") {
        render_bot_change(ctx, rep, out);
    } else if c == b"peer.list" {
        render_peer_list(ctx, rep, out);
    } else if c == b"peer.show" {
        render_peer_show(ctx, rep, out);
    } else if c == b"peer.refs" {
        render_peer_refs(ctx, rep, out);
    } else if matches!(
        c,
        b"peer.added" | b"peer.removed" | b"peer.set" | b"mesh.synced"
    ) {
        render_peer_change(ctx, rep, out);
    } else if c == b"hub.show" {
        render_hub_show(ctx, &rep.res, out);
    } else if c == b"hub.set" {
        render_hub_set(ctx, rep, out);
    } else if c == b"hub.rekeyed" {
        render_hub_rekeyed(ctx, rep, out);
    } else if c == b"tomb.purged" {
        render_tomb_purged(ctx, rep, out);
    } else if c == b"stats" {
        render_stats(ctx, rep, out);
    } else if c == b"log.show" {
        render_log_show(ctx, rep, out);
    } else if c == b"log.set" {
        render_log_set(ctx, rep, out);
    } else if c == b"acl.list" {
        render_acl_list(ctx, rep, out);
    } else if c == b"acl.unblocked" {
        render_acl_unblock(ctx, rep, out);
    } else if c == b"acl.added" || c == b"acl.removed" {
        render_acl_change(ctx, rep, out);
    } else if c == b"option.list" {
        render_option_list(ctx, rep, out);
    } else if c == b"option.set" {
        render_option_set(ctx, rep, out);
    } else if c == b"user.list" {
        render_user_list(ctx, rep, out);
    } else if c == b"user.show" {
        render_user_show(ctx, rep, out);
    } else if has(b"user.") {
        render_user_change(ctx, rep, out);
    } else if c == b"channel.list" {
        render_channel_list(ctx, rep, out);
    } else if c == b"channel.show" {
        render_channel_show(ctx, rep, out);
    } else if c == b"channel.who" {
        render_channel_who(ctx, rep, out);
    } else if c == b"channel.settings" {
        render_settings_table(ctx, rep, out, false);
    } else if c == b"channel.mode" {
        render_channel_mode(ctx, rep, out);
    } else if c == b"channel.set" {
        render_settings_change(ctx, rep, out);
    } else if c == b"pool.list" {
        render_pool_list(ctx, rep, out);
    } else if c == b"pool.net" {
        render_pool_net(ctx, rep, out);
    } else if c == b"pool.order" {
        render_pool_order(ctx, rep, out);
    } else if c == b"pool.rebalance" {
        render_pool_rebalance(ctx, rep, out);
    } else if has(b"pool.") {
        render_pool_change(ctx, rep, out);
    } else if c == b"ban.list" {
        render_ban_list(ctx, rep, out);
    } else if has(b"ban.") {
        render_ban_change(ctx, rep, out);
    } else if c == b"network.settings" {
        render_settings_table(ctx, rep, out, true);
    } else if c == b"network.set" {
        render_settings_change(ctx, rep, out);
    } else if has(b"channel.") {
        render_channel_change(ctx, rep, out);
    } else if c == b"upg.status" {
        render_upg_status(ctx, rep, out);
    } else if c == b"upg.releases" {
        render_upg_releases(ctx, rep, out);
    } else if c == b"upg.history" {
        render_upg_history(ctx, rep, out);
    } else if c == b"upg.run" {
        render_upg_run(ctx, rep, out);
    } else if matches!(
        c,
        b"upg.started"
            | b"upg.aborted"
            | b"upg.continued"
            | b"upg.keep"
            | b"upg.abort_sent"
            | b"upg.forgotten"
            | b"cron.set"
    ) {
        // FM2-2
        render_upg_change(ctx, rep, out);
    } else if c == b"network.tree" {
        render_network_tree(ctx, rep, out);
    } else if c == b"network.show" {
        render_network_show(ctx, rep, out);
    } else if c == b"network.join" {
        render_network_join(ctx, rep, out);
    } else {
        render_generic(ctx, rep, out);
    }
    wrap(out, ctx.width);
}

#[cfg(test)]
mod traffic_tests {
    /// tls1222_ui_probe list_render(): the server list with the TLS column and notes
    #[test]
    fn server_list_shows_tls_column_and_warnings() {
        let rep = "ok|pool.list|net=main|name=Net|usable=4|idle=0|maxperhost=0|mph_set=0|orderbots=3|room=-1|over=0|unplaced=0|count=5\n\
server|uuid=11111111-2222-4333-8444-555555555551|host=irc1.example.net|port=6697|weight=1|max=0|state=ok|up=2|connecting=0|assigned=2|ts=1|tls=verify|tls_by=admin\n\
server|uuid=11111111-2222-4333-8444-555555555552|host=irc2.example.net|port=6697|weight=1|max=0|state=ok|up=1|connecting=0|assigned=1|ts=1|tls=noverify|tls_by=auto|tls_last=bad|tls_reason=self-signed certificate\n\
server|uuid=11111111-2222-4333-8444-555555555553|host=irc3.example.net|port=6667|weight=1|max=0|state=ok|up=0|connecting=0|assigned=0|ts=1|tls=off|tls_by=admin\n\
server|uuid=11111111-2222-4333-8444-555555555554|host=irc4.example.net|port=9999|weight=1|max=0|state=ok|up=0|connecting=0|assigned=0|ts=1|tls=off|tls_by=admin|needs_tls=1\n\
server|uuid=11111111-2222-4333-8444-555555555555|host=irc5.example.net|port=6697|weight=1|max=0|state=ok|up=0|connecting=0|assigned=0|ts=1|tls=checking\n";
        let r = creply_parse(rep.as_bytes());
        for width in [80, 100, 140] {
            let mut out = Vec::new();
            reply(&test_ctx(0, width), &r, b"server list", &mut out);
            wrap(&mut out, width);
            let all = text_of(&out).join("\n");
            // the notes wrap at narrow widths: compare them with the breaks folded
            let flat = all.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(all.contains("TLS"), "{all}");
            for w in ["verify", "noverify", "NEEDS TLS", "checking"] {
                assert!(all.contains(w), "{w}\n{all}");
            }
            assert!(flat.contains(
                "irc2.example.net:6697: certificate not verified (self-signed certificate)"
            ));
            assert!(flat.contains("set to noverify by the 2.5.7 upgrade: encrypted, but the server's identity is unchecked"), "{width}\n{all}");
            assert!(all.contains("hint  server set irc2.example.net:6697 tls=verify"));
            assert!(flat.contains(
                "irc4.example.net:9999 expects TLS, but tls is off: bots cannot connect"
            ));
            assert!(all.contains("hint  server set irc4.example.net:9999 tls=verify"));
            assert!(!all.contains("irc1.example.net:6697: certificate"));
            assert!(!all.contains("irc3.example.net:6667:"));
            for l in all.lines() {
                assert!(str_width(l.as_bytes()) <= width + 4, "{l}");
            }
        }
    }

    fn test_ctx(now: i64, width: i32) -> Ctx<'static> {
        Ctx {
            width,
            height: 0,
            ascii: true,
            now,
            admin: b"",
            ip: b"",
            hubname: b"",
            mode: 0,
            session_log: b"",
            upg_sel: b"",
        }
    }

    #[test]
    fn delta_percentage_handles_large_counters() {
        assert_eq!(delta_share(0, 0), 0);
        assert_eq!(delta_share(u64::MAX, u64::MAX), 50);
        assert_eq!(delta_share(0, u64::MAX), 100);
        let rep =
            creply_parse(b"ok|stats\ncfg|full=18446744073709551615|delta=18446744073709551615");
        for width in [80, 120] {
            let mut out = Vec::new();
            render_stats(&test_ctx(0, width), &rep, &mut out);
            assert!(out.iter().any(|l| l.text.windows(3).any(|s| s == b"50%")));
        }
    }

    #[test]
    fn expiry_duration_saturates() {
        let ctx = test_ctx(-1, 80);
        let text = ban_expiry(&ctx, i64::MAX, 96);
        assert!(text.ends_with(&span(i64::MAX)));
    }

    #[test]
    fn negative_sync_counts_are_unavailable() {
        let rep = creply_parse(b"ok|mesh.synced|peers=1|bytes=-1|records=-1");
        let mut out = Vec::new();
        reply(&test_ctx(0, 80), &rep, b"", &mut out);
        assert!(
            out.iter()
                .any(|l| l.text.windows(19).any(|s| s == b"unavailable records"))
        );
    }

    use super::*;

    #[test]
    fn traffic_totals_preserve_counters_above_u64() {
        let total = u128::from(u64::MAX) + 1;
        assert_eq!(count_wide(total, 56), b"18,446,744,073,709,551,616");
        assert_eq!(bytes_wide(total), b"16777216.00 TiB");
    }

    fn text_of(out: &Flines) -> Vec<String> {
        out.iter()
            .map(|l| String::from_utf8_lossy(&l.text).into_owned())
            .collect()
    }

    #[test]
    fn mesh_compact_columns_follow_head_width() {
        let rep = creply_parse(
            "ok|mesh.x\nself|uuid=u1|name=日本語中文\npeer|uuid=u2|name=韓国語中文\npeer|uuid=u3|name=英語中国文\nlink|a=u1|b=u2|state=up|b_name=x\nlink|a=u1|b=u3|state=down|b_name=x"
                .as_bytes(),
        );
        let mut out = Vec::new();
        render_mesh(&test_ctx(0, 50), &rep, &mut out);
        let lines = text_of(&out);
        for l in lines.iter().filter(|l| !l.contains("link up")) {
            assert!(str_width(l.as_bytes()) <= 50, "{l}");
        }
        // heads are 10 cells wide: columns are 11 cells apart, glyphs
        // sit under their own head
        let head = lines
            .iter()
            .find(|l| l.contains("韓国語中文") && l.trim_start().starts_with("日本"))
            .unwrap();
        let (a, b) = (
            head.find("日本語中文").unwrap(),
            head.find("韓国語中文").unwrap(),
        );
        assert_eq!(str_width(&head.as_bytes()[a..b]), 11);
    }

    fn render_text(text: &str, width: i32) -> String {
        let rep = creply_parse(text.as_bytes());
        let mut out = Vec::new();
        reply(&test_ctx(0, width), &rep, b"", &mut out);
        text_of(&out).join("\n")
    }

    #[test]
    fn acl_prefix_suffix_must_be_decimal() {
        let ip = Some(b"10.1.2.3".as_slice());
        assert!(acl_covers(Some(b"10.0.0.0/8"), ip));
        assert!(acl_covers(Some(b"10.1.2.3"), ip));
        for bad in [
            "10.0.0.0/",
            "10.0.0.0/+8",
            "10.0.0.0/ 8",
            "10.0.0.0/8x",
            "10.0.0.0/-1",
            "10.0.0.0/33",
        ] {
            assert!(!acl_covers(Some(bad.as_bytes()), ip), "{bad}");
        }
    }

    #[test]
    fn pool_state_unknown_is_not_ok() {
        for rec in ["server|host=a|port=1|state=future", "server|host=a|port=1"] {
            let t = render_text(&format!("ok|pool.list|count=1|usable=1\n{rec}"), 100);
            assert!(t.contains("unknown"), "{t}");
        }
        let t = render_text(
            "ok|pool.list|count=1|usable=1\nserver|host=a|port=1|state=ok",
            100,
        );
        assert!(!t.contains("unknown"), "{t}");
    }

    #[test]
    fn server_order_slot_is_range_checked() {
        for slot in ["9223372036854775807", "-1", "3"] {
            let t = render_text(
                &format!("ok|pool.order\norder|nick=n|slots=3|slot={slot}|link=up"),
                100,
            );
            assert!(!t.contains(" of 3"), "{t}");
        }
        let t = render_text("ok|pool.order\norder|nick=n|slots=3|slot=2|link=up", 100);
        assert!(t.contains("3 of 3"), "{t}");
    }

    #[test]
    fn network_show_peer_count_is_bounded() {
        let t = render_text(
            "ok|network.show|state=sealed|peers=9223372036854775807|bots=0",
            100,
        );
        assert!(t.contains("9223372036854775807 hubs"), "{t}");
        let t = render_text("ok|network.show|state=sealed|peers=-5|bots=0", 100);
        assert!(t.contains("1 hub,"), "{t}");
    }

    #[test]
    fn tree_last_child_uses_raw_depth() {
        let t = render_text(
            "ok|network.tree\nH|0|hub|u0|1|0|v|c|1\nB|9|first|u1|v|s|0|c|1\nB|9|second|u2|v|s|0|c|1",
            100,
        );
        let l: Vec<&str> = t.lines().collect();
        let first = l.iter().find(|x| x.contains("first")).unwrap();
        let second = l.iter().find(|x| x.contains("second")).unwrap();
        let mark = |x: &str, n: &str| x[..x.find(n).unwrap()].trim_end().chars().last().unwrap();
        assert_ne!(mark(first, "first"), mark(second, "second"), "{t}");
    }

    #[test]
    fn unknown_success_codes_render_generically() {
        for code in ["upg.future", "peer.future"] {
            let t = render_text(&format!("ok|{code}|x=1"), 100);
            assert!(t.contains(code), "{t}");
        }
        let t = render_text("ok|upg.forgotten|had=1|bot_ver=2.5.6|peers=1", 100);
        assert!(t.contains("Roll-up plan forgotten"), "{t}");
    }
}

#[cfg(test)]
mod clock1222_tests {
    //! clock1222_ui_probe.c: what the console shows -- the option h warning, the
    //! peer clock block of hub stats, the peer card line, the clock_skew health
    //! line, the refusal an admin gets.
    use super::*;

    fn render(text: &str) -> String {
        let rep = creply_parse(text.as_bytes());
        let ctx = Ctx {
            width: 140,
            height: 0,
            ascii: true,
            now: 1_700_000_000,
            admin: b"",
            ip: b"",
            hubname: b"",
            mode: 0,
            session_log: b"",
            upg_sel: b"",
        };
        let mut out = Vec::new();
        reply(&ctx, &rep, b"", &mut out);
        out.iter()
            .map(|l| String::from_utf8_lossy(&l.text).into_owned())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn shows(text: &str, needle: &str) -> bool {
        let r = render(text);
        r.contains(needle) || {
            eprintln!("missing {needle:?} in:\n{r}");
            false
        }
    }

    fn absent(text: &str, needle: &str) -> bool {
        let r = render(text);
        !r.contains(needle) || {
            eprintln!("unexpected {needle:?} in:\n{r}");
            false
        }
    }

    #[test]
    fn option_warning() {
        let w = "option h is off: any single bot can create admins";
        assert!(shows("ok|option.list|flags=", w));
        assert!(shows("ok|option.list|flags=F|ts=100", w));
        assert!(absent("ok|option.list|flags=h|ts=1", w));
        assert!(absent("ok|option.list|flags=hF|ts=100", w));
        // the card of this hub
        assert!(shows("ok|hub.show|name=a|uuid=u|ver=2.5.7|opt_h=0", w));
        assert!(absent("ok|hub.show|name=a|uuid=u|ver=2.5.7|opt_h=1", w));
    }

    #[test]
    fn clock_lines() {
        // the card: only while this hub's clock is refused; clock_off_ms = ours - theirs
        assert!(shows(
            "ok|hub.show|name=a|uuid=u|opt_h=1|clock_off_ms=-252000",
            "this hub's clock is about 252 s behind most linked hubs: console changes are refused"
        ));
        assert!(shows(
            "ok|hub.show|name=a|uuid=u|opt_h=1|clock_off_ms=90000",
            "this hub's clock is about 90 s ahead of most linked hubs"
        ));
        assert!(absent(
            "ok|hub.show|name=a|uuid=u|opt_h=1",
            "this hub's clock is about"
        ));
        // a peer card: the line, with and without the warning
        assert!(shows(
            "ok|peer.show\npeer|n=1|uuid=p|name=b|up=1|skew_ms=-1500",
            "-1.5 s behind this hub"
        ));
        assert!(shows(
            "ok|peer.show\npeer|n=1|uuid=p|name=b|up=1|skew_ms=12300|skew_warn=0",
            "+12.3 s ahead of this hub"
        ));
        assert!(shows(
            "ok|peer.show\npeer|n=1|uuid=p|name=b|up=1|skew_ms=45000|skew_warn=1",
            "warning above 30 s, clears below 20 s"
        ));
        assert!(shows(
            "ok|peer.show\npeer|n=1|uuid=p|name=b|up=1|skew_ms=400",
            "in step"
        ));
        assert!(absent("ok|peer.show\npeer|n=1|uuid=p|name=b|up=1", "clock"));
    }

    /// hub stats: the Peer clocks block
    #[test]
    fn stats_block() {
        let stats = "ok|stats|up=100\nclock|refused=0|known=2|linked=3|mid_ms=500\n\
skew|who=hub b|known=1|samples=5|ms=45000|warn=1\n\
skew|who=hub c|known=1|samples=4|ms=-200|warn=0\n\
skew|who=hub d|known=0|samples=1|warn=0\n";
        assert!(shows(stats, "Peer clocks"));
        assert!(shows(
            stats,
            "peer minus this hub (warn above 30 s, clear below 20 s)"
        ));
        assert!(shows(stats, "+45.0 s  warning"));
        assert!(shows(stats, "-0.2 s"));
        assert!(shows(stats, "measuring (1 of 3 samples)"));
        assert!(absent(stats, "console changes refused"));
        assert!(shows(
            "ok|stats|up=100\nclock|refused=1|known=2|linked=2|mid_ms=500\nskew|who=hub b|known=1|samples=5|ms=-250000|warn=1\n",
            "this hub's clock is off: console changes refused"
        ));
        assert!(absent("ok|stats|up=100\n", "Peer clocks"));
    }

    /// hub list: the Health line for a warned peer
    #[test]
    fn health_line() {
        assert!(shows(
            "ok|peer.list|configured=1|up=1\nissue|kind=clock_skew|n=1|name=far|skew_ms=-45000\n",
            "far's clock is 45 s behind this hub's"
        ));
        assert!(shows(
            "ok|peer.list|configured=1|up=1\nissue|kind=clock_skew|n=1|name=far|skew_ms=61000\n",
            "ahead of"
        ));
    }

    /// the refusal an admin gets, as the console prints it
    #[test]
    fn refusal_text() {
        let r = "err|clock.skew|msg=this hub's clock is about 4 min 12 s ahead of the hubs it is linked to \
(3 of 4 measured, most off by more than 60 s): a change made now would carry a time they refuse \
or ignore|hint=set this host's clock (ntp/chrony), then retry; views, hub settings, hub and \
network commands and upgrade abort still work";
        assert!(shows(r, "4 min 12 s ahead of the hubs it is linked to"));
        assert!(shows(r, "set this host's clock (ntp/chrony), then retry"));
    }
}

#[cfg(test)]
mod fix1224b_tests {
    //! fix1224b_con_fmt_probe.c: what the console shows -- the health of a mesh with a link
    //! down between other hubs, flood clear / bot resync reaching nobody, flood list of one
    //! bot, a long address in the hub del preview, the rekey steps, an oper's whole channel
    //! list, roll-up outcomes without a run, the full-sync title, a partial-view list that
    //! never cuts a name, the version footer of 70 bots.
    use super::*;

    fn render(text: &str, width: i32) -> String {
        let rep = creply_parse(text.as_bytes());
        let ctx = Ctx {
            width,
            height: 0,
            ascii: false,
            now: 1000,
            admin: b"",
            ip: b"",
            hubname: b"",
            mode: 0,
            session_log: b"",
            upg_sel: b"",
        };
        let mut out = Vec::new();
        reply(&ctx, &rep, b"", &mut out);
        out.iter()
            .map(|l| String::from_utf8_lossy(&l.text).into_owned())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn shows(text: &str, width: i32, needle: &str) -> bool {
        let r = render(text, width);
        r.contains(needle) || {
            eprintln!("missing {needle:?} in:\n{r}");
            false
        }
    }

    fn absent(text: &str, width: i32, needle: &str) -> bool {
        let r = render(text, width);
        !r.contains(needle) || {
            eprintln!("unexpected {needle:?} in:\n{r}");
            false
        }
    }

    #[test]
    fn health_with_a_far_down_link() {
        let head = "ok|peer.list|configured=2|up=2\nself|uuid=A|name=A|port=1|bots=0\n\
                    peer|n=1|name=B|uuid=B|ip=1.1.1.1|port=1|up=1\n\
                    peer|n=2|name=C|uuid=C|ip=2.2.2.2|port=1|up=1\n\
                    link|a=A|b=B|state=up\nlink|a=A|b=C|state=up\n";
        let up = format!("{head}link|a=B|b=C|state=up\nlink|a=C|b=B|state=up\n");
        assert!(shows(&up, 120, "every configured link up"));
        let down = format!("{head}link|a=B|b=C|state=down\nlink|a=C|b=B|state=down\n");
        assert!(absent(&down, 120, "every configured link up"));
        assert!(shows(
            &down,
            120,
            "1 configured link is down between other hubs"
        ));
        assert!(shows(&down, 120, "1 issue"));
    }

    #[test]
    fn flood_clear_resync_and_list() {
        let fc = |here: u8, hubs: u8| {
            format!("ok|flood.clear|nick=b1|uuid=U|source=all|here={here}|hubs={hubs}")
        };
        assert!(shows(&fc(0, 0), 100, "Flood clear not sent"));
        assert!(absent(&fc(0, 0), 100, "quiet mode ends"));
        assert!(shows(&fc(1, 0), 100, "Flood clear sent"));
        assert!(shows(&fc(0, 2), 100, "2 other hubs asked"));
        assert!(shows(
            "ok|flood.list|bot=U",
            100,
            "that bot holds no ignore now"
        ));
        assert!(shows("ok|flood.list", 100, "no bot holds an ignore now"));
        let rs =
            |here: u8, hubs: u8| format!("ok|bot.resync|uuid=U|nick=b1|here={here}|hubs={hubs}");
        assert!(shows(&rs(0, 0), 100, "Full config not queued"));
        assert!(absent(&rs(0, 0), 100, "Full config queued"));
        assert!(shows(&rs(1, 0), 100, "Full config queued"));
    }

    #[test]
    fn texts() {
        // a 158-byte name and a five-digit port
        let host = "a".repeat(158);
        let t = format!("ok|peer.refs|hubs=1\npeer|name=h|uuid=U|ip={host}|port=12345|up=0|fp=x");
        assert!(shows(&t, 400, &format!("{host}:12345")));
        let rk = "ok|hub.rekeyed|name=west|uuid=U|port=4000|key=K|fp=F|ssh_fp=S|peers=1|bots=1";
        assert!(shows(
            rk,
            120,
            "-hub <host>:4000  then  +hub <host>:4000 <new key>"
        ));
        assert!(absent(rk, 120, "-hub west"));
        // four 40-byte channels
        let ch = (0..4)
            .map(|i| {
                format!(
                    "#{}{}",
                    (b'a' + i) as char,
                    "bcdefghijklmnopqrstuvwxyzbcdefghijklmn"
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let t = format!("ok|user.show\nuser|name=o|role=oper|chans={ch}|fp=x");
        assert!(shows(&t, 300, &ch));
        assert!(shows(
            "ok|upg.status\nrolled|name=bot1|step=2.5.7|when=100|tries=3|note=timed out",
            120,
            "tries: timed out"
        ));
        let ms = "ok|mesh.synced|peers=3|records=1|bytes=10\npeer|n=1|name=a|sent=1\n\
                  peer|n=2|name=b|sent=0\npeer|n=3|name=c|sent=0";
        assert!(shows(ms, 120, "Full sync sent to 1 other hub"));
        assert!(shows(
            ms,
            120,
            "b, c are down or not ready and were skipped"
        ));
    }

    #[test]
    fn partial_view_never_cuts_a_name() {
        let (n1, n2, n3) = ("x".repeat(63), "y".repeat(63), "z".repeat(63));
        let t = format!(
            "ok|peer.list|configured=3|up=3\nself|uuid=S|name=S|port=1\n\
             peer|n=1|name={n1}|uuid=P1|ip=1.1.1.1|port=1|up=1\n\
             peer|n=2|name={n2}|uuid=P2|ip=1.1.1.2|port=1|up=1\n\
             peer|n=3|name={n3}|uuid=P3|ip=1.1.1.3|port=1|up=1\n\
             link|a=S|b=P1|state=up\nlink|a=S|b=P2|state=up\nlink|a=S|b=P3|state=up\n"
        );
        assert!(shows(
            &t,
            300,
            &format!("partial view: {n1} +2 reported no links yet")
        ));
    }

    #[test]
    fn version_footer_covers_every_bot() {
        let mut t = String::from("ok|bot.list|total=70|online=70\n");
        for i in 0..70 {
            t.push_str(&format!(
                "bot|nick=b{i}|uuid=u{i}|online=1|ver=1.0.{i}|base=c|hub=local\n"
            ));
        }
        assert_eq!(render(&t, 4000).matches("×1").count(), 70);
    }
}
