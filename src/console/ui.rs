//! SSH admin console — one session's user interface.  docs/console.md;
//! mirrors irchub `hub_console_ui.c` function for function (the output
//! renderer is `fmt`, hub_console_fmt.c).
//!
//! Runs on the console thread only.  Everything the admin sees is built here:
//! the line-mode transcript (TERM=dumb, the testnet's interface — byte for
//! byte the same as the C hub's) and the full-screen irssi-style console
//! (output pane, network tree, status bar, input line), with the key parser,
//! the command language and the sanitizer that keeps text from bots, peers
//! and logs from reaching the terminal as escape sequences.  Pure state
//! machine: no russh, no HubState.

use super::fmt::{
    self, Ctx, Flines, RL_CMD, RL_DIM, RL_ERR, RL_HEAD, RL_NORMAL, RL_OK, RL_RULE, RL_SEL,
    RL_TITLE, RL_WARN,
};
use crate::connlimits::{SSH_DEF_CMDRATE_N, SSH_DEF_CMDRATE_S};
use crate::consts::*;

/// Bytes waiting for the terminal above this: line mode drops events and log
/// lines (and says so), the full-screen console skips redraws.
pub const CONSOLE_TERM_OUTQ_MAX: usize = 256 * 1024;
const CONSOLE_SCROLLBACK: usize = 2000;
const CONSOLE_LOG_SCROLLBACK: usize = 5000;
const CONSOLE_HISTORY: usize = 100;
const CONSOLE_INPUT_MAX: usize = 1024;
const CONSOLE_ESC_MS: i64 = 50;
const CONSOLE_RESIZE_MS: i64 = 50;
const CONSOLE_MIN_COLS: i32 = 40;
const CONSOLE_MIN_ROWS: i32 = 10;
const CONSOLE_PANE_MIN_COLS: i32 = 80;
const CONSOLE_PANE_MIN: i32 = 24;
const CONSOLE_PANE_MAX: i32 = 40;
const CONSOLE_STATS_REFRESH_MS: i64 = 5000;
const CONSOLE_UPG_REFRESH_MS: i64 = 10000;

// ===========================================================================
// Text: UTF-8, display width, sanitizer (docs/console.md §5)
// ===========================================================================

/// Length of the valid UTF-8 sequence at p, 0 if none.
pub fn utf8_len(p: &[u8]) -> usize {
    let Some(&b0) = p.first() else { return 0 };
    if b0 < 0x80 {
        return 1;
    }
    let (len, min, mut cp) = match b0 {
        0xC2..=0xDF => (2usize, 0x80u32, u32::from(b0 & 0x1F)),
        0xE0..=0xEF => (3, 0x800, u32::from(b0 & 0x0F)),
        0xF0..=0xF4 => (4, 0x10000, u32::from(b0 & 0x07)),
        _ => return 0,
    };
    if p.len() < len {
        return 0;
    }
    for &b in &p[1..len] {
        if b & 0xC0 != 0x80 {
            return 0;
        }
        cp = (cp << 6) | u32::from(b & 0x3F);
    }
    if cp < min || cp > 0x10FFFF || (0xD800..=0xDFFF).contains(&cp) {
        return 0;
    }
    len
}

fn utf8_cp(p: &[u8], len: usize) -> u32 {
    if len == 1 {
        return u32::from(p[0]);
    }
    let mask = match len {
        2 => 0x1F,
        3 => 0x0F,
        _ => 0x07,
    };
    let mut cp = u32::from(p[0] & mask);
    for &b in &p[1..len] {
        cp = (cp << 6) | u32::from(b & 0x3F);
    }
    cp
}

/// docs/console.md §5: control bytes dropped (TAB -> space), invalid UTF-8 ->
/// '?', C1 controls dropped.  At most `cap - 1` bytes out, never a split
/// character — the C `console_sanitize(in, n, out, cap)`.
pub fn sanitize(input: &[u8], cap: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len().min(cap));
    if cap == 0 {
        return out;
    }
    let mut i = 0;
    while i < input.len() && out.len() + 1 < cap {
        let c = input[i];
        if c == b'\t' {
            out.push(b' ');
            i += 1;
        } else if c < 0x20 || c == 0x7f {
            i += 1;
        } else if c < 0x80 {
            out.push(c);
            i += 1;
        } else {
            let ul = utf8_len(&input[i..]);
            if ul == 0 {
                out.push(b'?');
                i += 1;
                continue;
            }
            let cp = utf8_cp(&input[i..], ul);
            // C1 controls, plus UI1-2 / FM1-1: bidi and invisible format
            // controls (dropped like C1; U+200B-200D stay)
            if (0x80..=0x9F).contains(&cp)
                || cp == 0x061C
                || cp == 0x200E
                || cp == 0x200F
                || (0x2028..=0x202E).contains(&cp)
                || (0x2060..=0x2069).contains(&cp)
                || cp == 0xFEFF
            {
                i += ul;
                continue;
            }
            if out.len() + ul >= cap {
                break;
            }
            out.extend_from_slice(&input[i..i + ul]);
            i += ul;
        }
    }
    out
}

/// Terminal cells a code point takes: 0 for combining marks, 2 for the wide
/// East Asian ranges and emoji, else 1.  Mirrors cp_width in C.
fn cp_width(cp: u32) -> i32 {
    if (0x0300..=0x036F).contains(&cp) {
        return 0;
    }
    if cp == 0x200B || cp == 0x200C || cp == 0x200D || cp == 0xFE0F {
        return 0;
    }
    if (0x1100..=0x115F).contains(&cp)
        || (0x2E80..=0xA4CF).contains(&cp)
        || (0xAC00..=0xD7A3).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFE30..=0xFE4F).contains(&cp)
        || (0xFF00..=0xFF60).contains(&cp)
        || (0xFFE0..=0xFFE6).contains(&cp)
        || (0x1F300..=0x1F64F).contains(&cp)
        || (0x1F900..=0x1F9FF).contains(&cp)
        || (0x20000..=0x3FFFD).contains(&cp)
    {
        return 2;
    }
    1
}

/// Next character of an already-sanitized string: (bytes, code point, cells).
pub(crate) fn next_char(s: &[u8]) -> (usize, u32, i32) {
    let mut ul = utf8_len(s);
    if ul == 0 {
        ul = 1;
    }
    let cp = utf8_cp(s, ul);
    (ul, cp, cp_width(cp))
}

pub(crate) fn str_width(s: &[u8]) -> i32 {
    let mut w = 0;
    let mut i = 0;
    while i < s.len() {
        let (ul, _, cw) = next_char(&s[i..]);
        w += cw;
        i += ul;
    }
    w
}

/// End offset of the segment of `s` (from `start`) that fits in `width`
/// cells (hard wrap).  Always advances by at least one character.
fn wrap_end(s: &[u8], start: usize, width: i32) -> usize {
    let mut w = 0;
    let mut i = start;
    while i < s.len() {
        let (ul, _, cw) = next_char(&s[i..]);
        if w + cw > width && i > start {
            break;
        }
        w += cw;
        i += ul;
    }
    i
}

/// At most this many rows of one scrollback line: `sb_layout` draws no more,
/// and `wrap_rows` counts no more, so `sb_floor` / `scroll_view` page by what
/// is drawn.
const SB_LINE_ROWS: usize = 256;

fn wrap_rows(s: &[u8], width: i32) -> i32 {
    if s.is_empty() || width <= 0 {
        return 1;
    }
    let mut rows = 0;
    let mut i = 0;
    while i < s.len() && rows < SB_LINE_ROWS as i32 {
        i = wrap_end(s, i, width);
        rows += 1;
    }
    rows
}

/// Case-insensitive (ASCII) substring test.
fn ci_contains(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    hay.windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// What the C UI's usnprintf(buf, cap, "%s", s) keeps: the first cap-1
/// bytes, backed off so no UTF-8 character is split.
fn c_cut(s: &[u8], cap: usize) -> &[u8] {
    let n = s.len().min(cap.saturating_sub(1));
    if n < s.len() { &s[..utf8_cut(s, n)] } else { s }
}

/// Where a cut of s[..len] must end so no UTF-8 character is split: len, or
/// the start of a trailing lead byte whose sequence runs past len — the C
/// `utf8_cut`, the same walk.
pub(crate) fn utf8_cut(s: &[u8], len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let mut i = len - 1;
    let mut back = 0;
    while i > 0 && back < 3 && s[i] & 0xC0 == 0x80 {
        i -= 1;
        back += 1;
    }
    let need = match s[i] {
        0xF0..=0xF7 => 4,
        0xE0..=0xEF => 3,
        0xC0..=0xDF => 2,
        _ => 1,
    };
    if i + need > len { i } else { len }
}

/// `%.*s` precision for at most `max` bytes of s, never splitting a
/// character — the C `uprec`.
pub(crate) fn uprec(s: &[u8], max: usize) -> usize {
    let n = s.len().min(max);
    if n == max && s.len() > max {
        utf8_cut(s, n)
    } else {
        n
    }
}

/// A field copied into a C char[cap]: at most cap-1 bytes, never splitting a
/// UTF-8 character — the C `copy_field`.
fn cut_field(s: &[u8], cap: usize) -> &[u8] {
    let max = cap.saturating_sub(1);
    let mut o = 0;
    while o < s.len() {
        let ul = utf8_len(&s[o..]).max(1);
        if o + ul > max {
            break;
        }
        o += ul;
    }
    &s[..o]
}

/// `%-Ns`: s, then spaces up to n bytes (C pads by bytes, not characters).
fn pad_bytes(s: &[u8], n: usize) -> Vec<u8> {
    let mut v = s.to_vec();
    if v.len() < n {
        v.resize(n, b' ');
    }
    v
}

fn eq_ic(a: &[u8], b: &str) -> bool {
    a.eq_ignore_ascii_case(b.as_bytes())
}

fn fmtb(parts: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::new();
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

// ===========================================================================
// Scrollback: a ring of sanitized lines, each with a colour class
// ===========================================================================
#[derive(Clone)]
struct SLine {
    text: Vec<u8>,
    kind: u8,
    level: i32,
}

struct Sback {
    v: Vec<Option<SLine>>,
    first: i64,
    next: i64,
}

impl Sback {
    fn new(cap: usize) -> Sback {
        Sback {
            v: vec![None; cap],
            first: 0,
            next: 0,
        }
    }

    fn cap(&self) -> i64 {
        self.v.len() as i64
    }

    fn add(&mut self, text: &[u8], kind: u8, level: i32) {
        if self.v.is_empty() {
            return;
        }
        let slot = (self.next % self.cap()) as usize;
        self.v[slot] = Some(SLine {
            text: text.to_vec(),
            kind,
            level,
        });
        self.next += 1;
        if self.next - self.first > self.cap() {
            self.first = self.next - self.cap();
        }
    }

    fn get(&self, seq: i64) -> Option<&SLine> {
        if seq < self.first || seq >= self.next || self.v.is_empty() {
            return None;
        }
        self.v[(seq % self.cap()) as usize].as_ref()
    }

    fn clear(&mut self) {
        self.v.fill(None);
        self.first = self.next;
    }
}

// ===========================================================================
// Key parser
// ===========================================================================
#[derive(Clone, Copy, PartialEq, Eq)]
enum K {
    None,
    Char,
    Enter,
    Bs,
    Tab,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PgUp,
    PgDn,
    Del,
    Esc,
    F,
    Alt,
    AltLeft,
    AltRight,
    Ctrl,
    PasteBegin,
    PasteEnd,
}

#[derive(Clone, Copy)]
struct Key {
    t: K,
    cp: u32,
}

fn key(t: K, cp: u32) -> Key {
    Key { t, cp }
}

/// Decode one CSI / SS3 sequence (without the leading ESC).  The xterm,
/// PuTTY, linux-console, rxvt and tmux spellings of the same key all land on
/// the same Key.
fn decode_seq(s: &[u8]) -> Key {
    let n = s.len();
    let mut k = key(K::None, 0);
    if n >= 2 && s[0] == b'O' {
        k = match s[1] {
            b'A' => key(K::Up, 0),
            b'B' => key(K::Down, 0),
            b'C' => key(K::Right, 0),
            b'D' => key(K::Left, 0),
            b'H' => key(K::Home, 0),
            b'F' => key(K::End, 0),
            b'P' => key(K::F, 1),
            b'Q' => key(K::F, 2),
            b'R' => key(K::F, 3),
            b'S' => key(K::F, 4),
            b'M' => key(K::Enter, 0),
            _ => k,
        };
        return k;
    }
    if n < 2 || s[0] != b'[' {
        return k;
    }
    if n == 3 && s[1] == b'[' {
        if (b'A'..=b'E').contains(&s[2]) {
            k = key(K::F, u32::from(s[2] - b'A' + 1));
        }
        return k;
    }
    let fin = s[n - 1];
    let (mut p1, mut p2, mut which) = (0i32, 0i32, 0);
    for &c in &s[1..n - 1] {
        if c.is_ascii_digit() {
            let p = if which == 1 { &mut p2 } else { &mut p1 };
            if *p < 1000 {
                *p = *p * 10 + i32::from(c - b'0');
            }
        } else if c == b';' {
            which = 1;
        }
    }
    let alt = p2 == 3 || p2 == 4;
    match fin {
        b'A' => k = key(K::Up, 0),
        b'B' => k = key(K::Down, 0),
        b'C' => k = key(if alt { K::AltRight } else { K::Right }, 0),
        b'D' => k = key(if alt { K::AltLeft } else { K::Left }, 0),
        b'H' => k = key(K::Home, 0),
        b'F' => k = key(K::End, 0),
        b'P' => k = key(K::F, 1),
        b'Q' => k = key(K::F, 2),
        b'R' => k = key(K::F, 3),
        b'S' => k = key(K::F, 4),
        b'~' => {
            k = match p1 {
                1 | 7 => key(K::Home, 0),
                4 | 8 => key(K::End, 0),
                3 => key(K::Del, 0),
                5 => key(K::PgUp, 0),
                6 => key(K::PgDn, 0),
                11..=15 => key(K::F, (p1 - 10) as u32),
                17..=21 => key(K::F, (p1 - 11) as u32),
                23 | 24 => key(K::F, (p1 - 12) as u32),
                200 => key(K::PasteBegin, 0),
                201 => key(K::PasteEnd, 0),
                _ => k,
            }
        }
        _ => {}
    }
    k
}

/// Length of a complete escape sequence at s (s[0] == ESC), 0 if it is not
/// complete yet, -1 if it can never be one (then ESC stands alone).
fn seq_complete(s: &[u8]) -> i32 {
    let n = s.len();
    if n < 2 {
        return 0;
    }
    if s[1] == b'[' {
        if n >= 3 && s[2] == b'[' {
            return if n >= 4 { 4 } else { 0 };
        }
        for (i, &c) in s.iter().enumerate().skip(2) {
            if (0x40..=0x7e).contains(&c) {
                return i as i32 + 1;
            }
            if i > 16 {
                return -1;
            }
        }
        return 0;
    }
    if s[1] == b'O' {
        return if n >= 3 { 3 } else { 0 };
    }
    2
}

// ===========================================================================
// Session state
// ===========================================================================
const V_CONSOLE: usize = 0;
const V_LOG: usize = 1;
const V_NET: usize = 2;
const V_UPG: usize = 3;
const V_STATS: usize = 4;
const V_COUNT: usize = 5;
const VIEW_NAME: [&str; V_COUNT] = ["console", "log", "network", "upgrades", "stats"];

/// y/N, or type an exact word
#[derive(Clone, Copy, PartialEq, Eq)]
enum Confirm {
    None,
    Yn,
    Type,
}

/// What a request in flight was for: replies come back in order.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Rq {
    #[default]
    User,
    Pre,
    ViewUpg,
    ViewStats,
    ViewRun,
}

/// A read made before a confirmation so the question can name the object
/// (D2): what it reads, and what the question is built from.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Pre {
    #[default]
    None,
    BotDel,
    PeerDel,
    Opt,
    UserDel,
    UserKey,
    UpgStart,
    NetJoin,
    PoolTls,
}

#[derive(Clone, Default)]
struct PendingRq {
    kind: Rq,
    /// the command number
    seq: i32,
    /// "bot list"
    words: Vec<u8>,
    /// what the audit line says was asked
    audit: Vec<u8>,
    audit_level: i32,
    /// fmt::FMT_MODE_*
    mode: i32,
    /// Rq::ViewRun: the run asked for
    run_id: Vec<u8>,
}

const MAX_PENDING_RQ: usize = 16;
const MAX_QUEUED_LINES: usize = 256;
const MAX_AUDIT: usize = 16;

#[derive(Clone, Default)]
struct Status {
    name: Vec<u8>,
    hubs_up: i32,
    hubs_total: i32,
    bots_on: i32,
    bots_total: i32,
    upg: Vec<u8>,
    frozen: bool,
    rollup: bool,
    split: bool,
    loglevel: i32,
    consolelevel: i32,
    have: bool,
}

/// The command a pre-read is for, and what its question needs.
#[derive(Clone, Default)]
struct PendCmd {
    pre: Pre,
    op: u8,
    payload: Vec<u8>,
    /// the object: uuid, #, name, flags
    arg: Vec<u8>,
    /// upgrade start: hub=, nodes=
    extra: [Vec<u8>; 2],
    rq: PendingRq,
}

/// One entry of the full-screen console view: a finished line, or a reply
/// kept as it came so it can be laid out again at a new width (D5).
#[derive(Clone, Default)]
struct Centry {
    /// a line, or None for a reply
    text: Option<Vec<u8>>,
    kind: u8,
    /// the reply's records
    reply: Option<Vec<u8>>,
    words: Vec<u8>,
    mode: i32,
}

pub struct Ui {
    line_mode: bool,
    ascii: bool,
    cols: i32,
    rows: i32,
    admin: Vec<u8>,
    ip: Vec<u8>,
    hubname: Vec<u8>,
    /// This admin's flags, from the core's "me" event (user_flags plan R4):
    /// a command the flags do not cover is refused here, before any y/N; the
    /// hub checks again.  None = not told yet, no check.
    flags: Option<String>,
    term: Vec<u8>,
    core: Vec<u8>,
    /// Bytes handed to the SSH writer and not yet sent (the Rust session
    /// drains `term` into a writer task; this keeps the C backlog checks).
    pub backlog: usize,

    input: Vec<u8>,
    in_cur: usize,
    in_scroll: i32,
    /// Views 4 and 5: lines the last draw laid out.
    view_lines: [std::cell::Cell<i64>; V_COUNT],
    hist: Vec<Vec<u8>>,
    hist_pos: usize,
    hist_stash: Vec<u8>,

    esc: Vec<u8>,
    esc_ms: i64,
    pasting: bool,
    utf8: Vec<u8>,
    last_cr: bool,

    seq: i32,
    /// commands run, for the goodbye line
    ncmds: i32,
    user_busy: bool,
    rq: Vec<PendingRq>,
    queued: Vec<Vec<u8>>,
    /// hub set ssh idle (seconds) and cmdrate (cmd_n per cmd_s seconds).
    idle_s: i64,
    cmd_n: i32,
    cmd_s: i32,
    /// Start of the current command window, and commands started in it.
    rate_start_ms: i64,
    rate_used: i32,
    /// run_line is replaying a held line.
    from_queue: bool,
    confirming: Confirm,
    confirm_seq: i32,
    confirm_want: Vec<u8>,
    confirm_op: u8,
    confirm_payload: Vec<u8>,
    confirm_rq: PendingRq,
    pend: PendCmd,
    held: Vec<u8>,
    dropped: u64,

    // display settings (docs/console.md §2 display)
    raw: bool,
    /// line mode: 0 default, -1 auto, else n
    width_set: i32,
    events_on: bool,
    greeted: bool,
    now_ms: i64,
    start_ms: i64,

    st: Status,
    /// rows, '\n'-separated; None until the first tree event
    tree: Option<Vec<u8>>,
    upg_text: Option<Vec<u8>>,
    /// View 4: the history run picked with the arrows, and its details.
    upg_sel: i32,
    upg_runs: i32,
    upg_sel_id: Vec<u8>,
    run_text: Option<Vec<u8>>,
    /// What run_text was last asked for.
    run_id: Vec<u8>,
    run_rev: i64,
    stats_text: Option<Vec<u8>>,
    upg_at: i64,
    stats_at: i64,
    last_upg: Vec<u8>,
    log_on: bool,
    log_sub_level: i32,

    view: usize,
    sb: [Option<Sback>; V_COUNT],
    /// V_CONSOLE entries, a ring (full screen only)
    ent: Option<Vec<Centry>>,
    ent_first: i64,
    ent_next: i64,
    /// width the console view was laid out at
    render_w: i32,
    anchor: [i64; V_COUNT],
    act: [bool; V_COUNT],
    pane_user_off: bool,
    overlay: bool,
    log_show: i32,
    filter: Vec<u8>,
    paused: bool,
    paused_next: i64,
    search: Vec<u8>,
    searching: bool,
    net_sel: i32,
    prev_rows: Vec<Option<Vec<u8>>>,
    dirty: bool,
    full_redraw: bool,
    resize_ms: i64,
    last_draw_ms: i64,
    last_clock_ms: i64,
    last_input_ms: i64,
    started: bool,

    audit_q: Vec<(i32, Vec<u8>)>,

    closing: bool,
    close_why: String,
}

// ===========================================================================
// Command table (docs/console.md §2): <noun> <verb> [args] (D15)
// ===========================================================================
#[derive(Clone, Copy, PartialEq, Eq)]
enum B {
    None,
    Arg,
    Pipe,
    PeerAdd,
    HubShow,
    ChanAdd,
    ChanSet,
    ChanOp,
    OptSet,
    LogSet,
    Purge,
    HubSet,
    Acl,
    UserList,
    UserAdd,
    UserSet,
    UserMask,
    UpgReleases,
    UpgHistory,
    UpgKeep,
    UpgStart,
    Fixed,
    Local,
    ChanModes,
    Ban,
    NetSet,
    UserChan,
    ChanKick,
    Pool,
    NetJoin,
    Flood,
}

struct CmdDef {
    cmd: &'static str,
    sub: Option<&'static str>,
    op: u8,
    build: B,
    nargs: usize,
    optargs: usize,
    confirm: Confirm,
    pre: Pre,
    fixed: &'static str,
    usage: &'static str,
    help: &'static str,
    /// help <group>: a second line for the arguments
    args: Option<&'static str>,
}

const POOL_ADD_USAGE: &str =
    "server add <host[:port]> [tls=verify|noverify|off] [weight=<1-100>] [max=<0-100>]";
const POOL_SET_USAGE: &str = "server set <host[:port]|uuid> [tls=verify|noverify|off] [weight=<1-100>] [max=<0-100>] [enabled=on|off] [port=<1-65535>]";

/// A server setting typed as two words ("port 6697"): the words server add
/// and server set take (C `pool_set_key`).
fn pool_set_key(w: &[u8], add: bool) -> bool {
    const KEYS: [&[u8]; 5] = [b"weight", b"max", b"tls", b"enabled", b"port"];
    KEYS.iter()
        .position(|k| *k == w)
        .is_some_and(|i| !add || i < 3)
}

macro_rules! cmd {
    ($c:expr, $s:expr, $op:expr, $b:expr, $n:expr, $o:expr, $cf:expr, $pre:expr, $fx:expr, $u:expr, $h:expr, $a:expr) => {
        CmdDef {
            cmd: $c,
            sub: $s,
            op: $op,
            build: $b,
            nargs: $n,
            optargs: $o,
            confirm: $cf,
            pre: $pre,
            fixed: $fx,
            usage: $u,
            help: $h,
            args: $a,
        }
    };
}

use Confirm as Cf;
#[rustfmt::skip]
const CMDS: &[CmdDef] = &[
    cmd!("help", None, 0, B::Local, 0, 4, Cf::None, Pre::None, "", "help [group [command [topic ...]]]", "the command groups, one group's commands, one command in full, or one of its topics (? does the same)", None),
    cmd!("quit", None, 0, B::Local, 0, 0, Cf::None, Pre::None, "", "quit", "close this console", None),
    cmd!("exit", None, 0, B::Local, 0, 0, Cf::None, Pre::None, "", "exit", "the same as quit: close this console", None),
    cmd!("bot", Some("list"), CMD_ADMIN_LIST_FULL, B::None, 0, 0, Cf::None, Pre::None, "", "bot list", "every registered bot: state, hub, version, last seen", None),
    cmd!("bot", Some("show"), CMD_ADMIN_LIST_FULL, B::Arg, 1, 0, Cf::None, Pre::None, "", "bot show <uuid|nick>", "one bot in detail", None),
    cmd!("bot", Some("summary"), CMD_ADMIN_LIST_SUMMARY, B::None, 0, 0, Cf::None, Pre::None, "", "bot summary", "every bot's nick and uuid", None),
    cmd!("bot", Some("revoked"), CMD_ADMIN_LIST_REVOKED, B::None, 0, 0, Cf::None, Pre::None, "", "bot revoked", "deleted bots: told to wipe their config if they ever connect", None),
    cmd!("bot", Some("add"), CMD_ADMIN_CREATE_BOT, B::Pipe, 3, 0, Cf::None, Pre::None, "", "bot add <nick> <uuid> <key>", "register a bot from the identity its -setup printed", Some("uuid and key: run ./ircbot -id on the bot's host")),
    cmd!("bot", Some("del"), CMD_ADMIN_DEL, B::Arg, 1, 0, Cf::Yn, Pre::BotDel, "", "bot del <uuid|nick>", "delete a bot everywhere for good (asks y/N; wipes its config and stops it)", None),
    cmd!("bot", Some("move"), CMD_ADMIN_BOT_MOVE, B::Pipe, 2, 1, Cf::None, Pre::None, "", "bot move <uuid|nick> hub [<to>] | server <to>", "move a bot to another of its hubs, or its IRC link to another pool server; hub with no <to> drops its hub link (it dials a hub of its list)", Some("works from any hub; hub list shows where bots are")),
    cmd!("bot", Some("rekey"), CMD_ADMIN_REKEY_BOT, B::Arg, 1, 0, Cf::None, Pre::None, "", "bot rekey <uuid>", "how to rekey a bot (only the bot can)", None),
    cmd!("bot", Some("resync"), CMD_ADMIN_BOT_RESYNC, B::Arg, 1, 0, Cf::None, Pre::None, "", "bot resync <uuid|nick|all>", "send a bot (or every bot) its whole config again, from whichever hub it is on", None),
    cmd!("bot", Some("tree"), CMD_CONSOLE, B::Fixed, 0, 0, Cf::None, Pre::None, "get|tree", "bot tree", "every hub and bot as a tree", None),
    cmd!("bot", Some("set"), CMD_ADMIN_NET_SET, B::NetSet, 0, 3, Cf::None, Pre::None, "", "bot set [flood <cmd|msg|ctcp> <N:S|off|default> | ignoretime <min|default> | sendq <B:I|default> | cron <global|nick|uuid> <on|off>]", "show the bot settings, or change one (every bot gets it; cron: every bot, or one until the next global)", None),
    cmd!("hub", Some("show"), CMD_ADMIN_GET_PUBKEY, B::HubShow, 0, 1, Cf::None, Pre::None, "", "hub show [#|uuid|name]", "this hub (identity, key, listener, counts), alone or by its own uuid / name, or one linked hub in detail", None),
    cmd!("hub", Some("list"), CMD_ADMIN_LIST_PEERS, B::None, 0, 0, Cf::None, Pre::None, "", "hub list", "the other hubs, the mesh links and their health", None),
    cmd!("hub", Some("add"), CMD_ADMIN_ADD_PEER, B::PeerAdd, 5, 0, Cf::None, Pre::None, "", "hub add <ip|host> <port> <uuid> <name|-> <key>", "link another hub", Some("uuid and key: hub show or ./irchub -id on that hub")),
    cmd!("hub", Some("del"), CMD_ADMIN_DEL_PEER, B::Arg, 1, 0, Cf::Yn, Pre::PeerDel, "", "hub del <uuid|name>", "unlink a hub from this hub only (shows which hubs and bots still list it; asks y/N)", None),
    cmd!("hub", Some("set"), 0, B::HubSet, 0, 4, Cf::None, Pre::None, "", "hub set <setting> <value> | hub set ssh|conn [<name> <value|default>] | hub set <#|uuid|name> key <key> | hub set <#|uuid|name> address <ip|host> [<port>] | hub set cron <global|#|uuid|name> <on|off>", "name, bindip, bindip6, port, pubkey or autopurge; ssh and conn: this hub's connection limits (alone: the table); <hub> key: replace a linked hub's key; <hub> address: a linked hub that moved; cron: every hub, or one until the next global", None),
    cmd!("hub", Some("sync"), CMD_ADMIN_SYNC_MESH, B::None, 0, 0, Cf::None, Pre::None, "", "hub sync", "send a full sync to every linked hub", None),
    cmd!("hub", Some("stats"), CMD_ADMIN_STATS, B::None, 0, 0, Cf::None, Pre::None, "", "hub stats", "traffic, connections and maintenance timers", None),
    cmd!("hub", Some("rekey"), CMD_ADMIN_REGEN_KEYS, B::None, 0, 0, Cf::Type, Pre::None, "", "hub rekey", "new hub keypair; every other hub and bot must re-learn it", None),
    cmd!("hub", Some("purge"), CMD_ADMIN_PURGE_TOMBSTONES, B::Purge, 1, 0, Cf::Yn, Pre::None, "", "hub purge <now|days>", "purge tombstones now, or those older than <days> (daily: hub set autopurge)", None),
    cmd!("log", Some("show"), CMD_CONSOLE, B::Fixed, 0, 0, Cf::None, Pre::None, "get|log", "log show", "log levels, sizes and this session's log", None),
    cmd!("log", Some("set"), 0, B::LogSet, 2, 0, Cf::None, Pre::None, "", "log set file|console|size <value>", "the file or console ring level, or the file size limit", Some("level: none error warning info debug or 0-4 · size: <MB>, <n>k or <n>b, at most 1024 MB")),
    cmd!("log", Some("on"), 0, B::Local, 0, 1, Cf::None, Pre::None, "", "log on [level]", "line mode: stream hub log lines", None),
    cmd!("log", Some("off"), 0, B::Local, 0, 0, Cf::None, Pre::None, "", "log off", "line mode: stop the log lines", None),
    cmd!("log", Some("filter"), 0, B::Local, 1, 64, Cf::None, Pre::None, "", "log filter <text|clear>", "full screen: log view lines containing <text>", None),
    cmd!("acl", Some("list"), CMD_ADMIN_LIST_ALLOWLIST, B::None, 0, 0, Cf::None, Pre::None, "", "acl list", "the allow and deny lists, and the temporary blocks in force", None),
    cmd!("acl", Some("add"), 0, B::Acl, 2, 1, Cf::None, Pre::None, "", "acl add allow|deny <ip[/n]> [console] [global] [reason]", "add an address or network (console: applies only to SSH logins; global: deny on every hub), with an optional reason", None),
    cmd!("acl", Some("del"), 0, B::Acl, 2, 2, Cf::Yn, Pre::None, "", "acl del allow|deny <ip[/n]> [console] [global]", "remove an address or network (asks y/N; global: from every hub)", None),
    cmd!("acl", Some("unblock"), CMD_ADMIN_ACL_UNBLOCK, B::Arg, 1, 0, Cf::None, Pre::None, "", "acl unblock <ip>", "lift a temporary block now and forget its repeats", Some("acl list shows the blocks")),
    cmd!("option", Some("list"), CMD_ADMIN_GET_OPT_FLAGS, B::None, 0, 0, Cf::None, Pre::None, "", "option list", "the network option flags", None),
    cmd!("option", Some("set"), CMD_ADMIN_SET_OPT_FLAGS, B::OptSet, 1, 0, Cf::Yn, Pre::Opt, "", "option set <flags|->", "set the network option flags (- clears)", None),
    cmd!("user", Some("list"), 0, B::UserList, 0, 1, Cf::None, Pre::None, "", "user list [admin|oper]", "every user (or one role): key, last seen, masks", None),
    cmd!("user", Some("show"), CMD_ADMIN_MATCH, B::Arg, 1, 0, Cf::None, Pre::None, "", "user show <name|*>", "one user (or all) with masks and their last use", None),
    cmd!("user", Some("add"), 0, B::UserAdd, 5, 0, Cf::None, Pre::None, "", "user add admin|oper <name> <key> <mask> <flags|channels>", "add an admin (with flags) or an oper (with channels)", Some("admin flags: +a full, or b c h o u · oper channels: * or #a,#b")),
    cmd!("user", Some("del"), CMD_ADMIN_DEL_ADMIN, B::Arg, 1, 0, Cf::Yn, Pre::UserDel, "", "user del <name>", "remove a user and their masks", None),
    cmd!("user", Some("set"), CMD_ADMIN_SET_USERKEY, B::UserSet, 3, 0, Cf::Yn, Pre::UserKey, "", "user set <name> key <key> | user set <name> flags <+x-y>", "replace a user's key (asks y/N), or an admin's flags", None),
    cmd!("user", Some("chan"), CMD_ADMIN_USER_ACCESS, B::UserChan, 3, 0, Cf::None, Pre::None, "", "user chan add|del <name> <#chan|*>", "give an oper a channel (or * = every channel), or take it away", None),
    cmd!("user", Some("mask"), 0, B::UserMask, 3, 0, Cf::None, Pre::None, "", "user mask add|del <name> <mask>", "add or remove a usermask (del asks y/N)", None),
    cmd!("channel", Some("list"), CMD_ADMIN_LIST_CHANNELS, B::None, 0, 0, Cf::None, Pre::None, "", "channel list", "every managed channel with its settings", None),
    cmd!("channel", Some("show"), CMD_ADMIN_LIST_CHANNELS, B::Arg, 1, 0, Cf::None, Pre::None, "", "channel show <#chan>", "one channel in detail", None),
    cmd!("channel", Some("who"), CMD_CHAN_WHO, B::Arg, 1, 0, Cf::None, Pre::None, "", "channel who <#chan>", "topic, modes and members, as one bot in the channel sees them now", None),
    cmd!("channel", Some("add"), CMD_ADMIN_ADD_CHANNEL, B::ChanAdd, 1, 1, Cf::None, Pre::None, "", "channel add <#chan> [key]", "add (or re-add) a channel", None),
    cmd!("channel", Some("del"), CMD_ADMIN_DEL_CHANNEL, B::Arg, 1, 0, Cf::Yn, Pre::None, "", "channel del <#chan>", "remove it from every bot (asks y/N)", None),
    cmd!("channel", Some("mode"), CMD_ADMIN_CHAN_MODE, B::ChanModes, 1, 3, Cf::None, Pre::None, "", "channel mode <#chan> [<+modes> [key] [limit] | -]", "show the channel's modes, or store them and apply them once", Some("modes: i m n p s t k l \u{b7} - = the network default")),
    cmd!("channel", Some("set"), CMD_ADMIN_CHAN_SET, B::ChanSet, 1, 48, Cf::None, Pre::None, "", "channel set <#chan|default> [+opt|-opt|<name> <value>|flood <type> <N:S|off>]", "show a channel's settings, or change them (default = the network default)", None),
    cmd!("channel", Some("op"), CMD_ADMIN_OP_USER, B::ChanOp, 2, 0, Cf::None, Pre::None, "", "channel op <#chan> <nick>", "have one opped bot op a user", None),
    cmd!("channel", Some("invite"), CMD_ADMIN_INVITE_USER, B::ChanOp, 2, 0, Cf::None, Pre::None, "", "channel invite <#chan> <nick>", "have one opped bot invite a user", None),
    cmd!("channel", Some("kick"), CMD_ADMIN_KICK_USER, B::ChanKick, 2, 0, Cf::None, Pre::None, "", "channel kick <#chan> <nick> [reason]", "have one opped bot kick a user (never a bot or authorised user)", None),
    cmd!("channel", Some("ban"), CMD_ADMIN_BAN, B::Ban, 2, 0, Cf::None, Pre::None, "", "channel ban <#chan|*> <mask> [<min>|perm] [sticky] [reason]", "the same as ban add: list a ban, and one opped bot sets it now", None),
    cmd!("server", Some("list"), CMD_ADMIN_POOL, B::Pool, 0, 0, Cf::None, Pre::None, "", "server list", "the IRC servers every hub-managed bot dials from, and the bots on each", None),
    cmd!("server", Some("add"), CMD_ADMIN_POOL, B::Pool, 1, 4, Cf::None, Pre::None, "", POOL_ADD_USAGE, "add a server to the pool (or bring back a removed one); tls= says how bots connect (off when not given)", None),
    cmd!("server", Some("set"), CMD_ADMIN_POOL, B::Pool, 2, 8, Cf::None, Pre::PoolTls, "", POOL_SET_USAGE, "change one server's tls setting, weight, cap, port or whether bots use it", None),
    cmd!("server", Some("del"), CMD_ADMIN_POOL, B::Pool, 1, 1, Cf::Yn, Pre::None, "", "server del <host[:port]|uuid> [force]", "remove a server (asks y/N; the last usable one only with force)", None),
    cmd!("server", Some("clear"), CMD_ADMIN_POOL, B::Pool, 1, 0, Cf::None, Pre::None, "", "server clear <host[:port]|uuid>", "undo a wrong-network flag", None),
    cmd!("server", Some("order"), CMD_ADMIN_POOL, B::Pool, 0, 1, Cf::None, Pre::None, "", "server order [nick|uuid]", "each bot's assigned server and where it is now; name one for its whole order", None),
    cmd!("server", Some("rebalance"), CMD_ADMIN_POOL, B::Pool, 0, 1, Cf::None, Pre::None, "", "server rebalance [force|stop]", "how many bots are off their assigned server; force moves them there in waves", None),
    cmd!("server", Some("network"), CMD_ADMIN_POOL, B::Pool, 0, 5, Cf::None, Pre::None, "", "server network [show | set name=<NETWORK> alias=<a,b,...|-> pace=<0-600> maxperhost=<0-100>]", "the IRC network the bots check for: show it, or set its name, other names, the pace gap, maxperhost", None),
    cmd!("network", Some("show"), CMD_ADMIN_NETWORK, B::Fixed, 0, 0, Cf::None, Pre::None, "show", "network show", "this hub's network id, whether it is sealed, the hubs the network knows, held bots", None),
    cmd!("network", Some("join"), CMD_ADMIN_NETWORK, B::NetJoin, 6, 0, Cf::Yn, Pre::NetJoin, "", "network join <netid> <ip|host> <port> <uuid> <name|-> <key>", "join a network (only a hub with no hubs and no bots; asks y/N)", Some("netid: network show on a hub of it; the rest as hub add")),
    cmd!("ban", Some("list"), CMD_ADMIN_BAN, B::Ban, 0, 1, Cf::None, Pre::None, "", "ban list [#chan|*]", "the network's listed bans (one channel, or * = every channel)", None),
    cmd!("ban", Some("add"), CMD_ADMIN_BAN, B::Ban, 2, 0, Cf::None, Pre::None, "", "ban add <#chan|*> <mask> [<min>|perm] [sticky] [reason]", "list a ban; one opped bot sets it on the channel now (never on a bot or user)", None),
    cmd!("ban", Some("del"), CMD_ADMIN_BAN, B::Ban, 2, 0, Cf::None, Pre::None, "", "ban del <#chan|*> <mask>", "remove a listed ban", None),
    cmd!("flood", Some("list"), CMD_ADMIN_FLOOD, B::Flood, 0, 1, Cf::None, Pre::None, "", "flood list [bot]", "the ignores bots hold now: command, message and CTCP floods, and quiet mode", None),
    cmd!("flood", Some("clear"), CMD_ADMIN_FLOOD, B::Flood, 2, 0, Cf::None, Pre::None, "", "flood clear <bot> <host|user|all>", "have a bot drop its ignores of a host or user (all: every ignore and quiet mode; asks y/N)", None),
    cmd!("upgrade", Some("status"), CMD_ADMIN_UPGRADE_STATUS, B::Fixed, 0, 0, Cf::None, Pre::None, "", "upgrade status", "the upgrade run on this hub", None),
    cmd!("upgrade", Some("releases"), CMD_ADMIN_UPGRADE_STATUS, B::UpgReleases, 0, 0, Cf::None, Pre::None, "", "upgrade releases", "releases both products offer, and the nodes", None),
    cmd!("upgrade", Some("history"), CMD_ADMIN_UPGRADE_STATUS, B::UpgHistory, 0, 1, Cf::None, Pre::None, "", "upgrade history [<run>]", "the last upgrade runs; <run> shows one with every node", None),
    cmd!("upgrade", Some("keep"), CMD_ADMIN_UPGRADE_STATUS, B::UpgKeep, 1, 0, Cf::None, Pre::None, "", "upgrade keep <1-20>", "how many runs every hub keeps (default 10)", None),
    cmd!("upgrade", Some("start"), CMD_ADMIN_UPGRADE_NET, B::UpgStart, 1, 4, Cf::Yn, Pre::UpgStart, "", "upgrade start bot=<ver> [hub=<ver>] [nodes=<a,b=c>]", "start a rolling network upgrade (shows the plan, asks y/N)", None),
    cmd!("upgrade", Some("abort"), CMD_ADMIN_UPGRADE_STATUS, B::Fixed, 0, 0, Cf::Yn, Pre::None, "abort", "upgrade abort", "stop the run and roll back", None),
    cmd!("upgrade", Some("continue"), CMD_ADMIN_UPGRADE_STATUS, B::Fixed, 0, 0, Cf::Yn, Pre::None, "continue", "upgrade continue", "resume an upgrade on hold, leaving behind the node it waits for", None),
    cmd!("upgrade", Some("forget"), CMD_ADMIN_UPGRADE_STATUS, B::Fixed, 0, 0, Cf::Yn, Pre::None, "forget", "upgrade forget", "drop the roll-up plan on every hub", None),
    cmd!("display", Some("show"), 0, B::Local, 0, 0, Cf::None, Pre::None, "", "display show", "this session's display settings", None),
    cmd!("display", Some("view"), 0, B::Local, 1, 0, Cf::None, Pre::None, "", "display view <1-5>", "full screen: console, log, network, upgrades, stats", None),
    cmd!("display", Some("pane"), 0, B::Local, 0, 0, Cf::None, Pre::None, "", "display pane", "full screen: show or hide the tree pane (F3)", None),
    cmd!("display", Some("ascii"), 0, B::Local, 0, 0, Cf::None, Pre::None, "", "display ascii", "plain ASCII glyphs for this session (again: Unicode)", None),
    cmd!("display", Some("format"), 0, B::Local, 1, 0, Cf::None, Pre::None, "", "display format pretty|raw", "laid-out output, or the records as the hub sends them", None),
    cmd!("display", Some("width"), 0, B::Local, 1, 0, Cf::None, Pre::None, "", "display width <60-250|auto>", "line mode: the output width", None),
    cmd!("display", Some("events"), 0, B::Local, 1, 0, Cf::None, Pre::None, "", "display events on|off", "line mode: a line for each hub, bot and upgrade change", None),
    cmd!("display", Some("clear"), 0, B::Local, 0, 0, Cf::None, Pre::None, "", "display clear", "full screen: clear the current view", None),
];

/// The root nouns, in help order, with what each groups.
const GROUPS: [(&str, &str); 13] = [
    ("bot", "registered bots"),
    ("hub", "this hub and the hubs it links to"),
    ("log", "the hub log"),
    ("acl", "IP allow / deny lists"),
    ("option", "network option flags"),
    ("user", "admins and opers"),
    ("channel", "managed channels"),
    ("server", "the IRC server pool and network"),
    ("network", "this hub's network id"),
    ("ban", "listed bans"),
    ("flood", "bots' flood ignores"),
    ("upgrade", "rolling upgrades"),
    ("display", "this session's screen"),
];

/// The admin flag a command needs to change something (user_flags plan §2):
/// shown by help, checked before a request goes out (`ui_flag_needed`; the
/// hub checks every request again).  "a/o": +a for an admin, +o for an oper.
#[rustfmt::skip]
const CMD_FLAGS: &[(&str, &str, &str)] = &[
    ("bot", "add", "b"),
    ("bot", "del", "b"), ("bot", "rekey", "b"),
    ("bot", "move", "b"),
    ("bot", "resync", "b"),
    ("bot", "set", "b"),
    ("hub", "add", "h"), ("hub", "del", "h"), ("hub", "set", "h"),
    ("hub", "sync", "h"), ("hub", "rekey", "h"), ("hub", "purge", "h"),
    ("log", "set", "h"), ("acl", "add", "h"), ("acl", "del", "h"),
    ("acl", "unblock", "h"),
    ("option", "set", "a"),
    ("user", "add", "a/o"), ("user", "del", "a/o"), ("user", "set", "a/o"),
    ("user", "mask", "a/o"), ("user", "chan", "o"),
    ("channel", "add", "c"), ("channel", "del", "c"), ("channel", "mode", "c"),
    ("channel", "set", "c"), ("channel", "op", "c"), ("channel", "invite", "c"),
    ("channel", "kick", "c"), ("channel", "ban", "c"),
    ("ban", "add", "c"), ("ban", "del", "c"),
    ("server", "add", "s"), ("server", "set", "s"), ("server", "del", "s"),
    ("server", "clear", "s"), ("server", "network", "s"), ("server", "rebalance", "s"),
    ("network", "join", "a"),
    ("flood", "clear", "a"),
    ("upgrade", "start", "u"), ("upgrade", "abort", "u"), ("upgrade", "forget", "u"),
    ("upgrade", "continue", "u"),
    ("upgrade", "keep", "u"),
];

fn cmd_flag(d: &CmdDef) -> Option<&'static str> {
    let sub = d.sub?;
    CMD_FLAGS
        .iter()
        .find(|(c, s, _)| *c == d.cmd && *s == sub)
        .map(|(_, _, f)| *f)
}

/// The commands with a view form that needs no flag.
fn cmd_flag_dual(d: &CmdDef) -> bool {
    matches!(
        (d.cmd, d.sub),
        ("bot", Some("set"))
            | ("hub", Some("set"))
            | ("channel", Some("mode" | "set"))
            | ("server", Some("network"))
    )
}

/// The flag this command line needs, as far as the console can tell (the
/// hub knows a target user's role; those are left to it).  C `ui_flag_needed`.
fn ui_flag_needed(c: &CmdDef, ws: &Words, argi: usize) -> Option<u8> {
    let na = ws.n() - argi;
    let a0: &[u8] = if na > 0 { ws.get(argi) } else { b"" };
    let a1: &[u8] = if na > 1 { ws.get(argi + 1) } else { b"" };
    let sub = c.sub?;
    match (c.cmd, sub) {
        ("user", "add") => {
            if eq_ic(a0, "admin") {
                Some(b'a')
            } else if eq_ic(a0, "oper") {
                Some(b'o')
            } else {
                None
            }
        }
        ("user", "set") => eq_ic(a1, "flags").then_some(b'a'),
        ("user", "chan") => Some(b'o'),
        ("user", _) => None,
        ("bot", "set") => (na > 0).then_some(b'b'),
        ("hub", "set") => {
            (!(na == 0 || (na == 1 && (eq_ic(a0, "ssh") || eq_ic(a0, "conn"))))).then_some(b'h')
        }
        ("channel", "mode" | "set") => (na > 1).then_some(b'c'),
        ("server", "network") => (na > 0 && eq_ic(a0, "set")).then_some(b's'),
        // the bare preview needs no flag, as at the core (mf_payload_mutates)
        ("server", "rebalance") => (na > 0).then_some(b's'),
        _ => cmd_flag(c)
            .filter(|f| f.len() == 1)
            .map(|f| f.as_bytes()[0]),
    }
}

fn flag_word(f: u8) -> &'static str {
    match f {
        b'a' => "full admin",
        b'b' => "bots",
        b'c' => "channels",
        b'h' => "hub",
        b'o' => "opers",
        b's' => "servers",
        b'u' => "upgrades",
        _ => "?",
    }
}

/// help <group> <command> (§2.2): each argument, then examples that run as
/// typed.  args: "name\ttext" lines; examples: one per line.
macro_rules! ex_uuid {
    () => {
        "00010203-0405-4607-8809-0a0b0c0d0e0f"
    };
}
macro_rules! ex_key {
    () => {
        "O7Eu2jwpjbXeJVl/VNkk8uF+eKJq2JU+2CGO5oLwu76QIeLzAJ0VLJEb8fJexoOpAnFBZnZ6+9jlvQ+wEk7Lig=="
    };
}

/// (cmd, sub, args, examples)
type CmdHelp = (
    &'static str,
    Option<&'static str>,
    Option<&'static str>,
    &'static str,
);

#[rustfmt::skip]
const CMD_HELP: &[CmdHelp] = &[
    ("help", None,
     Some("group\tone of: bot hub log acl option user channel ban upgrade display\n\
           command\tone of that group's commands: its arguments, its topics and examples\n\
           topic\ta setting or keyword the command takes (help <group> <command> lists them), \
           then any topic under that one (help hub set ssh preauth)\n\
           ?\ttyped in place of help it does the same; Tab completes every level"),
     "help\nhelp bot\nhelp bot set\nhelp bot set cron\nhelp hub set ssh preauth\n? upgrade start"),
    ("quit", None, None, "quit"),
    ("exit", None, Some("(alias)\tthe same command as quit"), "exit"),
    ("bot", Some("list"), None, "bot list"),
    ("bot", Some("show"), Some("uuid|nick\tthe bot's uuid or its current nick (Tab completes both)"),
     concat!("bot show alpha\nbot show ", ex_uuid!())),
    ("bot", Some("summary"), None, "bot summary"),
    ("bot", Some("revoked"), None, "bot revoked"),
    ("bot", Some("add"),
     Some("nick\tthe bot's IRC nick\n\
           uuid\tthe bot's uuid.  Where to get it: on the bot's host, in its directory, run \
           ./ircbot -id (it asks for the config password unless .ircbot.pass is there); it \
           prints the uuid, the key and this whole bot add line.  -setup printed the same two \
           values when the bot was made\n\
           key\tthe bot's 88-character base64 public key, from the same ./ircbot -id"),
     concat!("bot add alpha ", ex_uuid!(), " ", ex_key!())),
    ("bot", Some("del"), Some("uuid|nick\tthe bot's uuid or its nick (Tab completes both); asks y/N.  The \
                                bot is told to wipe its config and exit, now if it is connected, else whenever it next \
                                connects to any hub; its uuid can never be added again"),
     concat!("bot del alpha\nbot del ", ex_uuid!())),
    ("bot", Some("move"), Some("uuid|nick\ta connected bot, on this hub or any other (Tab completes both); \
                                the bot's own hub does the move, and checks your +b itself\n\
                                hub|server\thub: another hub in the bot's own hub list (a key it pinned) that is linked to \
                                the bot's hub; server: a usable server of the pool\n\
                                to\tthe hub's name or uuid, or the server's host[:port].  hub with no <to> drops the bot's \
                                hub link: it dials a hub of its list again (maybe the same one)"),
     "bot move alpha hub hub2\nbot move alpha hub\nbot move alpha server irc2.example.net:6667"),
    ("bot", Some("rekey"), Some("uuid\tthe bot's uuid; prints how to rekey it on its host"),
     concat!("bot rekey ", ex_uuid!())),
    ("bot", Some("resync"), Some("uuid|nick|all\tthe bot's uuid or its nick (Tab completes both), or all.  \
                                  Bots are normally sent only what changed and check what they hold against the hub at each \
                                  keepalive, pulling the whole config on any mismatch; this sends it whole now, from the hub \
                                  each bot is connected to"),
     "bot resync alpha\nbot resync all"),
    ("bot", Some("tree"), None, "bot tree"),
    ("flood", Some("list"), Some("bot\tone bot's ignores (its uuid or nick; Tab completes both); alone: every \
                                bot's.  Each row: the kind (cmd: a user's commands, msg / ctcp: a host's messages or CTCPs, \
                                quiet: the bot's ignore table filled within a minute), the source, the limit it went over, \
                                and since / until"),
     "flood list\nflood list alpha"),
    ("flood", Some("clear"), Some("bot\tthe bot's uuid or nick (Tab completes both)\n\
                                 host|user|all\tthe host or user name a row of flood list shows, or all: every ignore, and \
                                 quiet mode ends (asks y/N).  The bot drops them and reports back; flood list shows the rest"),
     "flood clear alpha evil.example.net\nflood clear alpha all"),
    ("bot", Some("set"),
     Some("(none)\tshows every bot setting: its value, where it comes from, its default\n\
           flood <type>\tcmd, msg or ctcp (below), then N:S = more than N in S seconds trips it \
           (N 1-1000, S 1-3600), off = no limit, default = back to the built-in\n\
           ignoretime\tminutes (1-1440), or default\n\
           sendq\tB:I = B lines (1-100) at once, then one every I ms (0-10000, 0 = no delay), or \
           default\n\
           cron\tglobal, or a bot's nick or uuid, then on or off: the keepalive crontab line on \
           each bot's host (global = every bot; one bot keeps its own until the next global).  \
           help bot set cron has the whole of it\n\
           (scope)\tflood, ignoretime and sendq: every bot on every hub gets the same values; only \
           cron can be set per bot"),
     "bot set\nbot set flood cmd 10:30\nbot set flood msg off\nbot set ignoretime 20\nbot set sendq 5:250\nbot set sendq default\n\
      bot set cron global on\nbot set cron alpha off"),
    ("hub", Some("show"), Some("#|uuid|name\talone or this hub's own uuid / name: this hub; else a linked \
                                hub by the number hub list shows, its uuid, or its name"),
     "hub show\nhub show 1\nhub show east"),
    ("hub", Some("list"), None, "hub list"),
    ("hub", Some("add"),
     Some("ip|host\tthe other hub's address: an IPv4 or IPv6 address, or a host name.  A host name \
           is looked up before the hub is added (a name that does not resolve is refused) and again \
           for every connection attempt; hub show <hub> shows what it resolved to\n\
           port\tits listening port, 1-65535\n\
           uuid\tits uuid.  Where to get it: hub show in that hub's console, or ./irchub -id in \
           that hub's directory on its host (it asks for the config password unless .irchub.pass \
           is there); -id also prints this whole hub add line\n\
           name|-\ta name for it, or - to learn its name from that hub\n\
           key\tits 88-character public key, from the same hub show or ./irchub -id.  Its \
           hub_public.b64 is only -setup's copy and goes stale after a hub rekey there"),
     concat!("hub add 203.0.113.7 6697 ", ex_uuid!(), " east ", ex_key!(), "\n",
             "hub add 203.0.113.7 6697 ", ex_uuid!(), " - ", ex_key!(), "\n",
             "hub add east.example.org 6697 ", ex_uuid!(), " east ", ex_key!())),
    ("hub", Some("del"), Some("uuid|name\tthe hub's uuid or name, as hub list shows it. It is unlinked on this \
                                hub only: first you see which other hubs link to it and which bots list it, with what \
                                to run on each (hub del there, -hub on the bot)"),
     concat!("hub del east\nhub del ", ex_uuid!())),
    ("hub", Some("set"),
     Some("setting\tname, bindip, bindip6, port, pubkey or autopurge; alone it shows them all. ssh and conn \
           are this hub's connection limits: hub set ssh | hub set conn show them; ssh <name> \
           <value|default> changes one (ssh: preauth preauthip sessions grace authtries idle \
           authfail connect block cmdrate; conn: perip churn authfail startups). N:S is N per S seconds; \
           block doubles per repeat within 24 h up to 24 h. A change applies to the next \
           connection\n\
           value\tname: this hub's name · bindip: the address it listens on · bindip6: a second, \
           IPv6-only one beside an IPv4 bindip (off = none) · port: 1-65535 · \
           pubkey: the key its private key derives (a new key is hub rekey) · \
           autopurge: days to keep tombstones, 0 = off\n\
           #|uuid|name key\ta linked hub (its number in hub list, its uuid, or its name), then \
           key and its new 88-character public key: hub show or ./irchub -id on that hub\n\
           cron\tglobal, or a hub's list number, uuid or name (this hub's too), then on or off: the \
           keepalive crontab line on each hub's host (global = every hub; one hub keeps its own until \
           the next global).  help hub set cron has the whole of it"),
     concat!("hub set\nhub set name west\nhub set port 6697\nhub set autopurge 30\nhub set ssh\n\
      hub set ssh preauth 16\nhub set ssh authfail 3:3600\nhub set conn perip 8\n\
      hub set conn churn 30:10:30\nhub set east key ", ex_key!(), "\n\
      hub set cron global on\nhub set cron east off")),
    ("hub", Some("sync"), None, "hub sync"),
    ("hub", Some("stats"), None, "hub stats"),
    ("hub", Some("rekey"), Some("(confirm)\tyou type this hub's name to go ahead; every other hub and bot \
                                 must then learn the new key"),
     "hub rekey"),
    ("hub", Some("purge"), Some("now|days\tnow purges every tombstone; a number purges those older \
                                 than that many days (asks y/N).  To purge on a schedule: hub set autopurge <days>, \
                                 checked daily on every hub.  Deleted bots stay on bot revoked either way"),
     "hub purge now\nhub purge 30"),
    ("log", Some("show"), None, "log show"),
    ("log", Some("set"),
     Some("file|console|size\twhich: the log file's level, the console ring's level, or the file \
           size limit\n\
           value\ta level (none error warning info debug, or 0-4) for file and console; for size \
           <MB>, <n>k or <n>b, at most 1024 MB"),
     "log set file info\nlog set console debug\nlog set size 50\nlog set size 512k"),
    ("log", Some("on"), Some("level\tnone error warning info debug, or 0-4 (default info)"),
     "log on\nlog on debug"),
    ("log", Some("off"), None, "log off"),
    ("log", Some("filter"), Some("text|clear\tthe rest of the line is the text a log view line must \
                                  contain (any case); clear drops the filter"),
     "log filter UPGRADE\nlog filter east\nlog filter clear"),
    ("acl", Some("list"), None, "acl list"),
    ("acl", Some("add"),
     Some("allow|deny\twhich list\n\
           ip[/n]\tan IPv4 or IPv6 address, or a network as address/prefix\n\
           console\toptional scope word: the entry applies only once the connection says SSH \
           (bots and other hubs are not affected); without it the entry applies to everything\n\
           global\toptional, deny only: the entry goes to every hub of the network and wins over \
           their allow lists; never your own address, a hub's or a bot's\n\
           reason\toptional, the rest of the line (120 bytes, no |); quote it if it starts with \
           console or global.  acl list shows it, and who added the entry"),
     "acl add allow 203.0.113.0/24\nacl add deny 198.51.100.9 port scanner\nacl add allow 203.0.113.7 console\nacl add deny 192.0.2.0/24 global scanners"),
    ("acl", Some("del"),
     Some("allow|deny\twhich list\n\
           ip[/n]\tthe entry exactly as acl list shows it\n\
           console\tgive it for an entry that was added with it (asks y/N)\n\
           global\ta global entry: removed from every hub"),
     "acl del deny 198.51.100.9\nacl del allow 203.0.113.7 console\nacl del deny 192.0.2.0/24 global"),
    ("acl", Some("unblock"),
     Some("ip\tthe address as acl list shows it under Blocked (IPv6: any address of the /64, or \
           the /64 itself); lifts its block on everything and on the console, and its next block \
           starts from the base length again"),
     "acl unblock 198.51.100.9\nacl unblock 2001:db8:1:2::/64"),
    ("option", Some("list"), None, "option list"),
    ("option", Some("set"), Some("flags|-\tthe whole new set of flag letters (it replaces the old \
                                  set; option list explains each); - clears them all (asks y/N)"),
     "option set h\noption set -"),
    ("user", Some("list"), Some("admin|oper\tonly that role (default both)"),
     "user list\nuser list oper"),
    ("user", Some("show"), Some("name|*\ta user's name, or * for every user"), "user show admin\nuser show *"),
    ("user", Some("add"),
     Some(concat!(
         "admin|oper\tthe role\n",
         "name\tthe user's name\n",
         "key\ttheir 88-character public key (keygen's <stamp>_<name>.public.b64)\n",
         "mask\ta first usermask, nick!user@host (* and ? match)\n",
         "flags\tan admin: +a for a full admin (every command), or the letters of what they may ",
         "change: b bots, c channels, h hub, o opers, u upgrades (+chu; listed below); every ",
         "admin may log in and view everything\n",
         "channels\tan oper: * for every channel, or the channels, comma-separated (#ircbot,#dev); ",
         "on each they may op, invite, unban, key")),
     concat!("user add admin admin2 ", ex_key!(), " admin2!*@* +a\n",
             "user add admin dana ", ex_key!(), " dana!*@* +chu\n",
             "user add oper alice ", ex_key!(), " alice!*@*.example.net *\n",
             "user add oper alice ", ex_key!(), " alice!*@*.example.net #ircbot")),
    ("user", Some("del"), Some("name\tthe user, either role; their masks go too (an admin: type the \
                                name to confirm; an oper: y/N)"), "user del alice"),
    ("user", Some("set"),
     Some(concat!(
         "name\tthe user\n",
         "key|flags\tthe setting: key (anyone's; your own needs no flag) or flags (an admin's, ",
         "needs +a)\n",
         "value\tkey: their new 88-character public key (asks y/N) · flags: +c-u adds and removes, ",
         "chu or +a replaces them all (the letters are listed below)")),
     concat!("user set alice key ", ex_key!(), "\nuser set dana flags +b-u\nuser set dana flags +a")),
    ("user", Some("chan"),
     Some(concat!(
         "add|del\tgive the channel, or take it away\n",
         "name\tthe oper\n",
         "#chan|*\ta channel, or * for every channel; * and channels exclude each other (add * ",
         "drops the channels, add #c drops *), del * takes everything away")),
     "user chan add alice #ops\nuser chan del alice #dev\nuser chan add alice *\nuser chan del alice *"),
    ("user", Some("mask"),
     Some("add|del\tadd a mask, or remove one (del asks y/N)\n\
           name\tthe user\n\
           mask\tnick!user@host (* and ? match)"),
     "user mask add alice alice!*@203.0.113.*\nuser mask del alice alice!*@*.example.net"),
    ("channel", Some("list"), None, "channel list"),
    ("channel", Some("show"), Some("#chan\tthe channel's name"), "channel show #ops"),
    (
        "channel",
        Some("who"),
        Some("#chan\tthe channel; one bot in it (no ops needed) is picked to answer"),
        "channel who #ops",
    ),
    ("channel", Some("add"), Some("#chan\tthe channel's name\nkey\tits channel key, if it has one"),
     "channel add #ops\nchannel add #ops s3cret"),
    ("channel", Some("del"), Some("#chan\tthe channel; every bot parts it (asks y/N)"), "channel del #ops"),
    ("channel", Some("mode"),
     Some("#chan\tthe channel; alone it shows its stored and live modes\n\
           +modes\tthe modes it should have, from i m n p s t k l with + and - (+nt, +stnkl key 20, \
           -i); stored on every hub and bot, then applied once by one opped bot\n\
           key, limit\tthe argument +k takes (no space or comma, 30 bytes), then the one +l takes \
           (1-99999), left to right\n\
           -\tgo back to the network default (+nt unless the network sets one)"),
     "channel mode #ops\nchannel mode #ops +nt\nchannel mode #ops +stnkl s3cret 20\n\
      channel mode #ops -"),
    ("channel", Some("set"),
     Some("#chan|default\tthe channel, or default for the network default every channel inherits; \
           alone it lists every setting, its value, where it comes from and its default\n\
           +name -name\tturn an on/off option (below) on or off; several in one line\n\
           name value\ta valued setting (below) and its new value, or default to drop the \
           channel's own value and inherit again\n\
           flood type\tone of the channel floods (below), then N:S = more than N in S seconds from \
           one host trips it, off = no limit here, default = inherit\n\
           (who)\tonly unauthorised members are acted on, and only by an opped bot"),
     "channel set #ops\nchannel set #ops +bitch +enforcemodes\nchannel set #ops bantime 60\n\
      channel set #ops bantime default\nchannel set #ops flood join 10:60\n\
      channel set #ops flood chan off\nchannel set default -dynamicbans"),
    ("channel", Some("op"), Some("#chan\tthe channel\nnick\tthe user's current nick on IRC"),
     "channel op #ops alice"),
    ("channel", Some("invite"), Some("#chan\tthe channel\nnick\tthe user's current nick on IRC"),
     "channel invite #ops alice"),
    ("channel", Some("kick"),
     Some("#chan\tthe channel\nnick\tthe user's current nick on IRC (never a bot or an authorised \
           user)\nreason\tthe rest of the line (120 bytes; default: kicked)"),
     "channel kick #ops mallory\nchannel kick #ops mallory stop flooding"),
    ("channel", Some("ban"),
     Some("(alias)\tthe same command as ban add, with the same arguments\n\
           #chan|*\tthe channel (one opped bot there sets the ban now), or * for every managed \
           channel (the bots set it as they sweep)\n\
           mask\tnick!user@host (* and ? match); refused if it would also match a bot or an \
           authorised user\n\
           min|perm\thow long it lasts (default perm)\n\
           sticky\tthe bots put it back at once if an op removes it from the channel\n\
           reason\tthe rest of the line (120 bytes)"),
     "channel ban #ops *!*@203.0.113.7\nchannel ban #ops *!*@203.0.113.7 60 spam"),
    ("ban", Some("list"), Some("#chan|*\tonly that channel's bans, or * for the global ones (default: all)"),
     "ban list\nban list #ops\nban list *"),
    ("ban", Some("add"),
     Some("#chan|*\tthe channel, or * for every managed channel\n\
           mask\tnick!user@host (* and ? match); refused if it would also match a bot or an \
           authorised user\n\
           min|perm\thow long it lasts (default perm)\n\
           sticky\tthe bots put it back at once if an op removes it from the channel\n\
           reason\tthe rest of the line (120 bytes)"),
     "ban add #ops *!*@203.0.113.7\nban add * *!*@*.badhost.example 1440 sticky open proxy"),
    ("ban", Some("del"), Some("#chan|*\tas listed by ban list\nmask\tthe mask exactly as ban list shows it"),
     "ban del #ops *!*@203.0.113.7"),
    ("server", Some("list"), None, "server list"),
    ("server", Some("order"), Some("nick|uuid\tone bot and its whole order (Tab completes); without it every bot"),
     "server order\nserver order bunny_"),
    ("server", Some("rebalance"),
     Some("force\tmove the bots that are off their assigned server there, a few at a time: at most 5 bots and a quarter of those up per wave, one \
           per host, the next wave when they are back and the pace gap has passed\n\
           stop\tstop the waves this hub drives"),
     "server rebalance\nserver rebalance force"),
    ("network", Some("show"), None, "network show"),
    ("network", Some("join"),
     Some("netid\tthe network's id: network show on a hub of it\n\
           ip|host port uuid name key\tone hub of that network, as hub add takes it"),
     "network join 3f9a0c...e1c1 203.0.113.5 7777 <uuid> hub1 <key>"),
    ("server", Some("add"),
     Some("host[:port]\tthe server; no port = 6667\n\
           tls=\tverify (a bad certificate is refused), noverify (encrypted, any certificate) or off \
           (plain text; the default, on every port)\n\
           weight=\t1-100 (default 1): a weight-2 server takes twice the bots\n\
           max=\t0-100 (default 0, no cap): at most this many bots start on it"),
     "server add irc.example.net\nserver add irc.example.net:6697 tls=verify weight=2 max=20"),
    ("server", Some("set"),
     Some("host[:port]|uuid\tas server list shows it (a host alone: its only entry)\n\
           tls=\tverify, noverify or off: how bots connect (any port)\n\
           weight=\t1-100: its share of the bots\nmax=\t0-100 (0 = no cap): at most this many start on it\n\
           enabled=\toff: no bot dials it (bots on it stay); on: back in use\n\
           port=\t1-65535: move it to another port (its tls setting goes with it)\n\
           force\twith enabled=off on the last usable server\n\
           key value\tthe same as key=value (port 6697); several in one line"),
     "server set irc.example.net tls=verify\nserver set irc.example.net weight=3\n\
      server set irc.example.net enabled=off\nserver set irc.example.net port 6697"),
    ("server", Some("del"),
     Some("host[:port]|uuid\tas server list shows it; bots on it stay until they disconnect\n\
           force\tneeded for the last usable server: without one no bot can reconnect"),
     "server del irc.old.example\nserver del irc.old.example force"),
    ("server", Some("clear"), Some("host[:port]|uuid\ta server flagged wrong network (server list)"),
     "server clear irc.example.net"),
    ("server", Some("network"),
     Some("show\tthe network name, other names, pace and usable servers (the default)\n\
           set name=\tthe NETWORK= value the bots check (learned from the first bot that connects)\n\
           set alias=\tother names accepted, comma separated (up to 8), or - for none\n\
           set pace=\ts between two dials of one server from one host (default 15, 0 = off)\n\
           set maxperhost=\tbots of one host on one server, never more (0 = off)"),
     "server network\nserver network set name=EFnet\nserver network set alias=EFNet\nserver network set pace=30\n\
      server network set maxperhost=1"),
    ("upgrade", Some("status"), None, "upgrade status"),
    ("upgrade", Some("releases"), None, "upgrade releases"),
    ("upgrade", Some("history"), Some("run\tthe run, as upgrade history lists it, or the start of its id (4 or more characters)"),
     "upgrade history\nupgrade history 83aac614"),
    ("upgrade", Some("keep"), Some("n\thow many runs every hub keeps, 1 to 20; the oldest go first"),
     "upgrade keep 15"),
    ("upgrade", Some("start"),
     Some("bot=<ver>\tthe bot version to move to, as upgrade releases lists it (required)\n\
           hub=<ver>\talso move the hubs to this version (- or left out = leave them)\n\
           nodes=<sel>\tonly these nodes: names or uuids, comma-separated; name=c or name=rs \
           also switches that node's build (default: the whole network)\n\
           (confirm)\tit shows the plan, then asks y/N to start"),
     "upgrade start bot=2.4.5\nupgrade start bot=2.4.5 hub=2.4.4\n\
      upgrade start bot=2.4.5 nodes=alpha,beta=rs"),
    ("upgrade", Some("abort"), None, "upgrade abort"),
    ("upgrade", Some("continue"), None, "upgrade continue"),
    ("upgrade", Some("forget"), None, "upgrade forget"),
    ("display", Some("show"), None, "display show"),
    ("display", Some("view"), Some("1-5\t1 console, 2 log, 3 network, 4 upgrades, 5 stats (Alt+1..5)"),
     "display view 2"),
    ("display", Some("pane"), None, "display pane"),
    ("display", Some("ascii"), None, "display ascii"),
    ("display", Some("format"), Some("pretty|raw\tpretty lays replies out; raw shows the records as the \
                                       hub sent them"),
     "display format raw\ndisplay format pretty"),
    ("display", Some("width"), Some("60-250|auto\tthe columns to lay output out for; auto follows the \
                                      terminal"),
     "display width 100\ndisplay width auto"),
    ("display", Some("events"), Some("on|off\ta line for each hub, bot and upgrade change"),
     "display events on"),
    ("display", Some("clear"), None, "display clear"),
];

const LEVEL_WORD: [&str; 5] = ["none", "error", "warning", "info", "debug"];

/// What Tab offers for one argument of a command (docs/console.md §2).
#[derive(Clone, Copy, PartialEq)]
enum Ck {
    Group,
    Words(&'static str),
    Bot,
    BotOn,
    BotNick,
    /// BotNick, and these words first
    BotNickOr(&'static str),
    HubName,
    /// HubName with this hub too
    HubSelf,
    ChSet,
    NetSet,
    HubSet,
}

/// (cmd, sub, argument index after cmd [sub] or None = any, kind)
type ArgComp = (&'static str, Option<&'static str>, Option<usize>, Ck);

const LEVEL_WORDS: &str = "none error warning info debug";
const ARG_COMP: &[ArgComp] = &[
    ("help", None, Some(0), Ck::Group),
    ("bot", Some("show"), Some(0), Ck::BotNick),
    ("server", Some("order"), Some(0), Ck::BotNick),
    ("bot", Some("del"), Some(0), Ck::BotNick),
    ("bot", Some("move"), Some(0), Ck::BotOn),
    ("bot", Some("move"), Some(1), Ck::Words("hub server")),
    ("bot", Some("rekey"), Some(0), Ck::Bot),
    ("bot", Some("resync"), Some(0), Ck::BotNickOr("all")),
    ("flood", Some("list"), Some(0), Ck::BotNick),
    ("flood", Some("clear"), Some(0), Ck::BotNick),
    ("flood", Some("clear"), Some(1), Ck::Words("all")),
    (
        "bot",
        Some("set"),
        Some(0),
        Ck::Words("flood ignoretime sendq cron"),
    ),
    ("bot", Some("set"), None, Ck::NetSet),
    ("hub", Some("show"), Some(0), Ck::HubSelf),
    ("hub", Some("del"), Some(0), Ck::HubName),
    ("hub", Some("set"), None, Ck::HubSet),
    ("hub", Some("purge"), Some(0), Ck::Words("now")),
    ("log", Some("set"), Some(0), Ck::Words("file console size")),
    // after file|console
    ("log", Some("set"), Some(1), Ck::Words(LEVEL_WORDS)),
    ("log", Some("on"), Some(0), Ck::Words(LEVEL_WORDS)),
    ("log", Some("filter"), Some(0), Ck::Words("clear")),
    ("acl", Some("add"), Some(0), Ck::Words("allow deny")),
    ("acl", Some("del"), Some(0), Ck::Words("allow deny")),
    ("acl", Some("add"), Some(2), Ck::Words("console global")),
    ("acl", Some("del"), Some(2), Ck::Words("console global")),
    ("acl", Some("add"), Some(3), Ck::Words("global")),
    ("acl", Some("del"), Some(3), Ck::Words("global")),
    ("user", Some("list"), Some(0), Ck::Words("admin oper")),
    ("user", Some("add"), Some(0), Ck::Words("admin oper")),
    ("user", Some("set"), Some(1), Ck::Words("key flags")),
    ("user", Some("chan"), Some(0), Ck::Words("add del")),
    ("user", Some("mask"), Some(0), Ck::Words("add del")),
    ("channel", Some("set"), Some(0), Ck::Words("default")),
    ("channel", Some("set"), None, Ck::ChSet),
    (
        "server",
        Some("add"),
        None,
        Ck::Words("tls=verify tls=noverify tls=off weight= max="),
    ),
    (
        "server",
        Some("set"),
        None,
        Ck::Words(
            "tls=verify tls=noverify tls=off weight= max= enabled=on enabled=off port= force",
        ),
    ),
    ("server", Some("del"), Some(1), Ck::Words("force")),
    ("server", Some("network"), Some(0), Ck::Words("show set")),
    (
        "server",
        Some("network"),
        None,
        Ck::Words("name= alias= pace= maxperhost="),
    ),
    ("ban", Some("list"), Some(0), Ck::Words("*")),
    ("ban", Some("add"), Some(0), Ck::Words("*")),
    ("ban", Some("add"), Some(2), Ck::Words("perm sticky")),
    ("ban", Some("add"), Some(3), Ck::Words("sticky")),
    ("ban", Some("del"), Some(0), Ck::Words("*")),
    ("channel", Some("ban"), Some(0), Ck::Words("*")),
    ("channel", Some("ban"), Some(2), Ck::Words("perm sticky")),
    ("channel", Some("ban"), Some(3), Ck::Words("sticky")),
    (
        "upgrade",
        Some("start"),
        None,
        Ck::Words("bot= hub= nodes="),
    ),
    ("display", Some("view"), Some(0), Ck::Words("1 2 3 4 5")),
    ("display", Some("format"), Some(0), Ck::Words("pretty raw")),
    ("display", Some("width"), Some(0), Ck::Words("auto")),
    ("display", Some("events"), Some(0), Ck::Words("on off")),
];

/// channel set: the setting words that fit after the words before this one
/// (p1 = the previous word, p2 = the one before it).
const CHSET_FLAGS_ON: &str = "+enforcemodes +bitch +protectops +revenge +stopnethack +enforcebans \
                              +dynamicbans +dontkickops +cycle +dynamiclimit";
const CHSET_FLAGS_OFF: &str = "-enforcemodes -bitch -protectops -revenge -stopnethack -enforcebans \
                               -dynamicbans -dontkickops -cycle -dynamiclimit";
const CHSET_VALUED: &str = "bantime bantype banidle limitgap limitdelay flood";
fn chset_words(prefix: &[u8], p1: &[u8], p2: &[u8]) -> &'static str {
    if eq_ic(p1, "flood") {
        return "chan ctcp join nick deop kick ban";
    }
    if eq_ic(p2, "flood") {
        return "off default";
    }
    for v in ["bantime", "bantype", "banidle", "limitgap", "limitdelay"] {
        if eq_ic(p1, v) {
            return "default";
        }
    }
    match prefix.first() {
        Some(b'+') => CHSET_FLAGS_ON,
        Some(b'-') => CHSET_FLAGS_OFF,
        _ => CHSET_VALUED,
    }
}

fn netset_words(p1: &[u8], p2: &[u8]) -> &'static str {
    if eq_ic(p1, "flood") {
        "cmd msg ctcp"
    } else if eq_ic(p2, "flood") {
        "off default"
    } else if eq_ic(p1, "ignoretime") || eq_ic(p1, "sendq") {
        "default"
    } else if eq_ic(p1, "cron") {
        "global" // and the bots' nicks and uuids
    } else if eq_ic(p2, "cron") {
        "on off"
    } else {
        ""
    }
}

/// hub set <setting> | ssh <name> <value> | conn <name> <value> | <hub> key <key> |
/// <hub> address <ip|host> [<port>]
fn hubset_words(pos: usize, p1: &[u8], p2: &[u8]) -> &'static str {
    if pos == 0 {
        "name bindip bindip6 port pubkey autopurge ssh conn cron"
    } else if pos == 1 && eq_ic(p1, "cron") {
        "global" // and the hubs' names and uuids
    } else if pos == 2 && eq_ic(p2, "cron") {
        "on off"
    } else if pos == 1 && eq_ic(p1, "ssh") {
        "preauth preauthip sessions grace authtries idle authfail connect block cmdrate"
    } else if pos == 1 && eq_ic(p1, "conn") {
        "perip churn authfail startups"
    } else if pos == 1
        && !["name", "bindip", "bindip6", "port", "pubkey", "autopurge"]
            .iter()
            .any(|w| eq_ic(p1, w))
    {
        // hub set <#|uuid|name> key <key> | address <ip|host> [<port>]
        "key address"
    } else if pos == 2 && (eq_ic(p2, "ssh") || eq_ic(p2, "conn")) {
        "default"
    } else {
        ""
    }
}

fn cmd_has_subs(cmd: &[u8]) -> bool {
    CMDS.iter().any(|d| d.sub.is_some() && eq_ic(cmd, d.cmd))
}

fn now_s() -> i64 {
    crate::cstr::now()
}

/// "HH:MM:SSZ" (or "HH:MMZ") now, UTC (D3).
fn clock_utc(secs: bool) -> Vec<u8> {
    let t = now_s();
    let s = ((t % 86400) + 86400) % 86400;
    if secs {
        format!("{:02}:{:02}:{:02}Z", s / 3600, s / 60 % 60, s % 60).into_bytes()
    } else {
        format!("{:02}:{:02}Z", s / 3600, s / 60 % 60).into_bytes()
    }
}

/// sscanf(v, "%d/%d", &a, &b): only what parses is assigned (a field that
/// does not parse keeps its earlier value, as sscanf leaves it alone).
fn scan_pair(v: &[u8], a: &mut i32, b: &mut i32) {
    let digits = |s: &[u8]| -> Option<(i32, usize)> {
        let mut i = 0;
        while i < s.len() && (s[i] == b' ' || (9..=13).contains(&s[i])) {
            i += 1;
        }
        let st = i;
        if i < s.len() && (s[i] == b'-' || s[i] == b'+') {
            i += 1;
        }
        let ds = i;
        while i < s.len() && s[i].is_ascii_digit() {
            i += 1;
        }
        if i == ds {
            return None;
        }
        Some((fmt::atoi(&s[st..i]), i))
    };
    let Some((x, n)) = digits(v) else {
        return;
    };
    *a = x;
    if v.get(n) != Some(&b'/') {
        return;
    }
    if let Some((y, _)) = digits(&v[n + 1..]) {
        *b = y;
    }
}

/// The bytes before the first NUL (what a C string of them holds).
fn cstr(s: &[u8]) -> &[u8] {
    match s.iter().position(|&b| b == 0) {
        Some(n) => &s[..n],
        None => s,
    }
}

/// `%-*s`: pad with spaces to n bytes (left aligned).
fn padl(s: &[u8], n: usize) -> Vec<u8> {
    pad_bytes(s, n)
}

impl Ui {
    // -----------------------------------------------------------------------
    // Output helpers
    // -----------------------------------------------------------------------
    /// An audit line: a C char[384] keeps 383 bytes, cut anywhere.
    fn audit(&mut self, level: i32, msg: Vec<u8>) {
        if self.audit_q.len() >= MAX_AUDIT {
            return;
        }
        self.audit_q.push((level, fmt::snp(384, msg)));
    }

    /// Next audit line, if any.
    pub fn take_audit(&mut self) -> Option<(i32, Vec<u8>)> {
        if self.audit_q.is_empty() {
            None
        } else {
            Some(self.audit_q.remove(0))
        }
    }

    fn core_frame(&mut self, op: u8, p: &[u8]) {
        self.core
            .extend_from_slice(&((1 + p.len()) as u32).to_be_bytes());
        self.core.push(op);
        self.core.extend_from_slice(p);
    }

    fn subscribe(&mut self) {
        let s = if self.line_mode {
            if self.log_on {
                format!("sub|status,tree,upg,log={}", self.log_sub_level)
            } else {
                "sub|status,tree,upg".to_string()
            }
        } else {
            format!("sub|status,tree,upg,log={LOG_DEBUG},logreplay")
        };
        self.core_frame(CMD_CONSOLE, s.as_bytes());
    }

    /// Line mode: one line of output (already sanitized), ending in CRLF.
    fn lm_line(&mut self, s: &[u8]) {
        if self.ascii {
            let a = fmt::ascii(s);
            self.term.extend_from_slice(&a);
        } else {
            self.term.extend_from_slice(s);
        }
        self.term.extend_from_slice(b"\r\n");
    }

    /// Line mode: the prompt and whatever is typed so far.
    fn lm_prompt(&mut self) {
        let p: &[u8] = if self.confirming != Confirm::None {
            b"? "
        } else {
            b"> "
        };
        self.term.extend_from_slice(p);
        self.term.extend_from_slice(&self.input);
    }

    /// Line mode: a command is in flight or a typed line waits its turn (a
    /// rate token, an earlier command): no prompt is owed yet, so nothing may
    /// print over one — the waiting line's reply would land on it.
    fn line_pending(&self) -> bool {
        self.user_busy || self.confirming != Confirm::None || !self.queued.is_empty()
    }

    /// Line mode: something arrives while the admin is at the prompt.  A CR
    /// puts it over the prompt (a reader takes the text after a line's last
    /// CR), then the prompt and the partial input are printed again.  While
    /// a command is in flight it is held until that command's marker.
    fn lm_async(&mut self, text: &[u8]) {
        let hold = self.line_pending();
        let a;
        let text = if self.ascii {
            a = fmt::ascii(text);
            a.as_slice()
        } else {
            text
        };
        // the size it will take: CRLF per line, the CR over the prompt, and
        // the prompt printed again; one dropped event counts once
        let mut need = if hold { 0 } else { 1 + 2 + self.input.len() };
        let mut p = 0;
        while p < text.len() {
            let n = text[p..]
                .iter()
                .position(|&b| b == b'\n')
                .unwrap_or(text.len() - p);
            need += n + 2;
            p += n + 1;
        }
        if self.term.len() + self.backlog + self.held.len() + need > CONSOLE_TERM_OUTQ_MAX {
            self.dropped = self.dropped.wrapping_add(1);
            return;
        }
        let mut out = Vec::with_capacity(need);
        if !hold {
            out.push(b'\r');
        }
        let mut p = 0;
        while p < text.len() {
            let n = text[p..]
                .iter()
                .position(|&b| b == b'\n')
                .unwrap_or(text.len() - p);
            out.extend_from_slice(&text[p..p + n]);
            out.extend_from_slice(b"\r\n");
            p += n + 1;
        }
        if hold {
            self.held.extend_from_slice(&out);
        } else {
            self.term.extend_from_slice(&out);
            self.lm_prompt();
        }
    }

    /// The width output is laid out for (§1.4).
    fn out_width(&self) -> i32 {
        if !self.line_mode {
            return self.main_width();
        }
        if self.width_set > 0 {
            return self.width_set;
        }
        if self.width_set < 0 {
            return self.cols.clamp(CONSOLE_MIN_COLS, fmt::CONSOLE_WIDTH_MAX);
        }
        fmt::CONSOLE_LINE_WIDTH
    }

    fn session_log_phrase(&self, cap: usize) -> Vec<u8> {
        let v = if self.line_mode {
            if self.log_on {
                fmtb(&[
                    LEVEL_WORD[self.log_sub_level as usize].as_bytes(),
                    b" and worse (log on)",
                ])
            } else {
                b"off (log on [level] streams it here)".to_vec()
            }
        } else {
            fmtb(&[
                b"log view (Alt+2): ",
                LEVEL_WORD[self.log_show as usize].as_bytes(),
                b" and worse",
                if self.filter.is_empty() {
                    b""
                } else {
                    b", filter "
                },
                &self.filter,
            ])
        };
        c_cut(&v, cap).to_vec()
    }

    /// The renderer's context.  Full screen keeps its lines in Unicode and
    /// shows them through fmt::ascii, so display ascii can change every line
    /// both ways; line mode renders ASCII glyphs directly.
    fn ctx<'a>(&'a self, mode: i32, slog: &'a [u8]) -> Ctx<'a> {
        Ctx {
            width: self.out_width(),
            height: 0,
            ascii: self.ascii && self.line_mode,
            now: now_s(),
            admin: &self.admin,
            ip: &self.ip,
            hubname: &self.hubname,
            mode,
            session_log: slog,
            upg_sel: b"",
        }
    }

    /// Full screen: add a line to a view's scrollback.
    fn fs_add(&mut self, view: usize, text: &[u8], kind: u8, level: i32) {
        // the console view is rebuilt on a glyph change (relayout), so it
        // holds the shown form; other views are filtered as drawn (rb_text)
        let a;
        let text = if self.ascii && view == V_CONSOLE {
            a = fmt::ascii(text);
            a.as_slice()
        } else {
            text
        };
        if let Some(sb) = self.sb[view].as_mut() {
            sb.add(text, kind, level);
        }
        if view != self.view && (view != V_LOG || level <= LOG_WARNING) {
            self.act[view] = true;
        }
        self.dirty = true;
    }

    fn ent_push(
        &mut self,
        text: Option<&[u8]>,
        kind: u8,
        reply: Option<&[u8]>,
        words: Option<&[u8]>,
        mode: i32,
    ) {
        let next = self.ent_next;
        let Some(ent) = self.ent.as_mut() else {
            return;
        };
        ent[(next % CONSOLE_SCROLLBACK as i64) as usize] = Centry {
            text: text.map(|t| cstr(t).to_vec()),
            kind,
            reply: reply.map(|r| cstr(r).to_vec()),
            words: words.map_or_else(Vec::new, |w| c_cut(w, 32).to_vec()),
            mode,
        };
        self.ent_next += 1;
        if self.ent_next - self.ent_first > CONSOLE_SCROLLBACK as i64 {
            self.ent_first = self.ent_next - CONSOLE_SCROLLBACK as i64;
        }
    }

    /// Full screen: a finished console-view line (kept for a re-layout).
    fn fs_line(&mut self, text: &[u8], kind: u8) {
        self.fs_add(V_CONSOLE, text, kind, LOG_INFO);
        self.ent_push(Some(text), kind, None, None, 0);
    }

    fn fs_timestamped(&mut self, view: usize, text: &[u8], kind: u8) {
        let buf = fmtb(&[&clock_utc(true), b" ", text]);
        let buf = c_cut(&buf, CONSOLE_INPUT_MAX + 32).to_vec();
        if view == V_CONSOLE {
            self.fs_line(&buf, kind);
        } else {
            self.fs_add(view, &buf, kind, LOG_INFO);
        }
    }

    /// Lines into the current output: line mode prints, the full screen
    /// keeps.
    fn emit_flines(&mut self, mut f: Flines) {
        if !self.raw {
            fmt::wrap(&mut f, self.out_width());
        }
        for l in &f {
            if self.line_mode {
                self.lm_line(&l.text);
            } else {
                self.fs_line(&l.text, l.role);
            }
        }
    }

    /// A console-side note (help, a refused command) in either mode.
    fn note(&mut self, text: &[u8], kind: u8) {
        if self.line_mode {
            self.lm_line(text);
        } else {
            self.fs_timestamped(V_CONSOLE, text, kind);
        }
    }

    /// Render a reply into lines (pretty) for the current width.
    fn render_reply(&self, text: &[u8], words: &[u8], mode: i32) -> Flines {
        let rep = fmt::creply_parse(text);
        let sl = self.session_log_phrase(128);
        let mut c = self.ctx(mode, &sl);
        c.ascii = self.ascii; // re-rendered by relayout() on a change
        let mut f = Flines::new();
        fmt::reply(&c, &rep, words, &mut f);
        f
    }

    /// Show a reply: laid out (pretty) or as records (raw).
    fn show_reply(&mut self, text: &[u8], words: &[u8], mode: i32, err: bool) {
        if self.raw {
            let f = raw_lines(text, if err { RL_ERR } else { RL_NORMAL });
            self.emit_flines(f);
        } else if self.line_mode {
            let f = self.render_reply(text, words, mode);
            self.emit_flines(f);
        } else {
            // kept as records so a resize lays it out again (D5)
            let f = self.render_reply(text, words, mode);
            for l in &f {
                self.fs_add(V_CONSOLE, &l.text, l.role, LOG_INFO);
            }
            self.ent_push(None, 0, Some(text), Some(words), mode);
        }
    }

    // -----------------------------------------------------------------------
    // Replies and events from the core
    // -----------------------------------------------------------------------
    fn flush_held(&mut self) {
        if !self.held.is_empty() {
            let h = std::mem::take(&mut self.held);
            self.term.extend_from_slice(&h);
        }
    }

    /// hub set ssh cmdrate: at most cmd_n commands start per cmd_s seconds.
    /// A token is taken when a command starts; without one the line waits in
    /// the queue (never dropped) and tick releases it when the window turns
    /// over.
    fn rate_take(&mut self) -> bool {
        if self.now_ms - self.rate_start_ms >= i64::from(self.cmd_s) * 1000 {
            self.rate_start_ms = self.now_ms;
            self.rate_used = 0;
        }
        if self.rate_used >= self.cmd_n {
            return false;
        }
        self.rate_used += 1;
        true
    }

    fn rate_ready(&self) -> bool {
        self.now_ms - self.rate_start_ms >= i64::from(self.cmd_s) * 1000
            || self.rate_used < self.cmd_n
    }

    /// The command in flight finished: held events, then the next queued
    /// line.  from_reply: it ended with the core's answer (asynchronously),
    /// so line mode owes the prompt here; otherwise the input handler prints
    /// it.
    fn command_done(&mut self, from_reply: bool) {
        self.user_busy = false;
        self.dirty = true;
        // Lines typed ahead: the next one answers a confirmation a queued
        // command asked for, as it would have at the prompt.
        while !self.user_busy && !self.queued.is_empty() && !self.closing {
            // a command (not a confirmation answer) needs a rate token; none:
            // it stays at the head and tick comes back for it
            if self.confirming == Confirm::None && !self.rate_ready() {
                break;
            }
            let next = zeroize::Zeroizing::new(self.queued.remove(0));
            if self.confirming != Confirm::None {
                self.confirm_answer(&next, false);
            } else {
                self.from_queue = true;
                self.run_line(&next);
                self.from_queue = false;
            }
        }
        if self.line_mode
            && from_reply
            && !self.user_busy
            && self.queued.is_empty()
            && !self.closing
        {
            if self.confirming == Confirm::None {
                self.flush_held();
            }
            self.lm_prompt();
        }
    }

    fn marker_ok(&mut self, seq: i32, words: &[u8]) {
        if self.line_mode {
            let m = fmtb(&[format!("[ok #{seq}] ").as_bytes(), words]);
            self.lm_line(c_cut(&m, 96));
        }
    }

    /// The error marker: "<msg>" (pretty) or "<code>: <msg>" (raw, D6).
    fn marker_err(&mut self, seq: i32, code: &[u8], msg: &[u8]) {
        if !self.line_mode {
            return;
        }
        let head = format!("[err #{seq}] ");
        let m = if self.raw && !code.is_empty() {
            let mm: &[u8] = if msg.is_empty() { code } else { msg };
            fmtb(&[head.as_bytes(), code, b": ", mm])
        } else {
            let mm: &[u8] = if msg.is_empty() { code } else { msg };
            fmtb(&[head.as_bytes(), mm])
        };
        self.lm_line(c_cut(&m, CONSOLE_INPUT_MAX + 96));
    }

    /// A console-side refusal: the ✗ block (pretty), then the marker.
    fn refuse(&mut self, seq: i32, code: &str, msg: &[u8], hint: Option<&[u8]>) {
        if !self.raw && code != "cmd.cancelled" {
            let sl = self.session_log_phrase(128);
            let mut f = Flines::new();
            fmt::error(
                &self.ctx(fmt::FMT_MODE_NORMAL, &sl),
                Some(msg),
                hint,
                &mut f,
            );
            self.emit_flines(f);
        }
        self.marker_err(seq, code.as_bytes(), msg);
    }

    /// A hub-side refusal the console found itself (a D2 pre-read that ends
    /// the command): raw format shows it as the err| record the hub would
    /// have sent, escaped the same way (docs/console.md §3.1), then the
    /// marker.  msg and hint are at most 255 bytes, so C's 1024-byte record
    /// never truncates.
    fn refuse_hub(&mut self, seq: i32, code: &str, msg: &[u8], hint: Option<&[u8]>) {
        if !self.raw {
            self.refuse(seq, code, msg, hint);
            return;
        }
        fn esc_kv(out: &mut Vec<u8>, key: &[u8], val: &[u8]) {
            out.push(b'|');
            out.extend_from_slice(key);
            out.push(b'=');
            for &b in val.iter().take_while(|&&b| b != 0) {
                match b {
                    b'%' => out.extend_from_slice(b"%25"),
                    b'|' => out.extend_from_slice(b"%7C"),
                    b'\n' => out.extend_from_slice(b"%0A"),
                    b'\r' => out.extend_from_slice(b"%0D"),
                    _ => out.push(b),
                }
            }
        }
        let mut rec = b"err|".to_vec();
        rec.extend_from_slice(code.as_bytes());
        esc_kv(&mut rec, b"msg", msg);
        if let Some(h) = hint {
            esc_kv(&mut rec, b"hint", h);
        }
        let f = raw_lines(&rec, RL_ERR);
        self.emit_flines(f);
        self.marker_err(seq, code.as_bytes(), msg);
    }

    /// ✓ result of a console-side command (display, log on/off, …).
    fn local_ok(&mut self, what: &[u8], subject: Option<&[u8]>, effect: Option<&[u8]>) {
        if self.raw {
            return;
        }
        let sl = self.session_log_phrase(128);
        let mut f = Flines::new();
        {
            let c = self.ctx(fmt::FMT_MODE_NORMAL, &sl);
            fmt::ok(&c, what, subject, &mut f);
            if let Some(e) = effect {
                let l = fmtb(&[b"   ", fmt::glyph(&c, fmt::G_BULLET), b" ", e]);
                fmt::flines_add(&mut f, RL_NORMAL, c_cut(&l, 256));
            }
        }
        self.emit_flines(f);
    }

    fn on_reply(&mut self, text: &[u8]) {
        if self.rq.is_empty() {
            return; // nothing asked: ignore
        }
        let rq = self.rq.remove(0);
        if rq.kind == Rq::ViewRun {
            // Answers an older pick: dropped, and the current one is asked
            // for next.
            let t = cstr(text).to_vec();
            let rep = fmt::creply_parse(&t);
            let keep =
                rep.res.rv("id").unwrap_or(rq.run_id.as_slice()) == self.upg_sel_id.as_slice();
            if keep {
                self.run_text = Some(t);
            }
            self.upg_sync_sel();
            self.dirty = true;
            return;
        }
        if rq.kind == Rq::ViewUpg || rq.kind == Rq::ViewStats {
            // read back as a C string
            let t = Some(cstr(text).to_vec());
            if rq.kind == Rq::ViewUpg {
                self.upg_text = t;
                self.upg_sync_sel();
            } else {
                self.stats_text = t;
            }
            self.dirty = true;
            return;
        }
        if rq.kind == Rq::Pre {
            self.pre_reply(&rq, text);
            return;
        }
        let rep = fmt::creply_parse(text);
        let err = rep.err;
        let code = c_cut(&rep.code, 64).to_vec();
        let msg = match rep.res.rv("msg") {
            Some(m) if err => c_cut(m, 320).to_vec(),
            _ => Vec::new(),
        };
        drop(rep);
        self.show_reply(text, &rq.words, rq.mode, err);
        if err {
            self.marker_err(rq.seq, &code, &msg);
        } else {
            self.marker_ok(rq.seq, &rq.words);
        }
        let m = fmtb(&[
            b"[CONSOLE] ",
            &self.admin,
            b"@",
            &self.ip,
            format!(" #{} ", rq.seq).as_bytes(),
            &rq.audit,
            b" -> ",
            if err { b"err: " } else { b"ok" },
            if err { &code } else { b"" },
            if err { b": " } else { b"" },
            if err { &msg[..uprec(&msg, 120)] } else { b"" },
        ]);
        self.audit(rq.audit_level, m);
        self.command_done(true);
    }

    fn parse_status(&mut self, data: &[u8]) {
        let mut st = Status {
            upg: b"-".to_vec(),
            ..Status::default()
        };
        for f in c_cut(data, 512)
            .split(|&b| b == b'|')
            .filter(|f| !f.is_empty())
        {
            let Some(eq) = f.iter().position(|&b| b == b'=') else {
                continue;
            };
            let (k, v) = (&f[..eq], &f[eq + 1..]);
            match k {
                b"name" => st.name = sanitize(v, 64),
                b"hubs" => scan_pair(v, &mut st.hubs_up, &mut st.hubs_total),
                b"bots" => scan_pair(v, &mut st.bots_on, &mut st.bots_total),
                b"upg" => st.upg = sanitize(v, 24),
                b"frozen" => st.frozen = fmt::atoi(v) != 0,
                b"rollup" => st.rollup = fmt::atoi(v) != 0,
                b"split" => st.split = fmt::atoi(v) != 0,
                b"loglevel" => st.loglevel = fmt::atoi(v),
                b"consolelevel" => st.consolelevel = fmt::atoi(v),
                _ => {}
            }
        }
        st.have = true;
        if !st.name.is_empty() {
            self.hubname = c_cut(&st.name, 64).to_vec();
        }
        self.st = st;
    }

    fn request_view(&mut self, kind: Rq, now_ms: i64) {
        // Replies come back in request order, and a command may be answered
        // late (channel op waits for a bot): refresh only between commands.
        if self.user_busy {
            return;
        }
        if self.rq.iter().any(|r| r.kind == kind) || self.rq.len() >= MAX_PENDING_RQ {
            return;
        }
        self.rq.push(PendingRq {
            kind,
            ..PendingRq::default()
        });
        if kind == Rq::ViewUpg {
            self.core_frame(CMD_ADMIN_UPGRADE_STATUS, b"");
            self.upg_at = now_ms;
        } else {
            self.core_frame(CMD_ADMIN_STATS, b"");
            self.stats_at = now_ms;
        }
    }

    /// View 4: ask for the details of the run picked.  False when it cannot
    /// go out now; the next status or details reply tries again.
    fn request_run(&mut self, id: &[u8]) -> bool {
        if self.user_busy
            || self.rq.len() >= MAX_PENDING_RQ
            || self.rq.iter().any(|r| r.kind == Rq::ViewRun)
        {
            return false;
        }
        self.rq.push(PendingRq {
            kind: Rq::ViewRun,
            run_id: id.to_vec(),
            ..PendingRq::default()
        });
        let payload = [b"history|".as_slice(), id].concat();
        self.core_frame(CMD_ADMIN_UPGRADE_STATUS, &payload);
        true
    }

    /// Hold the pick to the runs the last status listed: the top row follows
    /// the newest run, any other stays on its run while newer ones arrive.
    fn upg_sync_sel(&mut self) {
        self.upg_runs = 0;
        let Some(text) = self.upg_text.as_deref() else {
            return;
        };
        let rep = fmt::creply_parse(text);
        let runs: Vec<&fmt::Crec> = rep.r.iter().filter(|x| x.typ == b"run").collect();
        let n = runs.len() as i32;
        let found = if self.upg_sel > 0 {
            runs.iter()
                .position(|r| r.rv("id") == Some(self.upg_sel_id.as_slice()))
                .map(|p| p as i32)
        } else {
            None
        };
        let at = found.unwrap_or(if self.upg_sel < n {
            self.upg_sel
        } else {
            n - 1
        });
        self.upg_runs = n;
        self.upg_sel = at.max(0);
        if n == 0 {
            self.upg_sel_id.clear();
            self.run_id.clear();
            self.run_text = None;
            return;
        }
        let r = runs[at as usize];
        let Some(id) = r.rv("id").map(<[u8]>::to_vec) else {
            return;
        };
        let rev = r.rvi("rev", 0);
        if id != self.upg_sel_id {
            self.upg_sel_id.clone_from(&id);
            self.run_text = None;
            self.run_id.clear(); // nothing cached: ask again, even for a run asked for before
        }
        if (id != self.run_id || rev != self.run_rev) && self.request_run(&id) {
            self.run_id = id;
            self.run_rev = rev;
        }
    }

    /// Human event lines (§3, D14): pretty only; line mode with display
    /// events on, the full-screen console view always.
    fn human_events(&self) -> bool {
        !self.raw && (!self.line_mode || self.events_on)
    }

    fn human_event(&mut self, text: &[u8], kind: u8) {
        if self.line_mode {
            self.lm_async(text);
        } else {
            self.fs_timestamped(V_CONSOLE, text, kind);
        }
    }

    /// What changed between two trees, as a line each (D14).  UI1-4: the
    /// rows' lookups by uuid go through `trow_keys` / `trow_find`.
    fn tree_events(&mut self, old: &[u8], cur: &[u8]) {
        let a = parse_tree(old);
        let b = parse_tree(cur);
        let sl = self.session_log_phrase(128);
        let (g_on, g_warn, g_off) = {
            let c = self.ctx(fmt::FMT_MODE_NORMAL, &sl);
            (
                fmt::glyph(&c, fmt::G_ON),
                fmt::glyph(&c, fmt::G_WARN),
                fmt::glyph(&c, fmt::G_OFF),
            )
        };
        let g_dash = {
            let c = self.ctx(fmt::FMT_MODE_NORMAL, &sl);
            fmt::glyph(&c, fmt::G_DASH)
        };
        // bots in / out / moved: the hub is the nearest H row above; hubs
        // are told apart by uuid, the name is for display (and the fallback
        // when a row has no uuid)
        let hubs = |rows: &[TRow]| -> Vec<Option<usize>> {
            let mut h: Option<usize> = None;
            rows.iter()
                .enumerate()
                .map(|(i, r)| {
                    if r.typ == b'H' {
                        h = Some(i);
                    }
                    h
                })
                .collect()
        };
        let hub_a = hubs(&a);
        let hub_b = hubs(&b);
        let hub_name = |rows: &'_ [TRow], h: Option<usize>| -> Vec<u8> {
            h.map(|i| rows[i].name.clone()).unwrap_or_default()
        };
        // UI1-4 (review 2026-12-13): the B rows of each tree by uuid, so "the
        // first B row of the other tree with this uuid" is a binary search
        let (ka, kb) = (trow_keys(&a), trow_keys(&b));
        // other hubs up / down.  A hub out of reach takes its bots out of our
        // tree, but they may still be on it: they are named with the hub as
        // unseen, not as disconnected; a hub back brings its bots in one line.
        let mut came = vec![false; b.len()];
        let mut went = vec![false; a.len()];
        for (j, bj) in b.iter().enumerate() {
            if bj.typ != b'H' || bj.depth < 1 {
                continue;
            }
            let Some((ai_idx, ai)) = a
                .iter()
                .enumerate()
                .find(|(_, ai)| ai.typ == b'H' && ai.uuid == bj.uuid && ai.name == bj.name)
            else {
                continue;
            };
            if ai.online == bj.online {
                continue;
            }
            let mut names: Vec<u8> = Vec::new();
            let mut n = 0usize;
            if bj.online {
                for (k, bk) in b.iter().enumerate() {
                    if bk.typ != b'B' || hub_b[k] != Some(j) {
                        continue;
                    }
                    if trow_find(&ka, &bk.uuid).is_some() {
                        continue; // it was in the tree already
                    }
                    came[k] = true;
                    event_name(&mut names, &bk.name, n);
                    n += 1;
                }
            } else {
                for (k, ak) in a.iter().enumerate() {
                    if ak.typ != b'B' || hub_a[k] != Some(ai_idx) {
                        continue;
                    }
                    if trow_find(&kb, &ak.uuid).is_some() {
                        continue; // still in the tree (moved)
                    }
                    went[k] = true;
                    event_name(&mut names, &ak.name, n);
                    n += 1;
                }
            }
            event_more(&mut names, n);
            let l = if bj.online {
                if n > 0 {
                    fmtb(&[
                        g_on,
                        b" hub ",
                        &bj.name,
                        b" is back ",
                        g_dash,
                        format!(" {n} bot{} with it: ", if n == 1 { "" } else { "s" }).as_bytes(),
                        &names,
                    ])
                } else {
                    fmtb(&[g_on, b" hub ", &bj.name, b" is back"])
                }
            } else if n > 0 {
                fmtb(&[
                    g_warn,
                    b" hub ",
                    &bj.name,
                    b" out of reach (down, or split from us) ",
                    g_dash,
                    format!(
                        " {n} bot{} behind it unseen: ",
                        if n == 1 { "" } else { "s" }
                    )
                    .as_bytes(),
                    &names,
                ])
            } else {
                fmtb(&[
                    g_warn,
                    b" hub ",
                    &bj.name,
                    b" out of reach (down, or split from us)",
                ])
            };
            self.human_event(c_cut(&l, 512), if bj.online { RL_DIM } else { RL_WARN });
        }
        for (j, bj) in b.iter().enumerate() {
            if bj.typ != b'B' || came[j] {
                continue;
            }
            match trow_find(&ka, &bj.uuid) {
                None => {
                    let l = fmtb(&[
                        g_on,
                        b" bot ",
                        &bj.name,
                        b" connected to ",
                        &hub_name(&b, hub_b[j]),
                    ]);
                    self.human_event(c_cut(&l, 512), RL_DIM);
                }
                Some(i) if !same_hub(&a, hub_a[i], &b, hub_b[j]) => {
                    let l = fmtb(&[
                        g_on,
                        b" bot ",
                        &bj.name,
                        b" moved from ",
                        &hub_name(&a, hub_a[i]),
                        b" to ",
                        &hub_name(&b, hub_b[j]),
                    ]);
                    self.human_event(c_cut(&l, 512), RL_DIM);
                }
                _ => {}
            }
        }
        for (i, ai) in a.iter().enumerate() {
            if ai.typ != b'B' || went[i] {
                continue;
            }
            if trow_find(&kb, &ai.uuid).is_none() {
                let l = fmtb(&[
                    g_off,
                    b" bot ",
                    &ai.name,
                    b" disconnected from ",
                    &hub_name(&a, hub_a[i]),
                ]);
                self.human_event(c_cut(&l, 512), RL_DIM);
            }
        }
    }

    /// After login: what the mesh looks like, once (§2.1).
    fn greet_status(&mut self) {
        if self.greeted {
            return;
        }
        self.greeted = true;
        if self.raw || self.seq > 0 {
            return;
        }
        let sl = self.session_log_phrase(128);
        let dot = fmt::glyph(&self.ctx(fmt::FMT_MODE_NORMAL, &sl), fmt::G_DOT);
        let lw = |l: i32| -> &'static str {
            if (0..=4).contains(&l) {
                LEVEL_WORD[l as usize]
            } else {
                "?"
            }
        };
        let l1 = fmtb(&[
            format!(" hubs {}/{} up ", self.st.hubs_up, self.st.hubs_total).as_bytes(),
            dot,
            format!(" bots {}/{} online ", self.st.bots_on, self.st.bots_total).as_bytes(),
            dot,
            format!(
                " log file {}, console {}",
                lw(self.st.loglevel),
                lw(self.st.consolelevel)
            )
            .as_bytes(),
        ]);
        let l1 = c_cut(&l1, 256).to_vec();
        let l2 = b" type help for commands";
        if self.line_mode {
            self.lm_async(&l1);
            self.lm_async(l2);
        } else {
            self.fs_line(&l1, RL_DIM);
            self.fs_line(l2, RL_DIM);
        }
    }

    fn on_event(&mut self, payload: &[u8], now_ms: i64) {
        let Some(bar) = payload.iter().position(|&b| b == b'|') else {
            return;
        };
        // a NUL inside the topic would end it early for strcmp below
        if bar >= 16 || payload[..bar].contains(&0) {
            return;
        }
        let topic = &payload[..bar];
        let data = &payload[bar + 1..];
        let dl = data.len();
        match topic {
            b"me" => {
                // "flags=<letters>": only letters of USER_FLAG_LETTERS are kept
                let mut f = String::new();
                if let Some(v) = data.strip_prefix(b"flags=")
                    && !v.is_empty()
                {
                    for &b in v {
                        if f.len() >= USER_FLAGS_MAX {
                            break;
                        }
                        if b != 0 && USER_FLAG_LETTERS.as_bytes().contains(&b) {
                            f.push(b as char);
                        }
                    }
                }
                self.flags = Some(f);
            }
            b"status" => {
                let clean = sanitize(data, dl + 1);
                self.parse_status(&clean);
                if self.line_mode {
                    let line = fmtb(&[b"[evt status] ", &clean]);
                    self.lm_async(c_cut(&line, dl + 32));
                }
                self.greet_status();
                self.dirty = true;
            }
            b"tree" => {
                // sanitize each row, keep the newlines
                let mut tree = Vec::with_capacity(dl + 1);
                let mut rows = 0;
                let mut i = 0;
                while i < dl {
                    let mut j = i;
                    while j < dl && data[j] != b'\n' {
                        j += 1;
                    }
                    if j > i {
                        let cap = dl + 2 - tree.len();
                        tree.extend_from_slice(&sanitize(&data[i..j], cap));
                        tree.push(b'\n');
                        rows += 1;
                    }
                    i = j + 1;
                }
                if self.line_mode {
                    let mut blk = format!("[evt tree] begin {rows}\n").into_bytes();
                    let mut p = 0;
                    while p < tree.len() {
                        let n = tree[p..]
                            .iter()
                            .position(|&b| b == b'\n')
                            .unwrap_or(tree.len() - p);
                        blk.extend_from_slice(b"[evt tree] ");
                        blk.extend_from_slice(&tree[p..p + n]);
                        blk.push(b'\n');
                        p += n + 1;
                    }
                    blk.extend_from_slice(b"[evt tree] end");
                    self.lm_async(&blk);
                }
                if self.human_events()
                    && let Some(old) = self.tree.clone()
                {
                    self.tree_events(&old, &tree);
                }
                self.tree = Some(tree);
                self.dirty = true;
            }
            b"upg" => {
                let clean = sanitize(data, 256);
                if self.line_mode {
                    let line = fmtb(&[b"[evt upg] ", &clean]);
                    self.lm_async(c_cut(&line, 300));
                } else if self.view == V_UPG {
                    self.request_view(Rq::ViewUpg, now_ms);
                }
                if self.human_events() && clean != self.last_upg {
                    // <id>|<phase>|<done>/<total>|<failed>
                    let mut f: [Vec<u8>; 4] = Default::default();
                    let mut k = 0;
                    let mut p = 0;
                    while k < 4 {
                        let q = clean[p..].iter().position(|&b| b == b'|').map(|x| p + x);
                        let n = q.unwrap_or(clean.len()) - p;
                        f[k] = clean[p..p + n.min(63)].to_vec();
                        k += 1;
                        match q {
                            Some(q) => p = q + 1,
                            None => break,
                        }
                    }
                    let failed = fmt::atoi(&f[3]) > 0;
                    let line = fmtb(&[
                        b"upgrade ",
                        &f[0],
                        b": ",
                        &f[2],
                        b" done (",
                        &f[1],
                        b")",
                        if failed { b", " } else { b"" },
                        if failed { &f[3] } else { b"" },
                        if failed { b" failed" } else { b"" },
                    ]);
                    if !clean.is_empty() {
                        self.human_event(c_cut(&line, 300), if failed { RL_WARN } else { RL_DIM });
                    }
                }
                self.last_upg = c_cut(&clean, 256).to_vec();
            }
            b"log" => {
                let Some(b2) = data.iter().position(|&b| b == b'|') else {
                    return;
                };
                if b2 >= 16 {
                    return;
                }
                let lvl = cstr(&data[..b2]);
                let clean = sanitize(&data[b2 + 1..], CONSOLE_LOG_LINE_MAX + 8);
                let mut level = LOG_INFO;
                for (i, w) in LEVEL_WORD.iter().enumerate().skip(1) {
                    if lvl == w.as_bytes() {
                        level = i as i32;
                    }
                }
                if self.line_mode {
                    if !self.log_on {
                        return;
                    }
                    let line = if self.raw {
                        fmtb(&[
                            format!("[log {}] ", LEVEL_WORD[level as usize]).as_bytes(),
                            &clean,
                        ])
                    } else {
                        fmtb(&[
                            format!("[log {} ", LEVEL_WORD[level as usize]).as_bytes(),
                            &clock_utc(true),
                            b"] ",
                            &clean,
                        ])
                    };
                    self.lm_async(c_cut(&line, CONSOLE_LOG_LINE_MAX + 48));
                } else {
                    let kind = match level {
                        LOG_ERROR => RL_ERR,
                        LOG_WARNING => RL_WARN,
                        LOG_DEBUG => RL_DIM,
                        _ => RL_NORMAL,
                    };
                    self.fs_add(V_LOG, &clean, kind, level);
                }
            }
            b"drop" => {
                // the payload is not NUL-terminated: parse a bounded copy
                let n = fmt::strtoull(&data[..dl.min(23)], 10);
                self.dropped = self.dropped.wrapping_add(n);
            }
            _ => {}
        }
    }

    /// A frame from the core.
    pub fn core_frame_in(&mut self, op: u8, payload: &[u8], now_ms: i64) {
        self.now_ms = now_ms;
        if op == CONSOLE_REPLY {
            self.on_reply(payload);
        } else if op == CMD_CONSOLE {
            self.on_event(payload, now_ms);
        }
    }
}

/// Raw format: the records as the hub sent them, sanitized, one per line.
fn raw_lines(text: &[u8], role: u8) -> Flines {
    let mut out = Flines::new();
    let mut end = text.len();
    while end > 0 && matches!(text[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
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
        let clean = sanitize(&text[i..i + n], n + 2);
        fmt::flines_add(&mut out, role, &clean);
        i = j + 1;
    }
    out
}

// ===========================================================================
// Running a command line
// ===========================================================================
/// channel set <#chan> takes the hub's 16 tokens of up to three words each
/// (flood <type> <value>): 3 + 16 * 3 = 51.
const MAX_WORDS: usize = 52;

struct Words {
    buf: Vec<u8>,
    /// (start, end) of each word in `buf` (= where it starts in the line)
    w: Vec<(usize, usize)>,
    /// words past MAX_WORDS were left over
    more: bool,
    /// 2.5.5 H3: a name argument's escaped form, in place of its word (the
    /// `w` offsets still point into the line as typed)
    esc: Vec<Option<Vec<u8>>>,
}

impl Drop for Words {
    fn drop(&mut self) {
        crate::crypto::wipe(&mut self.buf);
    }
}
impl Words {
    fn split(line: &[u8]) -> Words {
        let buf = c_cut(line, CONSOLE_INPUT_MAX).to_vec();
        let mut w = Vec::new();
        let mut p = 0;
        while p < buf.len() && w.len() < MAX_WORDS {
            while p < buf.len() && buf[p] == b' ' {
                p += 1;
            }
            if p >= buf.len() {
                break;
            }
            let s = p;
            while p < buf.len() && buf[p] != b' ' {
                p += 1;
            }
            w.push((s, p));
            if p < buf.len() {
                p += 1;
            }
        }
        while p < buf.len() && buf[p] == b' ' {
            p += 1;
        }
        let more = p < buf.len();
        let esc = vec![None; w.len()];
        Words { buf, w, more, esc }
    }

    fn n(&self) -> usize {
        self.w.len()
    }

    fn get(&self, i: usize) -> &[u8] {
        if let Some(e) = &self.esc[i] {
            return e;
        }
        let (s, e) = self.w[i];
        &self.buf[s..e]
    }
}

/// 2.5.5 H3 (C `name_arg`): is argument k (0 = the first after the command
/// words) a nick, a channel or a mask?  Those may hold '|' and go out
/// escaped.
fn name_arg(c: &CmdDef, ws: &Words, argi: usize, k: usize) -> bool {
    const T: [(&str, &str, u32); 24] = [
        ("bot", "show", 1),
        ("bot", "del", 1),
        ("bot", "move", 1),
        ("bot", "resync", 1),
        ("bot", "add", 1),
        ("server", "order", 1),
        ("user", "chan", 4),
        ("user", "mask", 4),
        ("user", "add", 24),
        ("channel", "show", 1),
        ("channel", "who", 1),
        ("channel", "add", 1),
        ("channel", "del", 1),
        ("channel", "mode", 1),
        ("channel", "set", 1),
        ("channel", "op", 3),
        ("channel", "invite", 3),
        ("channel", "kick", 3),
        ("channel", "ban", 3),
        ("ban", "list", 1),
        ("ban", "add", 3),
        ("ban", "del", 3),
        ("flood", "list", 1),
        ("flood", "clear", 1),
    ];
    let Some(sub) = c.sub else {
        return false;
    };
    if k > 30 {
        return false;
    }
    if c.cmd == "bot" && sub == "set" {
        return k == 1 && argi < ws.n() && eq_ic(ws.get(argi), "cron");
    }
    T.iter()
        .find(|t| t.0 == c.cmd && t.1 == sub)
        .is_some_and(|t| (t.2 >> k) & 1 != 0)
}

fn find_cmd(ws: &Words) -> Option<(&'static CmdDef, usize)> {
    let c: &[u8] = if ws.get(0) == b"?" {
        b"help"
    } else {
        ws.get(0)
    }; // ? = help
    for d in CMDS {
        if !eq_ic(c, d.cmd) {
            continue;
        }
        match d.sub {
            Some(sub) => {
                if ws.n() >= 2 && eq_ic(ws.get(1), sub) {
                    return Some((d, 2));
                }
            }
            None => return Some((d, 1)),
        }
    }
    None
}

fn cmd_known_word(w: &[u8]) -> bool {
    CMDS.iter().any(|d| eq_ic(w, d.cmd))
}

fn cmd_words(d: &CmdDef) -> Vec<u8> {
    match d.sub {
        Some(sub) => format!("{} {}", d.cmd, sub).into_bytes(),
        None => d.cmd.as_bytes().to_vec(),
    }
}

/// help <group> <command>: usage, what it does, each argument, examples.
/// The commands flag `f` allows, from `CMD_FLAGS`: "bot add, del · ban add".
/// "a/o" rows count for a and for o.  C `flag_cmds`.
fn flag_cmds(f: u8) -> String {
    let mut out = String::new();
    let mut prev: Option<&str> = None;
    for &(cmd, sub, fl) in CMD_FLAGS {
        let hit = if fl == "a/o" {
            f == b'a' || f == b'o'
        } else {
            fl.as_bytes() == [f]
        };
        if !hit {
            continue;
        }
        if prev == Some(cmd) {
            out.push_str(", ");
            out.push_str(sub);
        } else {
            if !out.is_empty() {
                out.push_str(" · ");
            }
            out.push_str(cmd);
            out.push(' ');
            out.push_str(sub);
        }
        prev = Some(cmd);
    }
    out
}

/// (path, brief, usage, text, examples): generated from irchub hub_console_ui.c TOPICS
#[rustfmt::skip]
const TOPICS: &[(&str, &str, &str, &str, &str); 67] = &[
    ("bot set flood", "how many commands, messages or CTCPs a bot takes before it acts", "bot set flood <cmd|msg|ctcp> <N:S|off|default>", "N:S = more than N in S seconds trips it (N 1-1000, S 1-3600); off = no limit; default = back to the built-in.\ncmd counts per user: extras are dropped, 3x the rate ignores the user.  msg and ctcp count per host: the host is ignored for ignoretime.  Every bot on every hub gets the same values.", "bot set flood cmd 10:30\nbot set flood msg off\nbot set flood ctcp default"),
    ("bot set ignoretime", "how long a flooding host or user stays ignored", "bot set ignoretime <min|default>", "Minutes, 1-1440; default = back to the built-in 10 min.  Every bot gets the same value.", "bot set ignoretime 20\nbot set ignoretime default"),
    ("bot set sendq", "how fast a bot talks to its IRC server", "bot set sendq <B:I|default>", "B lines (1-100) at once, then one every I ms (0-10000, 0 = no delay); default = back to the built-in 10:100.  Every bot gets the same value.", "bot set sendq 5:250\nbot set sendq default"),
    ("bot set cron", "the keepalive crontab line on each bot's host (default off)", "bot set cron <global|nick|uuid> <on|off>", "The keepalive crontab line on each bot's host: every 5 minutes it starts the bot if it is not running (the line ends # ircbot:production:<dir>:).\non adds the line, off removes only that tagged line; no other crontab line is ever changed.  A hand-written line that runs the same binary path is left alone and shows as manual.  The bot needs .ircbot.pass in its directory to start unattended.\nA bot looks at its line once an hour, and at once when its setting changes.  The CRON column of bot list shows what it found: yes, silent (cron has not run the line for 15 min), manual, no, busy (another node held the crontab lock; it tries again in 10-30 s) or failed (bot show has why).\nglobal = every bot; a nick or uuid = that bot only, until the next global (Tab completes both).", "bot set cron global on\nbot set cron alpha off\nbot set cron global off"),
    ("bot resync all", "every bot, from whichever hub each is on", "bot resync all", "Sends every bot its whole config again instead of only what changed.", "bot resync all"),
    ("hub set name", "this hub's name", "hub set name <name>", "A-Z a-z 0-9 . _ -, 1-63 characters.", "hub set name west"),
    ("hub set bindip", "the address this hub listens on", "hub set bindip <ip>", "Takes effect at the next restart; hub set shows the pending value until then.", "hub set bindip 0.0.0.0"),
    ("hub set bindip6", "a second, IPv6-only address to listen on", "hub set bindip6 <v6 address|off>", "Beside an IPv4 bindip, for a host with several addresses (bindip :: already takes both families).  Takes effect at the next restart; off removes it.", "hub set bindip6 2001:db8::10"),
    ("hub set port", "the port this hub listens on", "hub set port <1-65535>", "Takes effect at the next restart; bots and hubs that dial this hub need the new port.", "hub set port 6697"),
    ("hub set pubkey", "store this hub's public key again", "hub set pubkey <key>", "The 88-character key its private key derives; refused if it does not match.  A new key is hub rekey.", "hub set pubkey O7Eu2jwpjbXeJVl/VNkk8uF+eKJq2JU+2CGO5oLwu76QIeLzAJ0VLJEb8fJexoOpAnFBZnZ6+9jlvQ+wEk7Lig=="),
    ("hub set autopurge", "purge tombstones older than <days>, daily", "hub set autopurge <days>", "0 = off.  Checked daily on every hub; hub purge clears them by hand.", "hub set autopurge 30\nhub set autopurge 0"),
    ("hub set ssh", "this hub's SSH console limits", "hub set ssh [<name> <value|default>]", "Alone it shows every limit, its value and its built-in.  A change applies to the next connection.  N:S is N per S seconds.", "hub set ssh\nhub set ssh preauth 16\nhub set ssh authfail 3:3600"),
    ("hub set conn", "this hub's connection limits (bots, hubs and SSH)", "hub set conn [<name> <value|default>]", "Alone it shows every limit, its value and its built-in.  A change applies to the next connection.  N:S is N per S seconds; B is seconds blocked.", "hub set conn\nhub set conn perip 8\nhub set conn churn 30:10:30"),
    ("hub set key", "replace a linked hub's public key", "hub set <#|uuid|name> key <key>", "The hub by its number in hub list, its uuid or its name (Tab completes names and uuids), then its new 88-character public key: hub show or ./irchub -id on that hub.", "hub set east key O7Eu2jwpjbXeJVl/VNkk8uF+eKJq2JU+2CGO5oLwu76QIeLzAJ0VLJEb8fJexoOpAnFBZnZ6+9jlvQ+wEk7Lig=="),
    ("hub set address", "a linked hub's new address (it moved)", "hub set <#|uuid|name> address <ip|host> [<port>]", "The hub by its number in hub list, its uuid or its name (Tab completes names and uuids), then its new address: an IPv4 or IPv6 address, or a host name, as hub add takes it; no port keeps the one it has.  A host name is looked up first (a name that does not resolve is refused) and again for every connection attempt.  A link this hub dialled is dropped and the new address dialled at once; a link the other hub dialled in stays up.  Its uuid, name and key stay.  On this hub only: every hub that dials it needs the same.", "hub set east address east.example.org\nhub set east address 203.0.113.7 6697\nhub set 2 address 2001:db8::7"),
    ("hub set cron", "the keepalive crontab line on each hub's host (default off)", "hub set cron <global|#|uuid|name> <on|off>", "The keepalive crontab line on each hub's host: every 5 minutes it starts the hub if it is not running (the line ends # irchub:production:<dir>:).\non adds the line, off removes only that tagged line; no other crontab line is ever changed.  A hand-written line that runs the same binary path is left alone and shows as manual.  The hub needs .irchub.pass in its directory to start unattended.\nA hub looks at its line once an hour, and at once when its setting changes.  The CRON column of hub list shows what it found: yes, silent (cron has not run the line for 15 min), manual, no, busy (another node held the crontab lock; it tries again in 10-30 s) or failed (hub show has why).\nglobal = every hub; a hub list number, uuid or name (this hub's too) = that hub only, until the next global (Tab completes names and uuids).", "hub set cron global on\nhub set cron east off\nhub set cron global off"),
    ("hub purge now", "every tombstone, whatever its age", "hub purge now", "Asks y/N.  Deleted bots stay on bot revoked.", "hub purge now"),
    ("log set file", "the log file's level", "log set file <level>", "none error warning info debug, or 0-4: that level and worse are written.", "log set file info"),
    ("log set console", "the console log ring's level", "log set console <level>", "none error warning info debug, or 0-4: what the log view and log on can show.", "log set console debug"),
    ("log set size", "the log file's size limit", "log set size <MB|<n>k|<n>b>", "<MB>, <n>k or <n>b, at most 1024 MB.", "log set size 50\nlog set size 512k"),
    ("log filter clear", "drop the log view filter", "log filter clear", "The log view shows every line again.", "log filter clear"),
    ("acl add allow", "the allow list", "acl add allow <ip[/n]> [console] [reason]", "Once the allow list has an entry, only the addresses on it may connect (console entries: only SSH logins).", "acl add allow 203.0.113.0/24"),
    ("acl add deny", "the deny list", "acl add deny <ip[/n]> [console] [global] [reason]", "A listed address is refused, and an open inbound connection from it is closed.", "acl add deny 198.51.100.9"),
    ("acl add console", "the entry applies to SSH logins only", "acl add allow|deny <ip[/n]> console", "Bots and other hubs are not affected; without it the entry applies to everything.", "acl add allow 203.0.113.7 console"),
    ("acl add global", "deny on every hub of the network", "acl add deny <ip[/n]> [console] global [reason]", "Deny only. Every hub gets the entry and it wins over their own allow lists; a hub never refuses its own peers by it. Refused when it covers your address, a hub's or a bot's.", "acl add deny 192.0.2.0/24 global scanners"),
    ("acl add reason", "why the entry is there", "acl add allow|deny <ip[/n]> [console] [global] <reason>", "The rest of the line, at most 120 bytes and no |; quote it if it starts with console or global. acl list shows it with the admin who added the entry.", "acl add deny 198.51.100.9 port scanner"),
    ("acl del allow", "remove an allow list entry", "acl del allow <ip[/n]> [console]", "The entry exactly as acl list shows it (asks y/N).", "acl del allow 203.0.113.0/24"),
    ("acl del deny", "remove a deny list entry", "acl del deny <ip[/n]> [console] [global]", "The entry exactly as acl list shows it (asks y/N).", "acl del deny 198.51.100.9"),
    ("acl del console", "an entry that was added with console", "acl del allow|deny <ip[/n]> console", "Give it for an entry that was added with it.", "acl del allow 203.0.113.7 console"),
    ("acl del global", "a global entry, from every hub", "acl del deny <ip[/n]> [console] global", "Removes it on every hub of the network (asks y/N).", "acl del deny 192.0.2.0/24 global"),
    ("user list admin", "admins only", "user list admin", "Every admin with key, last seen and masks.", "user list admin"),
    ("user list oper", "opers only", "user list oper", "Every oper with key, last seen and masks.", "user list oper"),
    ("user add admin", "an admin, with flags", "user add admin <name> <key> <mask> <flags>", "flags: +a for a full admin (every command), or the letters of what they may change: b bots, c channels, h hub, o opers, u upgrades (+chu).  Every admin may log in and view everything.", "user add admin dana O7Eu2jwpjbXeJVl/VNkk8uF+eKJq2JU+2CGO5oLwu76QIeLzAJ0VLJEb8fJexoOpAnFBZnZ6+9jlvQ+wEk7Lig== dana!*@* +chu"),
    ("user add oper", "an oper, with channels", "user add oper <name> <key> <mask> <channels>", "channels: * for every channel, or the channels, comma-separated (#ircbot,#dev); on each they may op, invite, unban, key.", "user add oper alice O7Eu2jwpjbXeJVl/VNkk8uF+eKJq2JU+2CGO5oLwu76QIeLzAJ0VLJEb8fJexoOpAnFBZnZ6+9jlvQ+wEk7Lig== alice!*@*.example.net #ircbot"),
    ("user set key", "replace a user's key", "user set <name> key <key>", "Anyone's (your own needs no flag); their new 88-character public key.  Asks y/N.", "user set alice key O7Eu2jwpjbXeJVl/VNkk8uF+eKJq2JU+2CGO5oLwu76QIeLzAJ0VLJEb8fJexoOpAnFBZnZ6+9jlvQ+wEk7Lig=="),
    ("user set flags", "an admin's flags", "user set <name> flags <+x-y|letters|+a>", "+c-u adds and removes, chu or +a replaces them all.  Needs +a.", "user set dana flags +b-u\nuser set dana flags +a"),
    ("user chan add", "give an oper a channel", "user chan add <name> <#chan|*>", "* = every channel; * and channels exclude each other (add * drops the channels, add #c drops *).", "user chan add alice #ops\nuser chan add alice *"),
    ("user chan del", "take a channel away from an oper", "user chan del <name> <#chan|*>", "del * takes everything away.", "user chan del alice #dev\nuser chan del alice *"),
    ("user mask add", "add a usermask", "user mask add <name> <mask>", "nick!user@host (* and ? match).", "user mask add alice alice!*@203.0.113.*"),
    ("user mask del", "remove a usermask", "user mask del <name> <mask>", "The mask exactly as user show lists it (asks y/N).", "user mask del alice alice!*@*.example.net"),
    ("channel set default", "the network default every channel inherits", "channel set default [+opt|-opt|<name> <value|default>|flood <type> <N:S|off|default>]", "A channel without its own value for a setting follows this one; default on a setting here goes back to the built-in.", "channel set default\nchannel set default -dynamicbans\nchannel set default bantime 60"),
    ("channel set flood", "the channel floods: chan ctcp join nick deop kick ban", "channel set <#chan|default> flood <type> <N:S|off|default>", "N:S = more than N in S seconds from one host trips it; off = no limit here; default = inherit.  Only unauthorised members are acted on, and only by an opped bot.", "channel set #ops flood join 10:60\nchannel set #ops flood chan off"),
    ("channel ban perm", "the ban never expires (the default)", "channel ban <#chan|*> <mask> perm [sticky] [reason]", "Without a duration a ban is perm.", "channel ban #ops *!*@203.0.113.7 perm"),
    ("channel ban sticky", "put the ban back at once if an op removes it", "channel ban <#chan|*> <mask> [<min>|perm] sticky [reason]", "The bots set it again as soon as they see it lifted.", "channel ban #ops *!*@203.0.113.7 60 sticky"),
    ("ban add perm", "the ban never expires (the default)", "ban add <#chan|*> <mask> perm [sticky] [reason]", "Without a duration a ban is perm.", "ban add #ops *!*@203.0.113.7 perm"),
    ("ban add sticky", "put the ban back at once if an op removes it", "ban add <#chan|*> <mask> [<min>|perm] sticky [reason]", "The bots set it again as soon as they see it lifted.", "ban add * *!*@*.badhost.example 1440 sticky open proxy"),
    ("server add weight=", "this server's share of the bots (default 1)", "server add <host[:port]> weight=<1-100>", "1-100 (default 1).  Each bot's assigned server is picked with odds in proportion to its weight, and a server takes at most its share, bots x weight / total weight (rounded up): with weights 1, 1 and 2 and 8 bots, up to 4 start on the weight-2 server and 2 on each other.  Every usable server stays in every bot's order as a fallback.  A new value applies at each bot's next connect; server rebalance force moves them now.", "server add irc.example.net weight=2"),
    ("server add tls=", "how bots connect to this server (default off)", "server add <host[:port]> tls=verify|noverify|off", "verify: the bot checks the server's certificate against the host's CA list and the name it dialled; a bad certificate is refused before anything is sent, and the bot tries the name's next address, then the next server.  noverify: TLS with any certificate (encrypted, the server's identity unchecked).  off: plain text, on every port.  Any port can be TLS: no tls= means off, 6697 included.  A server added before 2.5.7 has no setting: on 6697 it is 'checking' (TLS, any certificate, the result reported: noverify at once if the certificate fails, verify after a day of good checks), on any other port off.  A round-robin name can be verify too: the certificate must carry that name.", "server add irc.example.net:6697 tls=verify\nserver add irc.example.net:9999 tls=noverify"),
    ("server add max=", "a soft cap on the bots that start on it (default 0, no cap)", "server add <host[:port]> max=<0-100>", "0-100 (default 0, no cap): at most this many bots get it as their assigned server; the rest start on another under its share.  It is soft: spreading one host's bots over different servers comes first, and when every server is full the bots still get one.  A bot can still fall back to it, so it is not a connection limit.  For a server that limits connections per network or per host.", "server add irc.example.net max=20"),
    ("server set weight=", "this server's share of the bots", "server set <host[:port]|uuid> weight=<1-100>", "1-100 (default 1).  Each bot's assigned server is picked with odds in proportion to its weight, and a server takes at most its share, bots x weight / total weight (rounded up): with weights 1, 1 and 2 and 8 bots, up to 4 start on the weight-2 server and 2 on each other.  Every usable server stays in every bot's order as a fallback.  A new value applies at each bot's next connect; server rebalance force moves them now.", "server set irc.example.net weight=3\nserver set irc.example.net weight 3"),
    ("server set tls=", "how bots connect to this server", "server set <host[:port]|uuid> tls=verify|noverify|off", "verify: the bot checks the server's certificate against the host's CA list and the name it dialled; a bad certificate is refused before anything is sent, and the bot tries the name's next address, then the next server.  noverify: TLS with any certificate (encrypted, the server's identity unchecked).  off: plain text, on every port.  Any port can be TLS: no tls= means off, 6697 included.  A server added before 2.5.7 has no setting: on 6697 it is 'checking' (TLS, any certificate, the result reported: noverify at once if the certificate fails, verify after a day of good checks), on any other port off.  A round-robin name can be verify too: the certificate must carry that name.  When the last certificate check of this server failed, tls=verify asks y/N first: with verify no bot can connect to it until the certificate is fixed.  An automatic noverify (set by the 2.5.7 upgrade when a certificate failed) keeps its warning in server list until verify or an explicit tls=noverify is set.", "server set irc.example.net tls=verify\nserver set irc.example.net:6697 tls=noverify"),
    ("server set max=", "a soft cap on the bots that start on it", "server set <host[:port]|uuid> max=<0-100>", "0-100 (default 0, no cap): at most this many bots get it as their assigned server; the rest start on another under its share.  It is soft: spreading one host's bots over different servers comes first, and when every server is full the bots still get one.  A bot can still fall back to it, so it is not a connection limit.  For a server that limits connections per network or per host.", "server set irc.example.net max=20\nserver set irc.example.net max=0"),
    ("server set enabled=", "whether bots dial this server", "server set <host[:port]|uuid> enabled=on|off [force]", "off: no bot dials it any more and it leaves every bot's server order; bots already on it stay until they disconnect.  on: back in the orders.  Turning off the last usable server needs force (no bot could reconnect).  server list shows it as disabled.", "server set irc.example.net enabled=off\nserver set irc.example.net enabled=on"),
    ("server set port=", "move this server to another port", "server set <host[:port]|uuid> port=<1-65535>", "The entry is named by host and port, so the hub adds host:<new port> with this entry's weight, max and enabled, and removes host:<old port>.  A wrong-network flag does not carry over: the bots check the new port afresh.  Bots on the old port stay until they disconnect, then dial the new one.\nIts tls setting moves with it (any port can be TLS).  Refused if host:<new port> is already in the pool.", "server set irc.example.net port=6697\nserver set irc.example.net port 6697"),
    ("server set force", "turn off the last usable server", "server set <host[:port]|uuid> enabled=off force", "Only with enabled=off on the last server bots can use: no bot can reconnect until one is added or turned back on.", "server set irc.example.net enabled=off force"),
    ("server del force", "remove the last usable server", "server del <host[:port]|uuid> force", "Without it the last server bots can use is not removed: no bot could reconnect.", "server del irc.old.example force"),
    ("server rebalance force", "move the bots that are off their assigned server", "server rebalance force", "In waves: at most 5 bots and a quarter of those off their assigned server per wave, one bot per host, the next wave once they are back and the pace gap has passed.  Run on one hub; server rebalance alone shows how many are off.", "server rebalance force"),
    ("server rebalance stop", "stop the waves this hub drives", "server rebalance stop", "Bots already moved stay where they are.", "server rebalance stop"),
    ("server network show", "the IRC network the bots check for", "server network [show]", "Its NETWORK= name, the other names accepted, the pace gap, maxperhost and how many servers are usable.", "server network"),
    ("server network set", "change the IRC network's name, other names, pace or maxperhost", "server network set name=<NETWORK> alias=<a,b,...|-> pace=<0-600> maxperhost=<0-100>", "One or more of name=, alias=, pace= and maxperhost= in one line; help server network set <name> for each.", "server network set name=EFnet pace=30"),
    ("server network set name=", "the network name the bots check", "server network set name=<NETWORK>", "The NETWORK= value a server sends in its 005 line, 1-64 characters (no | or ,), matched without case.  Learned from the first bot that connects, then kept: a bot leaves a server that names another network unless another bot proves it is linked to ours, and two bots reporting one server flag it wrong network (server list, server clear).", "server network set name=EFnet"),
    ("server network set alias=", "other names accepted for the network", "server network set alias=<a,b,...>|-", "Up to 8 names, comma separated; they replace the list (- for none).  For a network whose servers announce more than one name; the hub suggests one when a bot proves such a server is linked.", "server network set alias=EFNet,efnet.org\nserver network set alias=-"),
    ("server network set pace=", "seconds between two dials of one server from one host", "server network set pace=<0-600>", "Default 15, 0 = off.  Bots on one host that share an assigned server take turns, so the server never sees two connects from that host closer than this; it avoids the connect bursts that get a host banned.  Applies to the next server orders.", "server network set pace=30\nserver network set pace=0"),
    ("server network set maxperhost=", "bots of one host on one server, never more", "server network set maxperhost=<0-100>", "A hard cap, 0 = off: the hubs never give one server more bots from one host (an IPv4 address, an IPv6 /64) than this, so a server's clone limit cannot ban the host.  A bot with no server left under it is unplaced and stays off IRC until a server or a slot frees up (server list names the host).  Not set, the hubs use the least that places every bot and write it once they have been up 5 minutes.  A lower value moves no connected bot; it applies at their next connect, or now with server rebalance force.  A server's max is the soft cap: past every max the extra bots still get a server.", "server network set maxperhost=1\nserver network set maxperhost=0"),
    ("upgrade start bot=", "the bot version to move to (required)", "upgrade start bot=<ver>", "As upgrade releases lists it.", "upgrade start bot=2.4.5"),
    ("upgrade start hub=", "also move the hubs to this version", "upgrade start bot=<ver> hub=<ver>", "- or left out = leave the hubs where they are.", "upgrade start bot=2.4.5 hub=2.4.4"),
    ("upgrade start nodes=", "only these nodes", "upgrade start bot=<ver> nodes=<a,b=c>", "Names or uuids, comma-separated; name=c or name=rs also switches that node's build (default: the whole network).", "upgrade start bot=2.4.5 nodes=alpha,beta=rs"),
];

// ==========================================================================
// Help topics: help <group> <command> <topic> [<topic>] (hub_console_ui.c)
// Every keyword a command takes where it picks what changes (a setting, a
// form, an option word) has a page of its own, listed by the page above it;
// Tab offers the same words.  The setting families come from the tables
// behind the settings views (fmt::setting_info, fmt::limit_info).
// ==========================================================================
const TOPIC_SET_MAX: usize = 40;

struct Topic {
    path: String,
    brief: String,
    usage: String,
    text: String,
    examples: String,
}

fn topic_name(path: &str) -> &str {
    path.rsplit(' ').next().unwrap_or(path)
}

/// The topics right under `parent` ("bot set", "hub set ssh"), in help order.
fn topic_children(parent: &[u8]) -> Vec<Topic> {
    let mut v: Vec<Topic> = Vec::new();
    let mut add = |path: String, brief: &str, usage: String, text: String, examples: String| {
        if v.len() < TOPIC_SET_MAX {
            v.push(Topic {
                path,
                brief: brief.to_string(),
                usage,
                text,
                examples,
            });
        }
    };
    let pl = parent.len();
    for t in TOPICS {
        let p = t.0.as_bytes();
        if p.len() > pl
            && p[..pl].eq_ignore_ascii_case(parent)
            && p[pl] == b' '
            && !p[pl + 1..].contains(&b' ')
        {
            add(
                t.0.to_string(),
                t.1,
                t.2.to_string(),
                t.3.to_string(),
                t.4.to_string(),
            );
        }
    }
    let bot_flood = eq_ic(parent, "bot set flood");
    if bot_flood || eq_ic(parent, "channel set flood") {
        let mut i = 0;
        while let Some((n, def, what)) = fmt::setting_info(i, bot_flood) {
            i += 1;
            let Some(ty) = n.strip_prefix("flood ") else {
                continue;
            };
            if bot_flood {
                add(
                    format!("bot set flood {ty}"),
                    what,
                    format!("bot set flood {ty} <N:S|off|default>"),
                    format!(
                        "Built-in: {def}.\nN:S = more than N in S seconds trips it (N \
                         1-1000, S 1-3600); off = no limit; default = back to the built-in.  \
                         Every bot gets the same value."
                    ),
                    format!("bot set flood {ty} {def}\nbot set flood {ty} default"),
                );
            } else {
                add(
                    format!("channel set flood {ty}"),
                    what,
                    format!("channel set <#chan|default> flood {ty} <N:S|off|default>"),
                    format!(
                        "Built-in: {def}.\nN:S = more than N in S seconds from one host \
                         trips it; off = no limit here; default = inherit (a channel from \
                         default, default from the built-in).  Only unauthorised members are \
                         acted on, and only by an opped bot."
                    ),
                    format!(
                        "channel set #ops flood {ty} {def}\nchannel set #ops flood {ty} default"
                    ),
                );
            }
        }
    } else if eq_ic(parent, "channel set") {
        let mut i = 0;
        while let Some((n, def, what)) = fmt::setting_info(i, false) {
            i += 1;
            if n.starts_with("flood ") {
                continue;
            }
            if fmt::setting_is_flag(n.as_bytes()) {
                add(
                    format!("channel set {n}"),
                    what,
                    format!("channel set <#chan|default> +{n} | -{n}"),
                    format!(
                        "Built-in: {def}.\n+{n} turns it on, -{n} off; several options \
                         can go in one line.  On default it is what every channel without \
                         its own value follows."
                    ),
                    format!("channel set #ops +{n}\nchannel set default -{n}"),
                );
            } else {
                let w = def.split(' ').next().unwrap_or(def);
                add(
                    format!("channel set {n}"),
                    what,
                    format!("channel set <#chan|default> {n} <value|default>"),
                    format!(
                        "Built-in: {def}.\ndefault drops the channel's own value, so it \
                         inherits again."
                    ),
                    format!("channel set #ops {n} {w}\nchannel set #ops {n} default"),
                );
            }
        }
    } else if eq_ic(parent, "hub set ssh") || eq_ic(parent, "hub set conn") {
        let grp = &parent[8..];
        let mut i = 0;
        while let Some((g, n, what)) = fmt::limit_info(i) {
            i += 1;
            if !eq_ic(grp, g) {
                continue;
            }
            add(
                format!("hub set {g} {n}"),
                what,
                format!("hub set {g} {n} <value|default>"),
                format!(
                    "hub set {g} shows its value here and its built-in; default goes \
                     back to the built-in.  This hub only; a change applies to the next \
                     connection."
                ),
                format!("hub set {g} {n} default"),
            );
        }
    }
    v
}

/// The topic `word` under `parent` (a leading + or - is the channel option's
/// sign, not its name).
fn topic_find(parent: &[u8], word: &[u8]) -> Option<Topic> {
    let word = match word.first() {
        Some(b'+' | b'-') => &word[1..],
        _ => word,
    };
    let bare = |w: &[u8]| -> Vec<u8> { w.strip_suffix(b"=").unwrap_or(w).to_ascii_lowercase() };
    let want = bare(word);
    if want.is_empty() {
        return None;
    }
    topic_children(parent)
        .into_iter()
        .find(|t| bare(topic_name(&t.path).as_bytes()) == want)
}

/// The topics under `parent`: a table of name and brief, or (compact, where a
/// settings table above already explains them) one line of names.
fn help_topic_list(f: &mut Flines, parent: &[u8], compact: bool) {
    let set = topic_children(parent);
    if set.is_empty() {
        return;
    }
    fmt::flines_add(f, RL_NORMAL, b"");
    let l = fmtb(&[b" Topics  help ", parent, b" <topic> for one"]);
    fmt::flines_add(f, RL_HEAD, c_cut(&l, 1024));
    if compact {
        let mut l = b"  ".to_vec();
        for t in &set {
            l.push(b' ');
            l.extend_from_slice(topic_name(&t.path).as_bytes());
        }
        fmt::flines_add(f, RL_NORMAL, c_cut(&l, 1024));
    } else {
        let nw = set
            .iter()
            .map(|t| str_width(topic_name(&t.path).as_bytes()))
            .max()
            .unwrap_or(0)
            .min(16);
        for t in &set {
            let nm = topic_name(&t.path).as_bytes();
            let w = str_width(nm);
            let pad = vec![b' '; if w < nw { (nw - w) as usize } else { 0 }];
            let l = fmtb(&[b"   ", nm, &pad, b"  ", t.brief.as_bytes()]);
            fmt::flines_add(f, RL_NORMAL, c_cut(&l, 1024));
        }
    }
}

fn help_command(c: &Ctx, f: &mut Flines, d: &CmdDef) {
    let words = c_cut(&cmd_words(d), 32).to_vec();
    let (mut args, mut ex) = (None, None);
    for h in CMD_HELP {
        if h.0 == d.cmd && h.1 == d.sub {
            args = h.2;
            ex = Some(h.3);
        }
    }
    let conf = match d.confirm {
        Confirm::Yn => Some("asks y/N"),
        Confirm::Type => Some("type to confirm"),
        _ => None,
    };
    let right = if d.sub.is_some() {
        format!(
            "{}{}help {} for the group",
            conf.unwrap_or(""),
            if conf.is_some() { " · " } else { "" },
            d.cmd
        )
    } else {
        conf.unwrap_or("").to_string()
    };
    let right = c_cut(right.as_bytes(), 64).to_vec();
    fmt::title(
        c,
        f,
        &words,
        (!right.is_empty()).then_some(right.as_slice()),
    );
    fmt::flines_add(
        f,
        RL_NORMAL,
        c_cut(&fmtb(&[b"   ", d.usage.as_bytes()]), 1024),
    );
    fmt::flines_add(f, RL_DIM, c_cut(&fmtb(&[b"   ", d.help.as_bytes()]), 1024));
    // the admin flag it needs (plan §2)
    if let Some(fl) = cmd_flag(d) {
        let line = if fl == "a/o" {
            format!(
                "   needs +a for an admin, +o for an oper{}",
                if d.sub == Some("set") {
                    " (your own key: none)"
                } else {
                    ""
                }
            )
        } else if cmd_flag_dual(d) {
            format!(
                "   changing needs +{fl} ({}); viewing needs none",
                flag_word(fl.as_bytes()[0])
            )
        } else {
            format!("   needs +{fl} ({})", flag_word(fl.as_bytes()[0]))
        };
        fmt::flines_add(f, RL_DIM, c_cut(line.as_bytes(), 1024));
    }
    // "name<TAB>text" lines as a two-column list; a long name puts its text
    // on the next line
    if let Some(args) = args {
        let a = args.as_bytes();
        fmt::flines_add(f, RL_NORMAL, b"");
        fmt::flines_add(f, RL_HEAD, b" Arguments");
        let find = |from: usize, ch: u8| a[from..].iter().position(|&b| b == ch).map(|x| from + x);
        let mut nw = 0usize;
        let mut p = 0;
        while p < a.len() {
            let tab = find(p, b'\t');
            let nl = find(p, b'\n').unwrap_or(a.len());
            let w = match tab {
                Some(t) if t < nl => t - p,
                _ => 0,
            };
            if w > nw && w <= 16 {
                nw = w;
            }
            p = if nl < a.len() { nl + 1 } else { nl };
        }
        p = 0;
        while p < a.len() {
            let nl = find(p, b'\n').unwrap_or(a.len());
            let tab = match find(p, b'\t') {
                Some(t) if t <= nl => t,
                _ => p,
            };
            let w = tab - p;
            let t = if tab == p { p } else { tab + 1 };
            let text = &a[t..nl];
            if w <= nw {
                let l = fmtb(&[b"   ", &a[p..tab], &vec![b' '; nw - w], b"  ", text]);
                fmt::flines_add(f, RL_NORMAL, c_cut(&l, 1024));
            } else {
                let l = fmtb(&[b"   ", &a[p..tab]]);
                fmt::flines_add(f, RL_NORMAL, c_cut(&l, 1024));
                let l = fmtb(&[b"   ", &vec![b' '; nw], b"  ", text]);
                fmt::flines_add(f, RL_NORMAL, c_cut(&l, 1024));
            }
            p = if nl < a.len() { nl + 1 } else { nl };
        }
    } else {
        fmt::flines_add(f, RL_DIM, b"   (no arguments)");
    }
    // channel set / bot set: every setting, its built-in default and what
    // it does (one table, fmt.rs, also behind the settings views)
    let net_set = d.cmd == "bot" && d.sub == Some("set");
    if net_set || (d.cmd == "channel" && d.sub == Some("set")) {
        fmt::flines_add(f, RL_NORMAL, b"");
        fmt::flines_add(
            f,
            RL_HEAD,
            b" Settings: name, built-in default, what it does",
        );
        let mut i = 0;
        while let Some((n, def, what)) = fmt::setting_info(i, net_set) {
            let l = format!("   {n:<13} {def:<8} {what}");
            fmt::flines_add(f, RL_NORMAL, c_cut(l.as_bytes(), 1024));
            i += 1;
        }
    }
    // the topics under it: help <group> <command> <topic>
    if let Some(sub) = d.sub {
        let parent = fmtb(&[d.cmd.as_bytes(), b" ", sub.as_bytes()]);
        help_topic_list(
            f,
            c_cut(&parent, 48),
            net_set || (d.cmd == "channel" && sub == "set"),
        );
    }
    // user add / user set: what each admin flag allows (from CMD_FLAGS)
    if d.cmd == "user" && matches!(d.sub, Some("add" | "set")) {
        fmt::flines_add(f, RL_NORMAL, b"");
        fmt::flines_add(
            f,
            RL_HEAD,
            b" Admin flags: letter, name, what it lets the admin change",
        );
        for &l in USER_FLAG_LETTERS.as_bytes() {
            let cmds = flag_cmds(l);
            let line = if l == b'a' {
                format!(
                    "   +a  {:<10} every command; only +a: {cmds} on an admin",
                    flag_word(b'a')
                )
            } else {
                format!(
                    "   +{}  {:<10} {cmds}{}",
                    l as char,
                    flag_word(l),
                    if l == b'o' { " on an oper" } else { "" }
                )
            };
            fmt::flines_add(f, RL_NORMAL, c_cut(line.as_bytes(), 1024));
        }
        fmt::flines_add(
            f,
            RL_NORMAL,
            b"   no flag        log in, view everything, set your own key",
        );
        fmt::flines_add(f, RL_DIM, b"   letters combine (+chu); +a covers them all");
    }
    if let Some(ex) = ex {
        fmt::flines_add(f, RL_NORMAL, b"");
        fmt::flines_add(
            f,
            RL_HEAD,
            if ex.contains('\n') {
                b" Examples"
            } else {
                b" Example"
            },
        );
        for l in ex.split('\n') {
            // never wrapped: it copies as typed
            fmt::flines_add(f, RL_CMD, c_cut(&fmtb(&[b"   ", l.as_bytes()]), 1024));
        }
    }
}

fn level_arg(a: &[u8]) -> i32 {
    if a.len() == 1 && (b'0'..=b'4').contains(&a[0]) {
        return i32::from(a[0] - b'0');
    }
    for (i, w) in LEVEL_WORD.iter().enumerate() {
        if eq_ic(a, w) {
            return i as i32;
        }
    }
    if eq_ic(a, "warn") {
        return LOG_WARNING;
    }
    -1
}

/// A hub add payload from <ip> <port> <uuid> <name|-> <key>.  2.5.5 H4: the
/// address may be IPv6 (typed bare or as [v6]); it goes out bracketed,
/// "[v6]:port:...", so its ':' never split the payload.  The hub checks it
/// is a literal.  No other argument may hold a ':'.  C `peer_add_payload`.
fn peer_add_payload(a: [&[u8]; 5]) -> Result<Vec<u8>, &'static str> {
    let mut ip = a[0];
    if ip.len() >= 2 && ip[0] == b'[' && ip[ip.len() - 1] == b']' {
        ip = &ip[1..ip.len() - 1];
    }
    if ip.contains(&b'[') || ip.contains(&b']') {
        return Err("the address is an IPv4 or IPv6 address or a host name");
    }
    if a[1..].iter().any(|x| x.contains(&b':')) {
        return Err("':' is not allowed in an argument here");
    }
    let v6 = ip.contains(&b':');
    let name: &[u8] = if a[3] == b"-" { b"" } else { a[3] };
    Ok(fmtb(&[
        if v6 { b"[" } else { b"" },
        ip,
        if v6 { b"]" } else { b"" },
        b":",
        a[1],
        b":",
        a[2],
        b":",
        name,
        b":",
        a[4],
    ]))
}

fn all_digits(s: &[u8]) -> bool {
    !s.is_empty() && s.len() <= 10 && s.iter().all(u8::is_ascii_digit)
}

/// key=value option of "upgrade" commands.
/// "2.4.8 → 2.5.0 → 2.5.1" from a releases "path" record, and the number of
/// steps (0 when there is no record).
fn upg_path_text(p: Option<&fmt::Crec>, arrow: &[u8]) -> (Vec<u8>, usize) {
    let Some(st) = p.and_then(|p| p.rvs("steps")) else {
        return (Vec::new(), 0);
    };
    let mut out = p.and_then(|p| p.rv("from")).unwrap_or(b"").to_vec();
    let mut n = 0;
    for t in st.split(|&c| c == b',').filter(|t| !t.is_empty()) {
        if !out.is_empty() {
            out.push(b' ');
        }
        out.extend_from_slice(arrow);
        out.push(b' ');
        out.extend_from_slice(t);
        n += 1;
    }
    (out, n)
}

fn kv_opt<'a>(arg: &'a [u8], key: &str) -> Option<&'a [u8]> {
    let kl = key.len();
    (arg.len() > kl && arg[..kl].eq_ignore_ascii_case(key.as_bytes()) && arg[kl] == b'=')
        .then(|| &arg[kl + 1..])
}

/// What build_payload settled on.
struct Built {
    payload: Vec<u8>,
    op: u8,
    confirm: Confirm,
    mode: i32,
}

/// Build the request (op and payload); Err((why, hint)) when the arguments
/// are bad.  The op starts as the table's opcode and the confirmation as
/// its; a command whose arguments pick the opcode sets both.
fn build_payload(
    c: &CmdDef,
    ws: &Words,
    argi: usize,
) -> Result<Built, (Vec<u8>, Option<&'static str>)> {
    const CAP: usize = 1024;
    let na = ws.n() - argi;
    let a = |i: usize| ws.get(argi + i);
    let hint = Some(c.usage);
    let mut b = Built {
        payload: Vec::new(),
        op: c.op,
        confirm: c.confirm,
        mode: fmt::FMT_MODE_NORMAL,
    };
    let bad = |why: &str, hint: Option<&'static str>| Err((why.as_bytes().to_vec(), hint));
    let too_long = || Err((b"arguments too long".to_vec(), Some(c.usage)));
    let w: Vec<u8> = match c.build {
        B::None | B::Local => return Ok(b),
        B::Fixed => {
            b.payload = c.fixed.as_bytes().to_vec();
            return Ok(b);
        }
        B::Arg => a(0).to_vec(),
        B::Pipe => {
            let mut o = Vec::new();
            for i in 0..na {
                let add = a(i).len() + usize::from(i > 0);
                if o.len() + add >= CAP {
                    return too_long();
                }
                if i > 0 {
                    o.push(b'|');
                }
                o.extend_from_slice(a(i));
            }
            b.payload = o;
            return Ok(b);
        }
        B::PeerAdd => match peer_add_payload([a(0), a(1), a(2), a(3), a(4)]) {
            Ok(v) => v,
            Err(why) => return bad(why, hint),
        },
        B::NetJoin => {
            // join|<netid>|<hub add payload>
            let id = a(0);
            if id.len() != 32 || !id.iter().all(u8::is_ascii_hexdigit) {
                return bad(
                    "the network id is 32 hex digits (network show on a hub of that network)",
                    hint,
                );
            }
            match peer_add_payload([a(1), a(2), a(3), a(4), a(5)]) {
                Ok(v) => fmtb(&[b"join|", id, b"|", &v]),
                Err(why) => return bad(why, hint),
            }
        }
        B::HubShow => {
            // alone: this hub; with an argument: that linked hub
            if na == 0 {
                return Ok(b);
            }
            b.op = CMD_ADMIN_LIST_PEERS;
            a(0).to_vec()
        }
        B::ChanAdd => fmtb(&[a(0), b"|", if na > 1 { a(1) } else { b"" }]),
        B::ChanSet => {
            // <#chan|default> then tokens: +opt / -opt, <name> <value> as
            // name=value, flood <type> <value> as "flood type=value".  Names
            // and values are lowercased; the hub validates them.
            let mut o = a(0).to_vec();
            let mut i = 1;
            while i < na {
                let tok: Vec<u8>;
                if (a(i)[0] == b'+' || a(i)[0] == b'-') && a(i).len() > 1 {
                    tok = a(i).to_vec();
                    i += 1;
                } else if eq_ic(a(i), "flood") {
                    if i + 2 >= na {
                        return bad(
                            "flood takes a type and a value",
                            Some(
                                "channel set <#chan|default> flood <chan|ctcp|join|nick|deop|kick|ban> <N:S|off|default>",
                            ),
                        );
                    }
                    tok = fmtb(&[b"flood ", a(i + 1), b"=", a(i + 2)]);
                    i += 3;
                } else {
                    if i + 1 >= na {
                        let m = fmtb(&[
                            b"say a value for ",
                            &a(i)[..uprec(a(i), 40)],
                            b" (or default)",
                        ]);
                        return Err((
                            c_cut(&m, 96).to_vec(),
                            Some("channel set <#chan|default> <name> <value|default>"),
                        ));
                    }
                    tok = fmtb(&[a(i), b"=", a(i + 1)]);
                    i += 2;
                }
                // C char tok[96]: a token that does not fit is refused, never
                // sent cut (UI2-3)
                if tok.len() >= 96 {
                    return too_long();
                }
                o.push(b'|');
                o.extend_from_slice(&tok.to_ascii_lowercase());
            }
            if o.len() >= CAP {
                return too_long();
            }
            b.payload = o;
            return Ok(b);
        }
        B::ChanModes => {
            let mut o = Vec::new();
            for i in 0..na {
                if i > 0 {
                    o.push(b'|');
                }
                o.extend_from_slice(a(i));
            }
            if o.len() >= CAP {
                return too_long();
            }
            b.payload = o;
            return Ok(b);
        }
        B::Pool => {
            // server list/add/set/del/clear/network (CMD_ADMIN_POOL)
            if (0..na).any(|i| a(i).contains(&b'|')) {
                return bad("'|' is not allowed here", hint);
            }
            if c.sub == Some("network") {
                if na == 0 || (na == 1 && eq_ic(a(0), "show")) {
                    b"net".to_vec()
                } else {
                    if !eq_ic(a(0), "set") || na < 2 {
                        return bad(
                            "server network [show | set name=<NETWORK> alias=<a,b,...|-> pace=<0-600> \
                             maxperhost=<0-100>]",
                            hint,
                        );
                    }
                    // set name=<x> alias=<a,b>: one k=v list, an alias list's
                    // ',' as ';'
                    let mut o: Vec<u8> = b"netset|".to_vec();
                    for i in 1..na {
                        if !a(i).contains(&b'=') {
                            return bad(
                                "server network set takes name=<NETWORK>, alias=<a,b,...>, pace=<0-600> \
                                 and/or maxperhost=<0-100>",
                                hint,
                            );
                        }
                        // UI2-2: every byte is checked against the cap, the ',' and the copy
                        if o.len() + 1 >= CAP {
                            return too_long();
                        }
                        if i > 1 {
                            o.push(b',');
                        }
                        for &ch in a(i) {
                            if o.len() + 1 >= CAP {
                                return too_long();
                            }
                            o.push(if ch == b',' { b';' } else { ch });
                        }
                    }
                    b.payload = o;
                    return Ok(b);
                }
            } else if c.sub == Some("list") {
                b"list".to_vec()
            } else if c.sub == Some("order") {
                fmtb(&[b"order|", if na > 0 { a(0) } else { b"" }])
            } else if c.sub == Some("rebalance") {
                let word: &[u8] = if na > 0 { a(0) } else { b"" };
                if !word.is_empty() && !eq_ic(word, "force") && !eq_ic(word, "stop") {
                    return bad("server rebalance [force|stop]", hint);
                }
                let w: &[u8] = if eq_ic(word, "force") {
                    b"force"
                } else if eq_ic(word, "stop") {
                    b"stop"
                } else {
                    b""
                };
                fmtb(&[b"rebalance|", w])
            } else if a(0).contains(&b',') {
                return bad("one server: host[:port] or its uuid", hint);
            } else if c.sub == Some("del") {
                let force = na > 1 && eq_ic(a(1), "force");
                if na > 1 && !force {
                    return bad("server del <host[:port]|uuid> [force]", hint);
                }
                fmtb(&[b"del|", a(0), b"|", if force { b"1" } else { b"0" }])
            } else if c.sub == Some("clear") {
                fmtb(&[b"clear|", a(0)])
            } else {
                // add / set: host-or-uuid, then settings as key=value or
                // key value ("force" alone for set)
                let sub = c.sub.unwrap_or("");
                let is_add = sub == "add";
                let usage: &str = if is_add {
                    POOL_ADD_USAGE
                } else {
                    POOL_SET_USAGE
                };
                let mut o = fmtb(&[sub.as_bytes(), b"|", a(0), b"|"]);
                if o.len() >= CAP {
                    return too_long();
                }
                let mut kvn = 0;
                let mut tls_verify = false;
                let mut i = 1;
                while i < na {
                    let force = !is_add && eq_ic(a(i), "force");
                    let joined: Vec<u8>;
                    let mut word: &[u8] = a(i);
                    if !force
                        && !a(i).contains(&b'=')
                        && i + 1 < na
                        && pool_set_key(a(i), is_add)
                        && !a(i + 1).contains(&b'=')
                    {
                        // C char joined[64]: refused when it does not fit,
                        // never sent cut (UI2-3)
                        let j = fmtb(&[a(i), b"=", a(i + 1)]);
                        if j.len() > 63 {
                            return too_long();
                        }
                        joined = j;
                        word = &joined;
                        i += 1;
                    }
                    i += 1;
                    if !force && (!word.contains(&b'=') || word.contains(&b',')) {
                        return bad(usage, hint);
                    }
                    if eq_ic(word, "tls=verify") {
                        tls_verify = true;
                    }
                    let item: &[u8] = if force { b"force=1" } else { word };
                    let k = item.len() + usize::from(kvn > 0);
                    if k >= CAP - o.len() {
                        return too_long();
                    }
                    if kvn > 0 {
                        o.push(b',');
                    }
                    o.extend_from_slice(item);
                    kvn += 1;
                }
                if !is_add && kvn == 0 {
                    return bad(usage, hint);
                }
                // tls=verify on a server whose last certificate check failed: the
                // console reads that first (Pre::PoolTls) and asks y/N; any other
                // set is sent at once
                if !is_add && tls_verify {
                    b.confirm = Confirm::Yn;
                }
                b.payload = o;
                return Ok(b);
            }
        }
        B::Ban => {
            if c.sub == Some("list") {
                fmtb(&[b"list|", if na > 0 { a(0) } else { b"" }])
            } else if c.sub == Some("del") {
                fmtb(&[b"del|", a(0), b"|", a(1)])
            } else {
                // add <#chan|*> <mask> [<min>|perm] [sticky] [reason...]: the
                // reason is the rest of the line as typed
                let mut i = 2;
                let mut dur: Vec<u8> = b"perm".to_vec();
                let mut sticky = false;
                if i < na && a(i).len() > 7 && a(i).iter().all(u8::is_ascii_digit) {
                    return bad("a ban lasts 1 to 5256000 minutes (10 years), or perm", hint);
                }
                if i < na && (eq_ic(a(i), "perm") || all_digits(a(i))) {
                    if all_digits(a(i)) {
                        let m = fmt::strtoull(a(i), 10);
                        if a(i).len() > 7 || !(1..=5_256_000).contains(&m) {
                            return bad(
                                "a ban lasts 1 to 5256000 minutes (10 years), or perm",
                                hint,
                            );
                        }
                        dur = m.to_string().into_bytes();
                    }
                    i += 1;
                }
                if i < na && eq_ic(a(i), "sticky") {
                    sticky = true;
                    i += 1;
                }
                let mut reason: Vec<u8> = Vec::new();
                if i < na {
                    let start = ws.w[argi + i].0;
                    reason = c_cut(&ws.buf[start..], 256).to_vec();
                    while reason.last() == Some(&b' ') {
                        reason.pop();
                    }
                    if reason.len() > 120 || reason.contains(&b'|') {
                        return bad("a ban reason is at most 120 bytes and has no '|'", hint);
                    }
                }
                fmtb(&[
                    b"add|",
                    a(0),
                    b"|",
                    a(1),
                    b"|",
                    &dur,
                    b"|",
                    if sticky { b"1" } else { b"0" },
                    b"|",
                    &reason,
                ])
            }
        }
        B::NetSet => {
            if na == 0 {
                return Ok(b);
            }
            if eq_ic(a(0), "cron") && na == 3 {
                // a nick keeps its case
                b.payload = fmtb(&[b"botcron|", a(1), b"|", a(2)]);
                return Ok(b);
            }
            let o = if eq_ic(a(0), "flood") && na == 3 {
                fmtb(&[b"flood|", a(1), b"|", a(2)])
            } else if eq_ic(a(0), "ignoretime") && na == 2 {
                fmtb(&[b"ignoretime|", a(1)])
            } else if eq_ic(a(0), "sendq") && na == 2 {
                fmtb(&[b"sendq|", a(1)])
            } else {
                return bad(
                    "bot set flood <cmd|msg|ctcp> <N:S|off|default>, ignoretime <min|default>, sendq <B:I|default>, or cron <global|nick|uuid> <on|off>",
                    hint,
                );
            };
            o.to_ascii_lowercase()
        }
        B::ChanOp => fmtb(&[a(1), b"|", a(0)]), // the hub takes nick|chan
        B::ChanKick => {
            // kick <#chan> <nick> [reason...]: nick|chan|reason, the reason
            // being the rest of the line as typed (as ban add's)
            let mut reason: Vec<u8> = Vec::new();
            if na > 2 {
                let start = ws.w[argi + 2].0;
                reason = c_cut(&ws.buf[start..], 256).to_vec();
                while reason.last() == Some(&b' ') {
                    reason.pop();
                }
                if reason.len() > 120 || reason.contains(&b'|') {
                    return bad("a kick reason is at most 120 bytes and has no '|'", hint);
                }
            }
            fmtb(&[a(1), b"|", a(0), b"|", &reason])
        }
        B::OptSet => {
            if a(0) == b"-" {
                Vec::new()
            } else {
                a(0).to_vec()
            }
        }
        B::LogSet => {
            if eq_ic(a(0), "size") {
                // <n> MB, <n>k KiB or <n>b bytes, at most 1024 MB (the hub
                // clamps it to its own limits)
                let arg = a(1);
                let al = arg.len();
                let mut mult: u64 = 1024 * 1024;
                let mut num = c_cut(arg, 16).to_vec();
                if al > 1 && al < 16 && b"kKbB".contains(&arg[al - 1]) {
                    mult = if arg[al - 1] == b'k' || arg[al - 1] == b'K' {
                        1024
                    } else {
                        1
                    };
                    num.truncate(al - 1);
                }
                // UI2-1: 16+ characters are refused (no cut to 15) and the
                // product is range-checked before it can wrap
                let nv = if al < 16 && all_digits(&num) {
                    fmt::strtoull(&num, 10)
                } else {
                    0
                };
                let v = if nv <= (1024u64 * 1024 * 1024) / mult {
                    nv * mult
                } else {
                    0
                };
                if !(1..=1024 * 1024 * 1024).contains(&v) {
                    return bad(
                        "size: <MB>, <n>k or <n>b, at most 1024 MB",
                        Some("log set size <MB|nk|nb>"),
                    );
                }
                b.payload = (v as u32).to_be_bytes().to_vec();
                b.op = CMD_ADMIN_SET_LOG_SIZE;
                b.confirm = Confirm::None;
                return Ok(b);
            }
            // <target><level>: target 0 = the log file, 1 = the console log
            let target = if eq_ic(a(0), "file") {
                0
            } else if eq_ic(a(0), "console") {
                1
            } else {
                return bad("say file, console or size", hint);
            };
            let lvl = level_arg(a(1));
            if lvl < 0 {
                return bad("level: none, error, warning, info, debug or 0-4", hint);
            }
            b.payload = vec![target, lvl as u8];
            b.op = CMD_ADMIN_SET_LOG_LEVEL;
            b.confirm = Confirm::Yn;
            return Ok(b);
        }
        B::Purge => {
            if eq_ic(a(0), "now") {
                b"immediate".to_vec()
            } else if all_digits(a(0)) && fmt::atoll(a(0)) > 0 {
                a(0).to_vec()
            } else {
                return bad("purge now, or purge <days>", hint);
            }
        }
        B::HubSet => {
            if na == 0 {
                // the settings table: hub show's record, laid out as one
                b.op = CMD_ADMIN_GET_PUBKEY;
                b.mode = fmt::FMT_MODE_HUB_SETTINGS;
                return Ok(b);
            }
            if eq_ic(a(0), "cron") {
                if na != 3 {
                    return bad("usage: hub set cron <global|#|uuid|name> <on|off>", hint);
                }
                b.op = CMD_ADMIN_NET_SET;
                b.payload = fmtb(&[b"hubcron|", a(1), b"|", a(2)]);
                return Ok(b);
            }
            if eq_ic(a(0), "ssh") || eq_ic(a(0), "conn") {
                let conn = eq_ic(a(0), "conn");
                b.op = CMD_ADMIN_SET_SSH;
                if na == 1 {
                    b.mode = fmt::FMT_MODE_LIMITS;
                    b.payload = if conn { b"conn".to_vec() } else { Vec::new() };
                    return Ok(b);
                }
                if na != 3 {
                    return bad(
                        if conn {
                            "usage: hub set conn <perip|churn|authfail|startups> <value|default>"
                        } else {
                            "usage: hub set ssh <name> <value|default>"
                        },
                        hint,
                    );
                }
                let mut o = if conn { b"conn|".to_vec() } else { Vec::new() };
                o.extend_from_slice(&fmtb(&[a(1), b"|", a(2)]));
                o.make_ascii_lowercase();
                b.payload = o;
                return Ok(b);
            }
            if (na == 3 || na == 4) && (eq_ic(a(1), "address") || eq_ic(a(1), "addr")) {
                // hub set <#|uuid|name> address <ip|host> [<port>]: a linked hub that moved
                if (0..na).any(|i| a(i).contains(&b'|')) {
                    return bad("'|' is not allowed in an argument here", hint);
                }
                b.op = CMD_ADMIN_SET_PEER_ADDR;
                fmtb(&[a(0), b"|", a(2), b"|", if na == 4 { a(3) } else { b"" }])
            } else if na == 3 && eq_ic(a(1), "key") {
                // hub set <#|uuid|name> key <key>: a linked hub's key
                if a(0).contains(&b':') || a(2).contains(&b':') {
                    return bad("':' is not allowed in an argument here", hint);
                }
                b.op = CMD_ADMIN_SET_PEER_PUBKEY;
                fmtb(&[a(0), b":", a(2)])
            } else {
                if na > 2 {
                    return bad(
                        if na == 4 {
                            "usage: hub set <#|uuid|name> address <ip|host> [<port>]"
                        } else {
                            "hub set takes a setting and one value"
                        },
                        hint,
                    );
                }
                const HS: [(&str, u8); 6] = [
                    ("name", CMD_ADMIN_SET_HUB_NAME),
                    ("bindip", CMD_ADMIN_SET_BIND_IP),
                    ("port", CMD_ADMIN_SET_BIND_PORT),
                    ("pubkey", CMD_ADMIN_SET_PUBKEY),
                    ("autopurge", CMD_ADMIN_SET_PURGE_DAYS),
                    ("bindip6", CMD_ADMIN_SET_BIND_IP),
                ];
                let Some(k) = HS.iter().rposition(|h| eq_ic(a(0), h.0)) else {
                    let m = fmtb(&[b"unknown hub setting \"", &a(0)[..uprec(a(0), 40)], b"\""]);
                    return Err((
                        c_cut(&m, 96).to_vec(),
                        Some(
                            "name, bindip, bindip6, port, pubkey, autopurge, ssh, conn, <hub> key <key>, or <hub> address <ip|host> [<port>]",
                        ),
                    ));
                };
                if na < 2 {
                    return bad("say the new value", hint);
                }
                b.op = HS[k].1;
                // bindip6 rides CMD_ADMIN_SET_BIND_IP as "6|<v6|off>" (an IP
                // never starts "6|")
                if k == 5 {
                    fmtb(&[b"6|", a(1)])
                } else {
                    a(1).to_vec()
                }
            }
        }
        B::Acl => {
            let add = c.sub == Some("add");
            if eq_ic(a(0), "allow") {
                b.op = if add {
                    CMD_ADMIN_ADD_ALLOWLIST
                } else {
                    CMD_ADMIN_DEL_ALLOWLIST
                };
            } else if eq_ic(a(0), "deny") {
                b.op = if add {
                    CMD_ADMIN_ADD_DENYLIST
                } else {
                    CMD_ADMIN_DEL_DENYLIST
                };
            } else {
                return bad("say which list", hint);
            }
            // <ip[/n]> [console] [global] [reason...] (2.5.7): global = the
            // mesh-wide deny list; the reason is the rest of the line as
            // typed, add only; quoted, it may start with a scope word
            let mut i = 2;
            let (mut cscope, mut global) = (false, false);
            if i < na && eq_ic(a(i), "console") {
                cscope = true;
                i += 1;
            }
            if i < na && eq_ic(a(i), "global") {
                global = true;
                i += 1;
            }
            let mut reason: &[u8] = b"";
            if i < na {
                if !add {
                    return bad(
                        "the scope words are console and global",
                        Some("acl del allow|deny <ip[/n]> [console] [global]"),
                    );
                }
                let start = ws.w[argi + i].0;
                let mut rest = c_cut(&ws.buf[start..], 4096);
                if rest.first() != Some(&b'"') && (eq_ic(a(i), "console") || eq_ic(a(i), "global"))
                {
                    return bad(
                        "scope words go in the order console, global (quote a reason that starts with one)",
                        Some("acl add allow|deny <ip[/n]> [console] [global] [reason]"),
                    );
                }
                while rest.last() == Some(&b' ') {
                    rest = &rest[..rest.len() - 1];
                }
                if rest.len() >= 2 && rest[0] == b'"' && rest[rest.len() - 1] == b'"' {
                    rest = &rest[1..rest.len() - 1];
                }
                if rest.len() > ACL_REASON_MAX || rest.contains(&b'|') {
                    return bad("an acl reason is at most 120 bytes and has no '|'", None);
                }
                reason = rest;
            }
            let cs: &[u8] = if cscope { b"console" } else { b"" };
            if !reason.is_empty() || global {
                let g: &[u8] = if global { b"global" } else { b"" };
                fmtb(&[a(1), b"|", cs, b"|", g, b"|", reason])
            } else if cscope {
                fmtb(&[a(1), b"|console"])
            } else {
                a(1).to_vec()
            }
        }
        B::UserList => {
            if na == 0 {
                b.op = CMD_ADMIN_LIST_ADMINS;
                b"*".to_vec()
            } else if eq_ic(a(0), "admin") {
                b.op = CMD_ADMIN_LIST_ADMINS;
                Vec::new()
            } else if eq_ic(a(0), "oper") {
                b.op = CMD_ADMIN_LIST_OPERS_V2;
                Vec::new()
            } else {
                return bad("role is admin or oper", hint);
            }
        }
        B::UserAdd => {
            if eq_ic(a(0), "admin") {
                b.op = CMD_ADMIN_ADD_ADMIN;
            } else if eq_ic(a(0), "oper") {
                b.op = CMD_ADMIN_ADD_OPER_RECORD;
            } else {
                return bad("role is admin or oper", hint);
            }
            fmtb(&[a(1), b"|", a(2), b"|", a(3), b"|", a(4)])
        }
        B::UserSet => {
            if eq_ic(a(1), "flags") {
                b.op = CMD_ADMIN_USER_ACCESS;
                b.confirm = Confirm::None;
                fmtb(&[b"flags|", a(0), b"|", a(2)])
            } else {
                if !eq_ic(a(1), "key") {
                    return bad("unknown user setting", Some("settings: key, flags"));
                }
                fmtb(&[a(0), b"|", a(2)])
            }
        }
        B::UserChan => {
            let act: &[u8] = if eq_ic(a(0), "add") {
                b"add"
            } else if eq_ic(a(0), "del") {
                b"del"
            } else {
                return bad("say add or del", hint);
            };
            fmtb(&[b"chan|", act, b"|", a(1), b"|", a(2)])
        }
        B::UserMask => {
            if eq_ic(a(0), "add") {
                b.op = CMD_ADMIN_ADD_USERMASK;
                b.confirm = Confirm::None;
            } else if eq_ic(a(0), "del") {
                b.op = CMD_ADMIN_DEL_USERMASK;
                b.confirm = Confirm::Yn;
            } else {
                return bad("say add or del", hint);
            }
            fmtb(&[a(1), b"|", a(2)])
        }
        B::UpgReleases => b"releases".to_vec(),
        B::UpgHistory => {
            if na > 0 {
                fmtb(&[b"history|", a(0)])
            } else {
                b"history".to_vec()
            }
        }
        B::UpgKeep => fmtb(&[b"keep|", a(0)]),
        B::UpgStart => {
            let mut botv: &[u8] = b"";
            let (mut hubv, mut nodes): (&[u8], &[u8]) = (b"", b"");
            for i in 0..na {
                if let Some(v) = kv_opt(a(i), "bot") {
                    botv = v;
                } else if let Some(v) = kv_opt(a(i), "hub") {
                    hubv = if v == b"-" { b"" } else { v };
                } else if let Some(v) = kv_opt(a(i), "nodes") {
                    nodes = v;
                } else {
                    return bad("options: bot=<ver> hub=<ver> nodes=<list>", hint);
                }
            }
            if botv.is_empty() {
                return bad(
                    "say which bot version: bot=<ver> (upgrade releases lists them)",
                    hint,
                );
            }
            // ver|variant|kind|min_from|base|hub_ver|hub_base|sel — variant,
            // kind and min_from are left to each node, as hub_admin always did.
            // The two base slots stay empty: every node fetches from its own
            // compiled-in release root, the only one its pinned key can verify.
            fmtb(&[botv, b"|||||", hubv, b"||", nodes])
        }
        B::Flood => {
            // 2.5.7 (BF-3): list|[bot] ; clear|<bot>|<source|all> (all asks y/N)
            if c.sub == Some("list") {
                fmtb(&[b"list|", if na > 0 { a(0) } else { b"" }])
            } else if eq_ic(a(1), "all") {
                b.confirm = Cf::Yn;
                fmtb(&[b"clear|", a(0), b"|all"])
            } else {
                fmtb(&[b"clear|", a(0), b"|", a(1)])
            }
        }
    };
    if w.len() >= CAP {
        return too_long();
    }
    b.payload = w;
    Ok(b)
}

fn opt_meaning(f: u8) -> &'static str {
    match f {
        b'h' => "hub-only mutation",
        b'F' => "config frozen",
        _ => "unknown flag",
    }
}

impl Ui {
    /// help: the groups; help <group>: its commands; help <group> <command>:
    /// one command in full (§2.2).
    /// help <group> <command> <topic> [<topic>]: one topic in full, then the
    /// topics under it.  `d` is the command it belongs to (the flag it needs).
    fn help_topic(&mut self, d: &CmdDef, t: &Topic, parent: &[u8]) {
        let sl = self.session_log_phrase(128);
        let mut f = Flines::new();
        {
            let c = self.ctx(fmt::FMT_MODE_NORMAL, &sl);
            let deeper = parent.iter().filter(|&&b| b == b' ').count() >= 2;
            let right = fmtb(&[
                b"help ",
                parent,
                if deeper {
                    b" for the topic" as &[u8]
                } else {
                    b" for the command"
                },
            ]);
            fmt::title(&c, &mut f, t.path.as_bytes(), Some(c_cut(&right, 96)));
            fmt::flines_add(
                &mut f,
                RL_NORMAL,
                c_cut(&fmtb(&[b"   ", t.usage.as_bytes()]), 1024),
            );
            fmt::flines_add(
                &mut f,
                RL_DIM,
                c_cut(&fmtb(&[b"   ", t.brief.as_bytes()]), 1024),
            );
            match cmd_flag(d) {
                Some("a/o") => {
                    fmt::flines_add(&mut f, RL_DIM, b"   needs +a for an admin, +o for an oper")
                }
                Some(fl) => {
                    let l = format!("   changing needs +{fl} ({})", flag_word(fl.as_bytes()[0]));
                    fmt::flines_add(&mut f, RL_DIM, c_cut(l.as_bytes(), 1024));
                }
                None => {}
            }
            if !t.text.is_empty() {
                fmt::flines_add(&mut f, RL_NORMAL, b"");
                for l in t.text.split('\n') {
                    fmt::flines_add(
                        &mut f,
                        RL_NORMAL,
                        c_cut(&fmtb(&[b"   ", l.as_bytes()]), 1024),
                    );
                }
            }
            help_topic_list(&mut f, t.path.as_bytes(), false);
            if !t.examples.is_empty() {
                fmt::flines_add(&mut f, RL_NORMAL, b"");
                fmt::flines_add(
                    &mut f,
                    RL_HEAD,
                    if t.examples.contains('\n') {
                        b" Examples"
                    } else {
                        b" Example"
                    },
                );
                for l in t.examples.split('\n') {
                    fmt::flines_add(&mut f, RL_CMD, c_cut(&fmtb(&[b"   ", l.as_bytes()]), 1024));
                }
            }
        }
        self.emit_flines(f);
    }

    fn show_help(&mut self, topic: Option<&[u8]>, one: Option<&CmdDef>) {
        let sl = self.session_log_phrase(128);
        let mut f = Flines::new();
        {
            let c = self.ctx(fmt::FMT_MODE_NORMAL, &sl);
            let dot = fmt::glyph(&c, fmt::G_DOT);
            if let Some(d) = one {
                help_command(&c, &mut f, d);
            } else if let Some(topic) = topic {
                let mut n = 0;
                let mut uw = 0;
                for d in CMDS.iter().filter(|d| eq_ic(topic, d.cmd)) {
                    n += 1;
                    uw = uw.max(str_width(d.usage.as_bytes()));
                }
                uw = uw.min(34);
                let right = fmtb(&[
                    format!("{n} command{} ", if n == 1 { "" } else { "s" }).as_bytes(),
                    dot,
                    b" help ",
                    topic,
                    b" <command> for one",
                ]);
                let right = c_cut(&right, 96).to_vec();
                fmt::title(&c, &mut f, topic, Some(&right));
                for d in CMDS.iter().filter(|d| eq_ic(topic, d.cmd)) {
                    let w = str_width(d.usage.as_bytes());
                    let pad = |k: i32| vec![b' '; k.max(0) as usize];
                    // the help text, then the flag it needs: [+c], [+a|+o]
                    let hx = match cmd_flag(d) {
                        Some("a/o") => format!("{}  [+a|+o]", d.help),
                        Some(fl) => format!("{}  [+{fl}]", d.help),
                        None => d.help.to_string(),
                    };
                    let hx = c_cut(hx.as_bytes(), 320).to_vec();
                    if w <= uw && 1 + uw + 2 + str_width(&hx) <= c.width {
                        let l = fmtb(&[b" ", d.usage.as_bytes(), &pad(uw - w), b"  ", &hx]);
                        fmt::flines_add(&mut f, RL_NORMAL, c_cut(&l, 512));
                    } else {
                        let l = fmtb(&[b" ", d.usage.as_bytes()]);
                        fmt::flines_add(&mut f, RL_NORMAL, c_cut(&l, 512));
                        let l = fmtb(&[b" ", &pad(uw), b"  ", &hx]);
                        fmt::flines_add(&mut f, RL_NORMAL, c_cut(&l, 512));
                    }
                    if let Some(args) = d.args {
                        let l = fmtb(&[b" ", &pad(uw), b"  ", args.as_bytes()]);
                        fmt::flines_add(&mut f, RL_DIM, c_cut(&l, 512));
                    }
                }
            } else {
                let right = fmtb(&[
                    format!("{} groups ", GROUPS.len()).as_bytes(),
                    dot,
                    b" help <group> for its commands",
                ]);
                fmt::title(&c, &mut f, b"Commands", Some(&right));
                for (name, what) in GROUPS {
                    // the separator, once per verb
                    let sep = fmtb(&[b" ", dot, b" "]);
                    let mut joined: Vec<u8> = Vec::new();
                    let mut first = true;
                    for d in CMDS {
                        let Some(sub) = d.sub else { continue };
                        if d.cmd != name {
                            continue;
                        }
                        if !first {
                            joined.extend_from_slice(&sep);
                        }
                        joined.extend_from_slice(sub.as_bytes());
                        first = false;
                    }
                    let l = fmtb(&[
                        b"   ",
                        &padl(name.as_bytes(), 9),
                        b" ",
                        &padl(what.as_bytes(), 22),
                        b" ",
                        &joined,
                    ]);
                    let l = c_cut(&l, 512).to_vec();
                    if str_width(&l) <= c.width {
                        fmt::flines_add(&mut f, RL_NORMAL, &l);
                    } else {
                        let l = fmtb(&[b"   ", &padl(name.as_bytes(), 9), b" ", what.as_bytes()]);
                        fmt::flines_add(&mut f, RL_NORMAL, &l);
                        let l = fmtb(&[b"             ", &joined]);
                        fmt::flines_add(&mut f, RL_DIM, c_cut(&l, 512));
                    }
                }
                let l = fmtb(&[
                    b"   help [group [command [topic]]] ",
                    dot,
                    b" ? does the same ",
                    dot,
                    b" quit (or exit)",
                ]);
                fmt::flines_add(&mut f, RL_NORMAL, &l);
                if !self.line_mode {
                    fmt::flines_add(&mut f, RL_NORMAL, b"");
                    fmt::flines_add(
                        &mut f,
                        RL_DIM,
                        b" Keys  Alt+1..5 views, Alt+Left/Right cycle, F2 log level, F3 tree pane,",
                    );
                    fmt::flines_add(
                        &mut f,
                        RL_DIM,
                        b"       PgUp/PgDn/Home/End scroll, Tab completes, Up/Down history, Ctrl-C cancels",
                    );
                }
            }
        }
        self.emit_flines(f);
    }

    fn send_request(&mut self, op: u8, payload: &[u8], rq: PendingRq) {
        if self.rq.len() >= MAX_PENDING_RQ {
            self.refuse(rq.seq, "cmd.busy", b"too many requests in flight", None);
            // the prompt comes back, as after any refusal (UI1-6)
            self.command_done(false);
            return;
        }
        self.rq.push(rq);
        self.core_frame(op, payload);
        self.user_busy = true;
    }

    fn display_show(&mut self) {
        let sl = self.session_log_phrase(128);
        let mut f = Flines::new();
        {
            let c = self.ctx(fmt::FMT_MODE_NORMAL, &sl);
            let right = if self.line_mode {
                format!("line mode {}", self.out_width())
            } else {
                format!("full screen {}×{}", self.cols, self.rows)
            };
            fmt::title(&c, &mut f, b"Display", Some(c_cut(right.as_bytes(), 64)));
            const L: i32 = 9;
            let card = |f: &mut Flines, label: &str, v: &[u8]| {
                fmt::card_line(f, L, label.as_bytes(), Some(v), RL_NORMAL)
            };
            if !self.line_mode {
                let v = format!("{} (Alt+{})", VIEW_NAME[self.view], self.view + 1);
                card(&mut f, "view", v.as_bytes());
                let shown = if self.cols >= CONSOLE_PANE_MIN_COLS {
                    !self.pane_user_off
                } else {
                    self.overlay
                };
                card(
                    &mut f,
                    "tree pane",
                    if shown {
                        b"shown (F3 hides it)"
                    } else {
                        b"hidden (F3 shows it)"
                    },
                );
            }
            card(
                &mut f,
                "glyphs",
                if self.ascii { b"ascii" } else { b"unicode" },
            );
            card(&mut f, "format", if self.raw { b"raw" } else { b"pretty" });
            if self.line_mode {
                let v = if self.width_set < 0 {
                    format!("auto ({})", self.out_width())
                } else {
                    format!("{}", self.out_width())
                };
                card(&mut f, "width", v.as_bytes());
                card(
                    &mut f,
                    "events",
                    if self.events_on { b"on" } else { b"off" },
                );
                card(&mut f, "colors", b"off (line mode)");
            } else {
                let v = format!("{} for output", self.out_width());
                card(&mut f, "width", v.as_bytes());
                card(&mut f, "colors", b"on");
            }
            let v = self.session_log_phrase(192);
            card(&mut f, "log", &v);
        }
        self.emit_flines(f);
    }

    fn local_command(
        &mut self,
        c: &CmdDef,
        ws: &Words,
        argi: usize,
        line: &[u8],
        seq: i32,
        words: &[u8],
    ) {
        let a1: Option<&[u8]> = (ws.n() > argi).then(|| ws.get(argi));
        let arrow = "→".as_bytes(); // lm_line / fs_add show it as ->
        match (c.cmd, c.sub.unwrap_or("")) {
            ("help", _) => {
                if let Some(a) = a1
                    && !cmd_known_word(a)
                {
                    let m = fmtb(&[b"no command group \"", &a[..uprec(a, 40)], b"\""]);
                    self.refuse(seq, "cmd.unknown", c_cut(&m, 96), Some(b"help"));
                    return;
                }
                let mut one: Option<&CmdDef> = None;
                let a2: Option<&[u8]> = (ws.n() > argi + 1).then(|| ws.get(argi + 1));
                if let Some(a) = a1
                    && (a2.is_some() || !cmd_has_subs(a))
                {
                    one = CMDS.iter().find(|d| {
                        eq_ic(a, d.cmd)
                            && match d.sub {
                                Some(sub) => a2.is_some_and(|x| eq_ic(x, sub)),
                                None => a2.is_none(),
                            }
                    });
                    if one.is_none() {
                        let x = a2.unwrap_or(b"");
                        let m = fmtb(&[a, b" has no command ", &x[..uprec(x, 40)]]);
                        let h = fmtb(&[b"help ", a]);
                        self.refuse(seq, "cmd.unknown", c_cut(&m, 128), Some(c_cut(&h, 64)));
                        return;
                    }
                }
                // help <group> <command> <topic> [<topic>]
                if let Some(d) = one
                    && let Some(sub) = d.sub
                    && ws.n() > argi + 2
                {
                    let mut parent = fmtb(&[d.cmd.as_bytes(), b" ", sub.as_bytes()]);
                    let mut found: Option<Topic> = None;
                    for k in argi + 2..ws.n() {
                        let w = ws.get(k);
                        let Some(t) = topic_find(&parent, w) else {
                            let m = fmtb(&[&parent, b" has no topic ", &w[..uprec(w, 40)]]);
                            let h = fmtb(&[b"help ", &parent]);
                            self.refuse(seq, "cmd.unknown", c_cut(&m, 224), Some(c_cut(&h, 176)));
                            return;
                        };
                        if k + 1 < ws.n() {
                            parent = t.path.as_bytes().to_vec();
                        }
                        found = Some(t);
                    }
                    if let Some(t) = found {
                        // the parent of the page shown: the path without its last word
                        let pp = t.path.rsplit_once(' ').map_or("", |x| x.0).to_string();
                        self.help_topic(d, &t, pp.as_bytes());
                    }
                } else {
                    self.show_help(a1, one);
                }
            }
            // exit = quit
            ("quit" | "exit", _) => {
                if !self.raw {
                    let s = ((self.now_ms - self.start_ms) / 1000).max(0);
                    let d = format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60);
                    let d = c_cut(d.as_bytes(), 32).to_vec();
                    let sl = self.session_log_phrase(128);
                    let dot = fmt::glyph(&self.ctx(fmt::FMT_MODE_NORMAL, &sl), fmt::G_DOT);
                    let m = fmtb(&[
                        b" Goodbye ",
                        &self.admin,
                        b" ",
                        dot,
                        b" session ",
                        &d,
                        b" ",
                        dot,
                        format!(
                            " {} command{}",
                            self.ncmds,
                            if self.ncmds == 1 { "" } else { "s" }
                        )
                        .as_bytes(),
                    ]);
                    let m = c_cut(&m, 160).to_vec();
                    self.note(&m, RL_DIM);
                }
                self.marker_ok(seq, words);
                self.closing = true;
                self.close_why = "quit".to_string();
                return;
            }
            ("log", "filter") => {
                if self.line_mode {
                    self.refuse(
                        seq,
                        "cmd.mode",
                        b"only in the full-screen console",
                        Some(b"log on [level] in line mode"),
                    );
                    return;
                }
                let rest = &line[ws.w[argi].0..];
                let from: Vec<u8> = c_cut(
                    if self.filter.is_empty() {
                        b"-"
                    } else {
                        &self.filter
                    },
                    64,
                )
                .to_vec();
                if eq_ic(rest, "clear") {
                    self.filter.clear();
                } else {
                    self.filter = c_cut(rest, 128).to_vec();
                }
                self.dirty = true;
                let to: Vec<u8> = if self.filter.is_empty() {
                    b"-".to_vec()
                } else {
                    self.filter.clone()
                };
                let s = fmtb(&[b"filter   ", &from, b" ", arrow, b" ", &to]);
                self.local_ok(b"Log", Some(c_cut(&s, 300)), None);
            }
            ("log", sub) => {
                if !self.line_mode {
                    self.refuse(
                        seq,
                        "cmd.mode",
                        b"the log is the Alt+2 view in the full-screen console",
                        None,
                    );
                    return;
                }
                if sub == "on" {
                    let lvl = a1.map_or(LOG_INFO, level_arg);
                    if lvl <= 0 {
                        self.refuse(
                            seq,
                            "cmd.bad_arg",
                            b"level: error, warning, info or debug",
                            Some(b"log on [level]"),
                        );
                        return;
                    }
                    self.log_on = true;
                    self.log_sub_level = lvl;
                    let s = format!("{} and worse", LEVEL_WORD[lvl as usize]);
                    let cl = self.st.consolelevel;
                    let e = format!(
                        "the ring keeps {}; log off stops it",
                        if self.st.have && (0..=4).contains(&cl) {
                            LEVEL_WORD[cl as usize]
                        } else {
                            "what its level says"
                        }
                    );
                    self.local_ok(b"Log stream on", Some(s.as_bytes()), Some(e.as_bytes()));
                } else {
                    self.log_on = false;
                    self.local_ok(b"Log stream off", None, None);
                }
                self.subscribe();
            }
            ("display", sub) => {
                let fs_only = matches!(sub, "view" | "pane" | "clear");
                let lm_only = matches!(sub, "width" | "events");
                if fs_only && self.line_mode {
                    self.refuse(seq, "cmd.mode", b"only in the full-screen console", None);
                    return;
                }
                if lm_only && !self.line_mode {
                    self.refuse(seq, "cmd.mode", b"only in line mode", None);
                    return;
                }
                let a1v = a1.unwrap_or(b"");
                match sub {
                    "show" => self.display_show(),
                    "view" => {
                        if a1v.len() != 1 || !(b'1'..=b'5').contains(&a1v[0]) {
                            self.refuse(
                                seq,
                                "cmd.bad_arg",
                                b"view 1-5",
                                Some(b"display view <1-5>"),
                            );
                            return;
                        }
                        let from = VIEW_NAME[self.view];
                        self.set_view(i64::from(a1v[0] - b'1'), self.now_ms);
                        let s = fmtb(&[
                            b"view   ",
                            from.as_bytes(),
                            b" ",
                            arrow,
                            b" ",
                            VIEW_NAME[self.view].as_bytes(),
                        ]);
                        self.local_ok(b"Display", Some(&s), None);
                    }
                    "pane" => {
                        let was = if self.cols >= CONSOLE_PANE_MIN_COLS {
                            let w = !self.pane_user_off;
                            self.pane_user_off = !self.pane_user_off;
                            w
                        } else {
                            let w = self.overlay;
                            self.overlay = !self.overlay;
                            w
                        };
                        let s = fmtb(&[
                            b"tree pane   ",
                            if was { b"shown" } else { b"hidden" },
                            b" ",
                            arrow,
                            b" ",
                            if was { b"hidden" } else { b"shown" },
                            b" (F3 toggles)",
                        ]);
                        self.local_ok(b"Display", Some(&s), None);
                    }
                    "ascii" => {
                        let was = self.ascii;
                        self.ascii = !self.ascii;
                        self.full_redraw = true;
                        self.render_w = -1;
                        let s = fmtb(&[
                            b"glyphs   ",
                            if was { b"ascii" } else { b"unicode" },
                            b" ",
                            arrow,
                            b" ",
                            if self.ascii { b"ascii" } else { b"unicode" },
                        ]);
                        self.local_ok(b"Display", Some(&s), None);
                    }
                    "format" => {
                        let raw = if eq_ic(a1v, "raw") {
                            true
                        } else if eq_ic(a1v, "pretty") {
                            false
                        } else {
                            self.refuse(
                                seq,
                                "cmd.bad_arg",
                                b"format: pretty or raw",
                                Some(b"display format pretty|raw"),
                            );
                            return;
                        };
                        let s = fmtb(&[
                            b"format   ",
                            if self.raw { b"raw" } else { b"pretty" },
                            b" ",
                            arrow,
                            b" ",
                            if raw { b"raw" } else { b"pretty" },
                            if raw {
                                b" (records as the hub sends them)"
                            } else {
                                b""
                            },
                        ]);
                        self.local_ok(b"Display", Some(&s), None);
                        self.raw = raw;
                    }
                    "width" => {
                        let was = self.out_width();
                        if eq_ic(a1v, "auto") {
                            self.width_set = -1;
                        } else if let Some(width) = std::str::from_utf8(a1v)
                            .ok()
                            .filter(|_| all_digits(a1v))
                            .and_then(|s| s.parse::<u64>().ok())
                            .filter(|w| {
                                (fmt::CONSOLE_WIDTH_MIN as u64..=fmt::CONSOLE_WIDTH_MAX as u64)
                                    .contains(w)
                            })
                        {
                            self.width_set = width as i32;
                        } else {
                            self.refuse(
                                seq,
                                "cmd.bad_arg",
                                b"width: 60-250 or auto",
                                Some(b"display width <60-250|auto>"),
                            );
                            return;
                        }
                        let s = fmtb(&[
                            format!("width   {was} ").as_bytes(),
                            arrow,
                            format!(
                                " {}{}",
                                self.out_width(),
                                if self.width_set < 0 { " (auto)" } else { "" }
                            )
                            .as_bytes(),
                        ]);
                        self.local_ok(b"Display", Some(&s), None);
                    }
                    "events" => {
                        let on = if eq_ic(a1v, "on") {
                            true
                        } else if eq_ic(a1v, "off") {
                            false
                        } else {
                            self.refuse(
                                seq,
                                "cmd.bad_arg",
                                b"events: on or off",
                                Some(b"display events on|off"),
                            );
                            return;
                        };
                        let s = fmtb(&[
                            b"events   ",
                            if self.events_on { b"on" } else { b"off" },
                            b" ",
                            arrow,
                            b" ",
                            if on { b"on" } else { b"off" },
                        ]);
                        self.events_on = on;
                        self.local_ok(b"Display", Some(&s), None);
                    }
                    "clear" => {
                        if (self.view == V_CONSOLE || self.view == V_LOG)
                            && let Some(sb) = self.sb[self.view].as_mut()
                        {
                            sb.clear();
                        }
                        if self.view == V_CONSOLE {
                            if let Some(ent) = self.ent.as_mut() {
                                for e in self.ent_first..self.ent_next {
                                    ent[(e % CONSOLE_SCROLLBACK as i64) as usize] =
                                        Centry::default();
                                }
                            }
                            self.ent_first = self.ent_next;
                        }
                        self.anchor[self.view] = -1;
                        let s = format!("{} view cleared", VIEW_NAME[self.view]);
                        self.local_ok(b"Display", Some(s.as_bytes()), None);
                    }
                    _ => {}
                }
                self.dirty = true;
            }
            _ => {}
        }
        self.marker_ok(seq, words);
    }

    /// Enter a confirmation: the question as [confirm #N] (line mode) or a
    /// highlighted line, and the next input line answers it.
    fn ask_confirm(&mut self, kind: Confirm, want: &[u8], question: &[u8]) {
        self.confirming = kind;
        self.confirm_want = c_cut(want, 128).to_vec();
        if self.line_mode {
            let m = fmtb(&[
                format!("[confirm #{}] ", self.confirm_seq).as_bytes(),
                question,
            ]);
            self.lm_line(c_cut(&m, CONSOLE_INPUT_MAX));
        } else {
            self.fs_timestamped(V_CONSOLE, question, RL_WARN);
        }
    }

    fn stage_confirm(&mut self, seq: i32, op: u8, p: &[u8], rq: &PendingRq) {
        self.confirm_seq = seq;
        self.confirm_op = op;
        self.confirm_payload = p.to_vec();
        self.confirm_rq = rq.clone();
    }

    /// Warning lines above a question (hub rekey).
    fn warn_lines(&mut self, lines: &[&[u8]]) {
        if self.raw {
            return;
        }
        let sl = self.session_log_phrase(128);
        let mut f = Flines::new();
        {
            let c = self.ctx(fmt::FMT_MODE_NORMAL, &sl);
            for (i, l) in lines.iter().enumerate() {
                let t = if i == 0 {
                    fmtb(&[b" ", fmt::glyph(&c, fmt::G_WARN), b" ", l])
                } else {
                    fmtb(&[b"   ", l])
                };
                fmt::flines_add(&mut f, RL_WARN, c_cut(&t, 300));
            }
        }
        self.emit_flines(f);
    }
}

impl Ui {
    /// A pre-read came back: the question names the object, or the command
    /// ends here with what the read found (D2).
    fn pre_reply(&mut self, rq: &PendingRq, text: &[u8]) {
        let rep = fmt::creply_parse(text);
        if rep.err || !rep.ok {
            self.show_reply(text, &rq.words, fmt::FMT_MODE_NORMAL, true);
            let code = c_cut(&rep.code, 64).to_vec();
            let msg = c_cut(rep.res.rv("msg").unwrap_or(b"failed"), 320).to_vec();
            self.marker_err(rq.seq, &code, &msg);
            let m = fmtb(&[
                b"[CONSOLE] ",
                &self.admin,
                b"@",
                &self.ip,
                format!(" #{} ", rq.seq).as_bytes(),
                &self.pend.rq.audit,
                b" -> err: ",
                &code,
            ]);
            self.audit(rq.audit_level, m);
            self.command_done(true);
            return;
        }
        let pc = self.pend.clone();
        let sl = self.session_log_phrase(128);
        let (arrow, ell) = {
            let c = self.ctx(fmt::FMT_MODE_NORMAL, &sl);
            (fmt::glyph(&c, fmt::G_ARROW), fmt::glyph(&c, fmt::G_ELL))
        };
        const QCAP: usize = CONSOLE_INPUT_MAX - 64;
        let mut q: Vec<u8> = Vec::new();
        let mut kind = Confirm::Yn;
        let mut want: Vec<u8> = Vec::new();
        self.stage_confirm(rq.seq, pc.op, &pc.payload, &pc.rq);
        let mut fail: Option<(&str, Vec<u8>, Vec<u8>)> = None;
        let arg = pc.arg.as_slice();
        match pc.pre {
            Pre::PoolTls => {
                let r = &rep.res;
                let last: &[u8] = r.rvs("tls_last").unwrap_or(b"");
                if last != b"bad" && last != b"err" {
                    // the last check did not fail: nothing to ask, the command goes now
                    self.send_request(pc.op, &pc.payload, pc.rq.clone());
                    return;
                }
                // confirmed: the hub is told to go ahead, on the TLS setting only
                const ADD_FORCE: &[u8] = b",tlsyes=1";
                if self.confirm_payload.len() + ADD_FORCE.len() + 1 < 1024 {
                    self.confirm_payload.extend_from_slice(ADD_FORCE);
                }
                let host: &[u8] = r.rvs("host").unwrap_or(arg);
                let sub = fmtb(&[host, b":", r.rvi("port", 0).to_string().as_bytes()]);
                let sub = c_cut(&sub, 300).to_vec();
                let l1 = fmtb(&[
                    b"The last certificate check of ",
                    &sub,
                    b" failed: ",
                    r.rvs("tls_reason").unwrap_or(b"no reason given"),
                    b".",
                ]);
                let l1 = c_cut(&l1, 400).to_vec();
                self.warn_lines(&[
                    &l1,
                    b"With verify no bot can connect to it until the certificate is fixed.",
                ]);
                q = fmtb(&[b"Set tls=verify on ", &sub, b" anyway? (y/N)"]);
            }
            Pre::BotDel => {
                let b = rep.r.iter().find(|x| x.typ == b"bot");
                // no bot record with a uuid: nothing is staged
                let uuid_ok = b
                    .and_then(|b| b.rv("uuid"))
                    .is_some_and(|u| std::str::from_utf8(u).is_ok_and(crate::cstr::is_uuid));
                if !uuid_ok {
                    let msg = fmtb(&[
                        b"no registered bot is called or has the uuid \"",
                        &arg[..uprec(arg, 64)],
                        b"\"",
                    ]);
                    fail = Some((
                        "bot.not_found",
                        c_cut(&msg, 256).to_vec(),
                        b"bot list".to_vec(),
                    ));
                } else {
                    let nick: &[u8] = match b.and_then(|b| b.rvs("nick")) {
                        Some(n) => n,
                        None => arg,
                    };
                    let on = b.is_some_and(|b| b.rvb("online"));
                    let local = on && b.and_then(|b| b.rv("hub")) == Some(b"local");
                    let id: &[u8] = b.and_then(|b| b.rv("uuid")).unwrap_or(arg);
                    let u8s = c_cut(&fmtb(&[&id[..uprec(id, 8)], ell]), 16).to_vec();
                    // a nick was typed: the request names the bot by the uuid it
                    // resolved to
                    if let Some(u) = b.and_then(|b| b.rvs("uuid"))
                        && u.len() < 1024
                    {
                        self.confirm_payload = u.to_vec();
                    }
                    let hub_name: &[u8] =
                        b.and_then(|b| b.rvs("hub_name")).unwrap_or(b"another hub");
                    q = if local {
                        fmtb(&[
                        b"Delete bot ",
                        nick,
                        b" (",
                        &u8s,
                        b") for good? It is online on this hub: it wipes its config and exits. (y/N)",
                    ])
                    } else if on {
                        fmtb(&[
                            b"Delete bot ",
                            nick,
                            b" (",
                            &u8s,
                            b") for good? It is online on ",
                            hub_name,
                            b": it wipes its config and exits. (y/N)",
                        ])
                    } else {
                        fmtb(&[
                        b"Delete bot ",
                        nick,
                        b" (",
                        &u8s,
                        b") for good? It is offline: it wipes its config if it ever connects. (y/N)",
                    ])
                    };
                }
            }
            Pre::PeerDel => {
                // hub del: the hub, who else still knows it, then the question
                let t = rep.r.iter().find(|x| x.typ == b"peer");
                let others = rep
                    .r
                    .iter()
                    .filter(|x| x.typ == b"hubref" && !x.rvb("self"))
                    .count();
                let nb = rep.r.iter().filter(|x| x.typ == b"botref").count();
                match t {
                    None => {
                        let msg = fmtb(&[b"no hub ", arg, b": none with that uuid or name"]);
                        fail = Some((
                            "peer.not_found",
                            c_cut(&msg, 256).to_vec(),
                            b"hub list".to_vec(),
                        ));
                    }
                    Some(t) => {
                        self.show_reply(text, &rq.words, fmt::FMT_MODE_NORMAL, false);
                        let nm = t.rvs("name").or_else(|| t.rvs("ip")).unwrap_or(arg);
                        let id = match t.rvs("uuid") {
                            Some(u) => u[..uprec(u, 8)].to_vec(),
                            // hub_hostport_format: "[v6]:port" (2.5.5 H4)
                            None => fmt::snp(
                                96,
                                crate::addr::hostport_bytes(t.rv("ip"), t.rvi("port", 0)),
                            ),
                        };
                        // a name was typed: the request names the hub by the
                        // uuid it resolved to
                        if let Some(u) = t.rvs("uuid")
                            && u.len() < 1024
                        {
                            self.confirm_payload = u.to_vec();
                        }
                        let pl = |n: usize| if n == 1 { "" } else { "s" };
                        q = if others == 0 && nb == 0 {
                            fmtb(&[
                                b"Unlink ",
                                nm,
                                b" (",
                                &id,
                                b")? No other hub links to it and no bot lists it. (y/N)",
                            ])
                        } else {
                            let who = if others > 0 && nb > 0 {
                                format!("{others} more hub{} and {nb} bot{}", pl(others), pl(nb))
                            } else if others > 0 {
                                format!("{others} more hub{}", pl(others))
                            } else {
                                format!("{nb} bot{}", pl(nb))
                            };
                            fmtb(&[
                                b"Unlink ",
                                nm,
                                b" (",
                                &id,
                                b") from this hub only? ",
                                who.as_bytes(),
                                b" still list it. (y/N)",
                            ])
                        };
                    }
                }
            }
            Pre::Opt => {
                let cur = rep.res.rv("flags").unwrap_or(b"");
                // what the hub will store: letters and digits, each once
                let mut nf: Vec<u8> = Vec::new();
                for &p in arg {
                    if nf.len() + 1 >= 64 {
                        break;
                    }
                    if p.is_ascii_alphanumeric() && !nf.contains(&p) {
                        nf.push(p);
                    }
                }
                // changes[256]: co counts what was asked for; nothing more
                // is appended once it reaches the end
                let mut changes: Vec<u8> = Vec::new();
                let mut co = 0usize;
                let add = |e: Vec<u8>, changes: &mut Vec<u8>, co: &mut usize| {
                    if *co + 1 < 256 {
                        changes.extend_from_slice(c_cut(&e, 256 - *co));
                        *co += e.len();
                    }
                };
                for &p in &nf {
                    if !cur.contains(&p) {
                        let sep: &[u8] = if co > 0 { b"; " } else { b"" };
                        let e = fmtb(&[sep, b"adds ", &[p], b": ", opt_meaning(p).as_bytes()]);
                        add(e, &mut changes, &mut co);
                    }
                }
                for &p in cur {
                    if !nf.contains(&p) {
                        let sep: &[u8] = if co > 0 { b"; " } else { b"" };
                        let e = fmtb(&[sep, b"removes ", &[p], b": ", opt_meaning(p).as_bytes()]);
                        add(e, &mut changes, &mut co);
                    }
                }
                // 2.5.7: the one change that opens the network to its bots: said first
                let hoff: &[u8] = if cur.contains(&b'h') && !nf.contains(&b'h') {
                    b"Turning h off lets any single bot create admins (who can log in to this \
                      console), opers, usermasks and channels for the whole network. "
                } else {
                    b""
                };
                q = fmtb(&[
                    hoff,
                    b"Change flags ",
                    if cur.is_empty() { b"none" } else { cur },
                    b" ",
                    arrow,
                    b" ",
                    if nf.is_empty() { b"none" } else { &nf },
                    if co > 0 { b" (" } else { b"" },
                    &changes,
                    if co > 0 { b")" } else { b"" },
                    b"? (y/N)",
                ]);
            }
            Pre::UserDel | Pre::UserKey => {
                // the named user's record (MATCH sends only it), and its masks
                let mut u: Option<&fmt::Crec> = None;
                let mut masks = 0;
                for r in &rep.r {
                    if u.is_none()
                        && r.typ == b"user"
                        && r.rv("name").is_some_and(|n| n.eq_ignore_ascii_case(arg))
                    {
                        u = Some(r);
                    } else if u.is_some() && r.typ == b"mask" {
                        masks += 1;
                    } else if u.is_some() && r.typ == b"user" {
                        break;
                    }
                }
                match u {
                    None => {
                        let msg = fmtb(&[b"no user called \"", arg, b"\""]);
                        fail = Some((
                            "user.not_found",
                            c_cut(&msg, 256).to_vec(),
                            b"user list".to_vec(),
                        ));
                    }
                    Some(u) => {
                        let name = u.rv("name").unwrap_or(arg);
                        let admin = u.rv("role") == Some(b"admin");
                        let ms: &[u8] = if masks == 1 { b"" } else { b"s" };
                        if pc.pre == Pre::UserDel {
                            if admin {
                                kind = Confirm::Type;
                                want = c_cut(name, 128).to_vec();
                                q = fmtb(&[
                                    b"Type ",
                                    name,
                                    b" to remove admin ",
                                    name,
                                    format!(" and their {masks} mask").as_bytes(),
                                    ms,
                                    b":",
                                ]);
                            } else {
                                q = fmtb(&[
                                    b"Remove oper ",
                                    name,
                                    format!(" and their {masks} mask").as_bytes(),
                                    ms,
                                    b"? (y/N)",
                                ]);
                            }
                        } else {
                            q = fmtb(&[
                                b"Replace ",
                                name,
                                b"'s key ",
                                u.rvs("fp").unwrap_or(b"(none)"),
                                b" with the new one?",
                                if admin {
                                    b" Their open consoles close."
                                } else {
                                    b""
                                },
                                b" (y/N)",
                            ]);
                        }
                    }
                }
            }
            Pre::UpgStart => {
                // the plan card: how many nodes already run the target (D2),
                // and the steps the hub would take to get there
                let bv = arg;
                let hv = pc.extra[0].as_slice();
                let path_of = |hub: bool| {
                    rep.r
                        .iter()
                        .find(|x| x.typ == b"path" && (x.rv("product") == Some(b"hub")) == hub)
                };
                let (bpath, hpath) = (path_of(false), path_of(true));
                let (mut b_on, mut b_to, mut h_on, mut h_to) = (0, 0, 0, 0);
                for nd in rep.r.iter().filter(|x| x.typ == b"node") {
                    let bot = nd.rv("kind") == Some(b"bot");
                    let ver = nd.rv("ver").unwrap_or(b"");
                    if bot && ver == bv {
                        b_on += 1;
                    } else if bot {
                        b_to += 1;
                    } else if !hv.is_empty() && ver == hv {
                        h_on += 1;
                    } else {
                        h_to += 1;
                    }
                }
                if !self.raw {
                    let mut f = Flines::new();
                    {
                        let c = self.ctx(fmt::FMT_MODE_NORMAL, &sl);
                        fmt::title(&c, &mut f, b"Upgrade plan", None);
                        let card = |f: &mut Flines, label: &str, v: &[u8]| {
                            fmt::card_line(f, 6, label.as_bytes(), Some(v), RL_NORMAL)
                        };
                        let (pb, nb) = upg_path_text(bpath, arrow);
                        let (ph, nh) = if hv.is_empty() {
                            (Vec::new(), 0)
                        } else {
                            upg_path_text(hpath, arrow)
                        };
                        let v = if nb > 1 {
                            fmtb(&[
                                &pb,
                                format!("   ({b_on} already on it, {b_to} to upgrade)").as_bytes(),
                            ])
                        } else {
                            fmtb(&[
                                arrow,
                                b" ",
                                bv,
                                format!("   ({b_on} already on it, {b_to} to upgrade)").as_bytes(),
                            ])
                        };
                        card(&mut f, "bots", c_cut(&v, 512));
                        let v = if !hv.is_empty() && nh > 1 {
                            fmtb(&[
                                &ph,
                                format!("   ({h_on} already on it, {h_to} to upgrade)").as_bytes(),
                            ])
                        } else if !hv.is_empty() {
                            fmtb(&[
                                arrow,
                                b" ",
                                hv,
                                format!("   ({h_on} already on it, {h_to} to upgrade)").as_bytes(),
                            ])
                        } else {
                            b"stay where they are".to_vec()
                        };
                        card(&mut f, "hubs", c_cut(&v, 512));
                        card(
                            &mut f,
                            "nodes",
                            if pc.extra[1].is_empty() {
                                b"whole network"
                            } else {
                                &pc.extra[1]
                            },
                        );
                        let steps = nb.max(nh);
                        if steps > 1 {
                            let v = format!(
                                "{steps}, one full run each; every node finishes a step before the next"
                            );
                            card(&mut f, "steps", v.as_bytes());
                            fmt::card_line(
                                &mut f,
                                6,
                                b"",
                                Some(b"upgrade abort stops the rest and rolls back only the step running"),
                                RL_DIM,
                            );
                        }
                        if let Some(e) = bpath.and_then(|p| p.rvs("err")) {
                            let v = fmtb(&[b"no path: ", e]);
                            fmt::card_line(&mut f, 6, b"", Some(c_cut(&v, 512)), RL_WARN);
                        }
                        // Every node already on the version and no build switch
                        // asked for: the run will move nothing, and the likely
                        // intent was name=c / name=rs.
                        if b_to == 0 && (hv.is_empty() || h_to == 0) && !pc.extra[1].contains(&b'=')
                        {
                            fmt::card_line(
                                &mut f,
                                6,
                                b"",
                                Some(b"nothing to move; to switch a node's build add =c or =rs (nodes=<name>=rs)"),
                                RL_DIM,
                            );
                        }
                        // What history says, before anything is touched.
                        let (mut src, mut prob, mut none, mut down) =
                            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
                        let mut secs = 0i64;
                        let mut longest = 0i64;
                        let mut n_fast = 0;
                        let add = |buf: &mut Vec<u8>, parts: &[&[u8]]| {
                            if buf.len() + 2 < 256 {
                                if !buf.is_empty() {
                                    buf.extend_from_slice(b", ");
                                }
                                for p in parts {
                                    buf.extend_from_slice(p);
                                }
                                if buf.len() > 255 {
                                    let n = utf8_cut(buf, 255);
                                    buf.truncate(n);
                                }
                            }
                        };
                        for nd in rep.r.iter().filter(|x| x.typ == b"past") {
                            let cl = nd.rv("class").unwrap_or(b"u");
                            let nm = nd.rv("name").unwrap_or(b"?");
                            if let Some(b) = nd.rvs("blocked") {
                                let v = fmtb(&[nm, b": ", b]);
                                fmt::card_line(
                                    &mut f,
                                    8,
                                    b"blocked",
                                    Some(c_cut(&v, 512)),
                                    RL_WARN,
                                );
                            }
                            if nd.rvb("down") {
                                add(
                                    &mut down,
                                    &[nm, b" (last on ", nd.rv("last").unwrap_or(b"?"), b")"],
                                );
                                continue;
                            }
                            let stage = nd.rvi("stage_src", 0);
                            longest = longest.max(stage);
                            if stage > 0 {
                                add(
                                    &mut src,
                                    &[nm, b" (", stage.to_string().as_bytes(), b" s to build)"],
                                );
                            }
                            secs = secs.saturating_add(nd.rvi("restart", 0).max(0) / 4);
                            match cl {
                                b"f" => n_fast += 1,
                                b"p" => match nd.rvs("code") {
                                    Some(c) => add(&mut prob, &[nm, b": ", c]),
                                    None => add(&mut prob, &[nm]),
                                },
                                b"u" => add(&mut none, &[nm]),
                                _ => {}
                            }
                        }
                        let secs = secs.saturating_add(longest);
                        if secs > 0 {
                            let v = format!("about {} min", secs / 60 + 1);
                            fmt::card_line(&mut f, 8, b"time", Some(v.as_bytes()), RL_NORMAL);
                        }
                        if n_fast > 0 {
                            let v = format!("{n_fast} node(s), quick last time");
                            fmt::card_line(&mut f, 8, b"fast", Some(v.as_bytes()), RL_NORMAL);
                        }
                        if !src.is_empty() {
                            fmt::card_line(&mut f, 8, b"source", Some(&src), RL_NORMAL);
                        }
                        if !prob.is_empty() {
                            fmt::card_line(&mut f, 8, b"problem", Some(&prob), RL_WARN);
                        }
                        if !none.is_empty() {
                            fmt::card_line(&mut f, 8, b"no record", Some(&none), RL_DIM);
                        }
                        if !down.is_empty() {
                            fmt::card_line(&mut f, 8, b"down", Some(&down), RL_WARN);
                            fmt::card_line(
                                &mut f,
                                8,
                                b"",
                                Some(b"walked up when they return; one the mesh has passed must be upgraded by hand"),
                                RL_DIM,
                            );
                        }
                    }
                    self.emit_flines(f);
                }
                q = b"Start the upgrade? (y/N)".to_vec();
            }
            Pre::NetJoin => {
                let r = &rep.res;
                let (peers, bots, rvk) = (r.rvi("peers", 0), r.rvi("bots", 0), r.rvi("revoked", 0));
                let short = |v: &[u8]| v[..uprec(v, 8)].to_vec();
                if peers != 0 || bots != 0 || rvk != 0 {
                    let msg = format!(
                        "this hub has {peers} hub{} and {bots} bot{} ({rvk} revoked): only an empty hub \
                         joins; re-create it (-setup) to join another network",
                        if peers == 1 { "" } else { "s" },
                        if bots == 1 { "" } else { "s" }
                    );
                    fail = Some((
                        "network.not_empty",
                        c_cut(msg.as_bytes(), 256).to_vec(),
                        b"network show".to_vec(),
                    ));
                } else {
                    let l1 = match r.rvs("id") {
                        Some(id) => fmtb(&[
                            b"This hub leaves network ",
                            &short(id),
                            b" (",
                            r.rv("state").unwrap_or(b"?"),
                            b") for ",
                            &short(arg),
                            b".",
                        ]),
                        None => fmtb(&[b"This hub joins network ", &short(arg), b"."]),
                    };
                    self.warn_lines(&[
                        &l1,
                        b"Its admins, opers, channels, servers and settings are dropped now; that network's arrive on the first link.",
                        b"This console stops working: log in again with an admin key of that network once it has linked.",
                    ]);
                    let via: &[u8] = if pc.extra[0].is_empty() {
                        b"that hub"
                    } else {
                        &pc.extra[0]
                    };
                    q = fmtb(&[b"Join network ", &short(arg), b" through ", via, b"? (y/N)"]);
                }
            }
            Pre::None => q = b"Go ahead? (y/N)".to_vec(),
        }
        if let Some((code, msg, hint)) = fail {
            self.refuse_hub(
                rq.seq,
                code,
                &msg,
                (!hint.is_empty()).then_some(hint.as_slice()),
            );
            let m = fmtb(&[
                b"[CONSOLE] ",
                &self.admin,
                b"@",
                &self.ip,
                format!(" #{} ", rq.seq).as_bytes(),
                &pc.rq.audit,
                b" -> err: ",
                code.as_bytes(),
            ]);
            self.audit(LOG_INFO, m);
            self.command_done(true);
            return;
        }
        let q = c_cut(&q, QCAP).to_vec();
        self.ask_confirm(kind, &want, &q);
        // lines typed ahead answer it; then the prompt
        self.command_done(true);
    }

    fn run_line(&mut self, line: &[u8]) {
        let mut s = 0;
        while s < line.len() && line[s] == b' ' {
            s += 1;
        }
        let line = &line[s..];
        if line.is_empty() {
            return;
        }
        // Held lines (busy, confirming, or waiting for a rate token) go first.
        let mut held_for_rate = false;
        if self.user_busy
            || self.confirming != Confirm::None
            || (!self.from_queue && !self.queued.is_empty())
            || (!self.from_queue && {
                held_for_rate = !self.rate_take();
                held_for_rate
            })
        {
            if self.queued.len() < MAX_QUEUED_LINES {
                self.queued.push(line.to_vec());
            } else {
                self.note(b"busy: line dropped", RL_ERR);
            }
            if held_for_rate && !self.line_mode && self.queued.len() == 1 {
                self.note(
                    b"too many commands: held until the next window (hub set ssh cmdrate)",
                    RL_DIM,
                );
            }
            return;
        }
        if self.from_queue {
            let _ = self.rate_take();
        }
        let l: Vec<u8> = if line[0] == b'/' {
            line[1..].to_vec()
        } else {
            line.to_vec()
        };
        self.seq += 1;
        let seq = self.seq;
        self.ncmds += 1;
        let mut ws = Words::split(&l);
        if ws.n() == 0 {
            self.refuse(seq, "cmd.empty", b"empty command", None);
            return;
        }
        if !self.line_mode {
            let echo = fmtb(&[b"> ", &l]);
            self.fs_timestamped(V_CONSOLE, c_cut(&echo, CONSOLE_INPUT_MAX + 4), RL_CMD);
        }
        if ws.more {
            // never act on a line cut short
            self.refuse(seq, "cmd.usage", b"too many words on one line", None);
            return;
        }
        let Some((c, argi)) = find_cmd(&ws) else {
            let w0 = ws.get(0);
            if cmd_known_word(w0) {
                let m = if ws.n() >= 2 {
                    let w1 = ws.get(1);
                    fmtb(&[w0, b" has no command ", &w1[..uprec(w1, 40)]])
                } else {
                    fmtb(&[w0, b" needs a command"])
                };
                let h = fmtb(&[b"help ", w0]);
                self.refuse(seq, "cmd.usage", c_cut(&m, 128), Some(c_cut(&h, 64)));
            } else {
                let m = fmtb(&[b"unknown command \"", &w0[..uprec(w0, 40)], b"\""]);
                self.refuse(seq, "cmd.unknown", c_cut(&m, 128), Some(b"help"));
            }
            return;
        };
        let words = c_cut(&cmd_words(c), 32).to_vec();
        let na = ws.n() - argi;
        let rest_arg = (c.build == B::Local && c.sub == Some("filter"))
            || (c.build == B::Ban && c.sub != Some("list") && c.sub != Some("del"))
            || c.build == B::ChanKick
            || (c.build == B::Acl && c.sub == Some("add"));
        if na < c.nargs || (!rest_arg && na > c.nargs + c.optargs) {
            let m = format!("usage: {}", c.usage);
            self.refuse(seq, "cmd.usage", c_cut(m.as_bytes(), 160), None);
            return;
        }
        // A nick, channel or mask may hold '|' (plan H3): it goes out
        // escaped (field_codec); anywhere else '|' would split the payload.
        let mut esc_off = 0usize;
        for i in argi..ws.n() {
            if c.build == B::Local {
                break;
            }
            if name_arg(c, &ws, argi, i - argi) && crate::field_codec::needs_escape_bytes(ws.get(i))
            {
                let e = crate::field_codec::escape_bytes(ws.get(i)).into_owned();
                // the C hub's pool of CONSOLE_INPUT_MAX * 3 bytes
                if e.len() + 1 > CONSOLE_INPUT_MAX * 3 - esc_off {
                    self.refuse(seq, "cmd.bad_arg", b"argument too long", None);
                    return;
                }
                esc_off += e.len() + 1;
                ws.esc[i] = Some(e);
            } else if ws.get(i).contains(&b'|') {
                self.refuse(
                    seq,
                    "cmd.bad_arg",
                    b"'|' is not allowed in an argument",
                    None,
                );
                return;
            }
        }
        if c.build == B::Local {
            self.local_command(c, &ws, argi, &l, seq, &words);
            return;
        }
        let built = match build_payload(c, &ws, argi) {
            Ok(b) => b,
            Err((why, hint)) => {
                self.refuse(seq, "cmd.bad_arg", &why, hint.map(str::as_bytes));
                return;
            }
        };
        // plan R4: refused here, before any read or y/N, when this admin's
        // flags (the core's "me" event) do not cover it; the hub checks again
        if let (Some(need), Some(fl)) = (ui_flag_needed(c, &ws, argi), &self.flags)
            && !fl.contains('a')
            && !fl.as_bytes().contains(&need)
        {
            let m = format!("this needs +{} ({})", need as char, flag_word(need));
            self.refuse(
                seq,
                "user.no_flag",
                m.as_bytes(),
                Some(if need == b'a' {
                    b"ask a full admin (+a)".as_slice()
                } else {
                    b"ask a full admin (+a) for the flag".as_slice()
                }),
            );
            return;
        }
        let (op, confirm) = (built.op, built.confirm);
        let rq = PendingRq {
            kind: Rq::User,
            seq,
            words: words.clone(),
            audit: audit_text(c, &ws, argi, &l),
            audit_level: if confirm != Confirm::None || op == CMD_ADMIN_SET_LOG_LEVEL {
                LOG_WARNING
            } else {
                LOG_INFO
            },
            mode: built.mode,
            run_id: Vec::new(),
        };
        let a1: Vec<u8> = if na > 0 {
            ws.get(argi).to_vec()
        } else {
            Vec::new()
        };
        if confirm == Confirm::None {
            self.send_request(op, &built.payload, rq);
            return;
        }

        // D2: read first, so the question names the object
        if c.pre != Pre::None {
            let mut pc = PendCmd {
                pre: c.pre,
                op,
                payload: built.payload.clone(),
                arg: c_cut(&a1, 256).to_vec(),
                extra: Default::default(),
                rq: rq.clone(),
            };
            let (pop, pp): (u8, Vec<u8>) = match c.pre {
                Pre::BotDel => (CMD_ADMIN_LIST_FULL, c_cut(&a1, 600).to_vec()),
                Pre::PeerDel => (CMD_ADMIN_PEER_REFS, c_cut(&a1, 600).to_vec()),
                Pre::Opt => {
                    pc.arg = c_cut(if a1 == b"-" { b"" } else { &a1 }, 256).to_vec();
                    (CMD_ADMIN_GET_OPT_FLAGS, Vec::new())
                }
                Pre::UserDel | Pre::UserKey => (CMD_ADMIN_MATCH, c_cut(&a1, 600).to_vec()),
                Pre::UpgStart => {
                    for i in argi..ws.n() {
                        let w = ws.get(i);
                        if let Some(v) = kv_opt(w, "bot") {
                            pc.arg = c_cut(v, 256).to_vec();
                        } else if let Some(v) = kv_opt(w, "hub") {
                            pc.extra[0] =
                                c_cut(if v == b"-" { b"" } else { v }, CONSOLE_INPUT_MAX).to_vec();
                        } else if let Some(v) = kv_opt(w, "nodes") {
                            pc.extra[1] = c_cut(v, CONSOLE_INPUT_MAX).to_vec();
                        }
                    }
                    // with the targets, the hub also answers the path the run
                    // would take
                    let pp = fmtb(&[
                        b"releases|",
                        &pc.arg,
                        b"|",
                        &pc.extra[0],
                        b"|",
                        &pc.extra[1],
                    ]);
                    // M-18: the card and the preview show the whole selection
                    // or the command is refused; a cut list is never confirmed
                    if pp.len() >= CONSOLE_INPUT_MAX + 256 {
                        self.refuse(
                            seq,
                            "cmd.bad_arg",
                            b"the upgrade selection is too long to show",
                            None,
                        );
                        return;
                    }
                    (CMD_ADMIN_UPGRADE_STATUS, pp)
                }
                Pre::PoolTls => {
                    // what the last certificate check of this server said
                    (CMD_ADMIN_POOL, fmtb(&[b"tlscheck|", &a1]))
                }
                Pre::NetJoin => {
                    // is this hub empty, and what id does it hold now
                    let na = ws.n() - argi;
                    let via: &[u8] = if na > 4 && ws.get(argi + 4) != b"-" {
                        ws.get(argi + 4)
                    } else if na > 1 {
                        ws.get(argi + 1)
                    } else {
                        b""
                    };
                    pc.extra[0] = c_cut(via, CONSOLE_INPUT_MAX).to_vec();
                    (CMD_ADMIN_NETWORK, b"show".to_vec())
                }
                Pre::None => (0, Vec::new()),
            };
            self.pend = pc;
            let pr = PendingRq {
                kind: Rq::Pre,
                ..rq
            };
            self.send_request(pop, &pp, pr);
            return;
        }

        // Ask first; the next line answers.
        self.stage_confirm(seq, op, &built.payload, &rq);
        let mut want: Vec<u8> = Vec::new();
        let mut kind = Confirm::Yn;
        let a2: &[u8] = if na > 1 { ws.get(argi + 1) } else { b"" };
        let q: Vec<u8> = if op == CMD_ADMIN_REGEN_KEYS {
            let hn: Vec<u8> = if self.hubname.is_empty() {
                b"hub".to_vec()
            } else {
                self.hubname.clone()
            };
            let l1 = fmtb(&[b"hub rekey makes a new identity for ", &hn, b"."]);
            let l1 = c_cut(&l1, 160).to_vec();
            self.warn_lines(&[
                &l1,
                b"Every hub and bot link drops now; each other hub runs hub set <uuid> key, each bot +hub with the new key.",
                b"Back up .irchub.cnf first: the old key is overwritten.",
            ]);
            kind = Confirm::Type;
            want = c_cut(&hn, 128).to_vec();
            fmtb(&[b"Type ", &hn, b" to go ahead:"])
        } else if op == CMD_ADMIN_PURGE_TOMBSTONES {
            if eq_ic(&a1, "now") {
                b"Purge every tombstone now, here and on all other hubs? (y/N)".to_vec()
            } else {
                fmtb(&[
                    b"Purge tombstones older than ",
                    &a1,
                    b" days, here and on all other hubs? (y/N)",
                ])
            }
        } else if (op == CMD_ADMIN_DEL_ALLOWLIST || op == CMD_ADMIN_DEL_DENYLIST)
            && built.payload.windows(7).any(|w| w == b"|global")
        {
            // 2.5.7: a global entry says so
            fmtb(&[
                b"Remove ",
                a2,
                b" from the global deny list, on every hub? (y/N)",
            ])
        } else if op == CMD_ADMIN_DEL_ALLOWLIST || op == CMD_ADMIN_DEL_DENYLIST {
            fmtb(&[
                b"Remove ",
                a2,
                b" from the ",
                if op == CMD_ADMIN_DEL_ALLOWLIST {
                    b"allow"
                } else {
                    b"deny"
                },
                b" list? (y/N)",
            ])
        } else if op == CMD_ADMIN_SET_LOG_LEVEL {
            let lvl = level_arg(a2);
            fmtb(&[
                b"Set the ",
                if built.payload[0] != 0 {
                    b"console"
                } else {
                    b"file"
                },
                b" log level to ",
                if (0..=4).contains(&lvl) {
                    LEVEL_WORD[lvl as usize].as_bytes()
                } else {
                    a2
                },
                b"? (y/N)",
            ])
        } else if op == CMD_ADMIN_DEL_USERMASK {
            let a3: &[u8] = if na > 2 { ws.get(argi + 2) } else { b"" };
            fmtb(&[b"Remove mask ", a3, b" from ", a2, b"? (y/N)"])
        } else if op == CMD_ADMIN_DEL_CHANNEL {
            fmtb(&[b"Remove ", &a1, b" from every bot? They part it. (y/N)"])
        } else if op == CMD_ADMIN_POOL && c.sub == Some("del") {
            if eq_ic(a2, "force") {
                fmtb(&[
                    b"Remove ",
                    &a1,
                    b" from the pool? If it is the last server, removing it could take all bots off IRC. (y/N)",
                ])
            } else {
                fmtb(&[
                    b"Remove ",
                    &a1,
                    b" from the pool? Bots on it stay until they disconnect. (y/N)",
                ])
            }
        } else if op == CMD_ADMIN_UPGRADE_STATUS && c.sub == Some("abort") {
            b"Abort the running upgrade and roll back what it moved? (y/N)".to_vec()
        } else if op == CMD_ADMIN_UPGRADE_STATUS && c.sub == Some("forget") {
            b"Forget the roll-up plan here and on every hub? (y/N)".to_vec()
        } else {
            fmtb(&[b"Really ", &words, b"? (y/N)"])
        };
        let q = c_cut(&q, CONSOLE_INPUT_MAX - 64).to_vec();
        self.ask_confirm(kind, &want, &q);
    }

    fn confirm_answer(&mut self, answer: &[u8], cancelled: bool) {
        let kind = self.confirming;
        self.confirming = Confirm::None;
        let mut ok = !cancelled;
        if ok {
            ok = match kind {
                Confirm::Yn => eq_ic(answer, "y") || eq_ic(answer, "yes"),
                _ => answer == self.confirm_want.as_slice(),
            };
        }
        if !ok {
            self.refuse(self.confirm_seq, "cmd.cancelled", b"cancelled", None);
            let m = fmtb(&[
                b"[CONSOLE] ",
                &self.admin,
                b"@",
                &self.ip,
                format!(" #{} ", self.confirm_seq).as_bytes(),
                &self.confirm_rq.audit,
                b" -> cancelled",
            ]);
            self.audit(LOG_INFO, m);
            crate::crypto::wipe(&mut self.confirm_payload);
            self.confirm_payload.clear();
            self.command_done(false);
            return;
        }
        let payload = std::mem::take(&mut self.confirm_payload);
        let rq = self.confirm_rq.clone();
        self.send_request(self.confirm_op, &payload, rq);
        let mut p = payload;
        crate::crypto::wipe(&mut p);
    }
}
// ===========================================================================
// Input line
// ===========================================================================

/// Start of the character before byte offset `at`.
fn prev_char(s: &[u8], at: usize) -> usize {
    if at == 0 {
        return 0;
    }
    let mut i = at - 1;
    while i > 0 && s[i] & 0xC0 == 0x80 {
        i -= 1;
    }
    i
}

fn next_char_off(s: &[u8], at: usize) -> usize {
    let mut i = at + 1;
    while i < s.len() && s[i] & 0xC0 == 0x80 {
        i += 1;
    }
    i.min(s.len())
}

fn utf8_encode(cp: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(4);
    if cp < 0x80 {
        b.push(cp as u8);
    } else if cp < 0x800 {
        b.push((0xC0 | (cp >> 6)) as u8);
        b.push((0x80 | (cp & 0x3F)) as u8);
    } else if cp < 0x10000 {
        b.push((0xE0 | (cp >> 12)) as u8);
        b.push((0x80 | ((cp >> 6) & 0x3F)) as u8);
        b.push((0x80 | (cp & 0x3F)) as u8);
    } else {
        b.push((0xF0 | (cp >> 18)) as u8);
        b.push((0x80 | ((cp >> 12) & 0x3F)) as u8);
        b.push((0x80 | ((cp >> 6) & 0x3F)) as u8);
        b.push((0x80 | (cp & 0x3F)) as u8);
    }
    b
}

/// A channel mode word as the audit line may show it (C `chan_mode_word_ok`).
fn chan_mode_word_ok(m: &[u8]) -> bool {
    (m.first() == Some(&b'+') || m.first() == Some(&b'-'))
        && m.len() <= 16
        && m.iter().all(|c| b"+-imnpstkl".contains(c))
}

/// M-15/M-16: does this command line carry a channel key?  `channel add
/// <#chan> <key>` and `channel mode <#chan> <modes> <key> ...` do.  One rule
/// for the history and the audit line.  A plain limit (`+l 20`) is no secret.
fn line_has_key(c: Option<&CmdDef>, ws: &Words, argi: usize) -> bool {
    let Some(c) = c else {
        return false;
    };
    match c.build {
        B::ChanAdd => ws.n() > argi + 1,
        B::ChanModes => {
            if ws.n() <= argi + 2 {
                return false;
            }
            let (m, v) = (ws.get(argi + 1), ws.get(argi + 2));
            !(chan_mode_word_ok(m)
                && !m.contains(&b'k')
                && ws.n() == argi + 3
                && v.iter().all(u8::is_ascii_digit))
        }
        _ => false,
    }
}

/// The line as the console runs it: leading spaces and one optional slash gone.
fn line_cmd_text(line: &[u8]) -> &[u8] {
    let mut s = 0;
    while s < line.len() && line[s] == b' ' {
        s += 1;
    }
    let line = &line[s..];
    if line.first() == Some(&b'/') {
        &line[1..]
    } else {
        line
    }
}

/// What the audit line says was asked.  A command with a key is written from
/// its parsed parts, never from the typed text.
fn audit_text(c: &CmdDef, ws: &Words, argi: usize, l: &[u8]) -> Vec<u8> {
    if !line_has_key(Some(c), ws, argi) {
        return l[..uprec(l, 300)].to_vec();
    }
    let chan = ws.get(argi);
    let chan: &[u8] = if chan.first() == Some(&b'#') || chan.first() == Some(&b'&') {
        &chan[..uprec(chan, 64)]
    } else {
        b""
    };
    if c.build == B::ChanAdd {
        return fmtb(&[b"channel add ", chan, b" <key hidden>"]);
    }
    let m = ws.get(argi + 1);
    let m: &[u8] = if chan_mode_word_ok(m) { m } else { b"" };
    fmtb(&[b"channel mode ", chan, b" ", m, b" <key hidden>"])
}

impl Ui {
    fn hist_add(&mut self, line: &[u8]) {
        if line.is_empty() {
            return;
        }
        let words = Words::split(line_cmd_text(line));
        let found = if words.n() > 0 {
            find_cmd(&words)
        } else {
            None
        };
        if line_has_key(found.map(|f| f.0), &words, found.map_or(0, |f| f.1)) {
            return;
        }
        if self.hist.last().is_some_and(|h| h == line) {
            return;
        }
        if self.hist.len() == CONSOLE_HISTORY {
            self.hist.remove(0);
        }
        self.hist.push(line.to_vec());
    }

    fn in_set(&mut self, s: &[u8]) {
        crate::crypto::wipe(&mut self.input);
        self.input = c_cut(s, CONSOLE_INPUT_MAX).to_vec();
        self.in_cur = self.input.len();
    }

    fn in_insert(&mut self, bytes: &[u8]) {
        if self.input.len() + bytes.len() >= CONSOLE_INPUT_MAX {
            return;
        }
        let tail = zeroize::Zeroizing::new(self.input.split_off(self.in_cur));
        self.input.extend_from_slice(bytes);
        self.input.extend_from_slice(&tail);
        self.in_cur += bytes.len();
        if self.line_mode {
            self.term.extend_from_slice(bytes); // echo
        }
    }

    fn in_delete(&mut self, from: usize, to: usize) {
        if from >= to {
            return;
        }
        self.input.drain(from..to);
        if self.in_cur > to {
            self.in_cur -= to - from;
        } else if self.in_cur > from {
            self.in_cur = from;
        }
    }

    fn in_backspace(&mut self) {
        if self.in_cur == 0 {
            return;
        }
        let p = prev_char(&self.input, self.in_cur);
        self.in_delete(p, self.in_cur);
        if self.line_mode {
            self.term.extend_from_slice(b"\x08 \x08");
        }
    }

    /// Tab candidates for the word at `word_idx`; `w` holds the words before
    /// it (the first without its '/').  Arguments only complete where a
    /// command takes a known kind of value: never a bot or hub name in place
    /// of an ip, a pubkey or an admin name.
    fn completions(
        &self,
        word_idx: usize,
        w: &mut [Vec<u8>; 3],
        prefix: &[u8],
        p1: &[u8],
        p2: &[u8],
    ) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = Vec::new();
        let mut pooln = 0usize;
        let starts =
            |s: &[u8]| s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix);
        let add = |out: &mut Vec<Vec<u8>>, s: &[u8]| -> bool {
            if !out.iter().any(|o| o == s) && out.len() < 64 && starts(s) {
                out.push(s.to_vec());
                return true;
            }
            false
        };
        if word_idx == 0 {
            for d in CMDS {
                add(&mut out, d.cmd.as_bytes());
            }
            return out;
        }
        if w[0] == b"?" {
            w[0] = b"help".to_vec();
        }
        // help <group> <command>
        if eq_ic(&w[0], "help") && word_idx == 2 {
            for d in CMDS {
                if let Some(sub) = d.sub
                    && eq_ic(&w[1], d.cmd)
                {
                    add(&mut out, sub.as_bytes());
                }
            }
            return out;
        }
        // help <group> <command> <topic> [<topic>]
        if eq_ic(&w[0], "help") && (word_idx == 3 || word_idx == 4) {
            let up = match p1.first() {
                Some(b'+' | b'-') => &p1[1..],
                _ => p1,
            };
            let parent = if word_idx == 3 {
                fmtb(&[&w[1], b" ", &w[2]])
            } else {
                fmtb(&[&w[1], b" ", &w[2], b" ", up])
            };
            let parent = c_cut(&parent, 200).to_vec();
            // +bit / -bit: a channel option keeps the sign it was typed with
            let sign = matches!(prefix.first(), Some(b'+' | b'-')) && eq_ic(&parent, "channel set");
            for t in topic_children(&parent) {
                if pooln >= 128 {
                    break;
                }
                let nm = topic_name(&t.path).as_bytes();
                if sign && !fmt::setting_is_flag(nm) {
                    continue;
                }
                let cand = if sign {
                    fmtb(&[&prefix[..1], nm])
                } else {
                    nm.to_vec()
                };
                if add(&mut out, c_cut(&cand, 72)) {
                    pooln += 1;
                }
            }
            return out;
        }
        if eq_ic(&w[0], "help") && word_idx > 4 {
            return out;
        }
        let subs = cmd_has_subs(&w[0]);
        if word_idx == 1 && subs {
            for d in CMDS {
                if let Some(sub) = d.sub
                    && eq_ic(&w[0], d.cmd)
                {
                    add(&mut out, sub.as_bytes());
                }
            }
            return out;
        }
        // which command, and which of its arguments
        let mut sub: Option<&str> = None;
        let mut pos = word_idx - 1;
        if subs {
            for d in CMDS {
                if let Some(s) = d.sub
                    && eq_ic(&w[0], d.cmd)
                    && eq_ic(&w[1], s)
                {
                    sub = Some(s);
                }
            }
            if sub.is_none() {
                return out;
            }
            pos -= 1;
        }
        if eq_ic(&w[0], "log")
            && sub == Some("set")
            && pos == 1
            && !eq_ic(&w[2], "file")
            && !eq_ic(&w[2], "console")
        {
            return out;
        }
        let Some(ac) = ARG_COMP
            .iter()
            .find(|a| eq_ic(&w[0], a.0) && a.1 == sub && (a.2.is_none() || a.2 == Some(pos)))
        else {
            return out;
        };
        let kind = match ac.3 {
            Ck::Group => {
                for g in GROUPS {
                    add(&mut out, g.0.as_bytes());
                }
                return out;
            }
            Ck::Words(_) | Ck::ChSet | Ck::NetSet | Ck::HubSet => {
                let words = match ac.3 {
                    Ck::Words(words) => words,
                    Ck::ChSet => chset_words(prefix, p1, p2),
                    Ck::HubSet => hubset_words(pos, p1, p2),
                    _ => netset_words(p1, p2),
                };
                let mut p = words.as_bytes();
                while !p.is_empty() && pooln < 128 {
                    let l = p.iter().position(|&b| b == b' ').unwrap_or(p.len());
                    if add(&mut out, c_cut(&p[..l], 72)) {
                        pooln += 1;
                    }
                    p = &p[l..];
                    while p.first() == Some(&b' ') {
                        p = &p[1..];
                    }
                }
                // bot set cron <nick|uuid>, hub set cron <name|uuid>, hub set <hub> key:
                // the nodes too
                if pos == 1 && eq_ic(p1, "cron") && ac.3 == Ck::NetSet {
                    Ck::BotNick
                } else if pos == 1 && eq_ic(p1, "cron") && ac.3 == Ck::HubSet {
                    Ck::HubSelf
                } else if pos == 0 && ac.3 == Ck::HubSet {
                    Ck::HubName
                } else {
                    return out;
                }
            }
            Ck::BotNickOr(words) => {
                // a bot, or one of these words (bot resync all)
                for wd in words.split(' ').filter(|x| !x.is_empty()) {
                    if pooln >= 128 {
                        break;
                    }
                    if add(&mut out, c_cut(wd.as_bytes(), 72)) {
                        pooln += 1;
                    }
                }
                Ck::BotNick
            }
            k => k,
        };
        // uuids (and for show / kick / del / hub show, names) from the tree rows:
        // H|depth|name|uuid|..., B|depth|nick|uuid|..., D|nick|uuid|... (offline)
        let tree = self.tree.as_deref().unwrap_or(b"");
        for row in tree.split(|&b| b == b'\n') {
            if out.len() >= 64 || pooln >= 128 {
                break;
            }
            if row.is_empty() || row.len() > TREE_ROW_MAX {
                continue;
            }
            let t = parse_tree_row(row);
            let mut cand: [Option<&[u8]>; 2] = [None, None];
            if let Some(t) = &t {
                match kind {
                    Ck::HubName if t.typ == b'H' && t.depth != 0 => {
                        cand = [Some(&t.name), Some(&t.uuid)];
                    }
                    Ck::HubSelf if t.typ == b'H' => {
                        cand = [Some(&t.name), Some(&t.uuid)];
                    }
                    Ck::Bot | Ck::BotOn | Ck::BotNick if t.typ == b'B' => {
                        cand[0] = Some(&t.uuid);
                        if kind != Ck::Bot {
                            cand[1] = Some(&t.name);
                        }
                    }
                    Ck::Bot | Ck::BotNick if t.typ == b'D' => {
                        cand[0] = Some(&t.uuid);
                        if kind == Ck::BotNick {
                            cand[1] = Some(&t.name);
                        }
                    }
                    _ => {}
                }
            }
            for c in cand.iter().flatten() {
                if pooln >= 128 {
                    break;
                }
                if c.is_empty() || *c == b"-" {
                    continue;
                }
                if add(&mut out, c_cut(c, 72)) {
                    pooln += 1;
                }
            }
        }
        out
    }

    fn complete(&mut self) {
        let mut ws = self.in_cur;
        while ws > 0 && self.input[ws - 1] != b' ' {
            ws -= 1;
        }
        let prefix_full = c_cut(&self.input[ws..self.in_cur], CONSOLE_INPUT_MAX).to_vec();
        // the words before this one (the first without its '/')
        let mut w: [Vec<u8>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        // the two words just before this one
        let (mut prev1, mut prev2): (Vec<u8>, Vec<u8>) = (Vec::new(), Vec::new());
        let mut idx = 0;
        let mut i = 0;
        while i < ws {
            while i < ws && self.input[i] == b' ' {
                i += 1;
            }
            if i >= ws {
                break;
            }
            let s = i;
            while i < ws && self.input[i] != b' ' {
                i += 1;
            }
            if idx < 3 {
                let skip = usize::from(idx == 0 && self.input[s] == b'/');
                w[idx] = c_cut(&self.input[s + skip..i], 64).to_vec();
            }
            prev2 = std::mem::take(&mut prev1);
            prev1 = c_cut(&self.input[s..i], 64).to_vec();
            idx += 1;
        }
        let pfx: &[u8] = if idx == 0 && prefix_full.first() == Some(&b'/') {
            &prefix_full[1..]
        } else {
            &prefix_full
        };
        let out = self.completions(idx, &mut w, pfx, &prev1, &prev2);
        if out.is_empty() {
            return;
        }
        let mut common = out[0].len();
        for o in &out[1..] {
            let mut k = 0;
            while k < common && k < o.len() && o[k].eq_ignore_ascii_case(&out[0][k]) {
                k += 1;
            }
            common = k;
        }
        let have = pfx.len();
        if common > have || out.len() == 1 {
            // a key= option takes its value right after the '='
            let space = out.len() == 1 && out[0].last() != Some(&b'=');
            let add = fmtb(&[
                &out[0][have..common.max(have)],
                if space { b" " } else { b"" },
            ]);
            let add = c_cut(&add, 128).to_vec();
            self.in_insert(&add);
        } else if !self.line_mode {
            let mut line: Vec<u8> = Vec::new();
            for (i, o) in out.iter().enumerate() {
                if line.len() + 2 >= 512 {
                    break;
                }
                let e = fmtb(&[if i > 0 { b"  " } else { b"" }, o]);
                let room = 512 - line.len();
                line.extend_from_slice(c_cut(&e, room));
                if e.len() >= room {
                    break;
                }
            }
            self.note(&line, RL_RULE);
        }
        self.dirty = true;
    }

    fn on_enter(&mut self) {
        let line = zeroize::Zeroizing::new(std::mem::take(&mut self.input));
        self.in_cur = 0;
        self.in_scroll = 0;
        self.hist_pos = self.hist.len();
        if self.line_mode {
            self.term.extend_from_slice(b"\r\n");
        }
        if self.searching {
            self.searching = false;
            self.search = line[..uprec(&line, 127)].to_vec();
            self.dirty = true;
            return;
        }
        if self.confirming != Confirm::None {
            self.confirm_answer(&line, false);
        } else {
            if line.iter().all(|&b| b == b' ') {
                if self.line_mode {
                    self.lm_prompt();
                }
                return;
            }
            self.hist_add(&line);
            self.hist_pos = self.hist.len(); // after the add: Up must land on this line
            self.run_line(&line);
        }
        if self.line_mode && !self.closing && !self.user_busy && self.queued.is_empty() {
            if self.confirming == Confirm::None {
                self.flush_held();
            }
            self.lm_prompt();
        }
        self.dirty = true;
    }

    fn cancel_input(&mut self) {
        if self.line_mode {
            self.term.extend_from_slice(b"^C\r\n");
        }
        crate::crypto::wipe(&mut self.input);
        self.input.clear();
        self.in_cur = 0;
        self.in_scroll = 0;
        if self.searching {
            self.searching = false;
        } else if self.confirming != Confirm::None {
            self.confirm_answer(b"", true);
        }
        if self.line_mode && !self.line_pending() {
            self.flush_held();
            self.lm_prompt();
        }
        self.dirty = true;
    }

    fn log_line_visible(&self, l: &SLine) -> bool {
        l.level <= self.log_show && (self.filter.is_empty() || ci_contains(&l.text, &self.filter))
    }

    /// Log view search: move the anchor to the next/previous line containing
    /// the search text.
    fn search_step(&mut self, dir: i64) {
        if self.search.is_empty() {
            return;
        }
        let Some(sb) = self.sb[V_LOG].as_ref() else {
            return;
        };
        // live: from the bottom shown, that row included going back; an
        // anchor outside the retained rows starts at the nearest end
        let at = self.anchor[V_LOG];
        let bottom = self.sb_bottom(V_LOG);
        let mut s = if at < 0 {
            if dir < 0 { bottom } else { bottom + 1 }
        } else if at < sb.first {
            if dir < 0 { sb.first - 1 } else { sb.first }
        } else if at >= sb.next {
            if dir < 0 { sb.next - 1 } else { sb.next }
        } else {
            at + dir
        };
        while s >= sb.first && s < sb.next {
            if let Some(l) = sb.get(s)
                && self.log_line_visible(l)
                && ci_contains(&l.text, &self.search)
            {
                self.anchor[V_LOG] = s;
                self.dirty = true;
                return;
            }
            s += dir;
        }
    }

    fn set_view(&mut self, v: i64, now_ms: i64) {
        self.view = v.rem_euclid(V_COUNT as i64) as usize;
        self.act[self.view] = false;
        if self.view == V_UPG {
            self.request_view(Rq::ViewUpg, now_ms);
        }
        if self.view == V_STATS {
            self.request_view(Rq::ViewStats, now_ms);
        }
        self.dirty = true;
    }

    fn handle_key(&mut self, k: Key, now_ms: i64) {
        if self.line_mode {
            match k.t {
                K::Char => {
                    let b = utf8_encode(k.cp);
                    self.in_insert(&b);
                }
                K::Enter => self.on_enter(),
                K::Bs => self.in_backspace(),
                K::Tab => self.in_insert(b" "),
                K::Ctrl => {
                    if k.cp == u32::from(b'c') {
                        self.cancel_input();
                    } else if k.cp == u32::from(b'd') && self.input.is_empty() {
                        self.in_set(b"quit");
                        self.term.extend_from_slice(b"quit");
                        self.on_enter();
                    }
                }
                _ => {}
            }
            return;
        }

        let empty = self.input.is_empty();
        self.dirty = true;
        match k.t {
            K::Char => {
                if empty
                    && !self.searching
                    && self.confirming == Confirm::None
                    && self.view == V_LOG
                {
                    if k.cp == u32::from(b' ') {
                        self.paused = !self.paused;
                        self.paused_next = self.sb[V_LOG].as_ref().map_or(0, |s| s.next);
                        return;
                    }
                    if k.cp == u32::from(b'/') {
                        self.searching = true;
                        return;
                    }
                    if k.cp == u32::from(b'n') || k.cp == u32::from(b'N') {
                        self.search_step(if k.cp == u32::from(b'n') { -1 } else { 1 });
                        return;
                    }
                }
                let b = utf8_encode(k.cp);
                self.in_insert(&b);
            }
            K::Enter => self.on_enter(),
            K::Bs => self.in_backspace(),
            K::Del => {
                if self.in_cur < self.input.len() {
                    let e = next_char_off(&self.input, self.in_cur);
                    self.in_delete(self.in_cur, e);
                }
            }
            K::Left => {
                if self.in_cur > 0 {
                    self.in_cur = prev_char(&self.input, self.in_cur);
                }
            }
            K::Right => {
                if self.in_cur < self.input.len() {
                    self.in_cur = next_char_off(&self.input, self.in_cur);
                }
            }
            K::Home => {
                // With nothing typed, Home is End's opposite: the top of the view.
                if empty && self.in_cur == 0 {
                    if self.view == V_CONSOLE || self.view == V_LOG {
                        self.anchor[self.view] =
                            self.sb_floor(self.view, self.main_width(), self.rows - 3);
                    } else if self.view == V_UPG || self.view == V_STATS {
                        self.anchor[self.view] = -1;
                    } else if self.view == V_NET {
                        self.net_sel = 0;
                    }
                    self.dirty = true;
                }
                self.in_cur = 0;
            }
            K::End => {
                if empty || self.in_cur == self.input.len() {
                    self.anchor[self.view] = -1;
                    if self.view == V_LOG {
                        self.paused = false;
                    }
                    if self.view == V_NET && empty {
                        let n = self.net_rows_count();
                        self.net_sel = if n > 0 { n - 1 } else { 0 };
                    }
                }
                self.in_cur = self.input.len();
            }
            K::Up | K::Down => {
                if self.view == V_NET && empty {
                    let n = self.net_rows_count();
                    self.net_sel += if k.t == K::Up { -1 } else { 1 };
                    if self.net_sel >= n {
                        self.net_sel = n - 1;
                    }
                    if self.net_sel < 0 {
                        self.net_sel = 0;
                    }
                    return;
                }
                if self.view == V_UPG && empty && self.upg_runs > 0 {
                    let sel = (self.upg_sel + if k.t == K::Up { -1 } else { 1 })
                        .min(self.upg_runs - 1)
                        .max(0);
                    if sel != self.upg_sel {
                        // The pick goes by index here: upg_sync_sel looks an
                        // id up, so name the row first.
                        self.upg_sel = sel;
                        self.upg_sel_id.clear();
                        self.anchor[V_UPG] = -1;
                        self.upg_sync_sel();
                    }
                    return;
                }
                if k.t == K::Up && self.hist_pos > 0 {
                    if self.hist_pos == self.hist.len() {
                        crate::crypto::wipe(&mut self.hist_stash);
                        self.hist_stash = c_cut(&self.input, CONSOLE_INPUT_MAX).to_vec();
                    }
                    self.hist_pos -= 1;
                    let h = self.hist[self.hist_pos].clone();
                    self.in_set(&h);
                } else if k.t == K::Down && self.hist_pos < self.hist.len() {
                    self.hist_pos += 1;
                    let h = if self.hist_pos == self.hist.len() {
                        std::mem::take(&mut self.hist_stash)
                    } else {
                        self.hist[self.hist_pos].clone()
                    };
                    self.in_set(&zeroize::Zeroizing::new(h));
                }
            }
            K::PgUp | K::PgDn => {
                if self.view == V_NET {
                    // View 3 pages its pick: the list follows it, as with Up/Down.
                    let n = self.net_rows_count();
                    let shown = net_list_rows(self.rows - 3, n).0 - 1;
                    let page = if shown > 2 { shown - 1 } else { 1 };
                    self.net_sel += if k.t == K::PgUp { -page } else { page };
                    if self.net_sel >= n {
                        self.net_sel = n - 1;
                    }
                    if self.net_sel < 0 {
                        self.net_sel = 0;
                    }
                } else {
                    self.scroll_view(if k.t == K::PgUp { -1 } else { 1 });
                }
            }
            K::Tab => self.complete(),
            K::F => {
                if k.cp == 2 {
                    self.log_show = if self.log_show <= LOG_ERROR {
                        LOG_DEBUG
                    } else {
                        self.log_show - 1
                    };
                } else if k.cp == 3 {
                    if self.cols >= CONSOLE_PANE_MIN_COLS {
                        self.pane_user_off = !self.pane_user_off;
                    } else {
                        self.overlay = !self.overlay;
                    }
                }
            }
            K::Alt => {
                if (u32::from(b'1')..=u32::from(b'5')).contains(&k.cp) {
                    self.set_view(i64::from(k.cp - u32::from(b'1')), now_ms);
                }
            }
            K::AltLeft => self.set_view(self.view as i64 - 1, now_ms),
            K::AltRight => self.set_view(self.view as i64 + 1, now_ms),
            K::Esc => {
                if self.searching {
                    self.searching = false;
                }
                self.overlay = false;
            }
            K::Ctrl => match char::from_u32(k.cp).unwrap_or('\0') {
                'c' => self.cancel_input(),
                'l' => self.full_redraw = true,
                'u' => self.in_delete(0, self.in_cur),
                'a' => self.in_cur = 0,
                'e' => self.in_cur = self.input.len(),
                'w' => {
                    let mut p = self.in_cur;
                    while p > 0 && self.input[p - 1] == b' ' {
                        p -= 1;
                    }
                    while p > 0 && self.input[p - 1] != b' ' {
                        p -= 1;
                    }
                    self.in_delete(p, self.in_cur);
                }
                _ => {}
            },
            _ => {}
        }
    }

    fn feed_char(&mut self, cp: u32, now_ms: i64) {
        let mut k = key(K::Char, cp);
        if self.pasting
            && (cp == u32::from(b'\r') || cp == u32::from(b'\n') || cp == u32::from(b'\t'))
        {
            k.cp = u32::from(b' ');
        }
        self.handle_key(k, now_ms);
    }

    fn feed_seq(&mut self, s: &[u8], now_ms: i64) {
        // s[0] == ESC
        let k = if s.len() == 2 {
            key(K::Alt, u32::from(s[1]))
        } else if s.len() >= 3 && s[1] == 0x1b {
            // ESC ESC [ D: Alt+arrow
            let inner = decode_seq(&s[2..]);
            match inner.t {
                K::Left => key(K::AltLeft, 0),
                K::Right => key(K::AltRight, 0),
                _ => inner,
            }
        } else {
            decode_seq(&s[1..])
        };
        match k.t {
            K::PasteBegin => self.pasting = true,
            K::PasteEnd => self.pasting = false,
            K::None => {}
            _ => self.handle_key(k, now_ms),
        }
    }

    /// Bytes typed at the terminal.
    pub fn input(&mut self, data: &[u8], now_ms: i64) {
        // M-20: line mode answers every input line into the output queue; a
        // client that reads nothing must not grow it without bound: past the
        // budget the session closes and further input is dropped.
        if self.closing {
            return;
        }
        if self.line_mode
            && self.term.len() + self.backlog + self.held.len() > CONSOLE_TERM_OUTQ_MAX
        {
            self.closing = true;
            self.close_why = "output not read".to_string();
            return;
        }
        self.last_input_ms = now_ms;
        self.now_ms = now_ms;
        for &b in data {
            // only a CR right before this byte makes an LF part of CRLF
            let was_cr = std::mem::take(&mut self.last_cr);
            if !self.esc.is_empty() {
                if self.esc.len() < 32 {
                    self.esc.push(b);
                }
                let done = if self.esc.len() >= 2 && self.esc[1] == 0x1b {
                    // ESC ESC ...: the inner sequence decides
                    if self.esc.len() == 2 {
                        0
                    } else {
                        let inner = seq_complete(&self.esc[1..]);
                        if inner > 0 { inner + 1 } else { inner }
                    }
                } else {
                    seq_complete(&self.esc)
                };
                if done > 0 {
                    let seq = self.esc[..done as usize].to_vec();
                    self.feed_seq(&seq, now_ms);
                    self.esc.clear();
                } else if done < 0 || self.esc.len() >= 32 {
                    self.esc.clear(); // garbage: dropped
                }
                continue;
            }
            // UI2-5: a byte that is not a continuation (10xxxxxx) ends the
            // pending sequence unfinished; it is handled below as a fresh byte.
            if !self.utf8.is_empty() && (b & 0xC0) != 0x80 {
                self.utf8.clear();
            }
            if !self.utf8.is_empty() {
                self.utf8.push(b);
                let need = if self.utf8[0] >= 0xF0 {
                    4
                } else if self.utf8[0] >= 0xE0 {
                    3
                } else {
                    2
                };
                if self.utf8.len() == need {
                    let ul = utf8_len(&self.utf8);
                    if ul == need {
                        let cp = utf8_cp(&self.utf8, need);
                        if !(0x80..=0x9F).contains(&cp) {
                            self.feed_char(cp, now_ms);
                        }
                    }
                    self.utf8.clear();
                }
                continue;
            }
            if b == 0x1b {
                self.esc.clear();
                self.esc.push(b);
                self.esc_ms = now_ms;
                continue;
            }
            self.last_cr = b == b'\r';
            if b == b'\r' || b == b'\n' {
                if b == b'\n' && was_cr {
                    continue; // CRLF = one Enter
                }
                if self.pasting {
                    self.feed_char(u32::from(b' '), now_ms);
                } else {
                    self.handle_key(key(K::Enter, 0), now_ms);
                }
            } else if b == 0x7f || b == 0x08 {
                self.handle_key(key(K::Bs, 0), now_ms);
            } else if b == b'\t' {
                if self.pasting {
                    self.feed_char(u32::from(b' '), now_ms);
                } else {
                    self.handle_key(key(K::Tab, 0), now_ms);
                }
            } else if b < 0x20 {
                if !self.pasting {
                    self.handle_key(key(K::Ctrl, u32::from(b'a' + b - 1)), now_ms);
                }
            } else if b < 0x80 {
                self.feed_char(u32::from(b), now_ms);
            } else if (0xC2..=0xF4).contains(&b) {
                self.utf8.clear();
                self.utf8.push(b);
            }
            if self.closing {
                return;
            }
        }
    }
}

// ===========================================================================
// Full-screen renderer
// ===========================================================================
const SGR_RESET: &str = "0";
const SGR_TITLE: &str = "0;1;36";
const SGR_LINE: &str = "0;36";
const SGR_STATUS: &str = "0;37;44";
const SGR_ALERT: &str = "0;1;37;41";
const SGR_WARNBG: &str = "0;1;33;44";
const SGR_SEL: &str = "0;7";

fn kind_sgr(kind: u8) -> &'static str {
    match kind {
        RL_CMD => "0;1",
        RL_ERR => "0;31",
        RL_OK => "0;32",
        RL_TITLE => "0;1;36",
        RL_RULE => "0;36",
        RL_HEAD => "0;1",
        RL_WARN => "0;33",
        RL_DIM => "0;90",
        RL_SEL => SGR_SEL,
        _ => SGR_RESET,
    }
}

struct RowB {
    b: Vec<u8>,
    /// cells used
    w: i32,
    /// cells allowed
    max: i32,
    /// display ascii: non-ASCII through fmt::ascii_char
    ascii: bool,
}

impl RowB {
    fn new(max: i32) -> RowB {
        RowB {
            b: Vec::new(),
            w: 0,
            max,
            ascii: false,
        }
    }

    fn sgr(&mut self, sgr: &str) {
        self.b.extend_from_slice(b"\x1b[");
        self.b.extend_from_slice(sgr.as_bytes());
        self.b.push(b'm');
    }

    /// The character at the start of `s`: its byte length, the cells it takes
    /// in this row, and the ASCII text it is drawn as, if any.  Drawing and
    /// the input viewport both measure with this.
    fn cell<'a>(&self, s: &'a [u8]) -> (usize, i32, Option<&'a [u8]>) {
        let (ul, _, mut cw) = next_char(s);
        let mut a: Option<&[u8]> = None;
        if self.ascii && s[0] >= 0x80 {
            a = fmt::ascii_char(s).0;
            if let Some(x) = a {
                cw = x.len() as i32;
            }
        }
        (ul, cw, a)
    }

    /// Append sanitized text, at most `cells` cells (and never past the row).
    fn text(&mut self, s: &[u8], cells: i32) {
        let mut lim = self.max - self.w;
        if cells >= 0 && cells < lim {
            lim = cells;
        }
        let mut used = 0;
        let mut i = 0;
        while i < s.len() {
            let (ul, cw, a) = self.cell(&s[i..]);
            if used + cw > lim {
                break;
            }
            match a {
                Some(x) => self.b.extend_from_slice(x),
                None => self.b.extend_from_slice(&s[i..(i + ul).min(s.len())]),
            }
            used += cw;
            i += ul;
        }
        self.w += used;
    }

    fn fill(&mut self, glyph: &str, n: i32) {
        let mut i = 0;
        while i < n && self.w < self.max {
            self.b.extend_from_slice(glyph.as_bytes());
            self.w += 1;
            i += 1;
        }
    }

    fn pad(&mut self, upto: i32) {
        let upto = upto.min(self.max);
        while self.w < upto {
            self.b.push(b' ');
            self.w += 1;
        }
    }

    /// Text right-aligned in a field of `width` cells.
    fn right(&mut self, s: &[u8], width: i32) {
        let sw = str_width(s).min(width);
        self.pad(self.w + (width - sw));
        self.text(s, width);
    }
}

/// Tree pane, folded to fit (no keys: view 3 lists everything). A tree that
/// fits is drawn whole. Otherwise every other hub folds to one line with its
/// bot count; our own hub (row 0) keeps as many of its bots as the rows left
/// allow, then "… N more"; the not-connected rows fold to one line when they
/// do not fit beside the hubs; our hub folds too when not even two rows are
/// left for its bots; past that the last row says how much is cut. C
/// `pane_plan`, the same walk.
#[derive(Clone, Copy, PartialEq)]
enum PLine {
    Row(usize),
    Fold(usize, i32),
    More(usize, i32),
    DSum(i32),
    Trunc(i32),
}

/// The bots listed under hub row i: they follow it (pre-order).
fn tree_hub_bots(tr: &[TRow], i: usize) -> i32 {
    tr.iter().skip(i + 1).take_while(|t| t.typ == b'B').count() as i32
}

/// View 3's list height in nodes for a pane h rows tall and n nodes, and the
/// detail rows: the details take 5 rows when they fit, the header one. C
/// `net_list_rows`.
fn net_list_rows(h: i32, n: i32) -> (i32, i32) {
    let d = if n > 0 { 5 } else { 0 };
    if h - d < 1 { (h, 0) } else { (h - d, d) }
}

fn pane_plan(tr: &[TRow], h: usize) -> Vec<PLine> {
    let n = tr.len();
    let mut out = Vec::new();
    if h < 1 {
        return out;
    }
    if n <= h {
        return (0..n).map(PLine::Row).collect();
    }
    let local = tr[0].typ == b'H';
    let (mut hubs, mut nd) = (0i32, 0i32);
    for t in tr.iter().skip(if local { 1 } else { 0 }) {
        if t.typ == b'H' {
            hubs += 1;
        } else if t.typ == b'D' {
            nd += 1;
        }
    }
    let hh = h as i32;
    let local_bots = if local { tree_hub_bots(tr, 0) } else { 0 };
    let lone = if local { 1 } else { 0 };
    let fold_d = lone + hubs + nd > hh;
    let fixed = lone
        + hubs
        + if nd > 0 {
            if fold_d { 1 } else { nd }
        } else {
            0
        };
    let budget = hh - fixed;
    let (mut show, mut more, mut fold_local) = (local_bots, 0, false);
    if local_bots > budget {
        if budget >= 2 {
            show = budget - 1;
            more = local_bots - show;
        } else {
            show = 0;
            fold_local = true;
        }
    }
    let mut d_done = false;
    let mut i = 0;
    while i < n {
        let t = &tr[i];
        if t.typ == b'H' {
            let b = tree_hub_bots(tr, i);
            let fold = !(local && i == 0) || fold_local;
            out.push(if fold {
                PLine::Fold(i, b)
            } else {
                PLine::Row(i)
            });
            if !fold {
                for k in 0..show as usize {
                    out.push(PLine::Row(i + 1 + k));
                }
                if more > 0 {
                    out.push(PLine::More(i, more));
                }
            }
            i += b as usize;
        } else if t.typ == b'D' && fold_d {
            if !d_done {
                out.push(PLine::DSum(nd));
            }
            d_done = true;
        } else {
            out.push(PLine::Row(i));
        }
        i += 1;
    }
    if out.len() > h {
        let cut = (out.len() - (h - 1)) as i32;
        out.truncate(h - 1);
        out.push(PLine::Trunc(cut));
    }
    out
}

/// UI1-4 (C `trow_keys`): the B rows of a tree as (uuid, row), sorted by
/// uuid then row.
fn trow_keys(rows: &[TRow]) -> Vec<(&[u8], usize)> {
    let mut k: Vec<(&[u8], usize)> = rows
        .iter()
        .enumerate()
        .filter(|(_, r)| r.typ == b'B')
        .map(|(i, r)| (r.uuid.as_slice(), i))
        .collect();
    k.sort_unstable();
    k
}

/// C `trow_find`: the lowest row of a B row with `uuid`.
fn trow_find(keys: &[(&[u8], usize)], uuid: &[u8]) -> Option<usize> {
    let lo = keys.partition_point(|(u, _)| *u < uuid);
    keys.get(lo).filter(|(u, _)| *u == uuid).map(|&(_, i)| i)
}

#[derive(Clone, Default)]
struct TRow {
    typ: u8,
    depth: i32,
    name: Vec<u8>,
    uuid: Vec<u8>,
    ver: Vec<u8>,
    var: Vec<u8>,
    server: Vec<u8>,
    cron: Vec<u8>,
    online: bool,
    started: i64,
}

const MAX_TROWS: usize = 1400;

/// A row's depth comes off the wire: keep it in 0..=TREE_DEPTH_MAX so the
/// indent sums (depth * 2) cannot overflow (C tree_depth).
const TREE_DEPTH_MAX: i32 = 99;
fn tree_depth(s: &[u8]) -> i32 {
    fmt::atoi(s).clamp(0, TREE_DEPTH_MAX)
}

/// The same hub in two trees: by uuid, by name when either row has none.
fn same_hub(a: &[TRow], i: Option<usize>, b: &[TRow], j: Option<usize>) -> bool {
    match (i, j) {
        (Some(i), Some(j)) => {
            if !a[i].uuid.is_empty() && !b[j].uuid.is_empty() {
                a[i].uuid == b[j].uuid
            } else {
                a[i].name == b[j].name
            }
        }
        (None, None) => true,
        _ => false,
    }
}

/// One tree row to a TRow, empty fields kept; None when it is not a row.
fn parse_tree_row(row: &[u8]) -> Option<TRow> {
    let f: Vec<&[u8]> = row.split(|&b| b == b'|').take(10).collect();
    let nf = f.len();
    let cut = |s: &[u8], cap: usize| cut_field(s, cap).to_vec();
    let mut t = TRow {
        typ: f[0].first().copied().unwrap_or(0),
        ..TRow::default()
    };
    if t.typ == b'H' && nf >= 9 {
        t.depth = tree_depth(f[1]);
        t.name = cut(f[2], 64);
        t.uuid = cut(f[3], 64);
        t.online = fmt::atoi(f[4]) != 0;
        t.ver = cut(f[6], 24);
        t.var = cut(f[7], 8);
        t.started = fmt::atoll(f[8]);
        if nf >= 10 {
            t.cron = cut(f[9], 48);
        }
        Some(t)
    } else if t.typ == b'B' && nf >= 9 {
        t.depth = tree_depth(f[1]);
        t.name = cut(f[2], 64);
        t.uuid = cut(f[3], 64);
        t.ver = cut(f[4], 24);
        t.server = cut(f[5], 72);
        t.var = cut(f[7], 8);
        t.started = fmt::atoll(f[8]);
        if nf >= 10 {
            t.cron = cut(f[9], 48);
        }
        t.online = true;
        Some(t)
    } else if t.typ == b'D' && nf >= 4 {
        t.depth = 1;
        t.name = cut(f[1], 64);
        t.uuid = cut(f[2], 64);
        t.started = fmt::atoll(f[3]);
        Some(t)
    } else {
        None
    }
}

fn parse_tree(tree: &[u8]) -> Vec<TRow> {
    let mut out = Vec::new();
    for row in tree.split(|&b| b == b'\n') {
        if row.is_empty() || out.len() >= MAX_TROWS || row.len() > TREE_ROW_MAX {
            continue;
        }
        out.extend(parse_tree_row(row));
    }
    out
}

fn fmt_age(since: i64) -> String {
    if since <= 0 {
        return "--".to_string();
    }
    let d = (crate::cstr::now() - since).max(0);
    if d < 60 {
        format!("{d}s")
    } else if d < 3600 {
        format!("{}m", d / 60)
    } else if d < 86400 {
        format!("{}h", d / 3600)
    } else {
        format!("{}d", d / 86400)
    }
}

fn dash_empty(s: &[u8]) -> &[u8] {
    if s == b"-" { b"" } else { s }
}

#[derive(Clone, Copy)]
struct Seg {
    seq: i64,
    from: usize,
    to: usize,
}

impl Ui {
    /// Box drawing, or its ASCII stand-in (/ascii).
    fn g(&self, utf8: &'static str) -> &'static str {
        if !self.ascii {
            return utf8;
        }
        match utf8 {
            "│" => "|",
            "─" => "-",
            "┬" => "+",
            "▾" => "v",
            "▸" => ">",
            "…" => "...",
            "├" => "|",
            "└" => "`",
            "●" => "*",
            "○" => "o",
            _ => "?",
        }
    }

    /// One pane line for tree row i.
    /// One tree-pane line. `folded` >= 0: a hub row standing for its bots (the
    /// pane folded to fit): ▸, and the bot count where the version goes.
    fn tree_line(&self, r: &mut RowB, all: &[TRow], i: usize, width: i32, folded: i32) {
        let t = &all[i];
        let start = r.w;
        let (wide_ver, wide_var, wide_up) = (width >= 30, width >= 26, width >= 34);
        let right = if wide_ver { 9 } else { 0 }
            + 2
            + if wide_var { 3 } else { 0 }
            + if wide_up { 5 } else { 0 };
        // no version column to hold a folded hub's count: it follows the name
        let mut nm = t.name.clone();
        if folded >= 0 && !wide_ver {
            nm.extend_from_slice(format!(" ({folded})").as_bytes());
        }
        let nm = c_cut(&nm, 96).to_vec();
        let mut indent = if t.typ == b'D' { 0 } else { t.depth * 2 };
        if indent > width / 3 {
            indent = width / 3;
        }
        // A deep row gives up indent before its name is cut: tnhub10 at depth 9
        // of a chain read "tnhub1" in a 38-column pane.
        let room = width - right - 2 - str_width(&nm);
        if indent > room {
            indent = room.max(0);
        }
        r.pad(start + indent);
        if t.typ == b'H' {
            r.sgr("0;1");
            r.text(self.g(if folded >= 0 { "▸" } else { "▾" }).as_bytes(), 1);
            r.text(b" ", 1);
        } else if t.typ == b'B' {
            let mut last = true;
            for k in all.iter().skip(i + 1) {
                if k.typ == b'B' && k.depth == t.depth {
                    last = false;
                    break;
                }
                if k.typ != b'B' || k.depth < t.depth {
                    break;
                }
            }
            r.sgr(SGR_RESET);
            r.text(self.g(if last { "└" } else { "├" }).as_bytes(), 1);
            r.text(b" ", 1);
        } else {
            r.sgr("0;90");
            r.text(b"  ", 2);
        }
        let name_w = (width - (r.w - start) - right).max(1);
        let bots = if folded >= 0 {
            format!("{} {}", folded, if folded == 1 { "bot" } else { "bots" })
        } else {
            String::new()
        };
        r.text(&nm, name_w);
        r.pad(start + width - right);
        if wide_ver {
            r.sgr("0;90");
            let v: &[u8] = if folded >= 0 {
                bots.as_bytes()
            } else if t.typ == b'D' {
                b""
            } else {
                dash_empty(&t.ver)
            };
            r.right(v, 8);
            r.text(b" ", 1);
        }
        r.sgr(if t.online { "0;32" } else { "0;31" });
        r.text(self.g(if t.online { "●" } else { "○" }).as_bytes(), 1);
        r.text(b" ", 1);
        if wide_var {
            // padded to the column's end in drawn cells (text counts display
            // width), not by byte length: a non-ASCII variant kept the columns
            // after it
            let var0 = r.w;
            r.sgr(SGR_RESET);
            r.text(dash_empty(&t.var), 2);
            r.pad(var0 + 2);
            r.text(b" ", 1);
        }
        if wide_up {
            let age = fmt_age(if t.typ == b'D' { 0 } else { t.started });
            r.sgr("0;90");
            r.right(age.as_bytes(), 4);
            r.text(b" ", 1);
        }
        r.sgr(SGR_RESET);
        r.pad(start + width);
    }

    /// A pane line that is no tree row: "… N more", "N not connected", the
    /// truncation note.
    fn tree_note_line(
        &self,
        r: &mut RowB,
        indent: i32,
        glyph: Option<(&'static str, &str)>,
        text: &[u8],
        width: i32,
    ) {
        let start = r.w;
        let indent = indent.min(width / 3);
        r.pad(start + indent);
        if let Some((g, sgr)) = glyph {
            r.sgr(sgr);
            r.text(self.g(g).as_bytes(), 1);
            r.text(b" ", 1);
        }
        r.sgr("0;90");
        let w = width - (r.w - start);
        r.text(text, w.max(1));
        r.sgr(SGR_RESET);
        r.pad(start + width);
    }

    fn sb_visible(&self, view: usize, l: Option<&SLine>) -> bool {
        match l {
            None => false,
            Some(l) => view != V_LOG || self.log_line_visible(l),
        }
    }

    fn sb_bottom(&self, view: usize) -> i64 {
        let next = self.sb[view].as_ref().map_or(0, |s| s.next);
        if self.anchor[view] >= 0 {
            return self.anchor[view];
        }
        if view == V_LOG && self.paused {
            return self.paused_next - 1;
        }
        next - 1
    }

    /// The oldest line a pane may end on: the one that fills it with everything
    /// older.  Ending higher up would draw a few lines and leave the rest blank,
    /// or nothing at all when the oldest lines are filtered out.
    fn sb_floor(&self, view: usize, w: i32, h: i32) -> i64 {
        let Some(sb) = self.sb[view].as_ref() else {
            return -1;
        };
        // a paused log ends at its pause: lines held behind it are not shown, so
        // they cannot fill the pane (it may stay partly empty)
        let end = if view == V_LOG && self.paused && self.paused_next < sb.next {
            self.paused_next
        } else {
            sb.next
        };
        let mut last = end - 1;
        let mut rows = 0;
        let mut s = sb.first;
        while s < end {
            let l = sb.get(s);
            if self.sb_visible(view, l) {
                last = s;
                rows += wrap_rows(&l.map(|l| l.text.clone()).unwrap_or_default(), w);
                if rows >= h {
                    break;
                }
            }
            s += 1;
        }
        last
    }

    /// The rows a scrollback view shows, top to bottom, ending at its bottom
    /// line.
    fn sb_layout(&self, view: usize, w: i32, h: usize) -> Vec<Seg> {
        let Some(sb) = self.sb[view].as_ref() else {
            return Vec::new();
        };
        let mut rev: Vec<Seg> = Vec::new();
        let mut s =
            self.sb_bottom(view)
                .max(self.sb_floor(view, w, i32::try_from(h).unwrap_or(i32::MAX)));
        while s >= sb.first && rev.len() < h {
            let l = sb.get(s);
            if self.sb_visible(view, l) {
                let text = &l.map(|l| &l.text).cloned().unwrap_or_default();
                let len = text.len();
                let mut tmp: Vec<Seg> = Vec::new();
                if len == 0 {
                    tmp.push(Seg {
                        seq: s,
                        from: 0,
                        to: 0,
                    });
                }
                let mut i = 0;
                while i < len && tmp.len() < SB_LINE_ROWS {
                    let e = wrap_end(text, i, w);
                    tmp.push(Seg {
                        seq: s,
                        from: i,
                        to: e,
                    });
                    i = e;
                }
                for seg in tmp.iter().rev() {
                    if rev.len() >= h {
                        break;
                    }
                    rev.push(*seg);
                }
            }
            s -= 1;
        }
        rev.reverse();
        rev
    }

    fn scroll_view(&mut self, dir: i64) {
        let v = self.view;
        let h = self.rows - 3;
        if h < 1 {
            return;
        }
        if v == V_CONSOLE || v == V_LOG {
            let (first, next) = match self.sb[v].as_ref() {
                Some(sb) => (sb.first, sb.next),
                None => return,
            };
            let w = self.main_width();
            let floor_line = self.sb_floor(v, w, h);
            // From where the pane is drawn: an anchor the ring has since rolled
            // past (lines dropped while scrolled up) is shown at the floor, and
            // paging from below sb.first would stop before moving at all.
            let mut s = self.sb_bottom(v).max(floor_line);
            let mut moved = 0;
            while moved < h - 1 {
                let ns = s + dir;
                if ns < first {
                    break;
                }
                if ns >= next {
                    self.anchor[v] = -1;
                    if v == V_LOG {
                        self.paused = false;
                    }
                    self.dirty = true;
                    return;
                }
                s = ns;
                let l = self.sb[v].as_ref().and_then(|sb| sb.get(s));
                if self.sb_visible(v, l) {
                    moved += wrap_rows(&l.map(|l| l.text.clone()).unwrap_or_default(), w);
                }
            }
            self.anchor[v] = s.max(floor_line);
        } else {
            let mut top = if self.anchor[v] < 0 {
                0
            } else {
                self.anchor[v]
            };
            top += dir * i64::from(h - 1);
            // A one-page view has nowhere to go; a longer one stops at its last page.
            top = top.min(self.view_lines[v].get() - i64::from(h));
            if top <= 0 {
                top = -1;
            }
            self.anchor[v] = top;
        }
        self.dirty = true;
    }

    /// Views 4 and 5: the upgrade status / statistics reply, laid out by
    /// the same renderer as the commands (no result line), from line
    /// anchor[view].
    fn view_rows(
        &self,
        view: usize,
        text: Option<&[u8]>,
        w: i32,
        h: usize,
        rows: &mut [RowB],
        col0: i32,
    ) {
        let mut f = Flines::new();
        match text {
            None => fmt::flines_add(&mut f, RL_DIM, b"(asking the hub...)"),
            Some(text) => {
                let rep = fmt::creply_parse(text);
                let sl = self.session_log_phrase(128);
                let mut c = self.ctx(fmt::FMT_MODE_VIEW, &sl);
                c.ascii = self.ascii;
                c.width = w;
                c.height = h as i32;
                let words: &[u8] = if view == V_UPG {
                    b"upgrade status"
                } else {
                    b"hub stats"
                };
                let picking = view == V_UPG && !self.upg_sel_id.is_empty();
                if picking {
                    c.upg_sel = &self.upg_sel_id;
                }
                fmt::reply(&c, &rep, words, &mut f);
                if picking {
                    fmt::flines_add(&mut f, RL_NORMAL, b"");
                    match self.run_text.as_deref() {
                        Some(t) => {
                            let one = fmt::creply_parse(t);
                            fmt::reply(&c, &one, b"upgrade history", &mut f);
                        }
                        None => fmt::flines_add(&mut f, RL_DIM, b"(asking the hub...)"),
                    }
                }
            }
        }
        self.view_lines[view].set(f.len() as i64);
        let mut top = self.anchor[view].max(0);
        // The reply can shrink under a scrolled view: never past its last page.
        top = top.min(f.len().saturating_sub(h) as i64);
        if self.anchor[view] < 0 && f.len() > h {
            // Not scrolled by hand: show the pick and as much of its details
            // as fit.
            if let Some(sel) = f.iter().position(|l| l.role == RL_SEL) {
                top = (f.len() - h).min(sel) as i64;
            }
        }
        let start = (top.min(f.len() as i64)) as usize;
        for (y, l) in f[start..].iter().take(h).enumerate() {
            rows[y].sgr(kind_sgr(l.role));
            rows[y].text(&l.text, w);
            rows[y].sgr(SGR_RESET);
            rows[y].pad(col0 + w);
        }
    }

    fn net_rows_count(&self) -> i32 {
        parse_tree(self.tree.as_deref().unwrap_or(b"")).len() as i32
    }

    /// View 3: every tree column, and the selected node's details.
    fn net_view(&mut self, w: i32, h: usize, rows: &mut [RowB], col0: i32) {
        let tr = parse_tree(self.tree.as_deref().unwrap_or(b""));
        let n = tr.len() as i32;
        if self.net_sel >= n {
            self.net_sel = if n > 0 { n - 1 } else { 0 };
        }
        let (list_h, detail) = net_list_rows(h as i32, n);
        // Row 0 is the header, so the list shows list_h - 1 nodes: keep the pick
        // among them (counting list_h hid it one row below the last line).
        let shown = if list_h - 1 > 0 { list_h - 1 } else { 1 };
        let top = if self.net_sel >= shown {
            self.net_sel - shown + 1
        } else {
            0
        };
        rows[0].sgr("0;1");
        rows[0].text(
            if n > 0 {
                b"node                            version   base  up     cron    server / uuid"
                    .as_slice()
            } else {
                b"(no tree yet)".as_slice()
            },
            w,
        );
        rows[0].pad(col0 + w);
        let mut y = 1;
        while y < list_h && top + y - 1 < n {
            let i = (top + y - 1) as usize;
            let t = &tr[i];
            let r = &mut rows[y as usize];
            r.sgr(if i as i32 == self.net_sel {
                SGR_SEL
            } else {
                SGR_RESET
            });
            // %*s: a negative width pads as much on the left side
            let ind = if t.typ == b'D' {
                0
            } else {
                (t.depth.wrapping_mul(2).unsigned_abs() as usize).min(200)
            };
            let kind: &[u8] = match t.typ {
                b'H' => b"hub",
                b'B' => b"bot",
                _ => b"off",
            };
            let name = fmtb(&[&vec![b' '; ind], kind, b" ", &t.name]);
            r.text(c_cut(&name, 128), 32);
            r.pad(col0 + 32);
            let age = fmt_age(if t.typ == b'D' { 0 } else { t.started });
            let rest = fmtb(&[
                &pad_bytes(dash_empty(&t.ver), 9),
                b" ",
                &pad_bytes(dash_empty(&t.var), 5),
                b" ",
                format!("{age:<6} ").as_bytes(),
                &pad_bytes(
                    {
                        let v: &[u8] = if t.cron.is_empty() || t.cron == b"-" {
                            b"-"
                        } else {
                            &t.cron
                        };
                        let v = c_cut(v, 16);
                        let end = v.iter().position(|b| *b == b':').unwrap_or(v.len());
                        &v[..end]
                    },
                    7,
                ),
                b" ",
                if t.typ == b'B' { &t.server } else { &t.uuid },
            ]);
            r.text(c_cut(&rest, 256), w - 32);
            r.pad(col0 + w);
            y += 1;
        }
        if detail > 0 && n > 0 {
            let t = &tr[self.net_sel as usize];
            let when = if t.started > 0 {
                c_cut(&fmt::when(t.started, now_s()), 64).to_vec()
            } else {
                b"--".to_vec()
            };
            let kind: &[u8] = match t.typ {
                b'H' => b"hub",
                b'B' => b"bot",
                _ => b"bot (not connected)",
            };
            let y0 = (h as i32 - detail) as usize;
            let g = self.g("─");
            rows[y0].sgr(SGR_LINE);
            rows[y0].fill(g, w);
            let l1 = fmtb(&[
                kind,
                b" ",
                &t.name,
                if t.online { b"  online" } else { b"  offline" },
            ]);
            rows[y0 + 1].sgr("0;1");
            rows[y0 + 1].text(c_cut(&l1, 256), w);
            rows[y0 + 1].pad(col0 + w);
            let l2 = fmtb(&[b"uuid     ", &t.uuid]);
            rows[y0 + 2].sgr(SGR_RESET);
            rows[y0 + 2].text(c_cut(&l2, 256), w);
            rows[y0 + 2].pad(col0 + w);
            let srv: &[u8] = if t.server.is_empty() { b"-" } else { &t.server };
            let cr: &[u8] = if t.cron.is_empty() { b"-" } else { &t.cron };
            let l3 = fmtb(&[
                b"version  ",
                &t.ver,
                b" ",
                &t.var,
                b"   server ",
                srv,
                b"   cron ",
                cr,
            ]);
            rows[y0 + 3].text(c_cut(&l3, 256), w);
            rows[y0 + 3].pad(col0 + w);
            let l4 = fmtb(&[
                if t.typ == b'D' {
                    b"last seen"
                } else {
                    b"started  "
                },
                b"  ",
                &when,
            ]);
            rows[y0 + 4].text(c_cut(&l4, 256), w);
            rows[y0 + 4].pad(col0 + w);
        }
    }

    fn status_bar(&self, r: &mut RowB, now_ms: i64, pane_hidden: bool) {
        let mut s: Vec<(Vec<u8>, i32, &'static str)> = Vec::new();
        let clk = clock_utc(false);
        let push =
            |s: &mut Vec<(Vec<u8>, i32, &'static str)>, p: i32, sg: &'static str, t: Vec<u8>| {
                if s.len() < 16 {
                    s.push((c_cut(&t, 96).to_vec(), p, sg));
                }
            };
        let hub: &[u8] = if self.hubname.is_empty() {
            b"hub"
        } else {
            &self.hubname
        };
        push(
            &mut s,
            1,
            SGR_STATUS,
            fmtb(&[&clk, b" ", c_cut(hub, 41), b" ", c_cut(&self.admin, 41)]),
        );
        if self.st.have {
            push(
                &mut s,
                2,
                SGR_STATUS,
                format!("hubs {}/{}", self.st.hubs_up, self.st.hubs_total).into_bytes(),
            );
            push(
                &mut s,
                2,
                SGR_STATUS,
                format!("bots {}/{}", self.st.bots_on, self.st.bots_total).into_bytes(),
            );
            if self.st.upg != b"-" {
                push(&mut s, 3, SGR_WARNBG, fmtb(&[b"UPG ", &self.st.upg]));
            }
            if self.st.frozen {
                push(&mut s, 3, SGR_ALERT, b"FROZEN".to_vec());
            }
            if self.st.rollup {
                push(&mut s, 3, SGR_WARNBG, b"ROLLUP".to_vec());
            }
            if self.st.split {
                push(&mut s, 3, SGR_ALERT, b"SPLIT".to_vec());
            }
        }
        if pane_hidden {
            push(&mut s, 3, SGR_STATUS, b"F3:tree".to_vec());
        }
        if self.view == V_LOG {
            push(
                &mut s,
                4,
                SGR_STATUS,
                fmtb(&[
                    VIEW_NAME[self.view].as_bytes(),
                    if self.filter.is_empty() { b"" } else { b" /" },
                    c_cut(&self.filter, 41),
                    b" show:",
                    LEVEL_WORD[self.log_show as usize].as_bytes(),
                ]),
            );
        } else {
            push(
                &mut s,
                4,
                SGR_STATUS,
                VIEW_NAME[self.view].as_bytes().to_vec(),
            );
        }
        if self.st.have
            && (0..=LOG_DEBUG).contains(&self.st.loglevel)
            && (0..=LOG_DEBUG).contains(&self.st.consolelevel)
        {
            push(
                &mut s,
                4,
                SGR_STATUS,
                format!(
                    "log file:{} console:{}",
                    LEVEL_WORD[self.st.loglevel as usize],
                    LEVEL_WORD[self.st.consolelevel as usize]
                )
                .into_bytes(),
            );
        }
        if self.paused {
            push(&mut s, 4, SGR_WARNBG, b"PAUSED".to_vec());
        }
        {
            let mut act = String::new();
            for (v, &on) in self.act.iter().enumerate().take(V_COUNT) {
                if on && act.len() + 3 < 32 {
                    if !act.is_empty() {
                        act.push(',');
                    }
                    act.push_str(&(v + 1).to_string());
                }
            }
            if !act.is_empty() {
                push(&mut s, 5, SGR_STATUS, format!("[Act: {act}]").into_bytes());
            }
        }
        let idle_left = self.idle_s - (now_ms - self.last_input_ms) / 1000;
        if idle_left <= 60 {
            push(
                &mut s,
                6,
                SGR_ALERT,
                format!("idle {}s", idle_left.max(0)).into_bytes(),
            );
        }
        // drop the lowest priority until it fits
        loop {
            let w: i32 = 1 + s.iter().map(|x| str_width(&x.0) + 3).sum::<i32>();
            if w <= r.max || s.len() <= 1 {
                break;
            }
            let mut worst = 0;
            for i in 1..s.len() {
                if s[i].1 >= s[worst].1 {
                    worst = i;
                }
            }
            s.remove(worst);
        }
        r.sgr(SGR_STATUS);
        r.text(b" ", 1);
        for (i, (t, _, sg)) in s.iter().enumerate() {
            if i > 0 {
                r.sgr(SGR_STATUS);
                r.text(b" ", 1);
                r.text(self.g("│").as_bytes(), 1);
                r.text(b" ", 1);
            }
            r.sgr(sg);
            r.text(t, -1);
        }
        r.sgr(SGR_STATUS);
        r.pad(r.max);
        r.sgr(SGR_RESET);
    }

    fn compose(&mut self, now_ms: i64) -> (Vec<RowB>, i32, i32) {
        let (c, r) = (self.cols, self.rows);
        let mut rows: Vec<RowB> = (0..r)
            .map(|y| {
                let mut rb = RowB::new(if y == r - 1 { c - 1 } else { c });
                rb.ascii = self.ascii;
                rb
            })
            .collect();
        if c < CONSOLE_MIN_COLS || r < CONSOLE_MIN_ROWS {
            rows[0].text(b"terminal too small (40x10 at least)", -1);
            for row in rows.iter_mut() {
                let m = row.max;
                row.pad(m);
            }
            return (rows, 0, 0);
        }
        let wide = c >= CONSOLE_PANE_MIN_COLS;
        let mut pane_w = 0;
        if wide && !self.pane_user_off {
            pane_w = (c * 30 / 100).clamp(CONSOLE_PANE_MIN, CONSOLE_PANE_MAX);
        }
        // On a narrow terminal F3 lays the tree over the right of the screen,
        // squeezing the output pane while it is shown.
        let overlay = !wide && self.overlay;
        if overlay {
            pane_w = if c - 20 < CONSOLE_PANE_MIN {
                c - 20
            } else {
                CONSOLE_PANE_MIN
            };
        }
        pane_w = pane_w.max(0);
        let main_w = self.main_width();
        let h = (r - 3) as usize;

        // title row
        {
            let row = &mut rows[0];
            row.sgr(SGR_LINE);
            row.text(self.g("─").as_bytes(), 1);
            row.text(b" ", 1);
            let label = format!("[{}:{}]", self.view + 1, VIEW_NAME[self.view]);
            row.sgr(SGR_TITLE);
            row.text(label.as_bytes(), -1);
            row.sgr(SGR_LINE);
            row.text(b" ", 1);
            let n = main_w - row.w;
            row.fill(self.g("─"), n);
            if pane_w > 0 {
                row.text(self.g("┬").as_bytes(), 1);
                row.text(self.g("─").as_bytes(), 1);
                row.sgr(SGR_TITLE);
                row.text(b" network ", -1);
                row.sgr(SGR_LINE);
                let n = c - row.w;
                row.fill(self.g("─"), n);
            }
            row.sgr(SGR_RESET);
        }

        // main pane
        {
            let (_, rest) = rows.split_at_mut(1);
            let body = &mut rest[..h];
            if self.view == V_CONSOLE || self.view == V_LOG {
                let segs = self.sb_layout(self.view, main_w, h);
                for (y, seg) in segs.iter().enumerate() {
                    let Some(l) = self.sb[self.view].as_ref().and_then(|sb| sb.get(seg.seq)) else {
                        continue;
                    };
                    // a C char[2048]: a row of 3-byte glyphs (or zero-width
                    // marks) can outgrow it; cut where no character is split
                    let seg_text = &l.text[seg.from..seg.to];
                    let n = if seg_text.len() >= CONSOLE_INPUT_MAX * 2 {
                        utf8_cut(seg_text, CONSOLE_INPUT_MAX * 2 - 1)
                    } else {
                        seg_text.len()
                    };
                    let buf = seg_text[..n].to_vec();
                    let hit = self.view == V_LOG
                        && !self.search.is_empty()
                        && ci_contains(&l.text, &self.search)
                        && self.anchor[V_LOG] == seg.seq;
                    body[y].sgr(if hit { SGR_SEL } else { kind_sgr(l.kind) });
                    body[y].text(&buf, main_w);
                    body[y].sgr(SGR_RESET);
                }
            } else if self.view == V_NET {
                self.net_view(main_w, h, body, 0);
            } else {
                let text = if self.view == V_UPG {
                    self.upg_text.as_deref()
                } else {
                    self.stats_text.as_deref()
                };
                self.view_rows(self.view, text, main_w, h, body, 0);
            }
            for row in body.iter_mut() {
                row.sgr(SGR_RESET);
                row.pad(main_w);
            }
            // tree pane
            if pane_w > 0 {
                let tr = parse_tree(self.tree.as_deref().unwrap_or(b""));
                let plan = pane_plan(&tr, h);
                for (y, row) in body.iter_mut().enumerate() {
                    row.sgr(SGR_LINE);
                    row.text(self.g("│").as_bytes(), 1);
                    row.sgr(SGR_RESET);
                    if let Some(p) = plan.get(y) {
                        match *p {
                            PLine::Row(i) => self.tree_line(row, &tr, i, pane_w, -1),
                            PLine::Fold(i, b) => self.tree_line(row, &tr, i, pane_w, b),
                            PLine::More(i, m) => {
                                let note = format!("{} {} more", self.g("…"), m);
                                let ind = (tr[i].depth + 1) * 2;
                                self.tree_note_line(
                                    row,
                                    ind,
                                    Some(("└", SGR_RESET)),
                                    note.as_bytes(),
                                    pane_w,
                                );
                            }
                            PLine::DSum(d) => {
                                let note = format!("{d} not connected");
                                self.tree_note_line(
                                    row,
                                    0,
                                    Some(("○", "0;31")),
                                    note.as_bytes(),
                                    pane_w,
                                );
                            }
                            PLine::Trunc(c) => {
                                let note = format!("{} +{} more, Alt+3", self.g("…"), c);
                                self.tree_note_line(row, 0, None, note.as_bytes(), pane_w);
                            }
                        }
                    } else {
                        let t = row.w + pane_w;
                        row.pad(t);
                    }
                }
            }
        }

        // status bar + input
        let mut sbar = RowB::new(rows[(r - 2) as usize].max);
        sbar.ascii = self.ascii;
        self.status_bar(&mut sbar, now_ms, !wide && !overlay);
        rows[(r - 2) as usize] = sbar;
        let (cur_row, cur_col);
        {
            let prompt: &[u8] = if self.searching {
                b"search: "
            } else if self.confirming != Confirm::None {
                b"confirm> "
            } else {
                b"> "
            };
            let row = &mut rows[(r - 1) as usize];
            row.sgr(if self.confirming != Confirm::None {
                "0;1;33"
            } else {
                "0;1"
            });
            row.text(prompt, -1);
            row.sgr(SGR_RESET);
            let pw = row.w;
            let avail = row.max - pw;
            let mut cw = 0;
            let mut k = 0;
            while k < self.in_cur {
                let (ul, w, _) = row.cell(&self.input[k..self.in_cur]);
                k += ul;
                cw += w;
            }
            if cw < self.in_scroll {
                self.in_scroll = cw;
            }
            if cw >= self.in_scroll + avail {
                self.in_scroll = cw - avail + 1;
            }
            // skip in_scroll cells
            let mut i = 0;
            let mut skipped = 0;
            while i < self.input.len() && skipped < self.in_scroll {
                let (ul, w, _) = row.cell(&self.input[i..]);
                i += ul;
                skipped += w;
            }
            let rest = self.input[i.min(self.input.len())..].to_vec();
            row.text(&rest, avail);
            let m = row.max;
            row.pad(m);
            cur_row = r - 1;
            cur_col = pw + cw - skipped;
        }
        (rows, cur_row, cur_col)
    }

    /// The output pane's width (the terminal minus the tree pane).
    fn main_width(&self) -> i32 {
        let c = self.cols;
        let wide = c >= CONSOLE_PANE_MIN_COLS;
        let mut pane_w = 0;
        if wide && !self.pane_user_off {
            pane_w = (c * 30 / 100).clamp(CONSOLE_PANE_MIN, CONSOLE_PANE_MAX);
        }
        if !wide && self.overlay {
            pane_w = if c - 20 < CONSOLE_PANE_MIN {
                c - 20
            } else {
                CONSOLE_PANE_MIN
            };
        }
        pane_w = pane_w.max(0);
        if pane_w > 0 { c - pane_w - 1 } else { c }
    }

    /// D5: the console view laid out again for a new width — every reply it
    /// holds is rendered anew from its records.
    fn relayout(&mut self) {
        let w = self.main_width();
        if self.render_w == w || self.ent.is_none() {
            return;
        }
        self.render_w = w;
        let mut lines: Vec<(Vec<u8>, u8)> = Vec::new();
        if let Some(ent) = self.ent.as_ref() {
            for e in self.ent_first..self.ent_next {
                let x = &ent[(e % CONSOLE_SCROLLBACK as i64) as usize];
                if let Some(t) = &x.text {
                    let t = if self.ascii { fmt::ascii(t) } else { t.clone() };
                    lines.push((t, x.kind));
                } else if let Some(r) = &x.reply {
                    for l in self.render_reply(r, &x.words, x.mode) {
                        lines.push((l.text, l.role));
                    }
                }
            }
        }
        if let Some(sb) = self.sb[V_CONSOLE].as_mut() {
            sb.clear();
            for (t, k) in &lines {
                sb.add(t, *k, LOG_INFO);
            }
        }
        self.anchor[V_CONSOLE] = -1;
    }

    fn draw(&mut self, now_ms: i64) {
        let mut room = CONSOLE_TERM_OUTQ_MAX.saturating_sub(self.backlog + self.term.len());
        if self.line_mode || room < 64 {
            return;
        }
        room -= 64; // hide, clear and final cursor positioning
        let mut pending = false;
        self.relayout();
        let r = self.rows as usize;
        let (rows, cr, cc) = self.compose(now_ms);
        if self.prev_rows.len() != r {
            self.prev_rows = vec![None; r];
            self.full_redraw = true;
        }
        self.term.extend_from_slice(b"\x1b[?25l");
        if self.full_redraw {
            self.term.extend_from_slice(b"\x1b[0m\x1b[H\x1b[2J");
        }
        for (y, row) in rows.iter().enumerate() {
            if !self.full_redraw && self.prev_rows[y].as_deref() == Some(row.b.as_slice()) {
                continue;
            }
            let cost = row.b.len() + 24;
            if cost > room {
                pending = true;
                self.prev_rows[y..].fill(None);
                break;
            }
            room -= cost;
            self.term
                .extend_from_slice(format!("\x1b[{};1H", y + 1).as_bytes());
            self.term.extend_from_slice(&row.b);
            self.term.extend_from_slice(b"\x1b[0m");
            self.prev_rows[y] = Some(row.b.clone());
        }
        self.term
            .extend_from_slice(format!("\x1b[{};{}H\x1b[?25h", cr + 1, cc + 1).as_bytes());
        self.full_redraw = false;
        self.dirty = pending;
        self.last_draw_ms = now_ms;
    }
}

// ===========================================================================
// Lifecycle
// ===========================================================================
impl Ui {
    pub fn new(line_mode: bool, cols: i32, rows: i32, admin: &str, ip: &str, hubname: &str) -> Ui {
        let mk = |cap: usize| Some(Sback::new(cap));
        Ui {
            line_mode,
            ascii: false,
            cols: if cols > 0 && cols < 1000 { cols } else { 80 },
            rows: if rows > 0 && rows < 1000 { rows } else { 24 },
            admin: sanitize(admin.as_bytes(), CONSOLE_NAME_MAX),
            ip: sanitize(ip.as_bytes(), 64),
            hubname: sanitize(hubname.as_bytes(), 64),
            flags: None,
            term: Vec::new(),
            core: Vec::new(),
            backlog: 0,
            input: Vec::new(),
            in_cur: 0,
            in_scroll: 0,
            view_lines: Default::default(),
            hist: Vec::new(),
            hist_pos: 0,
            hist_stash: Vec::new(),
            esc: Vec::new(),
            esc_ms: 0,
            pasting: false,
            utf8: Vec::new(),
            last_cr: false,
            seq: 0,
            ncmds: 0,
            user_busy: false,
            rq: Vec::new(),
            queued: Vec::new(),
            idle_s: CONSOLE_IDLE_TIMEOUT,
            cmd_n: SSH_DEF_CMDRATE_N,
            cmd_s: SSH_DEF_CMDRATE_S,
            rate_start_ms: 0,
            rate_used: 0,
            from_queue: false,
            confirming: Confirm::None,
            confirm_seq: 0,
            confirm_want: Vec::new(),
            confirm_op: 0,
            confirm_payload: Vec::new(),
            confirm_rq: PendingRq::default(),
            pend: PendCmd::default(),
            held: Vec::new(),
            dropped: 0,
            raw: false,
            width_set: 0,
            events_on: false,
            greeted: false,
            now_ms: 0,
            start_ms: 0,
            st: Status {
                loglevel: -1,
                consolelevel: -1,
                ..Status::default()
            },
            tree: None,
            upg_text: None,
            upg_sel: 0,
            upg_runs: 0,
            upg_sel_id: Vec::new(),
            run_text: None,
            run_id: Vec::new(),
            run_rev: 0,
            stats_text: None,
            upg_at: 0,
            stats_at: 0,
            last_upg: Vec::new(),
            log_on: false,
            log_sub_level: LOG_INFO,
            view: V_CONSOLE,
            sb: if line_mode {
                [None, None, None, None, None]
            } else {
                [
                    mk(CONSOLE_SCROLLBACK),
                    mk(CONSOLE_LOG_SCROLLBACK),
                    None,
                    None,
                    None,
                ]
            },
            ent: (!line_mode).then(|| vec![Centry::default(); CONSOLE_SCROLLBACK]),
            ent_first: 0,
            ent_next: 0,
            render_w: -1,
            anchor: [-1; V_COUNT],
            act: [false; V_COUNT],
            pane_user_off: false,
            overlay: false,
            log_show: LOG_DEBUG,
            filter: Vec::new(),
            paused: false,
            paused_next: 0,
            search: Vec::new(),
            searching: false,
            net_sel: 0,
            prev_rows: Vec::new(),
            dirty: false,
            full_redraw: true,
            resize_ms: 0,
            last_draw_ms: 0,
            last_clock_ms: 0,
            last_input_ms: 0,
            started: false,
            audit_q: Vec::new(),
            closing: false,
            close_why: String::new(),
        }
    }

    /// The session's `hub set ssh` limits: idle close (seconds) and commands
    /// per window (cmd_n per cmd_s seconds; over it, lines queue, they are
    /// not dropped).
    pub fn set_limits(&mut self, idle_s: i32, cmd_n: i32, cmd_s: i32) {
        if idle_s >= 60 {
            self.idle_s = i64::from(idle_s);
        }
        if cmd_n >= 1 && cmd_s >= 1 {
            self.cmd_n = cmd_n;
            self.cmd_s = cmd_s;
        }
    }

    /// Greeting, first draw, subscriptions.
    pub fn start(&mut self, now_ms: i64) {
        self.last_input_ms = now_ms;
        self.now_ms = now_ms;
        self.start_ms = now_ms;
        self.started = true;
        self.subscribe();
        // §2.1: "irchub console" stays the first words (scripts look for
        // it); the mesh summary follows once the first status event is in
        let hub: &[u8] = if self.hubname.is_empty() {
            b"hub"
        } else {
            &self.hubname
        };
        let hello = fmtb(&[
            format!("irchub console {HUB_VERSION} ({HUB_UPDATE_VARIANT}) · ").as_bytes(),
            hub,
            " · admin ".as_bytes(),
            &self.admin,
            b" from ",
            &self.ip,
        ]);
        let hello = c_cut(&hello, 320).to_vec();
        if self.line_mode {
            self.lm_line(&hello);
            self.lm_prompt();
            return;
        }
        // alternate screen, bracketed paste
        self.term
            .extend_from_slice(b"\x1b[?1049h\x1b[?2004h\x1b[H\x1b[2J");
        self.fs_line(&hello, RL_TITLE);
        self.dirty = true;
    }

    pub fn resize(&mut self, cols: i32, rows: i32, now_ms: i64) {
        if cols > 0 && cols < 1000 {
            self.cols = cols;
        }
        if rows > 0 && rows < 1000 {
            self.rows = rows;
        }
        self.resize_ms = now_ms;
        self.dirty = true;
        self.full_redraw = true;
        if self.cols >= CONSOLE_PANE_MIN_COLS {
            self.overlay = false;
        }
    }

    /// Timers: ESC timeout, coalesced redraws, view refreshes, idle timeout.
    pub fn tick(&mut self, now_ms: i64) {
        if !self.started {
            return;
        }
        self.now_ms = now_ms;
        if !self.esc.is_empty() && now_ms - self.esc_ms >= CONSOLE_ESC_MS {
            if self.esc.len() == 1 {
                self.handle_key(key(K::Esc, 0), now_ms);
            }
            self.esc.clear();
        }
        if now_ms - self.last_input_ms >= self.idle_s * 1000 && !self.closing {
            self.closing = true;
            self.close_why = "idle timeout".to_string();
            return;
        }
        // lines held by the command rate go out as the window turns over
        if !self.queued.is_empty()
            && !self.user_busy
            && self.confirming == Confirm::None
            && !self.closing
            && self.rate_ready()
        {
            let before = self.queued.len();
            self.command_done(false);
            if self.line_mode && self.queued.len() < before && !self.closing {
                if self.confirming != Confirm::None && !self.user_busy && self.queued.is_empty() {
                    self.lm_prompt(); // the question the last held line asked: "? "
                } else if !self.line_pending() {
                    self.flush_held();
                    self.lm_prompt();
                }
            }
        }
        if self.dropped > 0 && self.term.len() + self.backlog < CONSOLE_TERM_OUTQ_MAX / 2 {
            let n = self.dropped;
            self.dropped = 0;
            if self.line_mode {
                self.lm_async(format!("[evt drop] {n}").as_bytes());
                if self.dropped > 0 {
                    self.dropped = n; // the notice itself was refused: keep the real count
                }
            } else {
                self.fs_add(
                    V_LOG,
                    format!("[{n} lines dropped]").as_bytes(),
                    RL_WARN,
                    LOG_ERROR,
                );
            }
        }
        if self.line_mode {
            return;
        }
        if self.view == V_UPG && now_ms - self.upg_at >= CONSOLE_UPG_REFRESH_MS {
            self.request_view(Rq::ViewUpg, now_ms);
        }
        if self.view == V_STATS && now_ms - self.stats_at >= CONSOLE_STATS_REFRESH_MS {
            self.request_view(Rq::ViewStats, now_ms);
        }
        // the clock, and the idle countdown in its last minute
        let idle_left = self.idle_s - (now_ms - self.last_input_ms) / 1000;
        let tick = if idle_left <= 60 { 1000 } else { 60000 };
        if now_ms / tick != self.last_clock_ms / tick {
            self.last_clock_ms = now_ms;
            self.dirty = true;
        }
        if (self.dirty || self.full_redraw)
            && now_ms - self.resize_ms >= CONSOLE_RESIZE_MS
            && now_ms - self.last_draw_ms >= 30
            && self.term.len() + self.backlog < CONSOLE_TERM_OUTQ_MAX
        {
            self.draw(now_ms);
        }
    }

    /// Bytes for the terminal (taken).
    pub fn take_term(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.term)
    }

    /// Frames for the core (taken).
    pub fn take_core(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.core)
    }

    /// True once the session should end, with why.
    pub fn closing(&self) -> Option<&str> {
        self.closing.then_some(self.close_why.as_str())
    }

    /// True while a command is in flight, queued or waiting for confirmation.
    pub fn busy(&self) -> bool {
        self.user_busy || !self.queued.is_empty() || self.confirming != Confirm::None
    }

    /// Text for the terminal on the way out (restores the screen).
    pub fn goodbye(&mut self, why: &str) {
        if self.line_mode {
            let m = format!("\r\n[closed] {why}\r\n");
            self.term.extend_from_slice(c_cut(m.as_bytes(), 128));
            return;
        }
        self.term
            .extend_from_slice(b"\x1b[0m\x1b[?2004l\x1b[?25h\x1b[?1049l");
        let m = format!("irchub console closed: {why}\r\n");
        self.term.extend_from_slice(&fmt::snp(512, m.into_bytes()));
    }
}

impl Drop for Ui {
    fn drop(&mut self) {
        crate::crypto::wipe(&mut self.input);
        crate::crypto::wipe(&mut self.hist_stash);
        for line in &mut self.queued {
            crate::crypto::wipe(line);
        }
        crate::crypto::wipe(&mut self.confirm_payload);
        crate::crypto::wipe(&mut self.pend.payload);
        crate::crypto::wipe(&mut self.term);
        crate::crypto::wipe(&mut self.core);
    }
}

/// A comma list of bot names for one event line: at most EVENT_NAMES_MAX
/// names (each cut to 40 bytes, whole characters), in a 320-byte buffer (C
/// `sbl_name`).
const EVENT_NAMES_MAX: usize = 8;
/// Room kept after the names for " +N more" (N up to 5 digits).
const EVENT_MORE_RESERVE: usize = 12;
fn event_name(l: &mut Vec<u8>, name: &[u8], idx: usize) {
    if idx < EVENT_NAMES_MAX {
        let part = cat_bytes(if idx > 0 { b", " } else { b"" }, &name[..uprec(name, 40)]);
        let room = (319 - EVENT_MORE_RESERVE).saturating_sub(l.len());
        let n = part.len().min(room);
        l.extend_from_slice(
            &part[..if n < part.len() {
                utf8_cut(&part, n)
            } else {
                n
            }],
        );
    }
}

/// " +N more" after the names when there were more than EVENT_NAMES_MAX.
fn event_more(l: &mut Vec<u8>, n: usize) {
    if n > EVENT_NAMES_MAX {
        let part = format!(" +{} more", n - EVENT_NAMES_MAX).into_bytes();
        let room = 319usize.saturating_sub(l.len());
        l.extend_from_slice(&part[..part.len().min(room)]);
    }
}

fn cat_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut v = a.to_vec();
    v.extend_from_slice(b);
    v
}

#[cfg(test)]
mod tls1222_tests {
    //! tls1222_ui_probe: `server set ... tls=verify` reads the last certificate
    //! check first and asks y/N with the reason only when it failed.
    use super::*;

    fn mk() -> Ui {
        let mut ui = Ui::new(true, 100, 30, "a", "ip", "h");
        ui.start(1);
        let _ = ui.take_term();
        let _ = ui.take_core();
        ui
    }

    fn has(b: &[u8], n: &str) -> bool {
        String::from_utf8_lossy(b).contains(n)
    }

    const BAD: &str = "ok|pool.tlscheck|host=irc.example.net|port=6697|tls=noverify|tls_last=bad|tls_reason=self-signed certificate";

    fn line(ui: &mut Ui, t: &str) {
        ui.run_line(t.as_bytes());
    }

    #[test]
    fn verify_asks_after_failed_check() {
        let mut ui = mk();
        line(&mut ui, "server set irc.example.net tls=verify");
        assert!(ui.pend.pre == Pre::PoolTls);
        assert!(has(&ui.core, "tlscheck|irc.example.net") && !has(&ui.core, "tls=verify"));
        assert!(ui.rq.len() == 1 && ui.rq[0].kind == Rq::Pre);
        ui.core.clear();
        ui.term.clear();
        ui.on_reply(BAD.as_bytes());
        assert!(ui.confirming == Confirm::Yn);
        assert!(has(&ui.term, "self-signed certificate") && has(&ui.term, "(y/N)"));
        assert!(has(&ui.term, "irc.example.net:6697"));
        assert!(ui.core.is_empty()); // nothing sent before the answer
        ui.confirm_answer(b"n", false);
        assert!(ui.core.is_empty() && ui.confirming == Confirm::None);

        // y sends the staged line with tlsyes=1
        let mut ui = mk();
        line(&mut ui, "server set irc.example.net tls=verify");
        ui.core.clear();
        ui.on_reply(BAD.as_bytes());
        assert!(ui.confirming == Confirm::Yn);
        ui.confirm_answer(b"y", false);
        assert!(has(&ui.core, "tlsyes=1") && !has(&ui.core, "force=1"));
        assert!(ui.rq.len() == 1 && ui.rq[0].kind != Rq::Pre);
    }

    #[test]
    fn verify_without_failure_goes_at_once() {
        for r in [
            "ok|pool.tlscheck|host=irc.example.net|port=6697|tls=noverify|tls_last=ok",
            "ok|pool.tlscheck|host=irc.example.net|port=6697|tls=off",
            "ok|pool.tlscheck|host=irc.example.net|port=6697|tls=noverify|tls_last=noca|tls_reason=no CA certificates on this host",
        ] {
            let mut ui = mk();
            line(&mut ui, "server set irc.example.net tls=verify");
            ui.core.clear();
            ui.on_reply(r.as_bytes());
            assert!(ui.confirming == Confirm::None);
            assert!(has(&ui.core, "set|irc.example.net|tls=verify") && !has(&ui.core, "tlsyes=1"));
            assert!(ui.rq.len() == 1 && ui.rq[0].kind != Rq::Pre);
        }
    }

    #[test]
    fn other_settings_are_sent_at_once() {
        for l in [
            "server set irc.example.net tls=noverify",
            "server set irc.example.net tls=off",
            "server add irc.example.net:6697 tls=verify",
            "server add irc.example.net:6697",
            "server set irc.example.net weight=2",
        ] {
            let mut ui = mk();
            line(&mut ui, l);
            assert!(
                ui.confirming == Confirm::None && ui.pend.pre == Pre::None,
                "{l}"
            );
            assert!(
                has(&ui.core, "|irc.example.net") && !has(&ui.core, "tlscheck"),
                "{l}"
            );
        }
        // the two-word form joins too
        let mut ui = mk();
        line(&mut ui, "server set irc.example.net tls verify");
        assert!(ui.pend.pre == Pre::PoolTls && has(&ui.core, "tlscheck|irc.example.net"));
        // add takes tls, and the usage says so
        let mut ui = mk();
        line(&mut ui, "server add");
        assert!(has(&ui.term, "tls=verify|noverify|off"));
    }

    #[test]
    fn unknown_server_is_an_error() {
        let mut ui = mk();
        line(&mut ui, "server set nope.example.net tls=verify");
        ui.core.clear();
        ui.on_reply(b"err|pool.not_found|msg=no such server");
        assert!(ui.confirming == Confirm::None && ui.core.is_empty() && !ui.user_busy);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn display_width_checks_full_number() {
        let mut ui = Ui::new(true, 80, 24, "a", "ip", "h");
        ui.start(1);
        run(&mut ui, "display width 60\r");
        assert_eq!(ui.width_set, 60);
        assert!(run(&mut ui, "display width 4294967356\r").contains("width: 60-250 or auto"));
        assert_eq!(ui.width_set, 60);
        run(&mut ui, "display width 250\r");
        assert_eq!(ui.width_set, 250);
    }

    #[test]
    fn sanitize_drops_bidi_and_invisible_controls() {
        // UI1-2 / FM1-1: dropped, not shown as '?'; U+200B-200D stay
        let s = "a\u{202E}b\u{200E}c\u{2066}d\u{FEFF}e\u{061C}f\u{2028}g\u{200B}h";
        assert_eq!(sanitize(s.as_bytes(), 256), "abcdefg\u{200B}h".as_bytes());
    }
    use super::*;

    #[test]
    fn sanitize_matches_c_rules() {
        assert_eq!(sanitize(b"a\tb\x1b[31mc\x07", 64), b"a b[31mc");
        assert_eq!(sanitize(b"\xff\xc3\xa9", 64), "?\u{e9}".as_bytes());
        assert_eq!(sanitize("x\u{85}y".as_bytes(), 64), b"xy");
        // cap: at most cap-1 bytes, never a split character
        assert_eq!(sanitize("ab\u{e9}".as_bytes(), 4), b"ab");
        assert_eq!(sanitize(b"abcdef", 4), b"abc");
    }

    #[test]
    fn keys_decode_across_terminals() {
        assert!(decode_seq(b"[A").t == K::Up);
        assert!(decode_seq(b"OA").t == K::Up);
        let f3 = decode_seq(b"[13~");
        assert!(f3.t == K::F && f3.cp == 3);
        let f2 = decode_seq(b"[[B");
        assert!(f2.t == K::F && f2.cp == 2);
        assert!(decode_seq(b"[1;3D").t == K::AltLeft);
        assert!(decode_seq(b"[200~").t == K::PasteBegin);
        assert_eq!(seq_complete(b"\x1b[1;3"), 0);
        assert_eq!(seq_complete(b"\x1b[1;3D"), 6);
        assert_eq!(seq_complete(b"\x1b1"), 2);
    }

    #[test]
    fn wrap_rows_stops_at_the_rows_sb_layout_draws() {
        // UI2-10: one scrollback line counts no more rows than are drawn
        assert_eq!(wrap_rows(&[b'x'; 81], 40), 3);
        assert_eq!(wrap_rows(&vec![b'x'; 40 * 300], 40), SB_LINE_ROWS as i32);
        assert_eq!(wrap_rows(b"", 40), 1);
    }

    #[test]
    fn tree_variant_column_pads_by_display_cells() {
        // UI2-6: a one-cell non-ASCII variant keeps the columns after it
        fn strip_sgr(b: &[u8]) -> Vec<u8> {
            let mut o = Vec::new();
            let mut i = 0;
            while i < b.len() {
                if b[i] == 0x1b {
                    while i < b.len() && b[i] != b'm' {
                        i += 1;
                    }
                } else {
                    o.push(b[i]);
                }
                i += 1;
            }
            o
        }
        let ui = Ui::new(false, 80, 24, "admin", "127.0.0.1", "hub1");
        let line = |var: &str| {
            let row = TRow {
                typ: b'H',
                depth: 0,
                name: b"hub1".to_vec(),
                uuid: Vec::new(),
                ver: b"2.5.7".to_vec(),
                var: var.as_bytes().to_vec(),
                server: Vec::new(),
                cron: Vec::new(),
                online: true,
                started: 0,
            };
            let mut r = RowB::new(40);
            ui.tree_line(&mut r, &[row], 0, 40, -1);
            assert_eq!(r.w, 40);
            String::from_utf8(strip_sgr(&r.b)).unwrap()
        };
        assert_eq!(line("\u{e9}").replace('\u{e9}', "e"), line("e"));
        assert_eq!(line("\u{e9}x").replace('\u{e9}', "e"), line("ex"));
    }

    fn run(ui: &mut Ui, s: &str) -> String {
        ui.input(s.as_bytes(), 1);
        String::from_utf8_lossy(&ui.take_term()).into_owned()
    }

    #[test]
    fn name_args_go_out_escaped() {
        let mut ui = Ui::new(true, 80, 24, "admin", "127.0.0.1", "hub1");
        ui.start(1);
        let _ = ui.take_term();
        let _ = ui.take_core();
        // a reason is text, not a name: refused
        let t = run(&mut ui, "channel kick #a|b n|ck go|away\r");
        assert!(t.contains("'|' is not allowed in an argument"), "{t}");
        run(&mut ui, "channel show #a|b%7C\r");
        let core = ui.take_core();
        assert!(core.ends_with(b"#a%7Cb%257C"), "{core:?}");
    }

    #[test]
    fn redraw_resumes_after_backpressure() {
        let mut ui = Ui::new(false, 100, 60, "a", "ip", "h");
        ui.backlog = CONSOLE_TERM_OUTQ_MAX - 256;
        ui.draw(100);
        assert!(ui.term.len() <= 256);
        assert!(ui.dirty);
        assert!(ui.term.ends_with(b"\x1b[60;3H\x1b[?25h"));
        ui.take_term();
        ui.backlog = 0;
        ui.draw(200);
        assert!(!ui.dirty);
        assert!(ui.prev_rows.iter().all(Option::is_some));
    }
    #[test]
    fn oversized_ban_duration_is_not_a_reason() {
        let words = Words::split(b"ban add #ops nick!*@* 12345678901");
        let (cmd, first) = find_cmd(&words).unwrap();
        assert!(build_payload(cmd, &words, first).is_err());
    }
    #[test]
    fn key_commands_skip_history() {
        let mut ui = Ui::new(true, 80, 24, "a", "ip", "h");
        ui.hist_add(b" Channel ADD #a example");
        ui.hist_add(b"channel mode #a +k example");
        ui.hist_add(b"channel mode #a");
        assert_eq!(ui.hist, vec![b"channel mode #a".to_vec()]);
    }
    fn audit_of(line: &str) -> String {
        let ws = Words::split(line.as_bytes());
        let (c, argi) = find_cmd(&ws).unwrap();
        String::from_utf8_lossy(&audit_text(c, &ws, argi, line.as_bytes())).into_owned()
    }
    #[test]
    fn m15_audit_never_holds_a_channel_key() {
        assert_eq!(
            audit_of("channel add #ops s3cret"),
            "channel add #ops <key hidden>"
        );
        assert_eq!(
            audit_of("channel mode #ops +stnkl s3cret 20"),
            "channel mode #ops +stnkl <key hidden>"
        );
        // a key typed where the channel or mode string belongs never shows
        assert_eq!(
            audit_of("channel add s3cret x"),
            "channel add  <key hidden>"
        );
        assert_eq!(
            audit_of("channel mode #ops s3cret more"),
            "channel mode #ops  <key hidden>"
        );
        // no key: the typed text stays
        assert_eq!(audit_of("channel add #ops"), "channel add #ops");
        assert_eq!(audit_of("channel mode #ops +nt"), "channel mode #ops +nt");
        // a plain limit stays readable; a key-looking word after +l does not
        assert_eq!(
            audit_of("channel mode #ops +l 20"),
            "channel mode #ops +l 20"
        );
        assert_eq!(
            audit_of("channel mode #ops +l abc"),
            "channel mode #ops +l <key hidden>"
        );
        assert_eq!(
            audit_of("channel mode #ops +kl 20"),
            "channel mode #ops +kl <key hidden>"
        );
        assert_eq!(
            audit_of("channel mode #ops +l 20 x"),
            "channel mode #ops +l <key hidden>"
        );
    }
    #[test]
    fn m16_history_one_rule_with_the_audit() {
        let mut ui = Ui::new(true, 80, 24, "a", "ip", "h");
        for l in [
            "/channel add #a example",
            "  /channel add #a example",
            "/channel mode #a +k example",
            "channel mode #a +l abc",
            "channel mode #a +l 20 x",
        ] {
            ui.hist_add(l.as_bytes());
        }
        assert!(ui.hist.is_empty(), "{:?}", ui.hist);
        ui.hist_add(b"/channel mode #a +l 20");
        ui.hist_add(b"/channel add #a");
        assert_eq!(ui.hist.len(), 2);
    }
    #[test]
    fn m17_upgrade_keep_takes_one_argument() {
        let mut ui = Ui::new(true, 80, 24, "a", "ip", "h");
        ui.start(1);
        let _ = ui.take_term();
        let _ = ui.take_core();
        let t = run(&mut ui, "upgrade keep 1 0\r");
        assert!(t.contains("usage: upgrade keep <1-20>"), "{t}");
        assert!(ui.take_core().is_empty());
    }
    #[test]
    fn m18_upgrade_selection_is_never_cut() {
        let mut ui = Ui::new(true, 80, 24, "a", "ip", "h");
        ui.start(1);
        let _ = ui.take_term();
        let nodes: Vec<String> = (0..8)
            .map(|i| format!("01234567-89ab-cdef-0123-45678901234{i}=2.5.7"))
            .collect();
        let line = format!("upgrade start bot=2.5.7 nodes={}\r", nodes.join(","));
        let _ = ui.take_core();
        run(&mut ui, &line);
        let core = String::from_utf8_lossy(&ui.take_core()).into_owned();
        assert!(
            core.contains(&nodes.join(",")),
            "preview lost the tail: {core}"
        );
        // (a selection past the 1024-byte input line cannot be typed, so the
        // refusal for one that does not fit is unreachable from the console)
    }
    #[test]
    fn m20_stalled_line_mode_client_is_closed() {
        let mut ui = Ui::new(true, 80, 24, "a", "ip", "h");
        ui.start(1);
        ui.backlog = CONSOLE_TERM_OUTQ_MAX + 1;
        ui.input(b"help\r", 2);
        assert_eq!(ui.closing(), Some("output not read"));
        // further input is dropped
        let n = ui.ncmds;
        ui.backlog = 0;
        ui.input(b"help\r", 3);
        assert_eq!(ui.ncmds, n);
        // a client that keeps up stays open
        let mut ok = Ui::new(true, 80, 24, "a", "ip", "h");
        ok.start(1);
        for i in 0..50 {
            ok.input(b"help\r", 2 + i);
            let _ = ok.take_term();
        }
        assert_eq!(ok.closing(), None);
    }
    #[test]
    fn line_mode_markers_and_confirmations() {
        let mut ui = Ui::new(true, 80, 24, "admin", "127.0.0.1", "hub1");
        ui.start(1);
        let hello = String::from_utf8_lossy(&ui.take_term()).into_owned();
        assert_eq!(
            hello,
            format!(
                "irchub console {HUB_VERSION} ({HUB_UPDATE_VARIANT}) · hub1 · admin admin from 127.0.0.1\r\n> "
            )
        );
        assert!(run(&mut ui, "foo\r").contains("[err #1] unknown command \"foo\"\r\n> "));
        assert!(
            run(&mut ui, "user del x|y\r").contains("[err #2] '|' is not allowed in an argument")
        );
        // bot del reads the bot first (D2), then asks
        let _ = ui.take_core();
        run(&mut ui, "bot del abc\r");
        assert_eq!(&ui.take_core()[4..], b"\x11abc");
        ui.core_frame_in(
            CONSOLE_REPLY,
            b"ok|bot.list|total=1|online=0\nbot|uuid=01234567-89ab-cdef-0123-456789abcdef|nick=alpha|online=0",
            1,
        );
        let t = String::from_utf8_lossy(&ui.take_term()).into_owned();
        assert!(
            t.contains(
                "[confirm #3] Delete bot alpha (01234567…) for good? It is offline: it wipes its config if it ever connects. (y/N)\r\n? "
            ),
            "{t}"
        );
        assert!(run(&mut ui, "n\r").contains("[err #3] cancelled\r\n> "));
        run(&mut ui, "bot list\r");
        let core = ui.take_core();
        assert_eq!(core, [0, 0, 0, 1, CMD_ADMIN_LIST_FULL]);
        ui.core_frame_in(CONSOLE_REPLY, b"ok|bot.list|total=0|online=0", 1);
        let t = String::from_utf8_lossy(&ui.take_term()).into_owned();
        assert!(t.contains("(no bots registered)"), "{t}");
        assert!(t.ends_with("[ok #4] bot list\r\n> "), "{t}");
        run(&mut ui, "user show *\r");
        ui.core_frame_in(CONSOLE_REPLY, b"err|user.not_found|msg=no such user", 1);
        let t = String::from_utf8_lossy(&ui.take_term()).into_owned();
        assert_eq!(t, " ✗ no such user\r\n[err #5] no such user\r\n> ");
    }

    #[test]
    fn events_are_held_during_a_command() {
        let mut ui = Ui::new(true, 80, 24, "a", "ip", "h");
        ui.start(1);
        let _ = ui.take_term();
        ui.input(b"display format raw\r", 1);
        let _ = ui.take_term();
        ui.core_frame_in(CMD_CONSOLE, b"status|name=h|peers=0/0", 1);
        assert_eq!(
            String::from_utf8_lossy(&ui.take_term()),
            "\r[evt status] name=h|peers=0/0\r\n> "
        );
        run(&mut ui, "hub stats\r");
        ui.core_frame_in(CMD_CONSOLE, b"tree|H|0|h|u|1|0|2.4.3|rs|0\n", 1);
        assert!(ui.take_term().is_empty());
        ui.core_frame_in(CONSOLE_REPLY, b"ok|stats|up=1", 1);
        assert_eq!(
            String::from_utf8_lossy(&ui.take_term()),
            "ok|stats|up=1\r\n[ok #2] hub stats\r\n[evt tree] begin 1\r\n[evt tree] H|0|h|u|1|0|2.4.3|rs|0\r\n[evt tree] end\r\n> "
        );
    }

    #[test]
    fn ascii_filter_and_help_examples() {
        let mut ui = Ui::new(true, 80, 24, "a", "ip", "h");
        ui.start(1);
        let _ = ui.take_term();
        run(&mut ui, "display ascii\r");
        let t = run(&mut ui, "help bot add\r");
        assert!(t.is_ascii(), "{t}");
        // examples are never wrapped, whatever the width
        assert!(
            t.contains(&format!(
                "   bot add alpha {} {}\r\n",
                ex_uuid!(),
                ex_key!()
            )),
            "{t}"
        );
        let t = run(&mut ui, "? upgrade nope\r");
        assert!(t.contains("upgrade has no command nope"), "{t}");
        assert!(t.contains("hint  help upgrade"), "{t}");
    }

    #[test]
    fn run_reply_without_id_follows_the_run_asked_for() {
        let mut ui = Ui::new(true, 80, 24, "a", "ip", "h");
        ui.upg_sel_id = b"run-b".to_vec();
        let ask = |ui: &mut Ui, id: &[u8]| {
            ui.run_text = None;
            ui.rq.push(PendingRq {
                kind: Rq::ViewRun,
                run_id: id.to_vec(),
                ..PendingRq::default()
            });
            ui.on_reply(b"err|run.not_found|msg=gone");
            ui.run_text.is_some()
        };
        assert!(!ask(&mut ui, b"run-a"));
        assert!(ask(&mut ui, b"run-b"));
    }

    #[test]
    fn tree_events_tell_same_named_hubs_apart() {
        let mut ui = Ui::new(true, 80, 24, "a", "ip", "h");
        ui.start(1);
        let _ = ui.take_term();
        let hub = |u: &str| format!("H|1|hub|{u}|1|0|2.5.7|c|0\n");
        let bot = "B|2|bot1|b1|2.5.7|srv|0|c|0\n";
        let top = "H|0|me|u0|1|0|2.5.7|c|0\n";
        let old = format!("{top}{}{bot}{}", hub("uA"), hub("uB"));
        let new = format!("{top}{}{}{bot}", hub("uA"), hub("uB"));
        ui.tree_events(old.as_bytes(), new.as_bytes());
        let t = String::from_utf8_lossy(&ui.take_term()).into_owned();
        assert!(t.contains("bot bot1 moved from hub to hub"), "{t}");
        // a rename of the hub is not a move
        let renamed = old.replace("|hub|uA|", "|hub2|uA|");
        ui.tree_events(old.as_bytes(), renamed.as_bytes());
        let t = String::from_utf8_lossy(&ui.take_term()).into_owned();
        assert!(!t.contains("moved"), "{t}");
    }

    #[test]
    fn async_output_is_judged_by_its_rendered_size() {
        let mut ui = Ui::new(true, 80, 24, "a", "ip", "h");
        ui.start(1);
        let _ = ui.take_term();
        // room for the bytes of the text, not for its CRLFs and the prompt
        ui.backlog = CONSOLE_TERM_OUTQ_MAX - 8;
        ui.lm_async(b"abcd\nefg");
        assert!(ui.term.is_empty());
        assert_eq!(ui.dropped, 1);
        ui.backlog = CONSOLE_TERM_OUTQ_MAX - 64;
        ui.lm_async(b"abcd\nefg");
        assert_eq!(ui.dropped, 1);
        assert!(!ui.term.is_empty());
    }

    #[test]
    fn bot_del_needs_a_bot_uuid_in_the_pre_read() {
        let uuid = "01234567-89ab-cdef-0123-456789abcdef";
        let go = |reply: &str| {
            let mut ui = Ui::new(true, 80, 24, "a", "ip", "h");
            ui.start(1);
            let _ = ui.take_term();
            ui.pend = PendCmd {
                pre: Pre::BotDel,
                op: CMD_ADMIN_DEL,
                payload: b"bunny".to_vec(),
                arg: b"bunny".to_vec(),
                ..PendCmd::default()
            };
            let rq = PendingRq {
                kind: Rq::Pre,
                seq: 1,
                ..PendingRq::default()
            };
            ui.pre_reply(&rq, reply.as_bytes());
            (ui.confirming != Confirm::None, ui.confirm_payload.clone())
        };
        assert!(!go("ok|bot.show").0);
        assert!(!go("ok|bot.show\nbot|nick=bunny").0);
        assert!(!go("ok|bot.show\nbot|nick=bunny|uuid=nope").0);
        let (asked, payload) = go(&format!("ok|bot.show\nbot|nick=bunny|uuid={uuid}|online=0"));
        assert!(asked);
        assert_eq!(payload, uuid.as_bytes());
    }

    #[test]
    fn tab_completion_reads_tree_rows_like_the_renderer() {
        let mut ui = Ui::new(false, 100, 30, "a", "ip", "h");
        ui.tree = Some(b"B|2||uuid-1|2.5.7|srv|0|c|0\n\nB|2|bob|uuid-2|2.5.7|srv|0|c|0\n".to_vec());
        let mut w = [b"bot".to_vec(), b"show".to_vec(), Vec::new()];
        let out = ui.completions(2, &mut w, b"", b"show", b"bot");
        assert!(out.contains(&b"uuid-1".to_vec()), "{out:?}");
        assert!(out.contains(&b"uuid-2".to_vec()), "{out:?}");
        assert!(out.contains(&b"bob".to_vec()), "{out:?}");
        assert!(!out.contains(&b"2.5.7".to_vec()), "{out:?}");
        assert!(out.iter().all(|c| !c.is_empty()));
    }

    #[test]
    fn log_search_back_from_live_includes_the_newest_row() {
        let mut ui = Ui::new(false, 100, 30, "a", "ip", "h");
        {
            let sb = ui.sb[V_LOG].as_mut().unwrap();
            sb.add(b"hit old", 0, 0);
            sb.add(b"miss", 0, 0);
            sb.add(b"hit new", 0, 0);
        }
        ui.search = b"hit".to_vec();
        ui.search_step(-1);
        assert_eq!(ui.anchor[V_LOG], 2);
        ui.search_step(-1);
        assert_eq!(ui.anchor[V_LOG], 0);
        // an anchor the ring has rolled past starts at the oldest row kept
        ui.sb[V_LOG].as_mut().unwrap().first = 1;
        ui.anchor[V_LOG] = 0;
        ui.search_step(1);
        assert_eq!(ui.anchor[V_LOG], 2);
    }

    #[test]
    fn lf_after_a_swallowed_sequence_is_not_part_of_crlf() {
        let mut ui = Ui::new(false, 100, 30, "a", "ip", "h");
        ui.input(b"\r\x1b[200~\n", 1);
        assert_eq!(ui.input, b" ");
        let mut ui = Ui::new(false, 100, 30, "a", "ip", "h");
        ui.input(b"x\r\n", 1);
        assert!(ui.input.is_empty());
    }

    #[test]
    fn paging_uses_the_main_pane_width() {
        let mut ui = Ui::new(false, 120, 24, "a", "ip", "h");
        assert!(ui.main_width() < 120);
        {
            let sb = ui.sb[V_LOG].as_mut().unwrap();
            for _ in 0..50 {
                sb.add(&[b'x'; 100], 0, 0);
            }
        }
        ui.view = V_LOG;
        // every line wraps to two rows in the pane: a page is 10 lines
        ui.scroll_view(-1);
        assert_eq!(ui.anchor[V_LOG], 49 - 10);
        let w = ui.main_width();
        ui.input(b"\x1b[H", 1);
        assert_eq!(ui.anchor[V_LOG], ui.sb_floor(V_LOG, w, 21));
    }

    #[test]
    fn input_caret_follows_the_cells_drawn() {
        let mut ui = Ui::new(false, 40, 12, "a", "ip", "h");
        // 30 wide characters then one narrow: the scroll offset (25) falls
        // inside a wide character
        let text = format!("{}x", "\u{3042}".repeat(30));
        ui.in_set(text.as_bytes());
        ui.in_cur = ui.input.len();
        let (_, _, col) = ui.compose(1);
        assert_eq!(col, 2 + 35);
        // ASCII display draws the left arrow as two cells
        let mut ui = Ui::new(false, 40, 12, "a", "ip", "h");
        ui.ascii = true;
        ui.in_set("\u{2190}\u{2190}".as_bytes());
        ui.in_cur = ui.input.len();
        let (_, _, col) = ui.compose(1);
        assert_eq!(col, 2 + 4);
    }

    #[test]
    fn event_names_leave_room_for_the_omitted_count() {
        let mut l = Vec::new();
        let name = "\u{e9}".repeat(20);
        for i in 0..20 {
            event_name(&mut l, name.as_bytes(), i);
        }
        event_more(&mut l, 20);
        assert!(l.len() <= 319);
        assert!(l.ends_with(b" +12 more"), "{}", String::from_utf8_lossy(&l));
        let (names, _) = l.split_at(l.len() - b" +12 more".len());
        assert!(std::str::from_utf8(names).is_ok());
    }
}

/// The terminal bytes of the question `option set <arg>` asks when the hub's
/// flags are `cur` (clock1222 parity probe, `test-hooks` builds only).
#[cfg(feature = "test-hooks")]
pub fn probe_option_question(cmd: &str, cur: &str) -> Vec<u8> {
    let mut ui = Ui::new(true, 100, 30, "a", "ip", "h");
    ui.start(1);
    let _ = ui.take_term();
    let _ = ui.take_core();
    ui.run_line(cmd.as_bytes());
    let _ = ui.take_term();
    ui.on_reply(format!("ok|option.list|flags={cur}").as_bytes());
    ui.take_term()
}

#[cfg(test)]
mod clock1222_tests {
    //! clock1222_ui_probe.c: the y/N question that turns option h off.
    use super::*;

    fn mk() -> Ui {
        let mut ui = Ui::new(true, 100, 30, "a", "ip", "h");
        ui.start(1);
        let _ = ui.take_term();
        let _ = ui.take_core();
        ui
    }

    fn has(b: &[u8], n: &str) -> bool {
        String::from_utf8_lossy(b).contains(n)
    }

    /// fix1224_con_ui_probe: DL-22 a scope word typed in the wrong order is refused and
    /// sends nothing; CL-29 `server network set` takes all four settings.
    #[test]
    fn acl_scope_order_and_network_set_four() {
        for line in [
            "acl add deny 1.2.3.4 global console",
            "acl add deny 1.2.3.4 console console",
            "acl add deny 1.2.3.4 global GLOBAL",
            "acl add allow 1.2.3.4 global console",
            "acl add deny 1.2.3.4 console global global",
        ] {
            let mut ui = mk();
            ui.run_line(line.as_bytes());
            assert!(ui.take_core().is_empty(), "{line}");
            assert!(!ui.take_term().is_empty(), "{line}");
        }
        for line in [
            "acl add deny 1.2.3.4 console global",
            "acl add deny 1.2.3.4 global",
            "acl add deny 1.2.3.4 console",
            "acl add deny 1.2.3.4 \"console\"",
            "acl add deny 1.2.3.4 console global spam bot",
            "acl add deny 1.2.3.4 spam",
        ] {
            let mut ui = mk();
            ui.run_line(line.as_bytes());
            assert!(!ui.take_core().is_empty(), "{line}");
        }
        let mut ui = mk();
        ui.run_line(b"server network set name=EFnet alias=EFNet pace=30 maxperhost=1");
        assert!(has(
            &ui.take_core(),
            "netset|name=EFnet,alias=EFNet,pace=30,maxperhost=1"
        ));
        let mut ui = mk();
        ui.run_line(b"server network set name=a alias=b pace=3 maxperhost=1 extra=2");
        assert!(ui.take_core().is_empty());
    }

    /// option set: reads the flags first (PRE_OPT); the question that turns h
    /// off says what it means
    #[test]
    fn turn_off_question() {
        let cases = [
            ("option set -", "h", true),
            ("option set F", "h", true),
            ("option set hF", "h", false),
            ("option set h", "", false),
            ("option set -", "F", false),
            ("option set -", "", false),
        ];
        for (cmd, cur, warns) in cases {
            let mut ui = mk();
            ui.run_line(cmd.as_bytes());
            assert!(ui.pend.pre == Pre::Opt, "{cmd}");
            ui.term.clear();
            ui.on_reply(format!("ok|option.list|flags={cur}").as_bytes());
            assert!(ui.confirming == Confirm::Yn, "{cmd} {cur}");
            assert!(has(&ui.term, "Change flags") && has(&ui.term, "(y/N)"));
            assert_eq!(
                has(&ui.term, "Turning h off lets any single bot create admins"),
                warns,
                "{cmd} with {cur:?}"
            );
        }
    }
}

#[cfg(test)]
mod fix1224b_tests {
    //! fix1224b_con_ui_probe.c: CH-075 a refused drop notice keeps the count, CH-074 a held
    //! confirmation prints its "? ", CH-072 the `server rebalance` preview needs no flag,
    //! CH-076 `user add` escapes mask and channels, CH-079 run A, B, A asks for A again,
    //! CH-083 a paused log shows nothing past its pause.
    use super::*;

    fn mk(line_mode: bool) -> Ui {
        let mut ui = Ui::new(line_mode, 100, 30, "a", "ip", "h");
        ui.start(1);
        let _ = ui.take_term();
        let _ = ui.take_core();
        ui
    }

    fn has(b: &[u8], n: &str) -> bool {
        String::from_utf8_lossy(b).contains(n)
    }

    #[test]
    fn drop_count_kept() {
        let mut ui = mk(true);
        ui.confirming = Confirm::Yn;
        ui.held = vec![0; CONSOLE_TERM_OUTQ_MAX]; // the held queue is full
        ui.dropped = 7;
        ui.tick(2);
        assert_eq!(ui.dropped, 7); // not 1: the refused notice is no event
        ui.held.clear();
        ui.tick(3);
        assert_eq!(ui.dropped, 0);
    }

    #[test]
    fn held_confirmation_prompt() {
        let mut ui = mk(true);
        ui.flags = Some("c".to_string());
        ui.set_limits(600, 1, 2);
        ui.tick(1000);
        ui.run_line(b"help"); // takes the only token of the window
        ui.run_line(b"channel del #ops"); // held for the next window
        assert_eq!(ui.queued.len(), 1);
        let _ = ui.take_term();
        ui.tick(1000 + 2500);
        assert!(ui.confirming != Confirm::None);
        let t = ui.take_term();
        assert!(has(&t, "#ops"));
        assert!(t.ends_with(b"? "));
    }

    #[test]
    fn rebalance_preview_needs_no_flag() {
        let mut ui = mk(true);
        ui.flags = Some("b".to_string()); // neither +s nor +a
        ui.run_line(b"server rebalance");
        assert!(has(&ui.take_core(), "rebalance"));
        let mut ui = mk(true);
        ui.flags = Some("b".to_string());
        ui.run_line(b"server rebalance force");
        assert!(ui.take_core().is_empty());
        assert!(!ui.take_term().is_empty());
    }

    #[test]
    fn user_add_escapes_mask_and_channels() {
        let mut ui = mk(true);
        ui.run_line(b"user add oper bob KEY *!*@h #a%7Cb");
        assert!(has(&ui.take_core(), "#a%257Cb")); // a literal %7C stays literal
        let mut ui = mk(true);
        ui.run_line(b"user add oper bob KEY *!*@h #a|b");
        assert!(has(&ui.take_core(), "#a%7Cb")); // a pipe goes out escaped, not refused
    }

    #[test]
    fn run_switch_back_asks_again() {
        let mut ui = mk(false);
        ui.upg_text = Some(b"ok|upg.status\nrun|id=A|rev=1\nrun|id=B|rev=1\n".to_vec());
        ui.upg_sel = 0;
        ui.upg_sync_sel();
        assert_eq!(ui.rq.len(), 1);
        assert_eq!(ui.rq[0].run_id, b"A");
        ui.rq.clear();
        ui.run_text = Some(b"loaded A".to_vec());
        ui.user_busy = true; // a user command is pending
        ui.upg_sel = 1;
        ui.upg_sel_id.clear();
        ui.upg_sync_sel(); // B: cannot be asked for while busy
        assert!(ui.rq.is_empty() && ui.run_text.is_none());
        ui.user_busy = false;
        ui.upg_sel = 0;
        ui.upg_sel_id.clear();
        ui.upg_sync_sel(); // back on A: its details are asked for again
        assert_eq!(ui.rq.len(), 1);
        assert_eq!(ui.rq[0].run_id, b"A");
    }

    #[test]
    fn paused_log_shows_nothing_past_its_pause() {
        let mut ui = mk(false);
        for i in 0..3 {
            let t = format!("before {i}");
            ui.sb[V_LOG]
                .as_mut()
                .unwrap()
                .add(t.as_bytes(), RL_NORMAL, LOG_ERROR);
        }
        ui.paused = true;
        ui.paused_next = ui.sb[V_LOG].as_ref().unwrap().next;
        for i in 0..4 {
            let t = format!("after {i}");
            ui.sb[V_LOG]
                .as_mut()
                .unwrap()
                .add(t.as_bytes(), RL_NORMAL, LOG_ERROR);
        }
        let segs = ui.sb_layout(V_LOG, 80, 10);
        assert_eq!(segs.len(), 3);
        assert!(segs.iter().all(|s| s.seq < ui.paused_next));
    }
}
