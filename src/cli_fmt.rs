//! The command-line screens (-setup, -id, -p): one layout for the bot and
//! the hub, byte-identical to cli_fmt.c in the C trees.  Unicode rules and
//! marks, or an ASCII set when the locale is not UTF-8 (LC_ALL, LC_CTYPE,
//! LANG); never ANSI colors, so a pasted or logged screen stays clean.
//!
//! ```text
//!  ircbot 2.5.4 · setup
//!  ────────────────────────────────────────────────────────────────────
//!
//!  1  Config password
//!     password     ········
//!     confirm      ········
//!     ✓ the passwords match
//!
//!  ─ Summary ──────────────────────────────────────────────────────────
//!    mode          hub-managed · 2 hubs
//! ```

use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroizing;

/// The rule's width, and where notes wrap.
pub const CLI_W: usize = 72;
/// A step's answer labels.
pub const CLI_LABEL_W: usize = 12;
/// The summary's labels.
pub const CLI_SLABEL_W: usize = 12;

#[derive(Clone, Copy)]
pub enum Glyph {
    Rule,
    Dot,
    Ok,
    Fail,
    More,
    Secret,
}

static EOF: AtomicBool = AtomicBool::new(false);

/// True once a read hit the end of stdin (C: feof(stdin)).
pub fn eof() -> bool {
    EOF.load(Ordering::Relaxed)
}

/// UTF-8 when the first set of LC_ALL, LC_CTYPE, LANG names it (the order
/// the C library uses); setlocale() is never called.
fn utf8() -> bool {
    static U: OnceLock<bool> = OnceLock::new();
    *U.get_or_init(|| {
        let v = ["LC_ALL", "LC_CTYPE", "LANG"]
            .iter()
            .find_map(|k| std::env::var_os(k).filter(|v| !v.is_empty()))
            .unwrap_or_default();
        names_utf8(v.as_bytes())
    })
}

/// The first 63 raw bytes of a locale value name UTF-8 (ASCII case-insensitive).
fn names_utf8(v: &[u8]) -> bool {
    let low = v[..v.len().min(63)].to_ascii_lowercase();
    low.windows(5).any(|w| w == b"utf-8") || low.windows(4).any(|w| w == b"utf8")
}

pub fn g(g: Glyph) -> &'static str {
    let (u, a) = match g {
        Glyph::Rule => ("\u{2500}", "-"),
        Glyph::Dot => ("\u{00b7}", "-"),
        Glyph::Ok => ("\u{2713}", "ok"),
        Glyph::Fail => ("\u{2717}", "x"),
        Glyph::More => ("\u{2026}", "..."),
        Glyph::Secret => ("\u{00b7}", "*"),
    };
    if utf8() { u } else { a }
}

fn out(s: &str) {
    let mut o = io::stdout();
    let _ = o.write_all(s.as_bytes());
}

fn flush() {
    let _ = io::stdout().flush();
}

pub fn rule() {
    out(&format!(" {}\n", g(Glyph::Rule).repeat(CLI_W)));
}

pub fn header(prog: &str, version: &str, what: &str) {
    out(&format!("\n {prog} {version} {} {what}\n", g(Glyph::Dot)));
    rule();
}

pub fn step(n: i32, title: &str) {
    out(&format!("\n {n}  {title}\n"));
}

/// Text wrapped at CLI_W characters, indented to the answers' column; a
/// forced cut falls between characters, never inside one (CF2-2).
fn wrap(indent: &str, text: &str) {
    let ind = indent.len();
    let p = text.as_bytes();
    let mut i = 0;
    while i < p.len() {
        while i < p.len() && p[i] == b' ' {
            i += 1;
        }
        if i >= p.len() {
            break;
        }
        let room = if CLI_W > ind { CLI_W - ind } else { 20 };
        let (mut take, mut last_space) = (0usize, 0usize);
        let mut chars = 0usize;
        while i + take < p.len() && p[i + take] != b'\n' && chars < room {
            if p[i + take] == b' ' {
                last_space = take;
            }
            take += 1;
            while i + take < p.len() && (p[i + take] & 0xC0) == 0x80 {
                take += 1;
            }
            chars += 1;
        }
        if i + take < p.len() && p[i + take] != b'\n' && last_space != 0 {
            take = last_space;
        }
        let mut show = take;
        while show > 0 && p[i + show - 1] == b' ' {
            show -= 1; // no trailing blanks
        }
        let mut line = Vec::with_capacity(ind + show + 1);
        line.extend_from_slice(indent.as_bytes());
        line.extend_from_slice(&p[i..i + show]);
        line.push(b'\n');
        let _ = io::stdout().write_all(&line);
        i += take;
        if i < p.len() && p[i] == b'\n' {
            i += 1;
        }
    }
}

pub fn note(text: &str) {
    wrap("    ", text);
}

/// C's "%-*s": pad to `w` bytes (labels are ASCII).
fn pad(s: &str, w: usize) -> String {
    let mut t = s.to_string();
    while t.len() < w {
        t.push(' ');
    }
    t
}

pub fn kv(label: &str, value: &str) {
    out(&format!("    {} {value}\n", pad(label, CLI_LABEL_W)));
}

pub fn ok(text: &str) {
    out(&format!("    {} {text}\n", g(Glyph::Ok)));
}

pub fn err(text: &str) {
    out(&format!("    {} {text}\n", g(Glyph::Fail)));
}

use crate::secret::{InputError, Locked};

fn answer(cap: usize) -> Option<Zeroizing<String>> {
    match crate::secret::stdin_answer(cap) {
        Ok(line) => Some(line),
        Err(InputError::Invalid | InputError::Long) => {
            err("enter printable ASCII within the field length");
            None
        }
        Err(InputError::End | InputError::Io(_)) => {
            EOF.store(true, Ordering::Relaxed);
            Some(Zeroizing::default())
        }
    }
}

pub fn ask(label: &str, cap: usize) -> Zeroizing<String> {
    loop {
        out(&format!("    {} ", pad(label, CLI_LABEL_W)));
        flush();
        if let Some(line) = answer(cap) {
            return line;
        }
    }
}

/// No echo; the line then shows a fixed run of dots, never the length.
pub fn ask_secret<const N: usize>(label: &str) -> Result<Locked<N>, InputError> {
    out(&format!("    {} ", pad(label, CLI_LABEL_W)));
    flush();
    let result = crate::tool::hidden_line(false);
    if !matches!(result, Err(InputError::Io(_) | InputError::Invalid)) {
        out(&format!("{}\n", g(Glyph::Secret).repeat(8)));
    }
    result
}

/// `ask_secret` for a password that already exists in a config: any bytes, as the
/// start prompt takes them (2.5.6 -setup accepted non-ASCII; DL-21).
pub fn ask_secret_legacy<const N: usize>(label: &str) -> Result<Locked<N>, InputError> {
    out(&format!("    {} ", pad(label, CLI_LABEL_W)));
    flush();
    let result = crate::tool::hidden_line(true);
    if !matches!(result, Err(InputError::Io(_) | InputError::Invalid)) {
        out(&format!("{}\n", g(Glyph::Secret).repeat(8)));
    }
    result
}

pub fn ask_yes(label: &str, dflt: bool) -> bool {
    loop {
        out(&format!(
            "    {label} {} ",
            if dflt { "(Y/n)" } else { "(y/N)" }
        ));
        flush();
        if let Some(line) = answer(16) {
            return !eof()
                && match line.as_bytes().first() {
                    None => dflt,
                    Some(c) => *c == b'y' || *c == b'Y',
                };
        }
    }
}

pub fn summary(title: &str) {
    let used = 3 + title.len() + 1; // " ─ title "
    let n = if CLI_W + 1 > used {
        CLI_W + 1 - used
    } else {
        3
    };
    out(&format!(
        "\n {} {title} {}\n",
        g(Glyph::Rule),
        g(Glyph::Rule).repeat(n)
    ));
}

pub fn skv(label: &str, value: &str) {
    out(&format!("   {} {value}\n", pad(label, CLI_SLABEL_W)));
}

/// "abcdefgh…wxyz=": a long key shortened for a summary line.
pub fn short(s: &str) -> String {
    if s.len() <= 16 {
        s.to_string()
    } else {
        let mut end = 8;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        let mut start = s.len() - 4;
        while !s.is_char_boundary(start) {
            start += 1;
        }
        format!("{}{}{}", &s[..end], g(Glyph::More), &s[start..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_match_is_raw_bytes_first_63() {
        assert!(names_utf8(b"en_US.UTF-8"));
        assert!(names_utf8(b"\xff\xfe.utf8"));
        let mut v = vec![b'x'; 59];
        v.extend_from_slice(b"utf8");
        assert!(names_utf8(&v));
        let mut v = vec![0xc3u8; 60];
        v.extend_from_slice(b"utf8");
        assert!(!names_utf8(&v));
        assert!(!names_utf8(b"C"));
    }

    #[test]
    fn short_stays_inside_byte_limits() {
        let more = g(Glyph::More);
        assert_eq!(short("1234567éabcdefghéxyz"), format!("1234567{more}xyz"));
        assert_eq!(short("123456789abcdefgh"), format!("12345678{more}efgh"));
    }

    /// The chunk `wrap` would cut first, by the same loop (CF2-2).
    #[test]
    fn forced_cut_keeps_characters_whole() {
        let text = "\u{e9}".repeat(CLI_W + 10);
        let p = text.as_bytes();
        let (mut take, mut chars) = (0usize, 0usize);
        while take < p.len() && chars < CLI_W {
            take += 1;
            while take < p.len() && (p[take] & 0xC0) == 0x80 {
                take += 1;
            }
            chars += 1;
        }
        assert!(text.is_char_boundary(take));
        assert_eq!(chars, CLI_W);
    }
}
