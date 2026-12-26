//! hub_log(): the size-capped, inode-checked HUB_LOG_FILE, and the level
//! filters that gate it.
//!
//! Log arguments routinely carry pre-authentication network input (a claimed
//! bot UUID, a peer name), so every byte an attacker could use to forge or
//! garble the log is made inert: control bytes and invalid UTF-8 become
//! `\xHH`, and a newline inside a message is followed by an indent so it can
//! never start a line that looks like a fresh "[timestamp]" entry.  Only the
//! message's final newline is kept as is.
//!
//! A line has two sinks, each with its own level: the log file (`log_level`)
//! and the SSH consoles' in-memory ring (`console_log_level`).  A line is
//! formatted when either wants it; `hub_log_at` then writes it to each sink
//! whose level is at least the line's.  A bare `hub_log` counts as LOG_ERROR:
//! written at every level but LOG_NONE.
//!
//! The C hub read the levels off the global `g_state`; here the same fields
//! live in the logger and are pushed to it whenever the config load or an
//! admin command changes them, so every call site stays a plain macro.

use std::cell::RefCell;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use crate::consts::*;

struct LogState {
    /// False until main() has built the hub state — mirrors `g_state` being
    /// NULL, which makes the level macros no-ops but still lets a bare
    /// hub_log() through.
    attached: bool,
    /// The file's level.
    level: i32,
    /// The console log ring's level.
    console_level: i32,
    max_size: i64,
    file: Option<File>,
    /// HM-10 (review 2026-12-13, C g_log_size / g_log_checked): bytes in the
    /// file as far as we know, and when the path and size were last checked
    /// (at most once a second; between checks the cap counts what we write).
    size: i64,
    checked: i64,
}

thread_local! {
    static LOG: RefCell<LogState> = const {
        RefCell::new(LogState {
            attached: false,
            level: HUB_DEFAULT_LOG_LEVEL,
            console_level: HUB_DEFAULT_CONSOLE_LOG_LEVEL,
            max_size: HUB_LOG_FILE_SIZE,
            file: None,
            size: 0,
            checked: 0,
        })
    };
}

/// Mark the hub state as live (g_state = &state) with its initial settings.
pub fn attach(level: i32, console_level: i32, max_size: i64) {
    LOG.with_borrow_mut(|l| {
        l.attached = true;
        l.level = level;
        l.console_level = console_level;
        l.max_size = max_size;
    });
}

/// The file's and the console log ring's level.
pub fn set_levels(level: i32, console_level: i32) {
    LOG.with_borrow_mut(|l| {
        l.level = level;
        l.console_level = console_level;
    });
}

pub fn set_max_size(max_size: i64) {
    LOG.with_borrow_mut(|l| l.max_size = max_size);
}

/// The level a `hub_log_*` macro tests — the higher of the two sinks' —
/// or LOG_NONE while g_state is NULL.
pub fn level() -> i32 {
    LOG.with_borrow(|l| {
        if l.attached {
            l.level.max(l.console_level)
        } else {
            LOG_NONE
        }
    })
}

/// Close the log file (shutdown).
pub fn close() {
    LOG.with_borrow_mut(|l| l.file = None);
}

/// Open HUB_LOG_FILE at 0600.  O_CREAT with an explicit mode rather than a
/// plain append open, so the mode never depends on the caller's umask, and
/// the permissions of a file that already exists with looser ones are
/// tightened — mode only applies on creation.  The handle is used only if it
/// is a regular file with mode 0600 (or made so); a truncating open empties
/// it only after that check, so a FIFO, device or a file of someone else's
/// is never written to or cut.  Silent on failure: the logger must not log
/// about itself.
fn open_log(truncate: bool) -> Option<File> {
    match open_log_err(HUB_LOG_FILE, truncate) {
        Ok(f) => Some(f),
        Err(code) => {
            log_refused(code);
            None
        }
    }
}

/// The refusal stays (a symlinked or foreign log is never followed); it is
/// said once on stderr, the logger itself cannot log about it.
fn log_refused(code: i32) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static SAID: AtomicBool = AtomicBool::new(false);
    if SAID.swap(true, Ordering::Relaxed) {
        return;
    }
    eprintln!("{}", refused_text(HUB_LOG_FILE, code));
}

/// The one line of the refusal (C `hub_log_refused`).
fn refused_text(path: &str, code: i32) -> String {
    format!(
        "[WARN] {path}: cannot be used as the log (a symlink, not a regular file, or not \
         writable: {}); logging is off until it is removed",
        strerror(code)
    )
}

/// strerror(code): the system's words, without the "(os error N)" Rust adds.
fn strerror(code: i32) -> String {
    let t = std::io::Error::from_raw_os_error(code).to_string();
    match t.rfind(" (os error ") {
        Some(i) => t[..i].to_string(),
        None => t,
    }
}

/// The open and the handle checks; the error is an errno.
fn open_log_err(path: &str, truncate: bool) -> Result<File, i32> {
    // O_NONBLOCK: a FIFO in the log's place must not block the open.
    let f = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags((nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK).bits())
        .open(path)
        .map_err(|e| e.raw_os_error().unwrap_or(libc_einval()))?;
    log_handle_check(&f, truncate)?;
    Ok(f)
}

fn libc_einval() -> i32 {
    nix::errno::Errno::EINVAL as i32
}

/// The log is tried once before the hub detaches (stderr is the terminal
/// still): a refusal is said then, once.
pub fn probe() {
    drop(open_log(false));
}

/// True when `f` is a regular file at mode 0600 (tightened if need be); a
/// truncating caller has it emptied here, after the checks.
#[cfg(test)]
fn log_handle_ok(f: &File, truncate: bool) -> bool {
    log_handle_check(f, truncate).is_ok()
}

fn log_handle_check(f: &File, truncate: bool) -> Result<(), i32> {
    let err = |e: std::io::Error| e.raw_os_error().unwrap_or(libc_einval());
    let md = f.metadata().map_err(err)?;
    if !md.is_file() {
        return Err(libc_einval());
    }
    if md.mode() & 0o777 != 0o600 {
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(err)?;
    }
    if truncate {
        f.set_len(0).map_err(err)?;
    }
    Ok(())
}

use std::os::unix::fs::PermissionsExt;

fn local_time_str() -> String {
    // `cstr::now`, not the system clock: the clock-step test hook is in it
    // (C logs through the hooked time()).
    let zoned = match jiff::Timestamp::from_second(crate::cstr::now()) {
        Ok(t) => t.to_zoned_datetime(jiff::tz::TimeZone::system()),
        Err(_) => jiff::ZonedDateTime::now(),
    };
    zoned.strftime("%Y-%m-%d %H:%M:%S").to_string()
}

/// Length of the valid UTF-8 sequence starting at `p`, or 0 when the bytes
/// there are not one (overlong, surrogate, > U+10FFFF, cut short).
fn utf8_len(p: &[u8]) -> usize {
    let (len, min, mut cp) = match p[0] {
        0xC2..=0xDF => (2usize, 0x80u32, u32::from(p[0] & 0x1F)),
        0xE0..=0xEF => (3, 0x800, u32::from(p[0] & 0x0F)),
        0xF0..=0xF4 => (4, 0x10000, u32::from(p[0] & 0x07)),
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

/// hub_log_write_sanitized().
fn sanitize(p: &[u8]) -> String {
    let mut out = String::with_capacity(p.len() + 8);
    let mut i = 0;
    while i < p.len() {
        let c = p[i];
        if c == b'\n' {
            out.push('\n');
            if i + 1 < p.len() {
                out.push_str("    ");
            }
            i += 1;
        } else if c == b'\t' || (0x20..0x7F).contains(&c) {
            out.push(c as char);
            i += 1;
        } else if c >= 0x80 {
            let ul = utf8_len(&p[i..]);
            if ul > 0 {
                out.push_str(std::str::from_utf8(&p[i..i + ul]).unwrap_or("?"));
                i += ul;
            } else {
                out.push_str(&format!("\\x{c:02X}"));
                i += 1;
            }
        } else {
            out.push_str(&format!("\\x{c:02X}"));
            i += 1;
        }
    }
    out
}

/// hub_log(): one already-formatted message (its trailing newline included,
/// as in the C call sites), at LOG_ERROR.
pub fn hub_log(msg: &str) {
    hub_log_bytes_at(LOG_ERROR, msg.as_bytes());
}

/// hub_log_at(): a message the `hlog_*!` macros have already filtered and
/// tagged; `level` only picks the sinks.
pub fn hub_log_at(level: i32, msg: &str) {
    hub_log_bytes_at(level, msg.as_bytes());
}

/// hub_log() for a line that carries raw, attacker-controlled bytes.
///
/// The C passed such a line to `hub_log` as a `char *` and let the sanitizer
/// render whatever was in it.  Rust protocol text is `String`, and the
/// `from_utf8_lossy` at the boundary has already replaced anything invalid
/// with U+FFFD — which is valid UTF-8, so the sanitizer passes it through and
/// the log no longer shows what was actually received.  This takes the bytes
/// as they arrived, so a lone `0xFF` still reads `\xFF` in the log.
///
/// `level` is the LOG_* level the line belongs to: it is filtered and tagged
/// exactly as the `hlog_*!` macros do it (the C call sites are
/// `hub_log_debug`/`hub_log_warning` with a `%s` for the raw bytes).
pub fn hub_log_with_raw(level: i32, prefix: &str, raw: &[u8], suffix: &str) {
    let tag = match level {
        LOG_ERROR => "[ERROR] ",
        LOG_WARNING => "[WARNING] ",
        LOG_INFO => "[INFO] ",
        _ => "[DEBUG] ",
    };
    if self::level() < level {
        return;
    }
    let prefix = format!("{tag}{prefix}");
    let mut line = Vec::with_capacity(prefix.len() + raw.len() + suffix.len());
    line.extend_from_slice(prefix.as_bytes());
    line.extend_from_slice(raw);
    line.extend_from_slice(suffix.as_bytes());
    hub_log_bytes_at(level, &line);
}

/// The byte-level writer all of the above funnel into.
pub fn hub_log_bytes_at(level: i32, msg: &[u8]) {
    // Which sinks take a line at this level.  Before attach() (early
    // startup) only the file does, as it always did.
    let (to_file, to_ring) = LOG.with_borrow(|l| {
        (
            !l.attached || l.level >= level,
            l.attached && l.console_level >= level,
        )
    });
    if !to_file && !to_ring {
        return;
    }
    let time_buf = local_time_str();
    if to_file {
        file_write(&time_buf, msg);
    }
    if to_ring {
        // The SSH consoles' log view reads the same lines from memory; the
        // ring is fed whether or not the file could be written.
        let mut line = Vec::with_capacity(msg.len() + 24);
        line.push(b'[');
        line.extend_from_slice(time_buf.as_bytes());
        line.extend_from_slice(b"] ");
        line.extend_from_slice(msg);
        crate::console::log_append(level, &line);
        crate::crypto::wipe(&mut line); // log args can hold key material
    }
}

/// The file sink: the size-capped, inode-checked HUB_LOG_FILE.  Returns
/// without writing when the file cannot be opened.
fn file_write(time_buf: &str, msg: &[u8]) {
    LOG.with_borrow_mut(|l| {
        let now = crate::cstr::now();
        // HM-10: the path/inode and size checks run at most once a second.
        // The per-line flush stays: the log is read live, and a crash keeps
        // every line written before it.
        if l.file.is_some() && now != l.checked {
            l.checked = now;
            // Does the path still point at the same inode as the open handle?
            // A plain existence check misses a file that was deleted and
            // recreated: the old handle would go on writing to the unlinked
            // inode while the path belongs to a different file.
            let f = l.file.as_ref().expect("checked above");
            match (std::fs::metadata(HUB_LOG_FILE), f.metadata()) {
                (Ok(p), Ok(h)) if p.ino() == h.ino() && p.dev() == h.dev() => {
                    l.size = h.len() as i64; // truncated from outside, say
                }
                _ => l.file = None,
            }
        }
        if l.file.is_none() {
            l.file = open_log(false);
            l.size = l
                .file
                .as_ref()
                .and_then(|f| f.metadata().ok())
                .map_or(0, |m| m.len() as i64);
            l.checked = now;
        }
        if l.file.is_none() {
            return;
        }

        let max_size = if l.max_size > 0 {
            l.max_size
        } else {
            HUB_LOG_FILE_SIZE
        };
        if l.size >= max_size {
            l.file = open_log(true);
            let Some(f) = &mut l.file else { return };
            let note = format!("[{time_buf}] Log file truncated (size limit reached)\n");
            if f.write_all(note.as_bytes())
                .and_then(|_| f.flush())
                .is_err()
            {
                l.file = None;
                return;
            }
            l.size = note.len() as i64;
            // The line that tripped the cap is kept, after the notice.
        }

        let line = format!("[{time_buf}] {}", sanitize(msg));
        let Some(f) = &mut l.file else { return };
        if f.write_all(line.as_bytes())
            .and_then(|_| f.flush())
            .is_err()
        {
            l.file = None;
            return;
        }
        l.size += line.len() as i64;
    });
}

/// hub_log(...) with format!.  The message keeps the caller's trailing
/// newline, exactly as the C format strings carry it.
#[macro_export]
macro_rules! hlog {
    ($($arg:tt)*) => { $crate::logging::hub_log(&format!($($arg)*)) };
}

/// The level-filtered variants (hub_log_error / _warning / _info / _debug).
/// The tag is glued on by the macro, as the C string-literal concatenation
/// did.
#[macro_export]
macro_rules! hlog_error {
    ($($arg:tt)*) => {
        if $crate::logging::level() >= $crate::consts::LOG_ERROR {
            $crate::logging::hub_log_at(
                $crate::consts::LOG_ERROR,
                &format!("[ERROR] {}", format!($($arg)*)),
            );
        }
    };
}

#[macro_export]
macro_rules! hlog_warning {
    ($($arg:tt)*) => {
        if $crate::logging::level() >= $crate::consts::LOG_WARNING {
            $crate::logging::hub_log_at(
                $crate::consts::LOG_WARNING,
                &format!("[WARNING] {}", format!($($arg)*)),
            );
        }
    };
}

#[macro_export]
macro_rules! hlog_info {
    ($($arg:tt)*) => {
        if $crate::logging::level() >= $crate::consts::LOG_INFO {
            $crate::logging::hub_log_at(
                $crate::consts::LOG_INFO,
                &format!("[INFO] {}", format!($($arg)*)),
            );
        }
    };
}

#[macro_export]
macro_rules! hlog_debug {
    ($($arg:tt)*) => {
        if $crate::logging::level() >= $crate::consts::LOG_DEBUG {
            $crate::logging::hub_log_at(
                $crate::consts::LOG_DEBUG,
                &format!("[DEBUG] {}", format!($($arg)*)),
            );
        }
    };
}

/// Record a fatal panic in HUB_LOG_FILE before the process goes down — the
/// job the C hub's crash left to the core dump it deliberately disabled.
pub fn install_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let what = info.to_string().replace(['\r', '\n'], " ");
        let cut = crate::cstr::trunc(&what, 400).to_string();
        hub_log(&format!("[FATAL] {cut} - hub terminating.\n"));
        prev(info);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A symlink or a non-regular file is still refused (nothing followed), with
    /// the C text; the refusal says what the system said.
    #[test]
    fn refused_log_is_named() {
        let dir = std::env::temp_dir().join(format!("logr{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("real");
        std::fs::write(&target, "x").unwrap();
        let link = dir.join("log");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = open_log_err(link.to_str().unwrap(), false).unwrap_err();
        assert_eq!(err, nix::errno::Errno::ELOOP as i32);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "x");
        assert_eq!(
            refused_text("./.irchub.log", err),
            "[WARN] ./.irchub.log: cannot be used as the log (a symlink, not a regular file, or \
             not writable: Too many levels of symbolic links); logging is off until it is removed"
        );
        // a directory in the log's place: EINVAL, as C sets for a non-regular file
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let err = open_log_err(sub.to_str().unwrap(), false).unwrap_err();
        assert!(err == nix::errno::Errno::EISDIR as i32 || err == nix::errno::Errno::EINVAL as i32);
        // a plain file opens
        assert!(open_log_err(target.to_str().unwrap(), false).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_handle_must_be_a_regular_file() {
        let dir = std::env::temp_dir().join(format!("logh{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Not a regular file: refused, whatever the mode.
        let d = File::open(&dir).unwrap();
        assert!(!log_handle_ok(&d, false));
        assert!(!log_handle_ok(&d, true));
        // A regular file with loose permissions is tightened; truncation
        // happens only once the checks passed.
        let path = dir.join("log");
        std::fs::write(&path, "old\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let f = OpenOptions::new().append(true).open(&path).unwrap();
        assert!(log_handle_ok(&f, false));
        assert_eq!(f.metadata().unwrap().mode() & 0o777, 0o600);
        assert_eq!(f.metadata().unwrap().len(), 4);
        assert!(log_handle_ok(&f, true));
        assert_eq!(f.metadata().unwrap().len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitize_neutralizes_forged_lines() {
        assert_eq!(sanitize(b"plain\n"), "plain\n");
        // An embedded newline cannot start a line that looks like an entry.
        assert_eq!(sanitize(b"a\n[2020] fake\n"), "a\n    [2020] fake\n");
        assert_eq!(sanitize(b"bell\x07\n"), "bell\\x07\n");
        assert_eq!(sanitize("caf\u{e9}\n".as_bytes()), "caf\u{e9}\n");
        assert_eq!(sanitize(b"tab\there\n"), "tab\there\n");
    }

    /// The shape the pre-auth bot-UUID path must produce: CR escaped, the
    /// smuggled newline indented so it cannot forge an entry, and SOH / ESC /
    /// a lone 0xFF written as \xHH rather than swallowed.
    #[test]
    fn sanitize_renders_hostile_preauth_bytes() {
        let raw = b"tnlog\r\n[2026-01-01 00:00:00] [HUB] FORGED\x01\x1b[31m\xff";
        let out = sanitize(raw);
        assert!(out.contains("tnlog\\x0D"));
        assert!(out.contains("\\x01\\x1B[31m\\xFF"), "{out}");
        assert!(out.contains("\n    [2026-01-01 00:00:00] [HUB] FORGED"));
        // Nothing raw survives that could start or garble a line.
        assert!(!out.contains('\r'));
        assert!(!out.chars().any(|c| (c as u32) < 0x20 && c != '\n'));
        // A lossy UTF-8 conversion would have lost the 0xFF to U+FFFD.
        assert!(!out.contains('\u{FFFD}'));
    }

    #[test]
    fn utf8_len_rejects_malformed() {
        assert_eq!(utf8_len(&[0xC3, 0xA9]), 2);
        assert_eq!(utf8_len(&[0xC0, 0x80]), 0); // overlong
        assert_eq!(utf8_len(&[0xED, 0xA0, 0x80]), 0); // surrogate
        assert_eq!(utf8_len(&[0xC3]), 0); // cut short
    }
}
