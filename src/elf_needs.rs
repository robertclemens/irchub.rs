//! Can this host run a gnu artifact?  Checked before anything is downloaded
//! (2.5.4, irchub docs/plans/2026-11-20_artifact_choice_plan.md §4a):
//! elf_needs.c in the C hub and bot, rule for rule.  Byte-identical in
//! irchub.rs and ircbot.rs.
//!
//! A manifest row's column 13 lists the libraries a gnu binary needs and the
//! symbol versions it requires from each, e.g.
//! `libssl.so.3@OPENSSL_3.0.0,libcurl.so.4@CURL_OPENSSL_4,libc.so.6@GLIBC_2.43`.
//! Each library is looked up where the loader would look ($LD_LIBRARY_PATH,
//! /etc/ld.so.conf and its includes, the standard and multiarch directories)
//! and its own ELF version-definition table (SHT_GNU_verdef) read: every
//! required version must be defined.  Reads only, bounded.  A library that
//! cannot be read or parsed counts as "not provided"; a needs LIST that cannot
//! be parsed (or is over 1024 bytes) decides nothing: `check` says yes and the
//! artifact's -selftest decides.

use std::io::{BufReader, Read, Seek, SeekFrom};

pub const EN_NAME_MAX: usize = 63;
pub const EN_DEFS_MAX: usize = 512;
const EN_DIRS_MAX: usize = 64;
const EN_DIR_MAX: usize = 255;
const EN_CONF_FILES: usize = 128;
const EN_FILE_MAX: u64 = 256 * 1024 * 1024;
const EN_SECT_MAX: u64 = 4096;
const EN_TABLE_MAX: u64 = 4 * 1024 * 1024; // verdef section; names are read one at a time
const SHT_GNU_VERDEF: u64 = 0x6fff_fffd;
const VER_FLG_BASE: u64 = 0x1;

// ---- Where the loader looks ------------------------------------------------

fn dir_add(ds: &mut Vec<String>, p: &str) {
    if p.is_empty() || p.len() > EN_DIR_MAX || !p.starts_with('/') || ds.len() >= EN_DIRS_MAX {
        return;
    }
    if !ds.iter().any(|d| d == p) {
        ds.push(p.to_string());
    }
}

/// Matching steps one pattern component may spend, directory entries read
/// and paths kept for one include pattern.
const EN_GLOB_STEPS: u32 = 20_000;
const EN_GLOB_ENTRIES: usize = 8192;
const EN_GLOB_PATHS: usize = 256;

/// One glob(3) bracket expression at the start of `pat` (`[abc]`, `[a-z]`,
/// `[!x]`, `[^x]`, `\x` escapes).  None when it is not closed: the `[` is
/// then an ordinary character, as in glob(3).  Else whether `c` matches and
/// how many pattern bytes the expression takes.
fn bracket(pat: &[u8], c: u8) -> Option<(bool, usize)> {
    let mut i = 1;
    let neg = matches!(pat.get(i), Some(b'!' | b'^'));
    if neg {
        i += 1;
    }
    let mut hit = false;
    let mut first = true;
    loop {
        let mut lo = *pat.get(i)?;
        if lo == b']' && !first {
            return Some((hit != neg, i + 1));
        }
        first = false;
        if lo == b'\\' {
            i += 1;
            lo = *pat.get(i)?;
        }
        i += 1;
        if pat.get(i) == Some(&b'-') && pat.get(i + 1).is_some_and(|&h| h != b']') {
            let mut hi = pat[i + 1];
            i += 2;
            if hi == b'\\' {
                hi = *pat.get(i)?;
                i += 1;
            }
            hit |= lo <= c && c <= hi;
        } else {
            hit |= lo == c;
        }
    }
}

/// Does `pat` hold a wildcard glob(3) would act on?
fn has_magic(pat: &[u8]) -> bool {
    let mut i = 0;
    while i < pat.len() {
        match pat[i] {
            b'*' | b'?' => return true,
            b'[' if bracket(&pat[i..], 0).is_some() => return true,
            b'\\' => i += 1,
            _ => {}
        }
        i += 1;
    }
    false
}

/// `*` `?` `[..]` match of one path component, with a step budget.
fn wild(pat: &[u8], s: &[u8], steps: &mut u32) -> bool {
    if *steps == 0 {
        return false;
    }
    *steps -= 1;
    match pat.first() {
        None => s.is_empty(),
        Some(b'*') => {
            let rest = &pat[1..];
            (0..=s.len()).any(|i| wild(rest, &s[i..], steps))
        }
        Some(b'?') => !s.is_empty() && wild(&pat[1..], &s[1..], steps),
        Some(b'[') => match (bracket(pat, s.first().copied().unwrap_or(0)), s.first()) {
            (Some((hit, n)), Some(_)) => hit && wild(&pat[n..], &s[1..], steps),
            (Some(_), None) => false,
            (None, _) => s.first() == Some(&b'[') && wild(&pat[1..], &s[1..], steps),
        },
        Some(b'\\') if pat.len() > 1 => {
            s.first() == Some(&pat[1]) && wild(&pat[2..], &s[1..], steps)
        }
        Some(a) => s.first() == Some(a) && wild(&pat[1..], &s[1..], steps),
    }
}

/// The literal text of a component without wildcards (backslashes removed).
fn unescape(c: &str) -> String {
    let mut out = String::new();
    let mut it = c.chars();
    while let Some(ch) = it.next() {
        if ch == '\\' {
            if let Some(n) = it.next() {
                out.push(n);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// An ld.so.conf `include` pattern expanded like glob(3) with no flags:
/// wildcards (`*`, `?`, `[..]`) in any component, a hidden name only when the
/// pattern starts with a dot, matches in sorted order.  Bounded: component
/// matching steps, directory entries read and paths kept all have limits, and
/// a pattern that runs over one yields what was found so far.
fn glob_bounded(pat: &str) -> Vec<String> {
    if !pat.starts_with('/') {
        return Vec::new();
    }
    let mut cur = vec![String::new()];
    let mut read = 0usize;
    for part in pat.split('/').filter(|p| !p.is_empty()) {
        let mut next = Vec::new();
        if !has_magic(part.as_bytes()) {
            let lit = unescape(part);
            next.extend(cur.iter().map(|d| format!("{d}/{lit}")));
        } else {
            'dirs: for d in &cur {
                let Ok(rd) = std::fs::read_dir(if d.is_empty() { "/" } else { d }) else {
                    continue;
                };
                let mut names = Vec::new();
                for e in rd.filter_map(Result::ok) {
                    read += 1;
                    if read > EN_GLOB_ENTRIES {
                        break 'dirs;
                    }
                    let Ok(n) = e.file_name().into_string() else {
                        continue;
                    };
                    let mut steps = EN_GLOB_STEPS;
                    if (!n.starts_with('.') || part.starts_with('.'))
                        && wild(part.as_bytes(), n.as_bytes(), &mut steps)
                    {
                        names.push(n);
                    }
                }
                names.sort();
                for n in names {
                    if next.len() >= EN_GLOB_PATHS {
                        break 'dirs;
                    }
                    next.push(format!("{d}/{n}"));
                }
            }
        }
        next.truncate(EN_GLOB_PATHS);
        cur = next;
        if cur.is_empty() {
            return cur;
        }
    }
    // A literal last component names a path that must exist (lstat).
    if pat
        .rsplit('/')
        .next()
        .is_some_and(|l| !has_magic(l.as_bytes()))
    {
        cur.retain(|p| std::fs::symlink_metadata(p).is_ok());
    }
    cur.sort();
    cur
}

/// One ld.so.conf file: a directory per line, "include <glob>" one level down
/// (a relative glob is taken from this file's directory).
fn conf_read(ds: &mut Vec<String>, path: &str, depth: u32, files: &mut usize) {
    if depth > 1 || *files >= EN_CONF_FILES {
        return;
    }
    *files += 1;
    let Ok(file) = std::fs::File::open(path) else {
        return;
    };
    let mut bytes = BufReader::new(file).bytes().fuse();
    loop {
        // Match C's 512-byte buffer, including NUL and any newline.
        let mut raw = [0u8; 512];
        let mut len = 0;
        for byte in bytes.by_ref() {
            let Ok(byte) = byte else {
                return;
            };
            if len < raw.len() {
                raw[len] = byte;
                len += 1;
            }
            if byte == b'\n' {
                break;
            }
        }
        if len == 0 {
            break;
        }
        if len >= raw.len() || raw[..len].contains(&0) {
            continue;
        }
        let Ok(raw) = std::str::from_utf8(&raw[..len]) else {
            continue;
        };
        let line = raw
            .split('#')
            .next()
            .unwrap_or("")
            .trim_start_matches([' ', '\t'])
            .split(['\r', '\n'])
            .next()
            .unwrap_or("")
            .trim_end_matches([' ', '\t']);
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("include")
            .filter(|r| r.starts_with([' ', '\t']))
        {
            let g = rest.trim_start_matches([' ', '\t']);
            // a relative pattern is taken from the including file's
            // directory, as ldconfig does (review 2026-12-13 EN-2)
            let pat = if g.starts_with('/') {
                Some(g.to_string())
            } else {
                path.rfind('/')
                    .filter(|_| !g.is_empty())
                    .map(|i| format!("{}/{g}", &path[..i]))
                    .filter(|p| p.len() <= EN_DIR_MAX)
            };
            if let Some(p) = pat {
                for f in glob_bounded(&p) {
                    conf_read(ds, &f, depth + 1, files);
                }
            }
            continue;
        }
        dir_add(ds, line);
    }
}

fn triplet() -> Option<&'static str> {
    let m = nix::sys::utsname::uname().ok()?;
    let m = m.machine().to_string_lossy().into_owned();
    match m.as_str() {
        "x86_64" => Some("x86_64-linux-gnu"),
        "aarch64" => Some("aarch64-linux-gnu"),
        "i686" | "i386" => Some("i386-linux-gnu"),
        a if a.starts_with("armv7") => Some("arm-linux-gnueabihf"),
        _ => None,
    }
}

fn dirs() -> Vec<String> {
    let mut ds = Vec::new();
    if let Ok(lp) = std::env::var("LD_LIBRARY_PATH") {
        for p in lp.split(':') {
            dir_add(&mut ds, p);
        }
    }
    let mut files = 0;
    conf_read(&mut ds, "/etc/ld.so.conf", 0, &mut files);
    if let Some(t) = triplet() {
        dir_add(&mut ds, &format!("/lib/{t}"));
        dir_add(&mut ds, &format!("/usr/lib/{t}"));
    }
    for d in ["/lib64", "/usr/lib64", "/lib", "/usr/lib"] {
        dir_add(&mut ds, d);
    }
    ds
}

/// A library name: [A-Za-z0-9._+-], no '/', 1..=EN_NAME_MAX.
fn soname_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= EN_NAME_MAX
        && !s.starts_with('.')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
}

/// en_find_lib(): where the loader would find `soname`, or None.
pub fn find_lib(soname: &str) -> Option<String> {
    if !soname_ok(soname) {
        return None;
    }
    find_in(&dirs(), soname)
}

/// `find_lib` over a search list built once by the caller (EN-2, C `en_find_in`).
fn find_in(dirs: &[String], soname: &str) -> Option<String> {
    dirs.iter().map(|d| format!("{d}/{soname}")).find(|p| {
        std::fs::metadata(p).is_ok_and(|m| m.is_file())
            && std::fs::File::open(p).is_ok()
            && arch_ok(p)
    })
}

/// ELF class (32/64-bit), data encoding and e_machine of a file, packed; 0 =
/// unreadable (C `en_arch_of`).
fn arch_of(path: &str) -> u32 {
    let mut h = [0u8; 20];
    let Ok(f) = std::fs::File::open(path) else {
        return 0;
    };
    if std::os::unix::fs::FileExt::read_exact_at(&f, &mut h, 0).is_err() || &h[..4] != b"\x7fELF" {
        return 0;
    }
    (u32::from(h[4]) << 16) | (u32::from(h[18]) | (u32::from(h[19]) << 8)) | (u32::from(h[5]) << 24)
}

/// ld.so skips a library built for another class or machine; so do we, or an
/// i386 libcurl on a multiarch box would read as provided (review EN-1).  An
/// unreadable header of ours or theirs does not exclude.
fn arch_ok(lib: &str) -> bool {
    static SELF_ARCH: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    let me = *SELF_ARCH.get_or_init(|| arch_of("/proc/self/exe"));
    let a = arch_of(lib);
    me == 0 || a == 0 || a == me
}

// ---- The version-definition table ------------------------------------------

fn le(b: &[u8], at: usize, n: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(n)?)?;
    Some(s.iter().rev().fold(0u64, |v, &x| (v << 8) | u64::from(x)))
}

fn read_at(f: &mut std::fs::File, off: u64, n: u64, fsize: u64) -> Option<Vec<u8>> {
    if off > fsize || n > fsize - off {
        return None;
    }
    let mut buf = vec![0u8; usize::try_from(n).ok()?];
    f.seek(SeekFrom::Start(off)).ok()?;
    f.read_exact(&mut buf).ok()?;
    Some(buf)
}

/// en_verdefs(): the version names `path` defines (its SHT_GNU_verdef, the
/// base entry left out), or None when it cannot be read as a little-endian
/// ELF.
pub fn verdefs(path: &str) -> Option<Vec<String>> {
    let mut f = std::fs::File::open(path).ok()?;
    let md = f.metadata().ok()?;
    let fsize = md.len();
    if !md.is_file() || !(64..=EN_FILE_MAX).contains(&fsize) {
        return None;
    }
    let eh = read_at(&mut f, 0, 64, fsize)?;
    if &eh[..4] != b"\x7fELF" || eh[5] != 1 {
        return None;
    }
    let is64 = match eh[4] {
        2 => true,
        1 => false,
        _ => return None,
    };
    let (shoff, shentsize, shnum) = if is64 {
        (le(&eh, 0x28, 8)?, le(&eh, 0x3A, 2)?, le(&eh, 0x3C, 2)?)
    } else {
        (le(&eh, 0x20, 4)?, le(&eh, 0x2E, 2)?, le(&eh, 0x30, 2)?)
    };
    if shentsize != if is64 { 64 } else { 40 } || shnum == 0 || shnum > EN_SECT_MAX {
        return None;
    }
    let sh = read_at(&mut f, shoff, shnum * shentsize, fsize)?;
    // Section i: (type, offset, size, link, info).
    let sect = |i: u64| -> Option<(u64, u64, u64, u64, u64)> {
        let b = usize::try_from(i * shentsize).ok()?;
        Some(if is64 {
            (
                le(&sh, b + 4, 4)?,
                le(&sh, b + 24, 8)?,
                le(&sh, b + 32, 8)?,
                le(&sh, b + 40, 4)?,
                le(&sh, b + 44, 4)?,
            )
        } else {
            (
                le(&sh, b + 4, 4)?,
                le(&sh, b + 16, 4)?,
                le(&sh, b + 20, 4)?,
                le(&sh, b + 24, 4)?,
                le(&sh, b + 28, 4)?,
            )
        })
    };
    let mut vdi = None;
    for i in 0..shnum {
        if sect(i)?.0 == SHT_GNU_VERDEF {
            vdi = Some(i);
            break;
        }
    }
    let Some(vdi) = vdi else {
        return Some(Vec::new()); // defines no versions
    };
    let (_, vdoff, vdsize, link, count) = sect(vdi)?;
    if link >= shnum || vdsize > EN_TABLE_MAX || count > EN_DEFS_MAX as u64 * 4 {
        return None;
    }
    let (_, stroff, strsize, _, _) = sect(link)?;
    if strsize == 0 || stroff > fsize || strsize > fsize - stroff {
        return None;
    }
    let vd = read_at(&mut f, vdoff, vdsize, fsize)?;
    // Verdef: version u16, flags u16, ndx u16, cnt u16, hash u32, aux u32,
    // next u32 (20 bytes); Verdaux: name u32, next u32.
    let mut out = Vec::new();
    let mut at: u64 = 0;
    for _ in 0..count {
        if vdsize < 20 || at > vdsize - 20 {
            return None;
        }
        let a = usize::try_from(at).ok()?;
        let (flags, cnt) = (le(&vd, a + 2, 2)?, le(&vd, a + 6, 2)?);
        let (aux, next) = (le(&vd, a + 12, 4)?, le(&vd, a + 16, 4)?);
        if cnt > 0 {
            if aux > vdsize - at || vdsize - at - aux < 8 {
                return None;
            }
            let name = le(&vd, usize::try_from(at + aux).ok()?, 4)?;
            if name >= strsize {
                return None;
            }
            // Just this name: up to EN_NAME_MAX + 1 bytes, never past the table.
            let take = (strsize - name).min(EN_NAME_MAX as u64 + 1);
            let s = read_at(&mut f, stroff + name, take, fsize)?;
            let nm = &s[..s.iter().position(|&c| c == 0).unwrap_or(0)];
            if flags & VER_FLG_BASE == 0
                && !nm.is_empty()
                && nm.len() <= EN_NAME_MAX
                && out.len() < EN_DEFS_MAX
            {
                out.push(String::from_utf8_lossy(nm).into_owned());
            }
        }
        if next == 0 {
            break;
        }
        if next > vdsize - at {
            return None;
        }
        at += next;
    }
    Some(out)
}

// ---- The check -------------------------------------------------------------

/// A version name: [A-Za-z0-9._], 1..=EN_NAME_MAX.
fn ver_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= EN_NAME_MAX
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_'))
}

/// en_check(): Ok when every library and version `needs` names is present
/// here (or `needs` is empty / "-", or cannot be parsed: then -selftest
/// decides); Err(why) at the first miss.
pub fn check(needs: &str) -> Result<(), String> {
    if needs.is_empty() || needs == "-" || needs.len() > 1024 {
        return Ok(());
    }
    let ds = dirs(); // the loader's search list, built once for the whole list (EN-2)
    for item in needs.split(',') {
        let (soname, vers) = match item.split_once('@') {
            Some((s, v)) => (s, Some(v)),
            None => (item, None),
        };
        if !soname_ok(soname) {
            return Ok(()); // unreadable: decide nothing
        }
        let Some(path) = find_in(&ds, soname) else {
            return Err(format!("{soname} (not found on this host)"));
        };
        let Some(vers) = vers.filter(|v| *v != "-") else {
            continue;
        };
        let defs = verdefs(&path).unwrap_or_default();
        for v in vers.split('+') {
            if !ver_ok(v) {
                break; // an unreadable version list: this library decides nothing (as C)
            }
            if !defs.iter().any(|d| d == v) {
                return Err(format!("{soname} with {v} (not provided by {path})"));
            }
        }
    }
    Ok(())
}

/// "2.43" vs "2.9": dot-separated parts compared as numbers.
fn glibc_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let p = |s: &str| {
        s.split('.')
            .map(|x| x.parse::<u64>().unwrap_or(0))
            .collect::<Vec<_>>()
    };
    p(a).cmp(&p(b))
}

/// en_glibc(): the highest GLIBC_x.y the host's libc.so.6 defines.
pub fn glibc() -> Option<String> {
    let path = find_lib("libc.so.6")?;
    verdefs(&path)?
        .into_iter()
        .filter_map(|v| v.strip_prefix("GLIBC_").map(str::to_string))
        .filter(|v| {
            v.starts_with(|c: char| c.is_ascii_digit())
                && v.bytes().all(|c| c.is_ascii_digit() || c == b'.')
        })
        .max_by(|a, b| glibc_cmp(a, b))
}

#[cfg(test)]
mod tests {

    #[test]
    fn include_glob_matches_like_glob3() {
        let root = nix::unistd::mkdtemp(&std::env::temp_dir().join("glob-XXXXXX")).unwrap();
        let r = root.to_str().unwrap();
        for d in ["a1/conf.d", "a2/conf.d", "b1/conf.d", "a1/.hid"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        for f in [
            "a1/conf.d/x.conf",
            "a2/conf.d/y.conf",
            "b1/conf.d/z.conf",
            "a1/conf.d/.h.conf",
        ] {
            std::fs::write(root.join(f), "").unwrap();
        }
        let got = |p: &str| glob_bounded(&format!("{r}/{p}"));
        let at = |l: &[&str]| l.iter().map(|x| format!("{r}/{x}")).collect::<Vec<_>>();
        assert_eq!(
            got("a?/conf.d/*.conf"),
            at(&["a1/conf.d/x.conf", "a2/conf.d/y.conf"])
        );
        assert_eq!(
            got("[ab]1/conf.d/*.conf"),
            at(&["a1/conf.d/x.conf", "b1/conf.d/z.conf"])
        );
        assert_eq!(got("[!a]*/conf.d/*.conf"), at(&["b1/conf.d/z.conf"]));
        assert_eq!(got("a1/conf.d/.*.conf"), at(&["a1/conf.d/.h.conf"]));
        assert_eq!(got("*/conf.d/x.conf"), at(&["a1/conf.d/x.conf"]));
        assert_eq!(got("a1/conf.d/x.conf"), at(&["a1/conf.d/x.conf"]));
        assert!(got("a1/conf.d/nope.conf").is_empty());
        assert!(glob_bounded("relative/*").is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn glob_matcher_is_bounded() {
        let mut steps = EN_GLOB_STEPS;
        assert!(wild(b"[a-c]x*", b"bxyz", &mut steps));
        assert!(wild(b"[", b"[", &mut EN_GLOB_STEPS.clone()));
        assert!(wild(b"\\*a", b"*a", &mut EN_GLOB_STEPS.clone()));
        let pat = format!("{}b", "*a".repeat(60));
        let name = "a".repeat(200);
        let mut steps = EN_GLOB_STEPS;
        assert!(!wild(pat.as_bytes(), name.as_bytes(), &mut steps));
        assert_eq!(steps, 0);
    }

    #[test]
    fn version_definition_requires_a_nul() {
        let root = nix::unistd::mkdtemp(&std::env::temp_dir().join("verdef-XXXXXX")).unwrap();
        let file = root.join("lib.so");
        // Minimal LE ELF64 with a verdef section, one aux record and a string table.
        let mut elf = vec![0u8; 220];
        elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[40] = 64;
        elf[58] = 64;
        elf[60] = 2;
        elf[68..72].copy_from_slice(&SHT_GNU_VERDEF.to_le_bytes()[..4]);
        elf[88] = 192;
        elf[96] = 28;
        elf[104] = 1;
        elf[108] = 1;
        elf[152] = 220;
        elf[198] = 1;
        elf[204] = 20;
        for (name, expected) in [(b"VER".as_slice(), vec![]), (b"VER\0", vec!["VER"])] {
            elf[160] = name.len() as u8;
            let mut data = elf.clone();
            data.extend_from_slice(name);
            std::fs::write(&file, data).unwrap();
            assert_eq!(verdefs(file.to_str().unwrap()).unwrap(), expected);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    use super::*;

    #[test]
    fn bounded_conf_lines() {
        let base = std::env::var_os("CARGO_TARGET_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target"))
            .join("bounded-conf-test");
        std::fs::create_dir_all(&base).unwrap();
        let conf = base.join("ld.so.conf");
        std::fs::write(base.join("tail.conf"), "/included-tail\n").unwrap();
        let check = |data: &[u8], expected: &[&str]| {
            std::fs::write(&conf, data).unwrap();
            let mut ds = Vec::new();
            let mut files = 0;
            conf_read(&mut ds, conf.to_str().unwrap(), 0, &mut files);
            assert_eq!(ds, expected);
        };
        for tail in [
            b"/tail\n/valid\n".as_slice(),
            b"include tail.conf\n/valid\n",
        ] {
            let mut data = vec![b'x'; 511];
            data.extend_from_slice(tail);
            check(&data, &["/valid"]);
        }
        check(b"/before\n/bad\xff\n/after\n", &["/before", "/after"]);
        check(b"/before\n/bad\0extra\n/after\n", &["/before", "/after"]);
        check("/café\n".as_bytes(), &["/café"]);
        check(b"/valid", &["/valid"]);
        let mut data = b"/before\n".to_vec();
        data.extend(std::iter::repeat_n(b'x', 1024 * 1024));
        check(&data, &["/before"]);
        for newline in [false, true] {
            for length in [510, 511, 512] {
                let mut data = b"/boundary".to_vec();
                data.resize(length, b' ');
                if newline {
                    data.push(b'\n');
                }
                let expected: &[&str] = if data.len() <= 511 {
                    &["/boundary"]
                } else {
                    &[]
                };
                check(&data, expected);
            }
        }
        std::fs::remove_dir_all(base).unwrap();
    }

    /// EN-2: an `include` with a relative pattern is taken from the including
    /// file's directory, as ldconfig does; an absolute one as written.
    #[test]
    fn relative_include_from_the_files_dir() {
        let base = format!("{}/target/en2-test", env!("CARGO_MANIFEST_DIR"));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(format!("{base}/conf.d")).unwrap();
        std::fs::write(
            format!("{base}/ld.so.conf"),
            format!("include conf.d/*.conf\ninclude {base}/abs.conf\n/opt/top\n"),
        )
        .unwrap();
        std::fs::write(format!("{base}/conf.d/a.conf"), "/opt/rel-a\n").unwrap();
        std::fs::write(format!("{base}/conf.d/b.conf"), "/opt/rel-b # c\n").unwrap();
        std::fs::write(format!("{base}/abs.conf"), "/opt/abs\n").unwrap();
        let mut ds = Vec::new();
        let mut files = 0;
        conf_read(&mut ds, &format!("{base}/ld.so.conf"), 0, &mut files);
        assert_eq!(ds, ["/opt/rel-a", "/opt/rel-b", "/opt/abs", "/opt/top"]);
        let _ = std::fs::remove_dir_all(&base);
    }
}
