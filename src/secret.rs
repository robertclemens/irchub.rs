//! Fixed-size secret buffers: heap-pinned, mlock'd where the OS allows it,
//! and wiped on drop.
//!
//! hub_state_t is ~8 MB (bots[] alone is 6.8 MB of public config entries), so
//! the C hub could not mlock it wholesale the way ircbot does; it locked only
//! the fields that are actually secret.  Here each long-lived secret (the
//! config-file password and the hub's two private key halves) sits in its own
//! [`Locked`] buffer: the heap address never moves, so the lock covers it for
//! its whole life and no stale copy is left behind by a move.
//!
//! Threat model, unchanged from the C hub: mlock prevents swap-file and
//! hibernate leaks.  A root process with ptrace or /proc/<pid>/mem access CAN
//! still read these while the hub runs -- unavoidable without hardware-backed
//! key storage.  The real defences are OS-level: ptrace_scope, process
//! isolation, and filesystem permissions on the config file itself.

use zeroize::Zeroize;

pub struct Locked<const N: usize> {
    // Declared first so it drops first: unlock, then the wiped buffer is freed.
    _guard: Option<region::LockGuard>,
    lock_err: Option<String>,
    buf: Box<[u8; N]>,
}

impl<const N: usize> Locked<N> {
    pub fn new() -> Self {
        let buf = Box::new([0u8; N]);
        // Miri cannot call mlock (a foreign function): unlocked under it
        #[cfg(not(miri))]
        let (guard, lock_err) = match region::lock(buf.as_ptr(), N) {
            Ok(g) => (Some(g), None),
            Err(e) => (None, Some(e.to_string())),
        };
        #[cfg(miri)]
        let (guard, lock_err) = (None, None);
        Locked {
            _guard: guard,
            lock_err,
            buf,
        }
    }

    /// Why the mlock failed (None when locked, or under Miri).
    pub fn lock_error(&self) -> Option<&str> {
        self.lock_err.as_deref()
    }

    pub fn is_locked(&self) -> bool {
        self._guard.is_some()
    }

    pub fn get(&self) -> &[u8; N] {
        &self.buf
    }

    pub fn set(&mut self, src: &[u8; N]) {
        self.buf.copy_from_slice(src);
    }

    pub fn wipe(&mut self) {
        self.buf.zeroize();
    }

    pub fn is_zero(&self) -> bool {
        self.buf.iter().all(|&b| b == 0)
    }

    /// NUL-terminated text stored in the buffer (the config password), cut at a
    /// character so [`Locked::as_str`] always reads it back whole.
    pub fn set_str(&mut self, s: &str) {
        self.wipe();
        let mut n = s.len().min(N.saturating_sub(1));
        while n > 0 && !s.is_char_boundary(n) {
            n -= 1;
        }
        self.buf[..n].copy_from_slice(&s.as_bytes()[..n]);
    }

    /// The stored text read in place: no copy of the secret is made (2.5.6;
    /// it was a wiped-on-drop String per use).
    pub fn as_str(&self) -> &str {
        let n = self.buf.iter().position(|&b| b == 0).unwrap_or(N);
        std::str::from_utf8(&self.buf[..n]).unwrap_or("")
    }
}

impl<const N: usize> Default for Locked<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Drop for Locked<N> {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

/// One line from stdin, its line ending dropped, cut to `cap`-1 bytes at a
/// character (C `fgets` + drain).  None at end of input, or on a line that
/// is not UTF-8 (what `read_line` treated as an error).
///
/// Read a byte at a time straight from fd 0 into a buffer sized up front:
/// std's `Stdin` keeps an 8 KiB buffer that would hold a typed or piped
/// password after the read, out of reach of any wipe, and a growing String
/// frees its old allocation unwiped (2.5.6; C: `setvbuf(stdin, _IONBF)`).
/// Every prompt reads through here, so no buffered read ever runs ahead of
/// it on the same stream.
pub fn stdin_line(cap: usize) -> Option<zeroize::Zeroizing<String>> {
    stdin_line_fit(cap).map(|(line, _)| line)
}

/// [`stdin_line`] plus whether the line fit `cap`-1 bytes (CF2-1: a password
/// prompt refuses an over-long answer instead of using its cut start; C
/// `read_line` / `flush_stdin_if_needed` return the same).
pub fn stdin_line_fit(cap: usize) -> Option<(zeroize::Zeroizing<String>, bool)> {
    use std::os::fd::AsFd;
    let stdin = std::io::stdin();
    let keep = cap.saturating_sub(1);
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(keep));
    let mut any = false;
    let mut fit = true;
    let mut b = [0u8; 1];
    loop {
        match nix::unistd::read(stdin.as_fd(), &mut b) {
            Ok(0) => break,
            Ok(_) => {
                any = true;
                if b[0] == b'\n' {
                    break;
                }
                if buf.len() < keep {
                    buf.push(b[0]);
                } else if b[0] != b'\r' {
                    fit = false;
                }
            }
            Err(nix::errno::Errno::EINTR) => {}
            Err(_) => break,
        }
    }
    b.zeroize();
    if !any {
        return None;
    }
    if let Some(r) = buf.iter().position(|&c| c == b'\r') {
        buf[r..].zeroize();
        buf.truncate(r);
    }
    // A cut inside a character: back off to its start (the C cut does too).
    let valid = match std::str::from_utf8(&buf) {
        Ok(_) => buf.len(),
        Err(e) if e.error_len().is_none() => e.valid_up_to(),
        Err(_) => return None,
    };
    buf[valid..].zeroize();
    buf.truncate(valid);
    // Moves the buffer (no copy); it is valid UTF-8 by now.
    String::from_utf8(std::mem::take(&mut *buf))
        .ok()
        .map(|l| (zeroize::Zeroizing::new(l), fit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_str_cuts_at_a_character_and_as_str_reads_it_in_place() {
        let mut l: Locked<6> = Locked::new();
        l.set_str("abcd\u{e9}"); // 4 + 2 bytes: 5 fit, the é would split
        assert_eq!(l.as_str(), "abcd");
        l.set_str("pw");
        assert_eq!(l.as_str(), "pw");
        assert!(l.get()[2..].iter().all(|&b| b == 0));
    }
}
