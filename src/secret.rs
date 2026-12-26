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
    buf: Box<[u8]>,
    offset: usize,
}

impl<const N: usize> Locked<N> {
    pub fn new() -> Self {
        Self::from_buffer(Box::new([0u8; N]), 0)
    }

    /// Give independently dropped password copies disjoint locked pages.
    #[cfg(not(miri))]
    pub fn new_isolated() -> Self {
        let page = region::page::size();
        let buf = vec![0; N.next_multiple_of(page) + page - 1].into_boxed_slice();
        let offset = buf.as_ptr().align_offset(page);
        Self::from_buffer(buf, offset)
    }

    #[cfg(miri)]
    pub fn new_isolated() -> Self {
        Self::new()
    }

    fn from_buffer(buf: Box<[u8]>, offset: usize) -> Self {
        let mut value = Self {
            _guard: None,
            lock_err: None,
            buf,
            offset,
        };
        value.relock();
        value
    }

    /// Why the mlock failed (None when locked, or under Miri).
    pub fn lock_error(&self) -> Option<&str> {
        self.lock_err.as_deref()
    }

    pub fn is_locked(&self) -> bool {
        self._guard.is_some()
    }

    pub fn get(&self) -> &[u8; N] {
        self.buf[self.offset..self.offset + N]
            .try_into()
            .expect("fixed secret length")
    }

    pub fn set(&mut self, src: &[u8; N]) {
        self.as_mut_bytes().copy_from_slice(src);
    }

    pub fn wipe(&mut self) {
        self.as_mut_bytes().zeroize();
    }

    pub fn is_zero(&self) -> bool {
        self.get().iter().all(|&b| b == 0)
    }

    pub fn as_bytes(&self) -> &[u8] {
        let n = self.get().iter().position(|&b| b == 0).unwrap_or(N);
        &self.get()[..n]
    }

    pub fn set_bytes(&mut self, src: &[u8]) {
        self.wipe();
        let n = src.len().min(N.saturating_sub(1));
        self.as_mut_bytes()[..n].copy_from_slice(&src[..n]);
    }

    pub fn as_mut_bytes(&mut self) -> &mut [u8; N] {
        (&mut self.buf[self.offset..self.offset + N])
            .try_into()
            .expect("fixed secret length")
    }

    /// Memory locks are lost across daemonization.
    #[cfg(not(miri))]
    pub fn relock(&mut self) {
        self._guard = None;
        match region::lock(self.get().as_ptr(), N) {
            Ok(guard) => {
                self._guard = Some(guard);
                self.lock_err = None;
            }
            Err(err) => self.lock_err = Some(err.to_string()),
        }
    }

    #[cfg(miri)]
    pub fn relock(&mut self) {}

    /// NUL-terminated text stored in the buffer (the config password), cut at a
    /// character so [`Locked::as_str`] always reads it back whole.
    pub fn set_str(&mut self, s: &str) {
        self.wipe();
        let mut n = s.len().min(N.saturating_sub(1));
        while n > 0 && !s.is_char_boundary(n) {
            n -= 1;
        }
        self.as_mut_bytes()[..n].copy_from_slice(&s.as_bytes()[..n]);
    }

    /// The stored text read in place: no copy of the secret is made (2.5.6;
    /// it was a wiped-on-drop String per use).
    pub fn as_str(&self) -> &str {
        let n = self.get().iter().position(|&b| b == 0).unwrap_or(N);
        std::str::from_utf8(&self.get()[..n]).unwrap_or("")
    }
}

impl<const N: usize> Default for Locked<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Drop for Locked<N> {
    fn drop(&mut self) {
        self.as_mut_bytes().zeroize();
    }
}

#[derive(Debug)]
pub enum InputError {
    Long,
    Invalid,
    End,
    Io(nix::errno::Errno),
}

pub fn valid_input(bytes: &[u8], legacy: bool) -> bool {
    bytes
        .iter()
        .all(|&b| b != 0 && (legacy || (0x20..=0x7e).contains(&b)))
}

static KEEP_CUT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static WAS_CUT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// While on, an over-long read keeps its cut text (cap - 1 bytes) and returns
/// Ok, with `take_cut()` true afterwards, instead of Err(Long): for the one
/// caller that must reproduce 2.5.6's cut password (hub start).  Every other
/// reader refuses and wipes (C `cli_keep_cut`).
pub fn keep_cut(on: bool) {
    KEEP_CUT.store(on, std::sync::atomic::Ordering::Relaxed);
    WAS_CUT.store(false, std::sync::atomic::Ordering::Relaxed);
}

/// Whether the last read under `keep_cut` was cut.
pub fn take_cut() -> bool {
    WAS_CUT.swap(false, std::sync::atomic::Ordering::Relaxed)
}

/// Read directly into the caller's buffer, with one byte reserved for NUL.
/// Every prompt uses unbuffered fd reads so stdin never reads ahead.
pub(crate) fn read_input(buf: &mut [u8], legacy: bool) -> Result<usize, InputError> {
    use nix::errno::Errno;
    use std::os::fd::AsFd;
    use zeroize::Zeroizing;

    let stdin = std::io::stdin();
    let mut used = 0;
    let mut any = false;
    let mut cr = false;
    let mut invalid = false;
    let mut long = false;
    let mut scratch = Zeroizing::new([0u8; 1]);
    let mut push = |byte| {
        if used < buf.len() - 1 {
            buf[used] = byte;
            used += 1;
        } else {
            long = true;
        }
    };
    loop {
        match nix::unistd::read(stdin.as_fd(), &mut scratch[..]) {
            Ok(0) => {
                if !any {
                    return Err(InputError::End);
                }
                if cr {
                    if legacy {
                        push(b'\r');
                    } else {
                        invalid = true;
                    }
                }
                break;
            }
            Ok(_) => {
                any = true;
                if scratch[0] == b'\n' {
                    break;
                }
                if cr {
                    if legacy {
                        push(b'\r');
                    } else {
                        invalid = true;
                    }
                }
                cr = scratch[0] == b'\r';
                if !cr {
                    invalid |= !valid_input(&scratch[..], legacy);
                    push(scratch[0]);
                }
            }
            Err(Errno::EINTR) => {}
            Err(err) => return Err(InputError::Io(err)),
        }
    }
    if invalid {
        return Err(InputError::Invalid);
    }
    if long {
        if !KEEP_CUT.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(InputError::Long);
        }
        WAS_CUT.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    buf[used] = 0;
    Ok(used)
}

pub(crate) fn stdin_answer(cap: usize) -> Result<zeroize::Zeroizing<String>, InputError> {
    let mut buf = zeroize::Zeroizing::new(vec![0; cap.max(1)]);
    let used = read_input(&mut buf, false)?;
    buf.truncate(used);
    let line = String::from_utf8(std::mem::take(&mut *buf)).expect("ASCII input");
    Ok(zeroize::Zeroizing::new(line))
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
