//! The daemon's process hardening and terminal prompts (setup and the
//! startup password).
//!
//! Secrets are never taken from argv (visible in ps(1) and shell history).
//! Core dumps are disabled before any secret exists, and every secret buffer
//! is zeroized when it goes out of scope.

use std::io::{self, Write};
use std::os::fd::AsFd;

use crate::secret::{InputError, Locked};
use nix::sys::termios::{LocalFlags, SetArg, Termios, tcgetattr, tcsetattr};

/// Process hardening: keep secrets out of anything that lands on disk.
///
/// PR_SET_DUMPABLE(0) suppresses the core dump on a crash.  Without it a
/// crash hands the config password and both hub private keys to
/// core_pattern — on a default Ubuntu host that pipes to systemd-coredump,
/// i.e. straight to disk.  It also blocks same-uid ptrace attach,
/// complementing kernel.yama.ptrace_scope.  RLIMIT_CORE 0 covers the same
/// ground and is inherited across exec.
///
/// Neither defends against root.  Mirrors harden_process() in ircbot.
pub fn harden_process() {
    // Private by default whatever the shell's umask (Ubuntu's is 002): the setup wizard,
    // pid, log and upgrade staging all inherit it.
    nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o077));
    let _ = nix::sys::resource::setrlimit(nix::sys::resource::Resource::RLIMIT_CORE, 0, 0);
    let _ = nix::sys::prctl::set_dumpable(false);
}

/// Restores the terminal when it goes out of scope — including on a panic,
/// which is what stops a crash leaving the user's shell with echo off.
struct EchoGuard {
    saved: Termios,
    action: SetArg,
    active: bool,
}

impl EchoGuard {
    fn restore(&mut self) -> nix::Result<()> {
        tcsetattr(io::stdin().as_fd(), self.action, &self.saved)?;
        self.active = false;
        Ok(())
    }
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = self.restore();
        }
    }
}

pub(crate) fn hidden_line<const N: usize>(legacy: bool) -> Result<Locked<N>, InputError> {
    let stdin = io::stdin();
    let mut line = Locked::new_isolated();
    let saved = match tcgetattr(stdin.as_fd()) {
        Ok(t) => t,
        Err(nix::errno::Errno::ENOTTY) => {
            crate::secret::read_input(line.as_mut_bytes(), legacy)?;
            return Ok(line);
        }
        Err(e) => return Err(InputError::Io(e)),
    };
    let mut noecho = saved.clone();
    noecho
        .local_flags
        .remove(LocalFlags::ECHO | LocalFlags::ECHONL);
    let action = SetArg::TCSANOW;
    let mut guard = EchoGuard {
        saved,
        action,
        active: true,
    };
    tcsetattr(stdin.as_fd(), action, &noecho).map_err(InputError::Io)?;
    let applied = tcgetattr(stdin.as_fd()).map_err(InputError::Io)?;
    if applied
        .local_flags
        .intersects(LocalFlags::ECHO | LocalFlags::ECHONL)
    {
        return Err(InputError::Io(nix::errno::Errno::EIO));
    }
    let read = crate::secret::read_input(line.as_mut_bytes(), legacy);
    guard.restore().map_err(InputError::Io)?;
    read?;
    Ok(line)
}

/// Prints the daemon's startup prompt and reads one legacy password.
pub fn read_pass_hidden<const N: usize>(prompt: &str) -> Result<Locked<N>, InputError> {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let result = hidden_line(true);
    if !matches!(result, Err(InputError::Io(_) | InputError::Invalid)) {
        println!();
    }
    result
}

/// One printable ASCII answer from stdin.
pub fn read_line(cap: usize) -> String {
    crate::secret::stdin_answer(cap).map_or_else(|_| String::new(), |line| line.to_string())
}

/// A prompt plus [`read_line`].
pub fn prompt_line(prompt: &str, cap: usize) -> String {
    print!("{prompt}");
    let _ = io::stdout().flush();
    read_line(cap)
}
