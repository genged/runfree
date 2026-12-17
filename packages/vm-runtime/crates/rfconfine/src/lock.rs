//! `lock` mode (plan D-2): single instance by a kernel-held `flock(2)` on
//! LOCKFILE, then exec CMD in this same process, so the spawned pid is the
//! daemon's pid.
//!
//! The lock fd is `O_CLOEXEC` (S9): CMD and every helper it spawns hold no fd
//! on the lock. A forked holder process keeps the lock's open file instead; it
//! dies with CMD (parent-death signal), which releases the lock. `/proc/locks`
//! names the pid that called `flock`, which is CMD's pid.
use crate::args::Lock;
use crate::sys::{close_range, die_with_parent, file_type, fstat, open_no_symlinks, Res};
use std::os::fd::AsRawFd;

/// The lock is held by another instance.
pub const EXIT_BUSY: i32 = 75;

pub enum Outcome {
    Busy,
    /// Only returns on failure; on success CMD replaced this process.
    Failed(String),
}

pub fn run(l: &Lock) -> Outcome {
    let fd = match open_no_symlinks(&l.file, libc::O_RDWR | libc::O_CREAT, 0o600) {
        Ok(fd) => fd,
        Err(e) => return Outcome::Failed(e),
    };
    match fstat(&fd) {
        Ok(st) if file_type(&st) == libc::S_IFREG => {}
        Ok(_) => return Outcome::Failed(format!("{} is not a regular file", l.file.display())),
        Err(e) => return Outcome::Failed(e),
    }
    if unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Outcome::Busy;
        }
        return Outcome::Failed(format!("flock {}: {e}", l.file.display()));
    }
    let me = unsafe { libc::getpid() };
    match unsafe { libc::fork() } {
        -1 => return Outcome::Failed(format!("fork: {}", std::io::Error::last_os_error())),
        0 => hold(me, fd.as_raw_fd()),
        _ => {}
    }
    let mut argv: Vec<*const libc::c_char> = l.cmd.iter().map(|c| c.as_ptr()).collect();
    argv.push(std::ptr::null());
    // Lock mode starts the user's own daemon, not a helper: its environment stays.
    unsafe { libc::execv(argv[0], argv.as_ptr()) };
    Outcome::Failed(format!("exec {}: {}", l.cmd[0].to_string_lossy(), std::io::Error::last_os_error()))
}

/// The holder: keeps only the lock fd and waits for CMD (its parent) to die.
/// Catchable signals are ignored, so only CMD's death or SIGKILL ends it.
fn hold(parent: libc::pid_t, lock_fd: libc::c_int) -> ! {
    let r: Res<()> = (|| {
        die_with_parent(parent)?;
        let keep = lock_fd as libc::c_uint;
        if keep > 0 {
            close_range(0, keep - 1, 0)?;
        }
        close_range(keep + 1, libc::c_uint::MAX, 0)?;
        for sig in 1..32 {
            if sig != libc::SIGKILL && sig != libc::SIGSTOP && sig != libc::SIGCHLD {
                unsafe { libc::signal(sig, libc::SIG_IGN) };
            }
        }
        Ok(())
    })();
    if r.is_err() {
        // Parent gone or setup failed: exiting drops the lock, never keeps it stale.
        unsafe { libc::_exit(0) }
    }
    loop {
        unsafe { libc::pause() };
    }
}
