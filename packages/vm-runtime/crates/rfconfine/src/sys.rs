//! Thin system call wrappers shared by the modes.
use std::ffi::CString;
use std::io::Error;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

pub type Res<T> = Result<T, String>;

/// A negative return becomes "what: errno text".
pub fn ck(r: libc::c_long, what: &str) -> Res<libc::c_long> {
    if r < 0 {
        Err(format!("{what}: {}", Error::last_os_error()))
    } else {
        Ok(r)
    }
}

/// `close_range(2)` through the raw system call: musl's libc has no wrapper
/// (the parts build links rfconfine against musl). Linux 5.9+; an error
/// (ENOSYS on an older kernel, EINVAL) is returned, never ignored.
pub fn close_range(first: libc::c_uint, last: libc::c_uint, flags: libc::c_uint) -> Res<()> {
    let r = unsafe { libc::syscall(libc::SYS_close_range, first, last, flags) };
    ck(r, "close_range").map(drop)
}

pub fn cs(p: &Path) -> CString {
    // Paths come from `args`, which refuses NUL bytes.
    CString::new(p.as_os_str().as_bytes()).expect("path without NUL")
}

/// Opens `p` without following any symbolic link in any component
/// (`RESOLVE_NO_SYMLINKS`). A path the host resolved and checked, then swapped
/// to a link, fails here with ELOOP instead of being followed.
pub fn open_no_symlinks(p: &Path, flags: libc::c_int, mode: u64) -> Res<OwnedFd> {
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.mode = mode;
    how.resolve = libc::RESOLVE_NO_SYMLINKS;
    let path = cs(p);
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path.as_ptr(),
            &how as *const libc::open_how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    let fd = ck(fd, &format!("open {} (no symbolic links)", p.display()))?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

pub fn fstat(fd: &OwnedFd) -> Res<libc::stat> {
    use std::os::fd::AsRawFd;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    ck(unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } as _, "fstat")?;
    Ok(st)
}

pub fn file_type(st: &libc::stat) -> libc::mode_t {
    st.st_mode & libc::S_IFMT
}

/// Parent-death signal, then a check that the parent is still `parent`:
/// a parent that died before the prctl would otherwise go unnoticed.
pub fn die_with_parent(parent: libc::pid_t) -> Res<()> {
    ck(
        unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) } as _,
        "PR_SET_PDEATHSIG",
    )?;
    if unsafe { libc::getppid() } != parent {
        return Err(format!("parent {parent} is gone"));
    }
    Ok(())
}
