//! Landlock, ABI 6 or later: files only beneath the listed paths, no TCP bind,
//! TCP connect only to the `--connect-tcp` ports (none without `--net host`),
//! no abstract unix sockets or signals leaving the sandbox.
use crate::args::Kind;
use crate::sys::{ck, Res};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;

pub const MIN_ABI: i64 = 6;

#[repr(C)]
struct RulesetAttr {
    fs: u64,
    net: u64,
    scoped: u64,
}
#[repr(C, packed)]
struct PathBeneath {
    allowed: u64,
    fd: i32,
}
#[repr(C, packed)]
struct NetPort {
    allowed: u64,
    port: u64,
}

const CREATE_RULESET_VERSION: u32 = 1;
const RULE_PATH_BENEATH: u32 = 1;
const RULE_NET_PORT: u32 = 2;
/// Every filesystem right up to ABI 6 (EXECUTE … IOCTL_DEV).
const FS_ALL: u64 = (1 << 16) - 1;
/// The rights that apply to a file (not a directory): execute, write, read,
/// truncate, ioctl_dev.
const FS_FILE: u64 = 1 | 2 | 4 | (1 << 14) | (1 << 15);
/// execute, read file, read dir.
const FS_RO: u64 = 1 | 4 | 8;
/// write, read, ioctl_dev.
const FS_DEV: u64 = 2 | 4 | (1 << 15);
/// A served socket folder (review R1): remove file, make socket. No make_sym,
/// make_reg, make_dir, make_fifo, refer, read or write: projectd connects to
/// these names, and `connect()` follows a symbolic link.
const FS_SOCK: u64 = FS_REMOVE_FILE | FS_MAKE_SOCK;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_SOCK: u64 = 1 << 9;
/// TCP bind and connect: handled; bind never allowed, connect only by port rule.
const NET_ALL: u64 = NET_BIND_TCP | NET_CONNECT_TCP;
const NET_BIND_TCP: u64 = 1;
const NET_CONNECT_TCP: u64 = 2;
/// Abstract unix sockets and signals: scoped to this sandbox.
const SCOPE_ALL: u64 = 1 | 2;

/// The kernel's Landlock ABI; negative when Landlock is missing or disabled.
pub fn abi() -> i64 {
    unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            ptr::null::<RulesetAttr>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    }
}

/// The floor: ABI 6 is the first with signal and abstract-socket scoping.
pub fn check_abi(abi: i64) -> Res<()> {
    if abi < MIN_ABI {
        let found = if abi < 0 { "missing".to_string() } else { format!("ABI {abi}") };
        return Err(format!("Landlock ABI {MIN_ABI} or later is required; this kernel has {found}"));
    }
    Ok(())
}

pub fn access(kind: Kind, is_dir: bool) -> u64 {
    let a = match kind {
        Kind::Ro => FS_RO,
        Kind::Rw => FS_ALL,
        Kind::Dev => FS_DEV,
        Kind::Sock => FS_SOCK,
    };
    if is_dir {
        a
    } else {
        a & FS_FILE
    }
}

/// Restricts this process: `rules` are (rights, fd) pairs; `connect_tcp` the
/// only TCP ports it may connect to. Sets no_new_privs first (Landlock
/// requires it for an unprivileged caller).
pub fn restrict(rules: &[(u64, &OwnedFd)], connect_tcp: &[u16]) -> Res<()> {
    let attr = RulesetAttr {
        fs: FS_ALL,
        net: NET_ALL,
        scoped: SCOPE_ALL,
    };
    let rs = ck(
        unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &attr as *const RulesetAttr,
                std::mem::size_of::<RulesetAttr>(),
                0u32,
            )
        },
        "landlock_create_ruleset",
    )?;
    let rs = unsafe { OwnedFd::from_raw_fd(rs as libc::c_int) };
    for (allowed, fd) in rules {
        let pb = PathBeneath {
            allowed: *allowed,
            fd: fd.as_raw_fd(),
        };
        ck(
            unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    rs.as_raw_fd(),
                    RULE_PATH_BENEATH,
                    &pb as *const PathBeneath,
                    0u32,
                )
            },
            "landlock_add_rule",
        )?;
    }
    for port in connect_tcp {
        let np = NetPort {
            allowed: NET_CONNECT_TCP,
            port: u64::from(*port),
        };
        ck(
            unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    rs.as_raw_fd(),
                    RULE_NET_PORT,
                    &np as *const NetPort,
                    0u32,
                )
            },
            &format!("landlock_add_rule tcp connect {port}"),
        )?;
    }
    ck(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } as _, "no_new_privs")?;
    ck(
        unsafe { libc::syscall(libc::SYS_landlock_restrict_self, rs.as_raw_fd(), 0u32) },
        "landlock_restrict_self",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_abi_below_six_and_missing_landlock() {
        for abi in [-1, 0, 1, 5] {
            let e = check_abi(abi).unwrap_err();
            assert!(e.contains("ABI 6 or later"), "{e}");
        }
        assert!(check_abi(-1).unwrap_err().contains("missing"));
        assert!(check_abi(6).is_ok());
        assert!(check_abi(7).is_ok());
    }

    #[test]
    fn read_only_rights_hold_no_write_right() {
        const WRITE_LIKE: u64 =
            2 | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14);
        assert_eq!(access(Kind::Ro, true) & WRITE_LIKE, 0);
        assert_eq!(access(Kind::Ro, false) & WRITE_LIKE, 0);
        assert_eq!(access(Kind::Rw, false) & !FS_FILE, 0);
        assert_eq!(access(Kind::Dev, false) & 1, 0, "a device is never executable");
    }

    #[test]
    fn a_socket_folder_can_make_and_remove_sockets_only() {
        // make_char, make_dir, make_reg, make_fifo, make_block, make_sym, refer.
        const MAKE_OTHER: u64 = (1 << 6) | (1 << 7) | (1 << 8) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13);
        assert_eq!(access(Kind::Sock, true), (1 << 5) | (1 << 9));
        assert_eq!(access(Kind::Sock, true) & MAKE_OTHER, 0);
    }
}
