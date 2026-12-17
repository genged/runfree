//! The new root: a read-only tmpfs that holds only the listed paths, the
//! shares under `/share/NAME` (D31), a private `/scratch` (a capped tmpfs, or
//! the `--scratch` host folder), and a `/proc` of
//! the new PID namespace. Runs in the new mount
//! namespace, as PID 1 of the new PID namespace.
use crate::args::{Kind, Share, SHARE_ROOT};
use crate::sys::{ck, cs, file_type, fstat, open_no_symlinks, Res};
use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::ptr;

/// Where the new root is built before `pivot_root`. Host paths below it stay
/// reachable to the binds, because each listed path is opened before the
/// tmpfs covers it.
const NEWROOT: &str = "/mnt";
/// usr-merge links recreated in the new root, so `/lib64/ld-linux…` of a
/// dynamic binary resolves when `/usr` is listed.
const USR_MERGE: [&str; 4] = ["bin", "sbin", "lib", "lib64"];

// Mount API constants not (all) exported by libc.
const OPEN_TREE_CLONE: libc::c_uint = 1;
const AT_RECURSIVE: libc::c_uint = 0x8000;
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 0x4;
const MOUNT_ATTR_RDONLY: u64 = 0x1;
const MOUNT_ATTR_NOSUID: u64 = 0x2;
const MOUNT_ATTR_NODEV: u64 = 0x4;

#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

/// One listed path, held open from before the new root exists until the
/// Landlock rules are in place. The same fd is the bind source and the
/// Landlock rule, so nothing re-resolves the path by name.
pub struct Listed {
    pub kind: Kind,
    pub fd: OwnedFd,
    pub is_dir: bool,
}

fn mount(src: &str, dst: &Path, fstype: Option<&str>, flags: libc::c_ulong, data: Option<&str>) -> Res<()> {
    let s = CString::new(src).unwrap();
    let t = fstype.map(|x| CString::new(x).unwrap());
    let d = data.map(|x| CString::new(x).unwrap());
    let r = unsafe {
        libc::mount(
            s.as_ptr(),
            cs(dst).as_ptr(),
            t.as_ref().map_or(ptr::null(), |x| x.as_ptr()),
            flags,
            d.as_ref().map_or(ptr::null(), |x| x.as_ptr().cast()),
        )
    };
    ck(r as _, &format!("mount {}", dst.display())).map(|_| ())
}

/// Opens every listed path (no symbolic links anywhere in it) and checks its
/// type against its kind. Must run inside the new mount namespace: a clone of
/// a mount from another namespace is refused by the kernel.
pub fn open_listed(paths: &[(Kind, PathBuf)]) -> Res<Vec<Listed>> {
    paths
        .iter()
        .map(|(kind, p)| {
            let fd = open_no_symlinks(p, libc::O_PATH, 0)?;
            let t = file_type(&fstat(&fd)?);
            let ok = match kind {
                Kind::Ro | Kind::Rw => t == libc::S_IFDIR || t == libc::S_IFREG,
                Kind::Dev => t == libc::S_IFCHR,
                Kind::Sock => t == libc::S_IFDIR,
            };
            if !ok {
                let want = match kind {
                    Kind::Dev => "a character device",
                    Kind::Sock => "a directory",
                    Kind::Ro | Kind::Rw => "a directory or regular file",
                };
                return Err(format!("{} is not {want}", p.display()));
            }
            Ok(Listed {
                kind: *kind,
                fd,
                is_dir: t == libc::S_IFDIR,
            })
        })
        .collect()
}

/// Opens the `--scratch` folder like `open_listed`: a directory, no symbolic
/// link anywhere in its path; bound read-write (nosuid, nodev).
pub fn open_scratch(p: &Path) -> Res<Listed> {
    let fd = open_no_symlinks(p, libc::O_PATH, 0)?;
    if file_type(&fstat(&fd)?) != libc::S_IFDIR {
        return Err(format!("--scratch {} is not a directory", p.display()));
    }
    Ok(Listed {
        kind: Kind::Rw,
        fd,
        is_dir: true,
    })
}

/// Opens every share folder like `open_listed`; a share is a directory only
/// (a single file is shared through a Runfree-owned folder holding just it).
pub fn open_shares(shares: &[Share]) -> Res<Vec<Listed>> {
    shares
        .iter()
        .map(|s| {
            let fd = open_no_symlinks(&s.path, libc::O_PATH | libc::O_DIRECTORY, 0).map_err(|e| format!("share {}: {e}", s.name))?;
            Ok(Listed {
                kind: s.kind,
                fd,
                is_dir: true,
            })
        })
        .collect()
}

/// Bind-mounts `l` at `dst` from its fd: clone the tree, set its flags
/// (recursively, so a submount of a `--ro` path is read-only too), attach.
fn bind(l: &Listed, dst: &Path) -> Res<()> {
    let empty = c"";
    let tree = ck(
        unsafe {
            libc::syscall(
                libc::SYS_open_tree,
                l.fd.as_raw_fd(),
                empty.as_ptr(),
                OPEN_TREE_CLONE | libc::O_CLOEXEC as libc::c_uint | libc::AT_EMPTY_PATH as libc::c_uint | AT_RECURSIVE,
            )
        },
        &format!("open_tree for {}", dst.display()),
    )?;
    let tree = unsafe { OwnedFd::from_raw_fd(tree as libc::c_int) };
    let mut set = MOUNT_ATTR_NOSUID;
    match l.kind {
        Kind::Ro => set |= MOUNT_ATTR_RDONLY | MOUNT_ATTR_NODEV,
        Kind::Rw | Kind::Sock => set |= MOUNT_ATTR_NODEV,
        Kind::Dev => {}
    }
    let attr = MountAttr {
        attr_set: set,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    ck(
        unsafe {
            libc::syscall(
                libc::SYS_mount_setattr,
                tree.as_raw_fd(),
                empty.as_ptr(),
                libc::AT_EMPTY_PATH as libc::c_uint | AT_RECURSIVE,
                &attr as *const MountAttr,
                std::mem::size_of::<MountAttr>(),
            )
        },
        &format!("mount_setattr {}", dst.display()),
    )?;
    ck(
        unsafe {
            libc::syscall(
                libc::SYS_move_mount,
                tree.as_raw_fd(),
                empty.as_ptr(),
                libc::AT_FDCWD,
                cs(dst).as_ptr(),
                MOVE_MOUNT_F_EMPTY_PATH,
            )
        },
        &format!("move_mount {}", dst.display()),
    )
    .map(|_| ())
}

/// Builds the new root from `listed` (opened by `open_listed`) and pivots
/// into it. Afterwards no part of the host tree is reachable by path.
pub fn build(paths: &[(Kind, PathBuf)], listed: &[Listed], shares: &[Share], share_fds: &[Listed], scratch_fd: Option<&Listed>) -> Res<()> {
    let root = Path::new(NEWROOT);
    let links: Vec<(&str, PathBuf)> = USR_MERGE
        .iter()
        .filter(|l| {
            !paths
                .iter()
                .any(|(_, p)| p.components().nth(1).is_some_and(|c| c.as_os_str() == **l))
        })
        .filter_map(|l| fs::read_link(Path::new("/").join(l)).ok().map(|t| (*l, t)))
        .collect();
    mount("tmpfs", root, Some("tmpfs"), libc::MS_NOSUID | libc::MS_NODEV, Some("mode=755"))?;
    for ((_, p), l) in paths.iter().zip(listed) {
        // `args` refuses overlapping paths, so every parent created here is
        // in the tmpfs, never inside an earlier bind (the host tree).
        let dst = root.join(p.strip_prefix("/").unwrap());
        let made = if l.is_dir {
            fs::create_dir_all(&dst)
        } else {
            fs::create_dir_all(dst.parent().unwrap()).and_then(|_| fs::File::create_new(&dst).map(|_| ()))
        };
        made.map_err(|e| format!("mount point {}: {e}", dst.display()))?;
        bind(l, &dst)?;
    }
    // Each share is its own bind mount, so a rename or link between two
    // shares (or out of one) fails with EXDEV. `/share` itself is a folder of
    // the root tmpfs: read-only after the remount below.
    let share_root = root.join(SHARE_ROOT.strip_prefix('/').unwrap());
    fs::create_dir(&share_root).map_err(|e| format!("mkdir {SHARE_ROOT}: {e}"))?;
    for (s, l) in shares.iter().zip(share_fds) {
        let dst = share_root.join(&s.name);
        fs::create_dir(&dst).map_err(|e| format!("mount point {}: {e}", dst.display()))?;
        bind(l, &dst)?;
    }
    for (l, target) in links {
        let _ = std::os::unix::fs::symlink(target, root.join(l));
    }
    // Private scratch space: the `--scratch` host folder (the agent QEMU's
    // snapshot layer, on host disk), else a capped tmpfs, so a helper filling
    // it cannot fill host RAM.
    let scratch = root.join("scratch");
    fs::create_dir(&scratch).map_err(|e| format!("mkdir /scratch: {e}"))?;
    match scratch_fd {
        Some(l) => bind(l, &scratch)?,
        None => mount(
            "tmpfs",
            &scratch,
            Some("tmpfs"),
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("mode=700,size=256m"),
        )?,
    }
    let proc_dir = root.join("proc");
    fs::create_dir(&proc_dir).map_err(|e| format!("mkdir /proc: {e}"))?;
    mount(
        "proc",
        &proc_dir,
        Some("proc"),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        None,
    )?;
    mount(
        "none",
        root,
        None,
        libc::MS_REMOUNT | libc::MS_BIND | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
        None,
    )?;
    // pivot_root(".", ".") then detach the old root.
    std::env::set_current_dir(root).map_err(|e| format!("chdir {NEWROOT}: {e}"))?;
    let dot = c".";
    ck(
        unsafe { libc::syscall(libc::SYS_pivot_root, dot.as_ptr(), dot.as_ptr()) },
        "pivot_root",
    )?;
    ck(unsafe { libc::umount2(dot.as_ptr(), libc::MNT_DETACH) } as _, "detach the old root")?;
    std::env::set_current_dir("/").map_err(|e| format!("chdir /: {e}"))
}

/// Makes every host mount private to this namespace, so nothing done here
/// propagates back to the host.
pub fn make_private() -> Res<()> {
    mount("none", Path::new("/"), None, libc::MS_REC | libc::MS_PRIVATE, None)
}

/// Opens a path of the new root (after the pivot) for a Landlock rule.
pub fn open_own(p: &str) -> Res<OwnedFd> {
    open_no_symlinks(Path::new(p), libc::O_PATH, 0)
}
