//! Runs rfconfine for real on this host (user namespaces, Landlock ABI 6).
//! Negative tests first: each proves a refusal, and for refusals before exec,
//! that the command never ran.
mod common;
use common::*;
use std::os::unix::fs::{symlink, FileTypeExt};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::Duration;

const EPERM: &str = "errno 1";
const ENOENT: &str = "errno 2";
const EACCES: &str = "errno 13";
const EROFS: &str = "errno 30";

#[test]
fn unknown_flag_is_refused_before_any_side_effect() {
    let d = tmp("unknown-flag");
    let marker = d.join("marker");
    let o = Command::new(bin())
        .args(["run", &me(), "--rw", &s(&d), "--test-landlock-only", "--"])
        .arg(probe())
        .args(["write", &s(&marker)])
        .output()
        .unwrap();
    assert_refused(&o, "unknown option");
    assert!(!marker.exists());
}

#[test]
fn a_listed_path_swapped_to_a_symlink_after_the_host_checked_it_is_refused() {
    let d = tmp("swap");
    let checked = d.join("share");
    let elsewhere = d.join("elsewhere");
    std::fs::create_dir(&checked).unwrap();
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::write(elsewhere.join("secret"), "s").unwrap();
    // The host checks the folder, then something swaps it for a link.
    assert!(std::fs::symlink_metadata(&checked).unwrap().is_dir());
    std::fs::remove_dir(&checked).unwrap();
    symlink(&elsewhere, &checked).unwrap();
    let o = run_probe(&["--ro", &s(&checked)], &["read", &s(&checked.join("secret"))]);
    assert_refused(&o, "no symbolic links");
}

#[test]
fn a_symlink_in_a_parent_component_is_refused() {
    let d = tmp("parent-link");
    std::fs::create_dir_all(d.join("real/sub")).unwrap();
    symlink(d.join("real"), d.join("link")).unwrap();
    let o = run_probe(&["--rw", &s(&d.join("link/sub"))], &["env"]);
    assert_refused(&o, "no symbolic links");
}

#[test]
fn landlock_below_abi_6_is_refused_before_any_side_effect() {
    // Simulate a kernel without Landlock: a seccomp filter on the test's side
    // answers landlock_create_ruleset with ENOSYS. rfconfine has no hook for this.
    let d = tmp("no-landlock");
    let marker = d.join("marker");
    let mut c = Command::new(bin());
    c.args(["run", &me(), "--ro", &s(&probe_dir()), "--rw", &s(&d), "--"])
        .arg(probe())
        .args(["write", &s(&marker)]);
    unsafe {
        c.pre_exec(|| {
            let ld = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
            let ret = (libc::BPF_RET | libc::BPF_K) as u16;
            let jeq = (libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K) as u16;
            let mut f = [
                libc::sock_filter {
                    code: ld,
                    jt: 0,
                    jf: 0,
                    k: 0,
                },
                libc::sock_filter {
                    code: jeq,
                    jt: 0,
                    jf: 1,
                    k: libc::SYS_landlock_create_ruleset as u32,
                },
                libc::sock_filter {
                    code: ret,
                    jt: 0,
                    jf: 0,
                    k: libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32,
                },
                libc::sock_filter {
                    code: ret,
                    jt: 0,
                    jf: 0,
                    k: libc::SECCOMP_RET_ALLOW,
                },
            ];
            let prog = libc::sock_fprog {
                len: f.len() as u16,
                filter: f.as_mut_ptr(),
            };
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &prog) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let o = c.output().unwrap();
    assert_refused(&o, "Landlock ABI 6 or later is required; this kernel has missing");
    assert!(!marker.exists());
}

#[test]
fn a_parent_that_is_not_the_caller_is_refused() {
    let o = Command::new(bin())
        .args(["run", "1", "--"])
        .arg(probe())
        .arg("env")
        .output()
        .unwrap();
    assert_refused(&o, "parent 1 is gone");
}

#[test]
fn a_path_not_listed_cannot_be_read() {
    let d = tmp("unlisted");
    std::fs::create_dir(d.join("listed")).unwrap();
    std::fs::create_dir(d.join("other")).unwrap();
    std::fs::write(d.join("other/secret"), "s").unwrap();
    let o = run_probe(&["--rw", &s(&d.join("listed"))], &["read", &s(&d.join("other/secret"))]);
    assert_eq!(stdout(&o).trim(), format!("read={ENOENT}"), "{}", stderr(&o));
    // Not hidden only by the mount view: Landlock also denies the bare root.
    let o = run_probe(&[], &["read", "/"]);
    assert!(stdout(&o).starts_with("read=errno"), "{}", stdout(&o));
}

#[test]
fn a_read_only_path_is_not_writable() {
    let d = tmp("ro");
    std::fs::create_dir(d.join("dir")).unwrap();
    std::fs::write(d.join("dir/f"), "orig").unwrap();
    std::fs::write(d.join("file"), "orig").unwrap();
    for (listed, target) in [
        (d.join("dir"), d.join("dir/f")),
        (d.join("dir"), d.join("dir/new")),
        (d.join("file"), d.join("file")),
    ] {
        let o = run_probe(&["--ro", &s(&listed)], &["write", &s(&target)]);
        // EROFS comes from the read-only bind itself (Landlock alone would
        // give EACCES), so this proves the mount layer.
        assert_eq!(stdout(&o).trim(), format!("write={EROFS}"), "{target:?}: {}", stderr(&o));
    }
    assert_eq!(std::fs::read_to_string(d.join("dir/f")).unwrap(), "orig");
    assert_eq!(std::fs::read_to_string(d.join("file")).unwrap(), "orig");
    assert!(!d.join("dir/new").exists());
    // ...but readable.
    let o = run_probe(&["--ro", &s(&d.join("file"))], &["read", &s(&d.join("file"))]);
    assert_eq!(stdout(&o).trim(), "read=ok orig");
}

#[test]
fn a_read_write_path_is_writable_and_shared_with_the_host() {
    let d = tmp("rw");
    let o = run_probe(&["--rw", &s(&d)], &["write", &s(&d.join("out"))]);
    assert_eq!(stdout(&o).trim(), "write=ok", "{}", stderr(&o));
    assert_eq!(std::fs::read_to_string(d.join("out")).unwrap(), "probe");
}

#[test]
fn there_is_no_network_but_a_down_loopback() {
    let o = run_probe(&[], &["net"]);
    let out = stdout(&o);
    for fam in ["inet", "inet6", "netlink", "packet"] {
        assert!(out.contains(&format!("socket_{fam}=errno {}", libc::EAFNOSUPPORT)), "{fam}: {out}");
    }
    assert!(out.contains("iface=lo down"), "{out}");
    // Hosts with tunnel modules loaded add down fallback devices (gre0, ...)
    // to every new namespace; none is up and nothing routes.
    assert!(!out.contains(" up"), "{out}");
    assert!(out.contains("routes=0"), "{out}");
}

#[test]
fn ptrace_and_process_memory_access_are_denied() {
    let o = run_probe(&[], &["ptrace"]);
    let out = stdout(&o);
    assert!(out.contains(&format!("ptrace={EPERM}")), "{out}");
    assert!(out.contains(&format!("process_vm_readv={EPERM}")), "{out}");
}

#[test]
fn namespaces_and_mounts_cannot_be_changed() {
    assert_eq!(stdout(&run_probe(&[], &["unshare"])).trim(), format!("unshare={EPERM}"));
    assert_eq!(stdout(&run_probe(&[], &["mount"])).trim(), format!("mount={EPERM}"));
}

#[test]
fn landlock_is_active_even_where_the_mount_is_writable() {
    // /proc is a fresh, writable proc mount; only Landlock makes it read-only.
    let o = run_probe(&[], &["write", "/proc/self/comm"]);
    assert_eq!(stdout(&o).trim(), format!("write={EACCES}"));
    let o = run_probe(&[], &["write", "/scratch/x"]);
    assert_eq!(stdout(&o).trim(), "write=ok");
}

#[test]
fn the_environment_is_cleared() {
    let mut c = Command::new(bin());
    c.env("RF_TEST_SECRET", "token")
        .args(["run", &me(), "--ro", &s(&probe_dir()), "--"])
        .arg(probe())
        .arg("env");
    let out = stdout(&c.output().unwrap());
    let mut lines: Vec<&str> = out.lines().collect();
    lines.sort();
    assert_eq!(lines, ["env=PATH=/usr/bin:/bin", "env=TMPDIR=/scratch"]);
}

#[test]
fn the_helper_is_pid_1_of_its_own_pid_namespace_and_cannot_see_a_sibling() {
    let token = format!("sibling-{}", std::process::id());
    let mut sibling = Command::new(bin())
        .args(["run", &me(), "--ro", &s(&probe_dir()), "--"])
        .arg(probe())
        .args(["sleep", &token])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let mut host_pid = 0;
    assert!(wait_for(Duration::from_secs(5), || {
        // The probe is the one with the token whose parent is not the test.
        host_pid = pids_with_arg(&token).into_iter().find(|p| *p != sibling.id() as i32).unwrap_or(0);
        host_pid != 0
    }));
    let o = run_probe(&[], &["pids"]);
    assert_eq!(stdout(&o).trim(), "pids=[1] self=1");
    let o = run_probe(&[], &["kill", &host_pid.to_string()]);
    assert_eq!(stdout(&o).trim(), format!("kill=errno {}", libc::ESRCH));
    sibling.kill().unwrap();
    sibling.wait().unwrap();
}

#[test]
fn the_helper_dies_with_its_parent() {
    let token = format!("pdeath-{}", std::process::id());
    // sh is rfconfine's parent; killing sh must kill the confined probe.
    let mut sh = Command::new("/usr/bin/sh")
        .arg("-c")
        .arg("\"$0\" run $$ --ro \"$1\" -- \"$2\" sleep \"$3\" & wait")
        .arg(bin())
        .arg(probe_dir())
        .arg(probe())
        .arg(&token)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    assert!(
        wait_for(Duration::from_secs(5), || pids_with_arg(&token).len() == 3),
        "sh, the waiter and the probe started"
    );
    sh.kill().unwrap();
    sh.wait().unwrap();
    assert!(
        wait_for(Duration::from_secs(5), || pids_with_arg(&token).is_empty()),
        "left: {:?}",
        pids_with_arg(&token)
    );
}

#[test]
fn devices_are_listed_only_as_devices() {
    let o = run_probe(&["--dev", "/dev/null"], &["write", "/dev/null"]);
    assert_eq!(stdout(&o).trim(), "write=ok", "{}", stderr(&o));
    assert_refused(&run_probe(&["--ro", "/dev/null"], &["env"]), "not a directory or regular file");
    let d = tmp("dev");
    std::fs::write(d.join("f"), "").unwrap();
    assert_refused(&run_probe(&["--dev", &s(&d.join("f"))], &["env"]), "not a character device");
}

#[test]
fn the_helper_exit_status_is_passed_through() {
    let o = run_probe(&[], &["no-such-probe-command"]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn an_fd_the_caller_leaked_does_not_reach_the_helper() {
    let d = tmp("leak");
    let secret = std::fs::File::create(d.join("lock")).unwrap();
    let raw = std::os::fd::AsRawFd::as_raw_fd(&secret);
    let mut c = Command::new(bin());
    c.args(["run", &me(), "--ro", &s(&probe_dir()), "--"]).arg(probe()).arg("fds");
    unsafe {
        // fd 7 without close-on-exec, as a careless caller would pass it.
        c.pre_exec(move || {
            if libc::dup2(raw, 7) == 7 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
    let out = stdout(&c.output().unwrap());
    let fds: Vec<&str> = out.trim().strip_prefix("fds=").unwrap().split(',').collect();
    assert!(!fds.contains(&"7"), "{out}");
    assert!(fds.contains(&"2"), "{out}");
}

#[test]
fn a_socket_folder_takes_sockets_only_never_a_link_the_host_would_follow() {
    // Review R1: projectd connects to `ctl`, `net`, `dialer.sock` by name,
    // and connect() follows a symbolic link. A captured QEMU or dialer must
    // not swap its socket for a link to another VM's socket.
    let d = tmp("sock-folder");
    let o = run_probe(&["--sock", &s(&d)], &["mknodes", &s(&d)]);
    let out = stdout(&o);
    assert!(out.contains(&format!("symlink={EACCES}")), "{out}");
    assert!(out.contains(&format!("reg={EACCES}")), "{out}");
    assert!(out.contains(&format!("dir={EACCES}")), "{out}");
    assert!(out.contains(&format!("fifo={EACCES}")), "{out}");
    assert!(out.contains("sock=ok"), "{out}");
    assert!(out.contains("unlink_sock=ok"), "{out}");
    let left: Vec<_> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert!(left.is_empty(), "nothing was made: {left:?}");
    // The same probe in an `--rw` folder makes every one: the old QEMU and dialer view.
    let r = tmp("rw-folder");
    let out = stdout(&run_probe(&["--rw", &s(&r)], &["mknodes", &s(&r)]));
    assert!(out.contains("symlink=ok"), "{out}");
}

#[test]
fn a_socket_folder_must_be_a_folder() {
    let d = tmp("sock-file");
    let f = d.join("f");
    std::fs::write(&f, "x").unwrap();
    assert_refused(&run_probe(&["--sock", &s(&f)], &["env"]), "is not a directory");
}

const ENOSPC: &str = "errno 28";

#[test]
fn the_default_scratch_is_a_capped_tmpfs() {
    // Every helper but the agent QEMU keeps it (spec VM-AG-1, M1).
    let o = run_probe(&[], &["fill", "/scratch/big", "300"]);
    assert_eq!(stdout(&o).trim(), format!("fill={ENOSPC}"), "{}", stderr(&o));
}

#[test]
fn a_scratch_folder_replaces_the_tmpfs_and_is_not_capped() {
    let d = tmp("scratch");
    let sc = d.join("scratch");
    std::fs::create_dir(&sc).unwrap();
    // Under a socket folder, as the agent QEMU's session folder holds it.
    let o = run_probe(&["--sock", &s(&d), "--scratch", &s(&sc)], &["fill", "/scratch/big", "300"]);
    assert_eq!(stdout(&o).trim(), "fill=ok", "{}", stderr(&o));
    assert_eq!(std::fs::metadata(sc.join("big")).unwrap().len(), 300 << 20);
    std::fs::remove_file(sc.join("big")).unwrap();
    // The socket folder above it still takes sockets only.
    let out = stdout(&run_probe(&["--sock", &s(&d), "--scratch", &s(&sc)], &["mknodes", &s(&d)]));
    assert!(out.contains(&format!("symlink={EACCES}")), "{out}");
    assert!(out.contains("sock=ok"), "{out}");
    // TMPDIR still names it.
    let out = stdout(&run_probe(&["--scratch", &s(&sc)], &["env"]));
    assert!(out.contains("env=TMPDIR=/scratch"), "{out}");
}

#[test]
fn scratch_is_refused_for_the_dialer_twice_or_when_not_a_real_folder() {
    let d = tmp("scratch-refused");
    let o = run_probe(&["--net", "host", "--scratch", &s(&d)], &["env"]);
    assert_refused(&o, "--scratch is refused with --net host");
    let o = run_probe(&["--scratch", &s(&d), "--scratch", &s(&d)], &["env"]);
    assert_refused(&o, "duplicate --scratch");
    let f = d.join("f");
    std::fs::write(&f, "x").unwrap();
    assert_refused(&run_probe(&["--scratch", &s(&f)], &["env"]), "is not a directory");
    let l = d.join("link");
    symlink(&d, &l).unwrap();
    let o = run_probe(&["--scratch", &s(&l)], &["env"]);
    assert_eq!(o.status.code(), Some(EXIT_REFUSED), "{}", stderr(&o));
    assert_eq!(stdout(&o), "");
}

#[test]
fn nothing_made_in_scratch_can_be_moved_or_linked_into_the_socket_folder_above_it() {
    // Review of M1: QEMU may make any name in /scratch (its Rw grant), and the
    // session folder above it is a socket folder projectd connects into by
    // name (`ctl`). Neither view of scratch/ (the /scratch bind, or the folder
    // seen under the --sock bind) may move or link a name into it.
    let d = tmp("scratch-into-sock");
    let sc = d.join("scratch");
    std::fs::create_dir(&sc).unwrap();
    let ctl = d.join("ctl");
    let _listener = std::os::unix::net::UnixListener::bind(&ctl).unwrap();
    let listed = ["--sock", &s(&d), "--scratch", &s(&sc)];
    let out = stdout(&run_probe(&listed, &["mknodes", "/scratch"]));
    for made in ["symlink=ok", "reg=ok", "fifo=ok", "sock=ok"] {
        assert!(out.contains(made), "{made}: {out}");
    }
    let via_sock = |n: &str| s(&sc.join(n));
    for (op, from, to) in [
        ("rename", "/scratch/l".to_string(), s(&ctl)),
        ("rename", "/scratch/l".to_string(), s(&d.join("new"))),
        ("rename", "/scratch/p".to_string(), s(&d.join("new"))),
        ("link", "/scratch/f".to_string(), s(&d.join("new"))),
        ("rename", via_sock("l"), s(&ctl)),
        ("rename", via_sock("l"), s(&d.join("new"))),
        ("rename", via_sock("p"), s(&d.join("new"))),
        ("link", via_sock("f"), s(&d.join("new"))),
    ] {
        let o = run_probe(&listed, &[op, &from, &to]);
        let line = stdout(&o);
        assert!(
            line.starts_with(&format!("{op}=errno ")),
            "{op} {from} -> {to}: {line} {}",
            stderr(&o)
        );
    }
    assert!(
        std::fs::symlink_metadata(&ctl).unwrap().file_type().is_socket(),
        "ctl is still the socket"
    );
    assert!(!d.join("new").exists());
}

#[test]
fn the_scratch_folder_cannot_be_removed_or_renamed_through_the_socket_folder_grant() {
    let d = tmp("scratch-keep");
    let sc = d.join("scratch");
    std::fs::create_dir(&sc).unwrap();
    let listed = ["--sock", &s(&d), "--scratch", &s(&sc)];
    for (op, args) in [
        ("rmdir", vec![s(&sc)]),
        ("rename", vec![s(&sc), s(&d.join("moved"))]),
        ("unlink", vec![s(&sc)]),
    ] {
        let mut a = vec![op];
        a.extend(args.iter().map(String::as_str));
        let line = stdout(&run_probe(&listed, &a));
        assert!(line.starts_with(&format!("{op}=errno ")), "{op}: {line}");
    }
    assert!(std::fs::symlink_metadata(&sc).unwrap().is_dir());
    assert!(!d.join("moved").exists());
}
