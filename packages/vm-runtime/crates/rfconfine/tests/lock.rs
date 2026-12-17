//! `rfconfine lock` (plan D-2, review S9), run for real.
mod common;
use common::*;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{symlink, MetadataExt};
use std::process::{Command, Stdio};
use std::time::Duration;

const EXIT_BUSY: i32 = 75;

fn lock(file: &std::path::Path, cmd: &[&str]) -> Command {
    let mut c = Command::new(bin());
    c.arg("lock").arg(file).arg("--").args(cmd);
    c
}

#[test]
fn unknown_flag_is_refused_before_the_lock_file_exists() {
    let d = tmp("lock-flag");
    let f = d.join("projectd.lock");
    let o = Command::new(bin())
        .arg("lock")
        .arg(&f)
        .args(["--wait", "--", "/usr/bin/true"])
        .output()
        .unwrap();
    assert_refused(&o, "unknown option");
    assert!(!f.exists());
}

#[test]
fn a_symlinked_lock_file_is_refused_and_its_target_never_created() {
    let d = tmp("lock-link");
    let f = d.join("projectd.lock");
    symlink(d.join("target"), &f).unwrap();
    assert_refused(&lock(&f, &["/usr/bin/true"]).output().unwrap(), "no symbolic links");
    assert!(!d.join("target").exists());
    // Neither is a folder or a FIFO.
    assert_refused(&lock(&d, &["/usr/bin/true"]).output().unwrap(), "Is a directory");
    let fifo = d.join("fifo");
    let c = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    assert_refused(&lock(&fifo, &["/usr/bin/true"]).output().unwrap(), "not a regular file");
}

#[test]
fn the_command_runs_as_the_locking_pid_and_holds_no_lock_fd() {
    let d = tmp("lock-fd");
    let f = d.join("projectd.lock");
    let script = "echo pid=$$; cat /proc/locks; for x in /proc/$$/fd/*; do echo fd=$(readlink $x); done";
    let child = lock(&f, &["/usr/bin/sh", "-c", script]).stdout(Stdio::piped()).spawn().unwrap();
    let spawned = child.id();
    let out = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
    let pid: u32 = out.lines().find_map(|l| l.strip_prefix("pid=")).unwrap().parse().unwrap();
    assert_eq!(pid, spawned, "the spawned pid is the daemon's pid");
    let md = std::fs::metadata(&f).unwrap();
    assert_eq!(md.mode() & 0o777, 0o600);
    let ino = format!(":{} ", md.ino());
    assert!(
        out.lines()
            .any(|l| l.contains("FLOCK") && l.contains(&format!(" {pid} ")) && l.contains(&ino)),
        "/proc/locks names the command's pid for the lock: {out}"
    );
    assert!(
        !out.lines().any(|l| l == format!("fd={}", f.display())),
        "the command inherited the lock fd: {out}"
    );
}

#[test]
fn a_second_instance_exits_75_before_running_and_the_lock_is_reclaimed_when_the_holder_dies() {
    let d = tmp("lock-busy");
    let f = d.join("projectd.lock");
    let marker = d.join("marker");
    let mut first = lock(&f, &["/usr/bin/sh", "-c", "echo ready; exec sleep 60"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(first.stdout.take().unwrap()).read_line(&mut line).unwrap();
    assert_eq!(line, "ready\n");

    let touch = ["/usr/bin/touch", marker.to_str().unwrap()];
    let o = lock(&f, &touch).output().unwrap();
    assert_eq!(o.status.code(), Some(EXIT_BUSY), "{}", stderr(&o));
    assert!(!marker.exists(), "the second command must not run");

    // Reclaim: the daemon dies (here: killed), its holder follows, the lock is free.
    first.kill().unwrap();
    first.wait().unwrap();
    assert!(wait_for(Duration::from_secs(5), || lock(&f, &touch)
        .output()
        .unwrap()
        .status
        .code()
        == Some(0)));
    assert!(marker.exists());
}
