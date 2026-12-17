#![allow(dead_code)]
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

pub const EXIT_REFUSED: i32 = 125;

pub fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rfconfine"))
}

/// The static test probe (examples/probe.rs), built by `cargo test`.
pub fn probe() -> PathBuf {
    let p = bin()
        .parent()
        .unwrap()
        .join("examples/probe")
        .canonicalize()
        .expect("examples/probe is built by cargo test");
    assert!(p.is_file());
    p
}

pub fn probe_dir() -> PathBuf {
    probe().parent().unwrap().to_path_buf()
}

/// A fresh, resolved (no symbolic link) temp folder for one test.
pub fn tmp(name: &str) -> PathBuf {
    let d = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("rfconfine-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.canonicalize().unwrap()
}

pub fn s(p: &Path) -> String {
    p.to_str().unwrap().to_string()
}

pub fn me() -> String {
    std::process::id().to_string()
}

/// `rfconfine run <this test's pid> <listed...> -- probe <probe_args...>`,
/// with the probe's folder listed read-only.
pub fn run_probe(listed: &[&str], probe_args: &[&str]) -> Output {
    let mut c = Command::new(bin());
    c.arg("run")
        .arg(me())
        .arg("--ro")
        .arg(probe_dir())
        .args(listed)
        .arg("--")
        .arg(probe())
        .args(probe_args);
    c.output().unwrap()
}

pub fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
pub fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

pub fn assert_refused(o: &Output, needle: &str) {
    assert_eq!(o.status.code(), Some(EXIT_REFUSED), "stdout={} stderr={}", stdout(o), stderr(o));
    assert!(stderr(o).contains(needle), "stderr {:?} lacks {needle:?}", stderr(o));
    assert_eq!(stdout(o), "", "the command must not have run");
}

/// Polls `f` until true or `limit` passes.
pub fn wait_for(limit: Duration, mut f: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + limit;
    while Instant::now() < end {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    f()
}

/// Host pids whose command line holds `token` as one argument.
pub fn pids_with_arg(token: &str) -> Vec<i32> {
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| {
            let pid: i32 = e.ok()?.file_name().to_str()?.parse().ok()?;
            let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
            cmd.split(|b| *b == 0).any(|a| a == token.as_bytes()).then_some(pid)
        })
        .collect()
}
