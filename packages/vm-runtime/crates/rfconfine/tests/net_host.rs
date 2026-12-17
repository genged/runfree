//! `rfconfine run --net host` (the dialer's profile, D28), run for real.
//! Keeps every layer but the new network namespace: AF_INET TCP/UDP only, no
//! TCP bind, TCP connect only to the `--connect-tcp` ports.
mod common;
use common::*;
use std::io::Read;
use std::net::TcpListener;
use std::process::{Command, Output};

const EPERM: &str = "errno 1";
const ENOENT: &str = "errno 2";
const EACCES: &str = "errno 13";

fn eafnosupport() -> String {
    format!("errno {}", libc::EAFNOSUPPORT)
}

/// `rfconfine run <me> --net host [--connect-tcp P]... --ro <probe dir> <listed> -- probe <args>`.
fn run_host(ports: &[u16], listed: &[&str], probe_args: &[&str]) -> Output {
    let mut c = Command::new(bin());
    c.arg("run").arg(me()).args(["--net", "host"]);
    for p in ports {
        c.arg("--connect-tcp").arg(p.to_string());
    }
    c.arg("--ro").arg(probe_dir()).args(listed).arg("--").arg(probe()).args(probe_args);
    c.output().unwrap()
}

fn line<'a>(out: &'a str, key: &str) -> &'a str {
    out.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")))
        .unwrap_or_else(|| panic!("no {key} in {out}"))
}

fn listener() -> (TcpListener, u16) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let p = l.local_addr().unwrap().port();
    (l, p)
}

#[test]
fn connect_tcp_without_net_host_is_refused_before_any_side_effect() {
    let d = tmp("connect-no-net");
    let marker = d.join("marker");
    let o = Command::new(bin())
        .args(["run", &me(), "--connect-tcp", "443", "--rw", &s(&d), "--"])
        .arg(probe())
        .args(["write", &s(&marker)])
        .output()
        .unwrap();
    assert_refused(&o, "--connect-tcp needs --net host");
    assert!(!marker.exists());
}

#[test]
fn only_inet_tcp_and_udp_sockets_are_added() {
    let o = run_host(&[], &[], &["sockets"]);
    let out = stdout(&o);
    assert_eq!(line(&out, "inet_stream"), "ok", "{out} {}", stderr(&o));
    assert_eq!(line(&out, "inet_dgram"), "ok", "{out}");
    for denied in [
        "inet_raw",
        "inet_ping",
        "inet_mptcp",
        "inet_seqpacket",
        "inet6",
        "netlink",
        "packet",
        "vsock",
        "socketpair_inet",
    ] {
        assert_eq!(line(&out, denied), eafnosupport(), "{denied}: {out}");
    }
    // Without the flag nothing changed: AF_UNIX only.
    let out = stdout(&run_probe(&[], &["sockets"]));
    assert_eq!(line(&out, "inet_stream"), eafnosupport(), "{out}");
    assert_eq!(line(&out, "inet_dgram"), eafnosupport(), "{out}");
}

#[test]
fn tcp_connect_reaches_the_host_network_only_on_a_listed_port() {
    let (allowed, allowed_port) = listener();
    let (_other, other_port) = listener();
    let out = stdout(&run_host(&[allowed_port], &[], &["tcp", "127.0.0.1", &allowed_port.to_string()]));
    assert_eq!(line(&out, "tcp_connect"), "ok", "{out}");
    // The host's own listener took it: the helper is in the host's network namespace.
    allowed.set_nonblocking(false).unwrap();
    let (mut conn, _) = allowed.accept().unwrap();
    let mut buf = Vec::new();
    let _ = conn.read_to_end(&mut buf);

    let out = stdout(&run_host(&[allowed_port], &[], &["tcp", "127.0.0.1", &other_port.to_string()]));
    assert_eq!(line(&out, "tcp_connect"), EACCES, "{out}");
    // A connect without connect(): TCP Fast Open through sendto. Landlock
    // checks it only on fixed kernels, so seccomp denies MSG_FASTOPEN (EPERM).
    let out = stdout(&run_host(
        &[allowed_port],
        &[],
        &["tcp-fastopen", "127.0.0.1", &other_port.to_string()],
    ));
    assert_eq!(line(&out, "fastopen"), EPERM, "{out}");
    // No port listed: no TCP connect at all.
    let out = stdout(&run_host(&[], &[], &["tcp", "127.0.0.1", &allowed_port.to_string()]));
    assert_eq!(line(&out, "tcp_connect"), EACCES, "{out}");
}

#[test]
fn tcp_bind_is_denied_even_on_a_listed_connect_port() {
    let (_l, port) = listener();
    drop(_l);
    let out = stdout(&run_host(&[port], &[], &["tcp-bind", &port.to_string()]));
    assert_eq!(line(&out, "bind"), EACCES, "{out}");
    // Known limits (VM-CF-1 dialer note), pinned so a change shows up: Landlock
    // ABI 6 does not cover listen()'s autobind of an unbound TCP socket or UDP.
    assert_eq!(line(&out, "listen"), "ok", "{out}");
    assert_eq!(line(&out, "udp_bind"), "ok", "{out}");
}

#[test]
fn files_outside_the_listed_paths_stay_unreadable() {
    let d = tmp("net-host-files");
    std::fs::create_dir_all(d.join("home/.ssh")).unwrap();
    std::fs::write(d.join("home/.ssh/id_ed25519"), "key").unwrap();
    std::fs::create_dir(d.join("sock")).unwrap();
    let o = run_host(
        &[443],
        &["--rw", &s(&d.join("sock"))],
        &["read", &s(&d.join("home/.ssh/id_ed25519"))],
    );
    assert_eq!(line(&stdout(&o), "read"), ENOENT, "{}", stderr(&o));
    let o = run_host(&[443], &[], &["read", "/etc/passwd"]);
    assert_eq!(line(&stdout(&o), "read"), ENOENT);
    let o = run_host(&[443], &["--rw", &s(&d.join("sock"))], &["write", &s(&d.join("sock/x"))]);
    assert_eq!(line(&stdout(&o), "write"), "ok");
}

#[test]
fn ptrace_namespaces_and_mounts_stay_denied() {
    let out = stdout(&run_host(&[443], &[], &["ptrace"]));
    assert_eq!(line(&out, "ptrace"), EPERM, "{out}");
    assert_eq!(line(&out, "process_vm_readv"), EPERM, "{out}");
    assert_eq!(line(&stdout(&run_host(&[], &[], &["unshare"])), "unshare"), EPERM);
    assert_eq!(line(&stdout(&run_host(&[], &[], &["mount"])), "mount"), EPERM);
    assert_eq!(line(&stdout(&run_host(&[], &[], &["pids"])), "pids"), "[1] self=1");
}

#[test]
fn the_environment_is_cleared() {
    let mut c = Command::new(bin());
    c.env("RF_TEST_SECRET", "token")
        .args([
            "run",
            &me(),
            "--net",
            "host",
            "--connect-tcp",
            "443",
            "--ro",
            &s(&probe_dir()),
            "--",
        ])
        .arg(probe())
        .arg("env");
    let out = stdout(&c.output().unwrap());
    let mut lines: Vec<&str> = out.lines().collect();
    lines.sort();
    assert_eq!(lines, ["env=PATH=/usr/bin:/bin", "env=TMPDIR=/scratch"]);
}
