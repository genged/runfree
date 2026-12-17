//! Test-only hostile guest for the VM live suite (tests/runtime/vm, SEC-1,
//! VM-MX-5). Not part of any asset: the parts build compiles the
//! `vsockbridge` binary only, never its examples.
//!
//! In the agent VM nothing guest-side is a control: guest root owns the
//! bridge. The bridge is PID 1 (it cannot be killed without ending the VM)
//! and holds each virtio-serial port open (a second open gets EBUSY), so this
//! tool does what guest root can always do: it copies PID 1's open port with
//! `pidfd_getfd(2)` and writes its own frames on the bridge's synced link.
//!
//!   guest_mux_open PORT FIRST_ID SERVICE...
//!
//! For each SERVICE it writes one OPEN frame on port PORT (`rf.ctl` or
//! `rf.net`), ids FIRST_ID, FIRST_ID + 2, ... (guest ids are odd), and prints
//! `open ID SERVICE`, then `sent`. It reads nothing: the host's answers (RST,
//! or CREDIT for an accepted open) reach the bridge, which drops frames for
//! ids it never opened. The host side is where the test looks.

#[allow(dead_code)]
#[path = "../src/wire.rs"]
mod wire;

use std::fs::{self, File};
use std::io::Write;
use std::os::fd::FromRawFd;
use std::path::PathBuf;
use wire::Frame;

fn find_port(name: &str) -> PathBuf {
    for e in fs::read_dir("/sys/class/virtio-ports").expect("virtio-ports") {
        let e = e.expect("virtio-ports entry");
        if fs::read_to_string(e.path().join("name")).is_ok_and(|n| n.trim_end() == name) {
            return PathBuf::from("/dev").join(e.file_name());
        }
    }
    panic!("no virtio-serial port named {name}")
}

/// PID 1's open fd number for `dev`.
fn bridge_fd(dev: &PathBuf) -> i32 {
    for e in fs::read_dir("/proc/1/fd").expect("/proc/1/fd") {
        let e = e.expect("fd entry");
        if fs::read_link(e.path()).is_ok_and(|t| &t == dev) {
            return e.file_name().to_string_lossy().parse().expect("fd number");
        }
    }
    panic!("PID 1 does not hold {}", dev.display())
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() < 3 {
        eprintln!("usage: guest_mux_open PORT FIRST_ID SERVICE...");
        std::process::exit(2);
    }
    let first: u32 = a[1].parse().expect("first id");
    assert!(first % 2 == 1, "guest stream ids are odd");
    let dev = find_port(&a[0]);
    let target = bridge_fd(&dev);
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, 1, 0) };
    assert!(pidfd >= 0, "pidfd_open: {}", std::io::Error::last_os_error());
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd as i32, target, 0) };
    assert!(fd >= 0, "pidfd_getfd: {}", std::io::Error::last_os_error());
    let mut port = unsafe { File::from_raw_fd(fd as i32) };
    let mut out = std::io::stdout();
    for (i, s) in a[2..].iter().enumerate() {
        let service: u32 = s.parse().expect("service");
        let id = first + 2 * i as u32;
        // One write per frame, so the bridge's own writes cannot split it.
        port.write_all(&wire::encode(&Frame::Open { id, service })).expect("write open");
        writeln!(out, "open {id} {service}").unwrap();
    }
    writeln!(out, "sent").unwrap();
}
