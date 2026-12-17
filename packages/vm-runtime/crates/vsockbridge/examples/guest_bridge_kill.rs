//! Test-only hostile guest for the VM live suite (tests/runtime/vm,
//! VM-MX-10, VM-MX-11). Not part of any asset: the parts build compiles the
//! `vsockbridge` binary only, never its examples.
//!
//! In the agent VM the bridge is PID 1. `kill -9 1` from inside does nothing
//! (init is unkillable from its own namespace), but guest root can always
//! ptrace it and make it die: attach, then continue it with SIGKILL, which
//! the kernel delivers to init as it would to any task. This is the bridge
//! crash the host must survive.
//!
//!   guest_bridge_kill
//!
//! Prints `attached`, then `killing`, and never returns once PID 1 is gone
//! (the kernel panics, `panic=-1` reboots, `-no-reboot` ends QEMU).

use std::io::Write;

fn main() {
    let mut out = std::io::stdout();
    let r = unsafe { libc::ptrace(libc::PTRACE_ATTACH, 1, 0, 0) };
    assert!(r == 0, "PTRACE_ATTACH 1: {}", std::io::Error::last_os_error());
    let mut st = 0;
    let w = unsafe { libc::waitpid(1, &mut st, libc::__WALL) };
    assert!(w == 1, "waitpid 1: {}", std::io::Error::last_os_error());
    writeln!(out, "attached").unwrap();
    writeln!(out, "killing").unwrap();
    out.flush().unwrap();
    let r = unsafe { libc::ptrace(libc::PTRACE_CONT, 1, 0, libc::SIGKILL as usize) };
    assert!(r == 0, "PTRACE_CONT 1 SIGKILL: {}", std::io::Error::last_os_error());
    // The guest ends with PID 1; wait for it.
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}
