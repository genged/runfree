//! rfconfine: runs one Runfree host helper (QEMU, virtiofsd, the dialer)
//! confined on Linux. Node cannot make these system calls, so this
//! is the host-side Rust piece. `run` layers, in order:
//!  1. refuse before any side effect: bad command line, Landlock ABI below 6
//!  2. die with the parent (PR_SET_PDEATHSIG)
//!  3. new user, mount, network and PID namespaces: only `lo`, own pids.
//!     `--net host` (the dialer only, D28) keeps the host's network
//!     namespace: seccomp then also allows AF_INET TCP/UDP sockets, and
//!     Landlock denies every TCP bind and allows TCP connect only to the
//!     `--connect-tcp` ports. Everything else below is unchanged.
//!  4. a new root holding only the listed paths and the shares (each its
//!     own bind under `/share/NAME`), each opened once without following
//!     symbolic links; that fd is both the bind source and the Landlock rule.
//!     `/scratch` (TMPDIR) is a 256 MiB tmpfs, or with `--scratch DIR` (the
//!     agent QEMU only, never `--net host`) that host folder, so QEMU's
//!     snapshot layer lands on host disk, not in RAM (spec VM-AG-1)
//!  5. Landlock and no_new_privs; seccomp
//!  6. setsid; a fixed environment (nothing from the host)
//!
//! `lock` mode is the single-instance lock for the project daemon (lock.rs).
//! There is no test mode: no flag skips or widens a layer.
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("rfconfine supports Linux x86_64 only");

mod args;
mod landlock;
mod lock;
mod root;
mod seccomp;
mod sys;

use args::{Confine, Mode, Net};
use std::ffi::CString;
use std::io::Error;
use std::process::exit;
use std::sync::atomic::{AtomicI32, Ordering};
use sys::{ck, close_range, die_with_parent, Res};

/// rfconfine itself refused or failed (the `env`/`docker run` convention);
/// the helper's own exit status is passed through otherwise.
const EXIT_REFUSED: i32 = 125;
/// The helper's whole environment.
const ENV: [&str; 2] = ["PATH=/usr/bin:/bin", "TMPDIR=/scratch"];

fn fail(msg: &str) -> ! {
    eprintln!("rfconfine: {msg}");
    exit(EXIT_REFUSED)
}

fn main() {
    let a: Vec<_> = std::env::args_os().skip(1).collect();
    match args::parse(&a) {
        Ok(Mode::Run(c)) => run(&c),
        Ok(Mode::Lock(l)) => match lock::run(&l) {
            lock::Outcome::Busy => {
                eprintln!("rfconfine: {} is held by another process", l.file.display());
                exit(lock::EXIT_BUSY)
            }
            lock::Outcome::Failed(e) => fail(&e),
        },
        Err(e) => fail(&format!("{e}\n{}", args::USAGE)),
    }
}

static CHILD: AtomicI32 = AtomicI32::new(0);
extern "C" fn forward(sig: libc::c_int) {
    let c = CHILD.load(Ordering::SeqCst);
    if c > 0 {
        unsafe { libc::kill(c, sig) };
    }
}

fn run(c: &Confine) -> ! {
    landlock::check_abi(landlock::abi()).unwrap_or_else(|e| fail(&e));
    die_with_parent(c.parent).unwrap_or_else(|e| fail(&e));
    // One id each: our own uid/gid, seen inside as themselves or as
    // `--inner-id` (never 0: no root inside, so no capability survives exec).
    // A single-line map whose outer id is our own needs no newuidmap.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let (inner_uid, inner_gid) = c.inner_id.unwrap_or((uid, gid));
    let netns = if c.net == Net::None { libc::CLONE_NEWNET } else { 0 };
    let ns = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | netns | libc::CLONE_NEWPID;
    ck(unsafe { libc::unshare(ns) } as _, "unshare").unwrap_or_else(|e| fail(&e));
    for (f, s) in [
        ("/proc/self/setgroups", "deny".to_string()),
        ("/proc/self/uid_map", format!("{inner_uid} {uid} 1\n")),
        ("/proc/self/gid_map", format!("{inner_gid} {gid} 1\n")),
    ] {
        std::fs::write(f, s).unwrap_or_else(|e| fail(&format!("{f}: {e}")));
    }
    // Credentials changed: set the parent-death signal again and recheck.
    die_with_parent(c.parent).unwrap_or_else(|e| fail(&e));
    let mut pfd = [0i32; 2];
    ck(unsafe { libc::pipe2(pfd.as_mut_ptr(), libc::O_CLOEXEC) } as _, "pipe2").unwrap_or_else(|e| fail(&e));
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        fail(&format!("fork: {}", Error::last_os_error()))
    }
    if pid > 0 {
        // The waiter, outside the new PID namespace: forwards signals and
        // returns the helper's exit status.
        CHILD.store(pid, Ordering::SeqCst);
        unsafe {
            libc::close(pfd[0]);
            for s in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
                libc::signal(s, forward as *const () as libc::sighandler_t);
            }
        }
        let mut st = 0;
        while unsafe { libc::waitpid(pid, &mut st, 0) } != pid {
            if Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                fail(&format!("waitpid: {}", Error::last_os_error()))
            }
        }
        exit(if libc::WIFEXITED(st) {
            libc::WEXITSTATUS(st)
        } else {
            128 + libc::WTERMSIG(st)
        })
    }
    // PID 1 of the new namespace; dies with the waiter.
    unsafe { libc::close(pfd[1]) };
    let r = confine_self(c, pfd[0]);
    let e = r.err().unwrap_or_default();
    fail(&e)
}

/// Runs in the child; only returns on failure.
fn confine_self(c: &Confine, pipe_rd: libc::c_int) -> Res<()> {
    // getppid() is 0 for PID 1 of a namespace, so the waiter's liveness is
    // checked on the pipe instead: EOF means it is gone.
    ck(
        unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) } as _,
        "PR_SET_PDEATHSIG",
    )?;
    let mut p = libc::pollfd {
        fd: pipe_rd,
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut p, 1, 0) } != 0 {
        return Err("the waiter is gone".into());
    }
    root::make_private()?;
    let listed = root::open_listed(&c.paths)?;
    let shared = root::open_shares(&c.shares)?;
    let scratch_dir = c.scratch.as_deref().map(root::open_scratch).transpose()?;
    root::build(&c.paths, &listed, &c.shares, &shared, scratch_dir.as_ref())?;
    let scratch = root::open_own("/scratch")?;
    let proc_fd = root::open_own("/proc")?;
    let share_root = root::open_own(args::SHARE_ROOT)?;
    let mut rules: Vec<(u64, &std::os::fd::OwnedFd)> = listed
        .iter()
        .chain(&shared)
        .map(|l| (landlock::access(l.kind, l.is_dir), &l.fd))
        .collect();
    rules.push((landlock::access(args::Kind::Rw, true), &scratch));
    rules.push((landlock::access(args::Kind::Ro, true), &proc_fd));
    // Read-only, so the server can list `/share`; adds nothing beneath a
    // share that its own rule lacks (every share rule holds FS_RO).
    rules.push((landlock::access(args::Kind::Ro, true), &share_root));
    let connect_tcp: &[u16] = match &c.net {
        Net::None => &[],
        Net::Host { connect_tcp } => connect_tcp,
    };
    landlock::restrict(&rules, connect_tcp)?;
    drop(listed);
    drop(shared);
    drop(scratch_dir);
    seccomp::install(c.net != Net::None)?;
    ck(unsafe { libc::setsid() } as _, "setsid")?;
    // Only stdin, stdout and stderr cross into the helper: an fd the caller
    // leaked (a lock, a socket, a host folder) would bypass the new root.
    close_range(3, libc::c_uint::MAX, libc::CLOSE_RANGE_CLOEXEC)?;
    let env: Vec<CString> = ENV.iter().map(|s| CString::new(*s).unwrap()).collect();
    let mut envp: Vec<*const libc::c_char> = env.iter().map(|s| s.as_ptr()).collect();
    envp.push(std::ptr::null());
    let mut argv: Vec<*const libc::c_char> = c.cmd.iter().map(|s| s.as_ptr()).collect();
    argv.push(std::ptr::null());
    unsafe { libc::execve(argv[0], argv.as_ptr(), envp.as_ptr()) };
    Err(format!("exec {}: {}", c.cmd[0].to_string_lossy(), Error::last_os_error()))
}
