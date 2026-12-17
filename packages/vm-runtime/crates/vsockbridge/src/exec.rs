//! Exec service (spec §8, VM-EX-1..4): one command per host-opened exec
//! stream, as `docker exec` did.
//!
//! Child order (VM-EX-1): setsid, controlling pty (tty mode), stdio, signal
//! defaults, setgroups(0), setgid, setuid, chdir; any failure exits 126
//! before execve. PATH lookup uses the request's PATH, never the bridge's
//! (VM-EX-2); no command found exits 127. Everything the child needs is built
//! before fork: after fork in a threaded process the child makes only
//! async-signal-safe calls. A dropped host stream sends SIGHUP then SIGCONT
//! to the process group, as a closed terminal does (VM-EX-3). After the child
//! exits, output drains for at most 300 ms, then X is the last frame (VM-EX-4).

use crate::exec_frames::{encode_out, Direction, ExecDecoder, ExecFrame, Start};
use crate::mux::{Stream, StreamReader, StreamWriter};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_PATH: &[u8] = b"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
pub const DRAIN: Duration = Duration::from_millis(300);
const OUT_CHUNK: usize = 16 * 1024;

/// Reads frames off the stream until one completes; `None` on EOF, reset or a refused frame.
struct FrameReader {
    r: StreamReader,
    d: ExecDecoder,
    queue: std::collections::VecDeque<ExecFrame>,
}

impl FrameReader {
    fn next(&mut self) -> Option<ExecFrame> {
        let mut b = [0u8; 64 * 1024];
        loop {
            if let Some(f) = self.queue.pop_front() {
                return Some(f);
            }
            match self.r.read(&mut b) {
                Ok(0) | Err(_) => return None,
                Ok(n) => match self.d.push(&b[..n]) {
                    Ok(fs) => self.queue.extend(fs),
                    Err(_) => {
                        // A refused frame closes the connection (spec §8).
                        self.r.reset();
                        return None;
                    }
                },
            }
        }
    }
}

/// The output side: `None` once X went out, so a late pump never writes after it.
type Out = Arc<Mutex<Option<StreamWriter>>>;

fn send(out: &Out, f: &ExecFrame) -> bool {
    let mut g = out.lock().unwrap_or_else(|p| p.into_inner());
    match g.as_mut() {
        Some(w) => w.write_all(&encode_out(f)).is_ok(),
        None => false,
    }
}

struct Spawned {
    pid: libc::pid_t,
    stdin: OwnedFd,
    stdout: OwnedFd,
    stderr: Option<OwnedFd>,
}

fn cstr(v: &[u8]) -> io::Result<CString> {
    CString::new(v).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// Candidate paths for argv[0]: itself when it holds a '/', else each PATH entry (empty = ".").
fn candidates(arg0: &[u8], env: &[(Vec<u8>, Vec<u8>)]) -> io::Result<Vec<CString>> {
    if arg0.contains(&b'/') {
        return Ok(vec![cstr(arg0)?]);
    }
    let path = env
        .iter()
        .rev()
        .find(|(k, _)| k == b"PATH")
        .map_or(DEFAULT_PATH, |(_, v)| v.as_slice());
    path.split(|b| *b == b':')
        .map(|d| {
            let mut p = if d.is_empty() { b".".to_vec() } else { d.to_vec() };
            p.push(b'/');
            p.extend_from_slice(arg0);
            cstr(&p)
        })
        .collect()
}

fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut f = [0; 2];
    if unsafe { libc::pipe2(f.as_mut_ptr(), libc::O_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(f[0]), OwnedFd::from_raw_fd(f[1])) })
}

fn spawn(s: &Start) -> io::Result<Spawned> {
    let argv: Vec<CString> = s.argv.iter().map(|a| cstr(a)).collect::<io::Result<_>>()?;
    let envs: Vec<CString> = s
        .env
        .iter()
        .map(|(k, v)| {
            let mut e = k.clone();
            e.push(b'=');
            e.extend_from_slice(v);
            cstr(&e)
        })
        .collect::<io::Result<_>>()?;
    let cands = candidates(&s.argv[0], &s.env)?;
    let cwd = cstr(&s.cwd)?;
    let mut argp: Vec<*const libc::c_char> = argv.iter().map(|a| a.as_ptr()).collect();
    argp.push(std::ptr::null());
    let mut envp: Vec<*const libc::c_char> = envs.iter().map(|a| a.as_ptr()).collect();
    envp.push(std::ptr::null());
    let candp: Vec<*const libc::c_char> = cands.iter().map(|a| a.as_ptr()).collect();
    // setgroups needs CAP_SETGID. A bridge that is not root (tests only; the
    // guest bridge runs as root) asked for its own ids has nothing to drop;
    // any other request still goes through setgroups and fails with 126.
    let drop_groups = unsafe { libc::geteuid() == 0 || libc::getuid() != s.uid || libc::getgid() != s.gid };

    let (stdin_child, stdin_ours, stdout_child, stdout_ours, stderr_child, stderr_ours, slave);
    if s.tty {
        let (mut master, mut sl) = (-1, -1);
        let ws = libc::winsize {
            ws_row: s.rows,
            ws_col: s.cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        if unsafe { libc::openpty(&mut master, &mut sl, std::ptr::null_mut(), std::ptr::null(), &ws) } < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(sl, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        let master = unsafe { OwnedFd::from_raw_fd(master) };
        let sl = unsafe { OwnedFd::from_raw_fd(sl) };
        let m2 = master.try_clone()?;
        (stdin_child, stdout_child, stderr_child) = (sl.as_raw_fd(), sl.as_raw_fd(), sl.as_raw_fd());
        (stdin_ours, stdout_ours, stderr_ours) = (master, m2, None);
        slave = Some(sl);
    } else {
        let (ir, iw) = pipe()?;
        let (or, ow) = pipe()?;
        let (er, ew) = pipe()?;
        (stdin_child, stdout_child, stderr_child) = (ir.as_raw_fd(), ow.as_raw_fd(), ew.as_raw_fd());
        (stdin_ours, stdout_ours, stderr_ours) = (iw, or, Some(er));
        slave = None;
        // Child ends stay open until after fork; they close when these drop.
        std::mem::forget((ir, ow, ew));
    }
    let child_fds: Vec<RawFd> = if s.tty {
        vec![]
    } else {
        vec![stdin_child, stdout_child, stderr_child]
    };
    let (uid, gid, tty) = (s.uid, s.gid, s.tty);
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let e = io::Error::last_os_error();
        for fd in &child_fds {
            unsafe { libc::close(*fd) };
        }
        return Err(e);
    }
    if pid == 0 {
        unsafe {
            child(
                tty,
                stdin_child,
                stdout_child,
                stderr_child,
                drop_groups,
                uid,
                gid,
                &cwd,
                &candp,
                &argp,
                &envp,
            )
        }
    }
    for fd in child_fds {
        unsafe { libc::close(fd) };
    }
    drop(slave);
    Ok(Spawned {
        pid,
        stdin: stdin_ours,
        stdout: stdout_ours,
        stderr: stderr_ours,
    })
}

/// The forked child. Only async-signal-safe calls.
#[allow(clippy::too_many_arguments)]
unsafe fn child(
    tty: bool,
    i: RawFd,
    o: RawFd,
    e: RawFd,
    drop_groups: bool,
    uid: u32,
    gid: u32,
    cwd: &CString,
    cands: &[*const libc::c_char],
    argv: &[*const libc::c_char],
    envp: &[*const libc::c_char],
) -> ! {
    if libc::setsid() < 0 {
        libc::_exit(126);
    }
    if tty && libc::ioctl(i, libc::TIOCSCTTY, 0) < 0 {
        libc::_exit(126);
    }
    if libc::dup2(i, 0) < 0 || libc::dup2(o, 1) < 0 || libc::dup2(e, 2) < 0 {
        libc::_exit(126);
    }
    // Rust ignores SIGPIPE; an ignored disposition survives execve.
    for sig in 1..32 {
        if sig != libc::SIGKILL && sig != libc::SIGSTOP {
            libc::signal(sig, libc::SIG_DFL);
        }
    }
    let mut set: libc::sigset_t = std::mem::zeroed();
    libc::sigemptyset(&mut set);
    libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
    let none: [libc::gid_t; 0] = [];
    if drop_groups && libc::setgroups(0, none.as_ptr()) < 0 {
        libc::_exit(126);
    }
    if libc::setgid(gid) < 0 || libc::setuid(uid) < 0 || libc::chdir(cwd.as_ptr()) < 0 {
        libc::_exit(126);
    }
    let mut code = 127;
    for c in cands {
        libc::execve(*c, argv.as_ptr(), envp.as_ptr());
        let err = *libc::__errno_location();
        if err != libc::ENOENT && err != libc::ENOTDIR {
            code = 126;
        }
    }
    libc::_exit(code)
}

fn pump(fd: OwnedFd, stderr: bool, out: Out, done: mpsc::Sender<()>) {
    thread::spawn(move || {
        let mut f = File::from(fd);
        let mut b = vec![0u8; OUT_CHUNK];
        loop {
            match f.read(&mut b) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let d = b[..n].to_vec();
                    if !send(&out, &if stderr { ExecFrame::R(d) } else { ExecFrame::O(d) }) {
                        break;
                    }
                }
            }
        }
        let _ = done.send(());
    });
}

fn hang_up(pid: libc::pid_t) {
    unsafe {
        libc::kill(-pid, libc::SIGHUP);
        libc::kill(-pid, libc::SIGCONT);
    }
}

/// Serves one exec stream to its end.
pub fn serve(stream: Stream) {
    let (r, w) = stream.split();
    let mut frames = FrameReader {
        r,
        d: ExecDecoder::new(Direction::HostToGuest, true),
        queue: Default::default(),
    };
    let Some(ExecFrame::S(start)) = frames.next() else {
        return w.reset();
    };
    let out: Out = Arc::new(Mutex::new(Some(w)));
    let sp = match spawn(&start) {
        Ok(sp) => sp,
        Err(_) => {
            finish(&out, 126);
            return;
        }
    };
    let pid = sp.pid;
    let (tx, rx) = mpsc::channel();
    let pumps = 1 + usize::from(sp.stderr.is_some());
    pump(sp.stdout, false, out.clone(), tx.clone());
    if let Some(e) = sp.stderr {
        pump(e, true, out.clone(), tx);
    }
    let tty = start.tty;
    let input = sp.stdin;
    let out2 = out.clone();
    thread::spawn(move || {
        let mut stdin = Some(File::from(input));
        loop {
            match frames.next() {
                Some(ExecFrame::I(d)) => {
                    if let Some(f) = stdin.as_mut() {
                        let _ = f.write_all(&d);
                    }
                }
                Some(ExecFrame::E) => {
                    if tty {
                        if let Some(f) = stdin.as_mut() {
                            let _ = f.write_all(&[4]);
                        }
                    } else {
                        stdin = None;
                    }
                }
                Some(ExecFrame::W { rows, cols }) => {
                    if let Some(f) = stdin.as_ref() {
                        let ws = libc::winsize {
                            ws_row: rows,
                            ws_col: cols,
                            ws_xpixel: 0,
                            ws_ypixel: 0,
                        };
                        unsafe { libc::ioctl(f.as_raw_fd(), libc::TIOCSWINSZ, &ws) };
                    }
                }
                Some(ExecFrame::K(sig)) => unsafe {
                    libc::kill(-pid, i32::from(sig));
                },
                Some(_) => {}
                None => {
                    // After X the command is over: a host closing then is no hang-up.
                    if out2.lock().unwrap_or_else(|p| p.into_inner()).is_some() {
                        hang_up(pid);
                    }
                    break;
                }
            }
        }
    });
    let mut st = 0;
    while unsafe { libc::waitpid(pid, &mut st, 0) } < 0 {
        if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
    }
    let code = if libc::WIFEXITED(st) {
        libc::WEXITSTATUS(st)
    } else {
        128 + libc::WTERMSIG(st)
    };
    // Output still buffered after exit; a background child holding the output must not hold X back.
    let deadline = Instant::now() + DRAIN;
    for _ in 0..pumps {
        let left = deadline.saturating_duration_since(Instant::now());
        if rx.recv_timeout(left).is_err() {
            break;
        }
    }
    finish(&out, code);
}

fn finish(out: &Out, code: i32) {
    let mut g = out.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(mut w) = g.take() {
        if w.write_all(&encode_out(&ExecFrame::X(code))).is_ok() {
            w.finish();
        }
    }
}
