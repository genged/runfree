// `rf-vz lock LOCKFILE -- /ABS/CMD [ARG]...`: the project daemon's
// single-instance lock on macOS (VM runtime spec VM-PD-2; plan phase M seam
// "lock.ts hides flock"; user decision 2026-11-29: the lock helper is a mode
// of rf-vz, no Rust on the Mac). The contract is `rfconfine lock`'s, which is
// Linux-only (namespaces, Landlock, seccomp), and of the Rust `rflock` this
// replaces, line for line:
//
//   flock(LOCK_EX|LOCK_NB) on an O_CLOEXEC fd of LOCKFILE
//     busy -> exit 75, CMD never runs
//     held -> spawn a holder (`rf-vz lock-holder`, keeps the fd, dies with
//             CMD), exec CMD in this same pid, so the spawned pid is the
//             daemon's pid and the holder's parent is the daemon
//
// The kernel drops the lock when the holder dies, and the holder dies with
// CMD, so there is no stale-lock step. The lock fd is close-on-exec: CMD and
// every helper it spawns (rf-vz boot included) hold no fd on the lock (review
// S9), so `lsof` on the lock file lists the holder alone (projectd/lock.ts).
//
// LOCKFILE is opened one component at a time with O_NOFOLLOW, so a symbolic
// link anywhere in the path is refused (macOS has no openat2
// RESOLVE_NO_SYMLINKS). Callers pass resolved paths.
//
// Parent death: a kqueue EVFILT_PROC/NOTE_EXIT watch on CMD's pid, re-checked
// with getppid() after arming, so a CMD that died first is never outlived; if
// the watch cannot be armed the holder polls getppid() (review L4).
//
// main.swift dispatches here before its umask and SIGPIPE changes, so CMD
// starts with the caller's umask and signal dispositions, as under rflock.
//
// The holder is spawned, not forked: Swift marks fork() unavailable (first
// Mac compile, db4e970), and a forked Swift child may not safely run Swift
// code. posix_spawn with POSIX_SPAWN_CLOEXEC_DEFAULT starts this same binary
// (argv[0], which projectd passes as the verified absolute part path) with
// exactly one fd, the lock as fd 3 (the dup2 action clears its close-on-exec),
// every other fd closed by the kernel, and an empty environment. The flock
// belongs to the shared open file description, so the holder holds it too.

import Darwin

/// The lock is held by another instance.
private let exitBusy: Int32 = 75
private let lockUsage = "usage: rf-vz lock LOCKFILE -- /ABS/CMD [ARG]..."

private func lockRefuse(_ message: String) -> Never {
    fail("\(message)\n\(lockUsage)")
}

private func lockOSError(_ what: String, _ e: Int32) -> String {
    e == ELOOP ? "\(what): no symbolic links are allowed in the lock path" : "\(what): \(String(cString: strerror(e)))"
}

/// Opens LOCKFILE without following a link in any component. Returns an
/// O_CLOEXEC fd of a regular file, created 0600 when missing.
private func openLock(_ file: String) -> Int32 {
    let parts = file.dropFirst().split(separator: "/", omittingEmptySubsequences: false).map(String.init)
    guard let name = parts.last else { fail("empty lock path") }
    var dir = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
    if dir < 0 { fail(lockOSError("open /", errno)) }
    for d in parts.dropLast() {
        let next = openat(dir, d, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        if next < 0 {
            var message = lockOSError("open \(file)", errno)
            var st = stat()
            if fstatat(dir, d, &st, AT_SYMLINK_NOFOLLOW) == 0 && (st.st_mode & S_IFMT) == S_IFLNK {
                message = "open \(file): no symbolic links are allowed in the lock path"
            }
            close(dir)
            fail(message)
        }
        close(dir)
        dir = next
    }
    let fd = openat(dir, name, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
    let openErrno = errno
    close(dir)
    if fd < 0 { fail(lockOSError("open \(file)", openErrno)) }
    var st = stat()
    if fstat(fd, &st) != 0 {
        let e = errno
        close(fd)
        fail(lockOSError("stat \(file)", e))
    }
    if (st.st_mode & S_IFMT) != S_IFREG {
        close(fd)
        fail("\(file) is not a regular file")
    }
    return fd
}

/// The holder: keeps only the lock fd (and its kqueue) and waits for CMD, its
/// parent, to die. Catchable signals are ignored, so only CMD's death or
/// SIGKILL ends it; exiting drops the lock, never keeps it stale. It was
/// spawned with the lock as its only fd (POSIX_SPAWN_CLOEXEC_DEFAULT).
private func holdLock(_ daemon: pid_t) -> Never {
    // Signals first: CMD runs (and may signal its group) while this sets up.
    var sig: Int32 = 1
    while sig < 32 {
        if sig != SIGKILL && sig != SIGSTOP && sig != SIGCHLD { signal(sig, SIG_IGN) }
        sig += 1
    }
    let kq = kqueue()
    var armed = false
    if kq >= 0 {
        var ev = kevent(ident: UInt(daemon), filter: Int16(EVFILT_PROC), flags: UInt16(EV_ADD | EV_ONESHOT), fflags: UInt32(NOTE_EXIT), data: 0, udata: nil)
        armed = kevent(kq, &ev, 1, nil, 0, nil) == 0
    }
    // Armed; a daemon that already died is caught here.
    if armed && getppid() == daemon {
        while true {
            var out = kevent()
            let n = kevent(kq, nil, 0, &out, 1, nil)
            if n > 0 || (n < 0 && errno != EINTR) { break }
        }
    } else if !armed {
        // The watch could not be armed: poll, so a live daemon never loses its lock.
        while getppid() == daemon { usleep(200_000) }
    }
    _exit(0)
}

func lockMode(_ a: [String]) -> Never {
    guard let file = a.first else { lockRefuse("missing LOCKFILE") }
    guard isPlainAbsolute(file) else { lockRefuse("path must be absolute and normalized: \(file)") }
    guard a.count >= 2 else { lockRefuse("missing -- before the command") }
    guard a[1] == "--" else { lockRefuse("unknown option \(a[1])") }
    let cmd = Array(a.dropFirst(2))
    guard let first = cmd.first else { lockRefuse("missing command") }
    guard first.hasPrefix("/") else { lockRefuse("command must be an absolute path: \(first)") }
    guard CommandLine.arguments[0].hasPrefix("/") else { lockRefuse("rf-vz must be started by its absolute path for lock mode") }
    // Everything exec needs, before the lock.
    var argv: [UnsafeMutablePointer<CChar>?] = cmd.map { strdup($0) }
    argv.append(nil)

    let fd = openLock(file)
    if flock(fd, LOCK_EX | LOCK_NB) != 0 {
        let e = errno
        if e == EWOULDBLOCK { fail("\(file) is held by another process", code: exitBusy) }
        fail("flock \(file): \(String(cString: strerror(e)))")
    }
    let me = getpid()
    spawnHolder(me, fd, file)
    // Lock mode starts the user's own daemon, not a helper: its environment stays.
    execv(first, argv)
    fail("exec \(first): \(String(cString: strerror(errno)))")
}

/// Spawns `rf-vz lock-holder <daemon pid>` with the lock as its fd 3 and no
/// other fd. A failed spawn exits nonzero before CMD runs; the lock goes with
/// this process.
private func spawnHolder(_ daemon: pid_t, _ lockFd: Int32, _ file: String) {
    let me = CommandLine.arguments[0]
    var actions: posix_spawn_file_actions_t?
    var attr: posix_spawnattr_t?
    guard posix_spawn_file_actions_init(&actions) == 0, posix_spawnattr_init(&attr) == 0 else {
        fail("lock \(file): cannot set up the holder spawn")
    }
    defer {
        posix_spawn_file_actions_destroy(&actions)
        posix_spawnattr_destroy(&attr)
    }
    // dup2 onto fd 3 makes an inherited fd without close-on-exec; when the lock
    // already is fd 3, dup2(3, 3) would leave its close-on-exec set, so it is
    // marked inherited instead (Apple's addinherit_np, made for CLOEXEC_DEFAULT).
    let keep = lockFd == holderLockFd
        ? posix_spawn_file_actions_addinherit_np(&actions, holderLockFd)
        : posix_spawn_file_actions_adddup2(&actions, lockFd, holderLockFd)
    guard keep == 0, posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)) == 0
    else { fail("lock \(file): cannot set up the holder spawn") }
    var argv: [UnsafeMutablePointer<CChar>?] = [strdup(me), strdup("lock-holder"), strdup(String(daemon)), nil]
    var envp: [UnsafeMutablePointer<CChar>?] = [nil]
    var pid: pid_t = 0
    let r = posix_spawn(&pid, me, &actions, &attr, &argv, &envp)
    if r != 0 { fail("lock \(file): spawn the holder: \(String(cString: strerror(r)))") }
}

/// The holder's lock fd number.
private let holderLockFd: Int32 = 3

/// `rf-vz lock-holder <daemon pid>`: internal to lock mode. Refuses unless fd
/// 3 is an open regular file and the given pid is this process's parent, so
/// running it by hand holds nothing.
func lockHolderMode(_ a: [String]) -> Never {
    guard a.count == 1, let daemon = pid_t(a[0]), daemon > 1 else { _exit(2) }
    var st = stat()
    guard fstat(holderLockFd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, getppid() == daemon else { _exit(2) }
    holdLock(daemon)
}
