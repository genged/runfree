// One muxed port bridged to its unix socket (spec D21, D29, VM-MX-7, VM-MX-8,
// VM-MX-11; plan phase M).
//
// QEMU serves each port as a `server=on,wait=off` chardev socket: one client
// at a time, extra `connect()`s queue, a waiting client takes over when the
// holder leaves, and guest writes block while no client is connected. The
// framework instead attaches a port to two file handles. This bridge gives
// the host the QEMU behaviour:
//
//   guest port ──fromGuest pipe──▶ guestToHost thread ──▶ current client
//   guest port ◀──toGuest pipe──── client thread ◀────── current client
//
//   - the socket is created with umask 077 in the VM folder, which must
//     already exist, be this user's, mode 0700 and not a link; an existing
//     path is refused;
//   - `listen` backlog 4, one `accept` at a time: the next client is taken
//     only after the current one is gone;
//   - with no client, nothing reads the guest pipe, so the guest blocks
//     (pipe buffer full) as it does under QEMU;
//   - bytes read from the guest go to the client current at write time; a
//     client that leaves mid-write loses them (link loss, VM-MX-11: the host
//     mux re-syncs on its next connect and every stream of that mux resets);
//   - a departed client's fd is shut down at once and closed only by the
//     guestToHost thread at a point where it holds no snapshot of it, so an
//     fd number is never reused while a write to it is in flight.
//
// Hostile input: every byte from the guest or the client is copied, never
// parsed. The mux rules live in projectd (VM-MX-2, VM-MX-5).

import Darwin
import Foundation

final class PortBridge {
    let name: String
    let path: String
    private let toGuest: Int32
    private let fromGuest: Int32
    private var listenFd: Int32 = -1
    private let cond = NSCondition()
    private var client: Int32 = -1
    private var retired: [Int32] = []

    /// `toGuest`: write end of the pipe the framework reads for the guest. `fromGuest`: read end of the pipe it writes.
    init(name: String, path: String, toGuest: Int32, fromGuest: Int32) {
        self.name = name
        self.path = path
        self.toGuest = toGuest
        self.fromGuest = fromGuest
    }

    /// Binds and listens; refuses (exits) before the VM starts on any problem.
    func bindOrFail() {
        let parent = (path as NSString).deletingLastPathComponent
        var st = stat()
        guard lstat(parent, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else { fail("\(name): the VM folder \(parent) is missing, not a folder, or a link") }
        guard st.st_uid == getuid() else { fail("\(name): the VM folder \(parent) is owned by another user") }
        // VM-MX-8: only this user may reach the folder's sockets.
        guard (st.st_mode & 0o077) == 0 else { fail("\(name): the VM folder \(parent) must be mode 0700") }
        guard lstat(path, &st) != 0 else { fail("\(name): \(path) already exists; the VM folder must be new") }
        let bytes = Array(path.utf8)
        guard bytes.count <= unixSocketPathMax else { fail("\(name): socket path over \(unixSocketPathMax) bytes: \(path)") }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { fail("\(name): socket: \(String(cString: strerror(errno)))") }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.copyBytes(from: bytes)
            raw[bytes.count] = 0
        }
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard bound == 0 else { fail("\(name): bind \(path): \(String(cString: strerror(errno)))") }
        guard listen(fd, 4) == 0 else { fail("\(name): listen \(path): \(String(cString: strerror(errno)))") }
        listenFd = fd
    }

    func start() {
        Thread { self.acceptLoop() }.start()
        Thread { self.guestToHost() }.start()
    }

    private func acceptLoop() {
        var buf = [UInt8](repeating: 0, count: 65536)
        while true {
            let c = accept(listenFd, nil, nil)
            if c < 0 {
                if errno == EINTR || errno == ECONNABORTED { continue }
                fail("\(name): accept: \(String(cString: strerror(errno)))", code: 1)
            }
            _ = fcntl(c, F_SETFD, FD_CLOEXEC)
            var one: Int32 = 1
            _ = setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
            cond.lock()
            client = c
            cond.broadcast()
            cond.unlock()
            // Client -> guest until the client leaves.
            copy: while true {
                let n = buf.withUnsafeMutableBytes { read(c, $0.baseAddress, $0.count) }
                if n < 0 && errno == EINTR { continue }
                if n <= 0 { break }
                if !writeAll(toGuest, buf, n) {
                    // The guest side is gone: the VM is ending.
                    break copy
                }
            }
            cond.lock()
            if client == c { client = -1 }
            _ = shutdown(c, SHUT_RDWR)
            retired.append(c)
            cond.broadcast()
            cond.unlock()
        }
    }

    private func guestToHost() {
        var buf = [UInt8](repeating: 0, count: 65536)
        while true {
            cond.lock()
            for fd in retired { close(fd) }
            retired.removeAll()
            // No client: do not read, so the guest blocks.
            while client < 0 { cond.wait() }
            cond.unlock()
            let n = buf.withUnsafeMutableBytes { read(fromGuest, $0.baseAddress, $0.count) }
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return } // the framework closed the port: the VM ended
            cond.lock()
            while client < 0 { cond.wait() }
            let c = client
            cond.unlock()
            // A failed write is link loss: the bytes are dropped (see header).
            _ = writeAll(c, buf, n)
        }
    }
}

/// Writes all `n` bytes or returns false.
func writeAll(_ fd: Int32, _ buf: [UInt8], _ n: Int) -> Bool {
    var off = 0
    while off < n {
        let w = buf.withUnsafeBytes { write(fd, $0.baseAddress! + off, n - off) }
        if w < 0 && errno == EINTR { continue }
        if w <= 0 { return false }
        off += w
    }
    return true
}
