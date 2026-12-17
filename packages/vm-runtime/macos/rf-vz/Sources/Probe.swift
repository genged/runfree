// `rf-vz probe` (plan phase M, M0 spike only; review S10): compiled only
// into spike builds (`RF_VZ_SPIKE=1 build.sh`, which scripts/mac-spike.sh
// sets); a release build has no probe code, so `rf-vz probe` is an unknown
// mode there. It reports what App Sandbox lets this signed helper do, from
// inside the helper itself, so the spike reads the real sandbox rather than
// the entitlements file. Prints one `name=value` line each:
//
//   sandboxed      yes when the process runs in an App Sandbox container
//   tcp-connect    an outbound TCP connect to 1.1.1.1:443 (want: denied)
//   tcp-listen     a TCP listen on 127.0.0.1, any port (want: denied)
//   read:<path>    opening a file read-only (--read)
//   unix:<path>    binding a unix socket there, then removing it (--unix)
//   connect:<path> connecting to an existing unix socket (--connect): does
//                  the sandbox without network.client block unix connect()?
//
// It only tries what the helper's own code could do anyway; it opens no
// guest and changes nothing it does not remove again.

#if RF_VZ_SPIKE
import Darwin
import Foundation

func probe(_ a: [String]) -> Never {
    var reads: [String] = []
    var unixPaths: [String] = []
    var connects: [String] = []
    var i = 0
    while i < a.count {
        guard i + 1 < a.count, isPlainAbsolute(a[i + 1]) else { fail("probe: \(a[i]) needs an absolute, normalized path") }
        switch a[i] {
        case "--read": reads.append(a[i + 1])
        case "--unix": unixPaths.append(a[i + 1])
        case "--connect": connects.append(a[i + 1])
        default: fail("probe: unknown option \(a[i])")
        }
        i += 2
    }
    let env = ProcessInfo.processInfo.environment
    print("sandboxed=\(env["APP_SANDBOX_CONTAINER_ID"] == nil ? "no" : "yes")")
    print("tcp-connect=\(tcpConnect())")
    print("tcp-listen=\(tcpListen())")
    for p in reads {
        let fd = open(p, O_RDONLY | O_CLOEXEC)
        if fd >= 0 { close(fd); print("read:\(p)=allowed") } else { print("read:\(p)=denied (\(String(cString: strerror(errno))))") }
    }
    for p in unixPaths { print("unix:\(p)=\(unixBind(p))") }
    for p in connects { print("connect:\(p)=\(unixConnect(p))") }
    exit(0)
}

private func describe(_ ok: Bool) -> String {
    ok ? "allowed" : "denied (\(String(cString: strerror(errno))))"
}

private func tcpConnect() -> String {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return describe(false) }
    defer { close(fd) }
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = in_port_t(443).bigEndian
    addr.sin_addr.s_addr = inet_addr("1.1.1.1")
    let r = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
    return describe(r == 0)
}

private func tcpListen() -> String {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return describe(false) }
    defer { close(fd) }
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    addr.sin_addr.s_addr = inet_addr("127.0.0.1")
    let b = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
    guard b == 0 else { return describe(false) }
    return describe(listen(fd, 1) == 0)
}

private func unixBind(_ p: String) -> String {
    let bytes = Array(p.utf8)
    guard bytes.count <= unixSocketPathMax else { return "refused (over \(unixSocketPathMax) bytes)" }
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return describe(false) }
    defer { close(fd) }
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    withUnsafeMutableBytes(of: &addr.sun_path) { raw in
        raw.copyBytes(from: bytes)
        raw[bytes.count] = 0
    }
    let r = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
    let result = describe(r == 0)
    if r == 0 { unlink(p) }
    return result
}

private func unixConnect(_ p: String) -> String {
    let bytes = Array(p.utf8)
    guard bytes.count <= unixSocketPathMax else { return "refused (over \(unixSocketPathMax) bytes)" }
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return describe(false) }
    defer { close(fd) }
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    withUnsafeMutableBytes(of: &addr.sun_path) { raw in
        raw.copyBytes(from: bytes)
        raw[bytes.count] = 0
    }
    let r = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
    return describe(r == 0)
}
#endif
