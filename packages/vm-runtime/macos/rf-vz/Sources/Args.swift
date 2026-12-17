// rf-vz command line (VM runtime plan phase M; spec §18, D39, D40).
//
// The host side (packages/cli/src/vm/vz-launcher.ts `vzLauncherArgv`) builds
// this exact list and its unit test pins it; this parser accepts nothing else:
//
//   rf-vz boot --kernel ABS --initrd ABS --cmdline STR --cpus N --memory-mib N
//              --port rf.ctl ABS --port rf.net ABS
//              [--disk ro|rw SERIAL|- ABS]...
//              [--share TAG NAME ro|rw ABS]...
//              [--console-log ABS]
//   rf-vz clone ABS ABS                             (Clone.swift)
//   rf-vz lock ABS -- /ABS/CMD [ARG]...             (Lock.swift)
//   rf-vz probe [--read ABS]... [--unix ABS]...     (spike builds only, see Probe.swift)
//
// There is no option for a network device, a vsock device, another serial
// port, or a pre-connected socket: the configuration has none (D21, D30).

import Darwin
import Foundation

/// A refused argument or configuration: nothing was started.
let exitRefused: Int32 = 125

func fail(_ message: String, code: Int32 = exitRefused) -> Never {
    FileHandle.standardError.write(Data("rf-vz: \(message)\n".utf8))
    exit(code)
}

/// macOS `sun_path` holds 104 bytes with the NUL (spec VM-PD-1a).
let unixSocketPathMax = 103

/// Absolute and normalized: no `.`, `..`, empty components, trailing `/`, NUL or newline.
/// A share folder is its own real path (realpath(3) follows a link in any
/// component, which `VZSharedDirectory(url:)` would too) and a folder of this
/// user; otherwise exit 125 before the VM is configured. What is left is the
/// check-to-use race (spec §18 residual): a same-user process swapping a
/// component between this check and the framework opening the folder.
func requireRealOwnFolder(_ p: String) {
    guard let r = realpath(p, nil) else { fail("share \(p): \(String(cString: strerror(errno)))") }
    let real = String(cString: r)
    free(r)
    guard real == p else { fail("share \(p) is reached through a link (its real path is \(real))") }
    var st = stat()
    guard lstat(p, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == getuid() else {
        fail("share \(p) is not a folder of this user")
    }
}

func isPlainAbsolute(_ p: String) -> Bool {
    guard p.count > 1, p.hasPrefix("/"), !p.contains("\0"), !p.contains("\n"), !p.contains("\r") else { return false }
    return p.dropFirst().split(separator: "/", omittingEmptySubsequences: false).allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
}

func matches(_ s: String, _ pattern: String) -> Bool {
    s.range(of: pattern, options: .regularExpression) != nil
}

struct DiskArg {
    let readOnly: Bool
    let serial: String?
    let path: String
}

struct ShareDirArg {
    let tag: String
    let name: String
    let readOnly: Bool
    let path: String
}

struct PortArg {
    let name: String
    let path: String
}

struct BootArgs {
    var kernel = ""
    var initrd = ""
    var cmdline = ""
    var cpus = 0
    var memoryMiB = 0
    var ports: [PortArg] = []
    var disks: [DiskArg] = []
    var shares: [ShareDirArg] = []
    var consoleLog: String?
}

/// The two muxed ports, in order (spec VM-MX-7).
let muxPortNames = ["rf.ctl", "rf.net"]

func parseBoot(_ a: [String]) -> BootArgs {
    var b = BootArgs()
    var i = 0
    func next(_ flag: String) -> String {
        i += 1
        guard i < a.count else { fail("\(flag) needs a value") }
        return a[i]
    }
    func path(_ flag: String) -> String {
        let p = next(flag)
        guard isPlainAbsolute(p) else { fail("\(flag) must be an absolute, normalized path: \(p)") }
        return p
    }
    func number(_ flag: String) -> Int {
        let v = next(flag)
        guard matches(v, "^[1-9][0-9]{0,5}$"), let n = Int(v) else { fail("\(flag) must be a positive number: \(v)") }
        return n
    }
    func mode(_ flag: String) -> Bool {
        switch next(flag) {
        case "ro": return true
        case "rw": return false
        case let m: fail("\(flag) mode must be ro or rw: \(m)")
        }
    }
    var seen = Set<String>()
    func once(_ flag: String) {
        guard !seen.contains(flag) else { fail("\(flag) given twice") }
        seen.insert(flag)
    }
    while i < a.count {
        let flag = a[i]
        switch flag {
        case "--kernel": once(flag); b.kernel = path(flag)
        case "--initrd": once(flag); b.initrd = path(flag)
        case "--cmdline":
            once(flag)
            b.cmdline = next(flag)
            guard !b.cmdline.isEmpty, b.cmdline.utf8.count < 2048, matches(b.cmdline, "^[A-Za-z0-9_.,:/+= -]+$") else { fail("--cmdline has characters outside the allowed set") }
        case "--cpus": once(flag); b.cpus = number(flag)
        case "--memory-mib": once(flag); b.memoryMiB = number(flag)
        case "--port":
            let name = next(flag)
            guard muxPortNames.contains(name), !b.ports.contains(where: { $0.name == name }) else { fail("--port name must be rf.ctl or rf.net, once each: \(name)") }
            let p = path(flag)
            guard p.utf8.count <= unixSocketPathMax else { fail("--port \(name) socket path is \(p.utf8.count) bytes, over the \(unixSocketPathMax)-byte unix socket limit: \(p)") }
            b.ports.append(PortArg(name: name, path: p))
        case "--disk":
            let ro = mode(flag)
            let serial = next(flag)
            guard serial == "-" || matches(serial, "^[a-z][a-z0-9-]{0,19}$") else { fail("--disk serial must be - or [a-z][a-z0-9-]{0,19}: \(serial)") }
            b.disks.append(DiskArg(readOnly: ro, serial: serial == "-" ? nil : serial, path: path(flag)))
        case "--share":
            let tag = next(flag)
            let name = next(flag)
            guard matches(tag, "^[a-z][a-z0-9-]{0,30}$") else { fail("--share tag must be [a-z][a-z0-9-]{0,30}: \(tag)") }
            guard matches(name, "^[a-z0-9-]{1,32}$") else { fail("--share folder name must be [a-z0-9-]{1,32}: \(name)") }
            guard !b.shares.contains(where: { $0.tag == tag && $0.name == name }) else { fail("--share \(tag) \(name) given twice") }
            let ro = mode(flag)
            b.shares.append(ShareDirArg(tag: tag, name: name, readOnly: ro, path: path(flag)))
        case "--console-log": once(flag); b.consoleLog = path(flag)
        default: fail("unknown option \(flag)")
        }
        i += 1
    }
    for required in ["--kernel", "--initrd", "--cmdline", "--cpus", "--memory-mib"] where !seen.contains(required) {
        fail("missing \(required)")
    }
    guard b.ports.map({ $0.name }) == muxPortNames else { fail("needs --port rf.ctl and then --port rf.net") }
    return b
}
