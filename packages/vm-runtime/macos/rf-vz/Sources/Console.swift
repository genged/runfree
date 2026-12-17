// The boot console (spec VM-AG-4, SEC-9; console.ts on the host).
//
// Console bytes are hostile guest output, copied as is. By default they go
// to stdout, where the host's `BootConsole` writes this boot's file (capped
// at 4 MiB) and reads the boot proof, exactly as it does for QEMU's
// `-serial stdio`. With `--console-log PATH` (the Mac spike, which has no
// host process reading stdout) the helper writes the file itself under the
// same rules: created new (O_EXCL, never following a link), 0600, capped at
// 4 MiB with the host's marker line, the rest drained and dropped so a
// flood cannot stall the guest.

import Darwin
import Foundation

let consoleCapBytes = 4 * 1024 * 1024
/** The same marker as console.ts `CONSOLE_CAP_MARKER`. */
let consoleCapMarker = "\n[host] console cap reached; rest dropped\n"

final class ConsoleSink {
    private let readFd: Int32
    private let outFd: Int32
    private let capped: Bool

    init(readFd: Int32, logPath: String?) {
        self.readFd = readFd
        if let p = logPath {
            let fd = open(p, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard fd >= 0 else { fail("console log \(p): \(String(cString: strerror(errno)))") }
            outFd = fd
            capped = true
        } else {
            outFd = STDOUT_FILENO
            capped = false
        }
    }

    func start() {
        Thread { self.run() }.start()
    }

    private func run() {
        var buf = [UInt8](repeating: 0, count: 65536)
        var left = consoleCapBytes
        var outOpen = true
        while true {
            let n = buf.withUnsafeMutableBytes { read(readFd, $0.baseAddress, $0.count) }
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { return }
            guard outOpen else { continue }
            if !capped {
                // stdout: the host caps. A gone reader only stops the copy.
                outOpen = writeAll(outFd, buf, n)
                continue
            }
            if left > 0 {
                let part = min(n, left)
                left -= part
                outOpen = writeAll(outFd, buf, part)
                if left == 0 && outOpen {
                    let marker = Array(consoleCapMarker.utf8)
                    outOpen = writeAll(outFd, marker, marker.count)
                }
            }
        }
    }
}
