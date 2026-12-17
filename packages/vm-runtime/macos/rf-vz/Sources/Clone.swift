// `rf-vz clone <source> <target>` (plan phase M, M1): the per-session disk
// of a `snapshot` disk (VM-AG-1 on macOS) as an APFS clone. Node cannot ask
// for one: libuv's COPYFILE_FICLONE_FORCE is the Linux FICLONE ioctl and
// returns ENOSYS on macOS (Mac run at 231b7af), so the host side runs this.
//
// clonefile(2) only: it clones or fails, it never copies data. The flags:
//   CLONE_NOFOLLOW     a source that is a link is cloned as the link, never
//                      followed (the host side also refuses a linked source)
//   CLONE_NOOWNERCOPY  the clone is owned by this user, not the source's owner
// clonefile(2) also refuses a target that exists (EEXIST); the host side
// checks the result (regular file, one link, the image's size) and makes it
// 0600 through its own fd.
//
// Exit 0: cloned. Exit 1: clonefile(2) failed; stderr is one line
// `rf-vz clone: <errno name> <strerror>`, which the host side maps
// (ENOTSUP or EXDEV: not one APFS volume). Exit 125: refused arguments.

import Darwin
import Foundation

private let cloneNoFollow: UInt32 = 0x0001 // CLONE_NOFOLLOW, <sys/clonefile.h>
private let cloneNoOwnerCopy: UInt32 = 0x0002 // CLONE_NOOWNERCOPY

private let errnoNames: [Int32: String] = [
    EPERM: "EPERM", ENOENT: "ENOENT", EIO: "EIO", EACCES: "EACCES", EEXIST: "EEXIST",
    EXDEV: "EXDEV", ENOTDIR: "ENOTDIR", EISDIR: "EISDIR", EINVAL: "EINVAL", ENOSPC: "ENOSPC",
    EROFS: "EROFS", ELOOP: "ELOOP", ENAMETOOLONG: "ENAMETOOLONG", ENOTSUP: "ENOTSUP",
    ENOSYS: "ENOSYS", EDQUOT: "EDQUOT", EFAULT: "EFAULT", EBADF: "EBADF",
]

func clone(_ a: [String]) -> Never {
    guard a.count == 2, isPlainAbsolute(a[0]), isPlainAbsolute(a[1]) else {
        fail("usage: rf-vz clone <source> <target> (absolute, normalized paths)")
    }
    if clonefile(a[0], a[1], cloneNoFollow | cloneNoOwnerCopy) == 0 { exit(0) }
    let e = errno
    let name = errnoNames[e] ?? "E\(e)"
    FileHandle.standardError.write(Data("rf-vz clone: \(name) \(String(cString: strerror(e)))\n".utf8))
    exit(1)
}
