//! seccomp (classic BPF), the spike's deny list: AF_UNIX sockets only (with
//! `--net host`, also AF_INET TCP and UDP sockets: no raw, packet, netlink,
//! ICMP or IPv6); no namespaces, mounts, ptrace, bpf, keyring, modules,
//! io_uring, kernel log, terminal input injection.
use crate::sys::{ck, Res};

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;
// struct seccomp_data offsets.
const NR: u32 = 0;
const ARCH: u32 = 4;
const ARG0: u32 = 16;
const ARG1: u32 = 24;
const ARG2: u32 = 32;
const ARG3: u32 = 40;
/// MSG_FASTOPEN: a TCP connect through sendto/sendmsg, which Landlock checks
/// only on kernels with the 2026 fix; so seccomp denies it outright.
const MSG_FASTOPEN: u32 = 0x2000_0000;

const LD: u16 = (libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16;
const RET: u16 = (libc::BPF_RET | libc::BPF_K) as u16;

/// Denied with EPERM.
const DENY: &[libc::c_long] = &[
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_kexec_load,
    libc::SYS_kexec_file_load,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_move_mount,
    libc::SYS_open_tree,
    libc::SYS_mount_setattr,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_open_by_handle_at,
    libc::SYS_userfaultfd,
    libc::SYS_acct,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_reboot,
    libc::SYS_iopl,
    libc::SYS_ioperm,
    libc::SYS_syslog,
    libc::SYS_fspick,
];
/// Answered ENOSYS, so libraries fall back (clone3 → clone, whose flags this
/// filter can read; io_uring → plain I/O).
const ENOSYS: &[libc::c_long] = &[
    libc::SYS_clone3,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
];

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter { code, jt: 0, jf: 0, k }
}
fn jmp(op: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter {
        code: (libc::BPF_JMP | op | libc::BPF_K) as u16,
        jt,
        jf,
        k,
    }
}
fn jeq(k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    jmp(libc::BPF_JEQ, k, jt, jf)
}
fn errno(e: i32) -> u32 {
    libc::SECCOMP_RET_ERRNO | e as u32
}

/// socket(): AF_UNIX, then with `inet` also AF_INET as SOCK_STREAM or
/// SOCK_DGRAM (flags SOCK_NONBLOCK/SOCK_CLOEXEC allowed) with protocol 0, TCP
/// or UDP. Anything else is EAFNOSUPPORT. Ends with the accumulator holding NR.
fn socket_rule(f: &mut Vec<libc::sock_filter>, inet: bool) {
    // socketpair: AF_UNIX only, always.
    f.push(jeq(libc::SYS_socketpair as u32, 0, 4));
    f.push(stmt(LD, ARG0));
    f.push(jeq(libc::AF_UNIX as u32, 0, 1));
    f.push(stmt(RET, libc::SECCOMP_RET_ALLOW));
    f.push(stmt(RET, errno(libc::EAFNOSUPPORT)));
    f.push(stmt(LD, NR));
    if !inet {
        f.push(jeq(libc::SYS_socket as u32, 0, 4));
        f.push(stmt(LD, ARG0));
        f.push(jeq(libc::AF_UNIX as u32, 0, 1));
        f.push(stmt(RET, libc::SECCOMP_RET_ALLOW));
        f.push(stmt(RET, errno(libc::EAFNOSUPPORT)));
        f.push(stmt(LD, NR));
        return;
    }
    let deny = errno(libc::EAFNOSUPPORT);
    let flags = (libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) as u32;
    let body = [
        stmt(LD, ARG0),
        jeq(libc::AF_UNIX as u32, 0, 1),
        stmt(RET, libc::SECCOMP_RET_ALLOW),
        jeq(libc::AF_INET as u32, 1, 0),
        stmt(RET, deny),
        // type without the two flags: stream or datagram.
        stmt(LD, ARG1),
        stmt((libc::BPF_ALU | libc::BPF_AND | libc::BPF_K) as u16, !flags),
        jeq(libc::SOCK_STREAM as u32, 2, 0),
        jeq(libc::SOCK_DGRAM as u32, 1, 0),
        stmt(RET, deny),
        // protocol: default, TCP or UDP (no ICMP ping sockets, no MPTCP/SCTP).
        stmt(LD, ARG2),
        jeq(0, 3, 0),
        jeq(libc::IPPROTO_TCP as u32, 2, 0),
        jeq(libc::IPPROTO_UDP as u32, 1, 0),
        stmt(RET, deny),
        stmt(RET, libc::SECCOMP_RET_ALLOW),
    ];
    f.push(jeq(libc::SYS_socket as u32, 0, body.len() as u8));
    f.extend(body);
    f.push(stmt(LD, NR));
    // sendto / sendmmsg (flags arg 3), sendmsg (flags arg 2): no MSG_FASTOPEN.
    for (nr, arg) in [(libc::SYS_sendto, ARG3), (libc::SYS_sendmmsg, ARG3), (libc::SYS_sendmsg, ARG2)] {
        f.push(jeq(nr as u32, 0, 3));
        f.push(stmt(LD, arg));
        f.push(jmp(libc::BPF_JSET, MSG_FASTOPEN, 0, 1));
        f.push(stmt(RET, errno(libc::EPERM)));
        f.push(stmt(LD, NR));
    }
}

pub fn filter(inet: bool) -> Vec<libc::sock_filter> {
    let mut f = vec![
        stmt(LD, ARCH),
        jeq(AUDIT_ARCH_X86_64, 1, 0),
        stmt(RET, libc::SECCOMP_RET_KILL_PROCESS),
        stmt(LD, NR),
        jmp(libc::BPF_JGE, X32_SYSCALL_BIT, 0, 1),
        stmt(RET, errno(libc::ENOSYS)),
    ];
    for nr in DENY {
        f.push(jeq(*nr as u32, 0, 1));
        f.push(stmt(RET, errno(libc::EPERM)));
    }
    for nr in ENOSYS {
        f.push(jeq(*nr as u32, 0, 1));
        f.push(stmt(RET, errno(libc::ENOSYS)));
    }
    socket_rule(&mut f, inet);
    // ioctl: no terminal input injection (TIOCSTI) or console control (TIOCLINUX).
    f.push(jeq(libc::SYS_ioctl as u32, 0, 4));
    f.push(stmt(LD, ARG1));
    f.push(jeq(libc::TIOCSTI as u32, 1, 0));
    f.push(jeq(libc::TIOCLINUX as u32, 0, 1));
    f.push(stmt(RET, errno(libc::EPERM)));
    // clone: no new namespaces.
    let ns = (libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWCGROUP) as u32;
    f.push(stmt(LD, NR));
    f.push(jeq(libc::SYS_clone as u32, 0, 3));
    f.push(stmt(LD, ARG0));
    f.push(jmp(libc::BPF_JSET, ns, 0, 1));
    f.push(stmt(RET, errno(libc::EPERM)));
    f.push(stmt(RET, libc::SECCOMP_RET_ALLOW));
    f
}

/// Installs `filter(inet)`. no_new_privs must already be set (Landlock sets it).
pub fn install(inet: bool) -> Res<()> {
    let mut f = filter(inet);
    let prog = libc::sock_fprog {
        len: f.len() as u16,
        filter: f.as_mut_ptr(),
    };
    ck(
        unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &prog as *const libc::sock_fprog) } as _,
        "seccomp",
    )
    .map(|_| ())
}
