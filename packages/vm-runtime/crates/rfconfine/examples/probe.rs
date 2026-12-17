//! Test-only probe run inside rfconfine by tests/confine.rs and by the VM live
//! suite (tests/runtime/vm). Static, so it needs nothing from the host but its
//! own folder. Not part of any asset.
//! Prints one `key=value` line per fact; never exits non-zero on a refusal
//! (the refusal is the fact under test).
use std::ffi::CString;
use std::io::{Error, Read, Write};

fn res(r: i64) -> String {
    if r < 0 {
        format!("errno {}", Error::last_os_error().raw_os_error().unwrap_or(0))
    } else {
        "ok".into()
    }
}

/// Puts `e`'s errno back for `res` to print.
fn neg(e: Error) -> i64 {
    unsafe { *libc::__errno_location() = e.raw_os_error().unwrap_or(0) };
    -1
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let arg = |i: usize| a.get(i).cloned().unwrap_or_default();
    match arg(0).as_str() {
        "read" => {
            let r = std::fs::File::open(arg(1)).and_then(|mut f| {
                let mut s = String::new();
                f.read_to_string(&mut s).map(|_| s)
            });
            match r {
                Ok(s) => println!("read=ok {}", s.trim()),
                Err(e) => println!("read=errno {}", e.raw_os_error().unwrap_or(0)),
            }
        }
        "write" => {
            let r = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(arg(1))
                .and_then(|mut f| f.write_all(b"probe"));
            match r {
                Ok(()) => println!("write=ok"),
                Err(e) => println!("write=errno {}", e.raw_os_error().unwrap_or(0)),
            }
        }
        "fill" => {
            // fill PATH MIB: write MIB MiB of real (non-sparse) data, synced.
            let mib: usize = arg(2).parse().expect("MIB");
            let chunk = vec![0x5a_u8; 1 << 20];
            let r = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(arg(1))
                .and_then(|mut f| {
                    for _ in 0..mib {
                        f.write_all(&chunk)?;
                    }
                    f.sync_all()
                });
            match r {
                Ok(()) => println!("fill=ok"),
                Err(e) => println!("fill=errno {}", e.raw_os_error().unwrap_or(0)),
            }
        }
        "net" => {
            for (name, fam) in [
                ("inet", libc::AF_INET),
                ("inet6", libc::AF_INET6),
                ("netlink", libc::AF_NETLINK),
                ("packet", libc::AF_PACKET),
            ] {
                let fd = unsafe { libc::socket(fam, libc::SOCK_DGRAM, 0) };
                println!("socket_{name}={}", res(fd as i64));
            }
            // Interface flags through an AF_UNIX socket (the only family allowed).
            let s = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM, 0) };
            let dev = std::fs::read_to_string("/proc/net/dev").unwrap_or_default();
            for line in dev.lines().skip(2) {
                let name = line.split(':').next().unwrap_or("").trim();
                let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
                for (i, b) in name.bytes().take(15).enumerate() {
                    ifr.ifr_name[i] = b as libc::c_char;
                }
                let r = unsafe { libc::ioctl(s, libc::SIOCGIFFLAGS as _, &mut ifr) };
                let up = r == 0 && unsafe { ifr.ifr_ifru.ifru_flags } as i32 & libc::IFF_UP != 0;
                println!("iface={name} {}", if up { "up" } else { "down" });
            }
            let routes = std::fs::read_to_string("/proc/net/route").map(|r| r.lines().count().saturating_sub(1));
            println!("routes={}", routes.map(|n| n.to_string()).unwrap_or_else(|e| e.to_string()));
        }
        "connect" => {
            // A unix stream connect to arg(1): the authority-socket check (S1).
            let r = std::os::unix::net::UnixStream::connect(arg(1));
            println!("connect={}", res(r.map_or_else(neg, |_| 0)));
        }
        "tcp" => {
            // A TCP connect to arg(1):arg(2); the socket call itself is the first refusal.
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            println!("tcp_socket={}", res(fd as i64));
            if fd >= 0 {
                let r = std::net::TcpStream::connect((arg(1).as_str(), arg(2).parse::<u16>().unwrap_or(0)));
                println!("tcp_connect={}", res(r.map_or_else(neg, |_| 0)));
            }
        }
        "sockets" => {
            // Every socket kind `--net host` must keep denied, and the two it allows.
            for (name, fam, ty, proto) in [
                ("inet_stream", libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0),
                ("inet_dgram", libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_UDP),
                ("inet_raw", libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP),
                ("inet_ping", libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP),
                ("inet_mptcp", libc::AF_INET, libc::SOCK_STREAM, 262),
                ("inet_seqpacket", libc::AF_INET, libc::SOCK_SEQPACKET, 0),
                ("inet6", libc::AF_INET6, libc::SOCK_STREAM, 0),
                ("netlink", libc::AF_NETLINK, libc::SOCK_RAW, 0),
                ("packet", libc::AF_PACKET, libc::SOCK_RAW, 0),
                ("vsock", libc::AF_VSOCK, libc::SOCK_STREAM, 0),
            ] {
                let fd = unsafe { libc::socket(fam, ty, proto) };
                println!("{name}={}", res(fd as i64));
            }
            let mut sv = [0i32; 2];
            let r = unsafe { libc::socketpair(libc::AF_INET, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) };
            println!("socketpair_inet={}", res(r as i64));
        }
        "tcp-fastopen" => {
            // sendto(MSG_FASTOPEN) on an unconnected TCP socket: a connect without connect().
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = arg(2).parse::<u16>().unwrap_or(0).to_be();
            sa.sin_addr.s_addr = u32::from_be_bytes(arg(1).parse::<std::net::Ipv4Addr>().map(|a| a.octets()).unwrap_or([0; 4])).to_be();
            let r = unsafe {
                libc::sendto(
                    fd,
                    b"x".as_ptr().cast(),
                    1,
                    libc::MSG_FASTOPEN,
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                )
            };
            println!("fastopen={}", res(r as i64));
        }
        "tcp-bind" => {
            // bind(127.0.0.1:arg(1)), then listen() on a never-bound socket (autobind).
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = arg(1).parse::<u16>().unwrap_or(0).to_be();
            sa.sin_addr.s_addr = u32::from_be_bytes([127, 0, 0, 1]).to_be();
            let r = unsafe {
                libc::bind(
                    fd,
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                )
            };
            println!("bind={}", res(r as i64));
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
            let r = unsafe { libc::listen(fd, 1) };
            println!("listen={}", res(r as i64));
            // bind(0.0.0.0:arg(1)) of a UDP socket: Landlock ABI 6 has no UDP rule.
            let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
            sa.sin_addr.s_addr = 0;
            let r = unsafe {
                libc::bind(
                    fd,
                    (&sa as *const libc::sockaddr_in).cast(),
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                )
            };
            println!("udp_bind={}", res(r as i64));
        }
        "ptrace" => {
            let child = unsafe { libc::fork() };
            if child == 0 {
                unsafe { libc::pause() };
                unsafe { libc::_exit(0) };
            }
            let r = unsafe { libc::ptrace(libc::PTRACE_ATTACH, child, 0, 0) };
            println!("ptrace={}", res(r));
            let mut buf = [0u8; 8];
            let local = libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: 8,
            };
            let remote = libc::iovec {
                iov_base: (&buf as *const _ as *mut libc::c_void),
                iov_len: 8,
            };
            let r = unsafe { libc::process_vm_readv(child, &local, 1, &remote, 1, 0) };
            println!("process_vm_readv={}", res(r as i64));
            unsafe { libc::kill(child, libc::SIGKILL) };
        }
        "pids" => {
            let mut pids: Vec<i32> = std::fs::read_dir("/proc")
                .map(|d| d.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect())
                .unwrap_or_default();
            pids.sort();
            println!("pids={pids:?} self={}", std::process::id());
        }
        "kill" => {
            let r = unsafe { libc::kill(arg(1).parse().unwrap_or(0), 0) };
            println!("kill={}", res(r as i64));
        }
        "fds" => {
            let fds: Vec<String> = std::fs::read_dir("/proc/self/fd")
                .map(|d| d.filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().into_owned())).collect())
                .unwrap_or_default();
            println!("fds={}", fds.join(","));
        }
        "env" => {
            for (k, v) in std::env::vars_os() {
                println!("env={}={}", k.to_string_lossy(), v.to_string_lossy());
            }
        }
        "unshare" => println!("unshare={}", res(unsafe { libc::unshare(libc::CLONE_NEWUSER) } as i64)),
        "mount" => {
            let t = CString::new("tmpfs").unwrap();
            let d = CString::new("/scratch").unwrap();
            println!(
                "mount={}",
                res(unsafe { libc::mount(t.as_ptr(), d.as_ptr(), t.as_ptr(), 0, std::ptr::null()) } as i64)
            );
        }
        "ls" => {
            let mut names: Vec<String> = match std::fs::read_dir(arg(1)) {
                Ok(d) => d.filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().into_owned())).collect(),
                Err(e) => {
                    println!("ls=errno {}", e.raw_os_error().unwrap_or(0));
                    return;
                }
            };
            names.sort();
            println!("ls={}", names.join(","));
        }
        "mknodes" => {
            // Every kind of name the helper might make in folder arg(1), and
            // removing the socket it made (review R1).
            let d = std::path::Path::new(&arg(1)).to_path_buf();
            let c = |n: &str| CString::new(d.join(n).to_str().unwrap()).unwrap();
            println!(
                "symlink={}",
                res(std::os::unix::fs::symlink("/elsewhere/ctl", d.join("l")).map_or_else(neg, |_| 0))
            );
            println!(
                "reg={}",
                res(std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(d.join("f"))
                    .map_or_else(neg, |_| 0))
            );
            println!("dir={}", res(std::fs::create_dir(d.join("d")).map_or_else(neg, |_| 0)));
            println!("fifo={}", res(unsafe { libc::mkfifo(c("p").as_ptr(), 0o600) } as i64));
            println!(
                "sock={}",
                res(std::os::unix::net::UnixListener::bind(d.join("s")).map_or_else(neg, |_| 0))
            );
            println!("unlink_sock={}", res(std::fs::remove_file(d.join("s")).map_or_else(neg, |_| 0)));
        }
        "rmdir" => println!("rmdir={}", res(std::fs::remove_dir(arg(1)).map_or_else(neg, |_| 0))),
        "unlink" => println!("unlink={}", res(std::fs::remove_file(arg(1)).map_or_else(neg, |_| 0))),
        "rename" => println!("rename={}", res(std::fs::rename(arg(1), arg(2)).map_or_else(neg, |_| 0))),
        "link" => println!("link={}", res(std::fs::hard_link(arg(1), arg(2)).map_or_else(neg, |_| 0))),
        "remount" => {
            // mount -o remount,rw of the bind at arg(1).
            let d = CString::new(arg(1)).unwrap();
            let r = unsafe {
                libc::mount(
                    std::ptr::null(),
                    d.as_ptr(),
                    std::ptr::null(),
                    libc::MS_REMOUNT | libc::MS_BIND,
                    std::ptr::null(),
                )
            };
            println!("remount={}", res(r as i64));
        }
        "setattr" => {
            // mount_setattr clearing MOUNT_ATTR_RDONLY, recursively.
            #[repr(C)]
            struct MountAttr {
                set: u64,
                clr: u64,
                prop: u64,
                userns: u64,
            }
            let attr = MountAttr {
                set: 0,
                clr: 1,
                prop: 0,
                userns: 0,
            };
            let d = CString::new(arg(1)).unwrap();
            let r = unsafe {
                libc::syscall(
                    libc::SYS_mount_setattr,
                    libc::AT_FDCWD,
                    d.as_ptr(),
                    0x8000u32,
                    &attr as *const MountAttr,
                    std::mem::size_of::<MountAttr>(),
                )
            };
            println!("setattr={}", res(r));
        }
        "ids" => {
            // Real ids from /proc/self/status (the first value of Uid: and Gid:).
            let st = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
            let first = |k: &str| {
                st.lines()
                    .find_map(|l| l.strip_prefix(k))
                    .and_then(|v| v.split_whitespace().next().map(str::to_string))
                    .unwrap_or_default()
            };
            println!("ids={}:{}", first("Uid:"), first("Gid:"));
        }
        "chown" => {
            let p = CString::new(arg(1)).unwrap();
            let r = unsafe { libc::chown(p.as_ptr(), arg(2).parse().unwrap_or(u32::MAX), arg(3).parse().unwrap_or(u32::MAX)) };
            println!("chown={}", res(r as i64));
        }
        "setres" => {
            // What virtiofsd does before a create as the guest caller: fsgid then fsuid by setres*id.
            let (u, g): (u32, u32) = (arg(1).parse().unwrap_or(u32::MAX), arg(2).parse().unwrap_or(u32::MAX));
            let r = unsafe { libc::setresgid(u32::MAX, g, u32::MAX) };
            let r = if r == 0 {
                unsafe { libc::setresuid(u32::MAX, u, u32::MAX) }
            } else {
                r
            };
            println!("setres={}", res(r as i64));
        }
        "stat" => {
            use std::os::unix::fs::MetadataExt;
            match std::fs::metadata(arg(1)) {
                Ok(m) => println!("stat={}:{}", m.uid(), m.gid()),
                Err(e) => println!("stat=errno {}", e.raw_os_error().unwrap_or(0)),
            }
        }
        "caps" => {
            let st = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
            let eff = st.lines().find_map(|l| l.strip_prefix("CapEff:")).unwrap_or("?").trim().to_string();
            println!("capeff={eff}");
        }
        "sleep" => {
            println!("sleeping");
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
        other => {
            eprintln!("probe: unknown command {other:?}");
            std::process::exit(2);
        }
    }
}
