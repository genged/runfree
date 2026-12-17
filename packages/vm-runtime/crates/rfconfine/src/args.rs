//! Command line. Parsed in full, and every refusal decided, before any side
//! effect: no namespace, fork, mount, open or lock happens for a bad command
//! line.
use std::ffi::{CString, OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

pub const USAGE: &str = "usage: rfconfine run PARENT_PID [--inner-id UID:GID] [--net host [--connect-tcp PORT]...] [--scratch DIR] [--ro PATH | --rw PATH | --sock DIR | --dev PATH | --share-ro NAME DIR | --share-rw NAME DIR]... -- /ABS/CMD [ARG]...\n       rfconfine lock LOCKFILE -- /ABS/CMD [ARG]...";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Directory or regular file, read and execute only.
    Ro,
    /// Directory or regular file, full access.
    Rw,
    /// Character device, read, write and device ioctls.
    Dev,
    /// Directory of unix sockets the helper serves: create and remove
    /// sockets only (review R1). No symbolic link, file, folder or FIFO, so
    /// a captured helper cannot swap a socket name for a link that the host
    /// side (projectd), which connects by name, would follow.
    Sock,
}

/// One host folder bound at `/share/NAME` (D31). `kind` is `Ro` or `Rw`.
#[derive(Debug, PartialEq, Eq)]
pub struct Share {
    pub name: String,
    pub kind: Kind,
    pub path: PathBuf,
}

/// The helper's network. `None` (the default): a new network namespace with
/// only a down `lo`, AF_UNIX sockets only. `Host`: the host's network
/// namespace (the dialer, D28), AF_INET TCP/UDP added, every TCP bind denied
/// and TCP connect allowed only to the listed ports (Landlock).
#[derive(Debug, PartialEq, Eq)]
pub enum Net {
    None,
    Host { connect_tcp: Vec<u16> },
}

#[derive(Debug, PartialEq, Eq)]
pub struct Confine {
    pub parent: libc::pid_t,
    /// `--inner-id UID:GID`: the ids the host user has inside the user
    /// namespace (one-line maps `UID <host uid> 1`, `GID <host gid> 1`).
    /// None: the host ids themselves. Never 0, so no capability survives
    /// exec and nothing inside acts as root.
    pub inner_id: Option<(u32, u32)>,
    pub net: Net,
    pub paths: Vec<(Kind, PathBuf)>,
    pub shares: Vec<Share>,
    /// `--scratch DIR`: a host folder bound read-write (nosuid, nodev) at
    /// `/scratch` in place of the capped tmpfs (the agent QEMU's snapshot
    /// layer, spec VM-AG-1). At most one; never with `--net host`. It may sit
    /// strictly inside a `--sock` folder (the session folder) and overlaps
    /// nothing else.
    pub scratch: Option<PathBuf>,
    pub cmd: Vec<CString>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Lock {
    pub file: PathBuf,
    pub cmd: Vec<CString>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Mode {
    Run(Confine),
    Lock(Lock),
}

/// Top-level names the new root owns itself; a listed path may not use them.
const RESERVED: [&str; 3] = ["proc", "scratch", "share"];
/// The folder that holds the shares inside the new root.
pub const SHARE_ROOT: &str = "/share";
const SHARE_NAME_MAX: usize = 32;

pub fn parse(args: &[OsString]) -> Result<Mode, String> {
    let (mode, rest) = args.split_first().ok_or("missing mode")?;
    match mode.as_bytes() {
        b"run" => parse_run(rest).map(Mode::Run),
        b"lock" => parse_lock(rest).map(Mode::Lock),
        _ => Err(format!("unknown mode {}", show(mode))),
    }
}

fn parse_run(a: &[OsString]) -> Result<Confine, String> {
    let (pid, mut a) = a.split_first().ok_or("missing PARENT_PID")?;
    let parent = pid
        .to_str()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|s| s.parse::<libc::pid_t>().ok())
        .filter(|p| *p > 0)
        .ok_or_else(|| format!("bad PARENT_PID {}", show(pid)))?;
    let mut paths: Vec<(Kind, PathBuf)> = vec![];
    let mut shares: Vec<Share> = vec![];
    let mut net_host = false;
    let mut ports: Vec<u16> = vec![];
    let mut inner_id: Option<(u32, u32)> = None;
    let mut scratch: Option<PathBuf> = None;
    loop {
        let (flag, rest) = a.split_first().ok_or("missing -- before the command")?;
        let (kind, share) = match flag.as_bytes() {
            b"--" => {
                a = rest;
                break;
            }
            b"--net" => {
                let (v, rest) = rest.split_first().ok_or("--net needs a value")?;
                if v.as_bytes() != b"host" {
                    return Err(format!("--net takes only host: {}", show(v)));
                }
                if net_host {
                    return Err("duplicate --net".into());
                }
                net_host = true;
                a = rest;
                continue;
            }
            b"--inner-id" => {
                let (v, rest) = rest.split_first().ok_or("--inner-id needs UID:GID")?;
                if inner_id.is_some() {
                    return Err("duplicate --inner-id".into());
                }
                inner_id = Some(id_pair(v)?);
                a = rest;
                continue;
            }
            b"--scratch" => {
                let (v, rest) = rest.split_first().ok_or("--scratch needs a path")?;
                if scratch.is_some() {
                    return Err("duplicate --scratch".into());
                }
                scratch = Some(listed_path(v)?);
                a = rest;
                continue;
            }
            b"--connect-tcp" => {
                let (v, rest) = rest.split_first().ok_or("--connect-tcp needs a port")?;
                let port = v
                    .to_str()
                    .filter(|s| !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|s| s.parse::<u16>().ok())
                    .filter(|p| *p > 0)
                    .ok_or_else(|| format!("bad --connect-tcp port {}", show(v)))?;
                if ports.contains(&port) {
                    return Err(format!("duplicate --connect-tcp {port}"));
                }
                ports.push(port);
                a = rest;
                continue;
            }
            b"--ro" => (Kind::Ro, false),
            b"--rw" => (Kind::Rw, false),
            b"--sock" => (Kind::Sock, false),
            b"--dev" => (Kind::Dev, false),
            b"--share-ro" => (Kind::Ro, true),
            b"--share-rw" => (Kind::Rw, true),
            _ => return Err(format!("unknown option {}", show(flag))),
        };
        let mut rest = rest;
        let name = if share {
            let (n, r) = rest
                .split_first()
                .ok_or_else(|| format!("{} needs a name and a path", show(flag)))?;
            rest = r;
            let n = share_name(n)?;
            if shares.iter().any(|s| s.name == n) {
                return Err(format!("duplicate share name {n:?}"));
            }
            Some(n)
        } else {
            None
        };
        let (p, rest) = rest.split_first().ok_or_else(|| format!("{} needs a path", show(flag)))?;
        let p = listed_path(p)?;
        // Shares overlap-checked against listed paths too: a share of a
        // listed `--ro` folder's parent would make that folder writable.
        for q in paths.iter().map(|(_, q)| q).chain(shares.iter().map(|s| &s.path)) {
            if overlaps(q, &p) {
                return Err(format!("listed paths overlap: {} and {}", q.display(), p.display()));
            }
        }
        match name {
            Some(name) => shares.push(Share { name, kind, path: p }),
            None => paths.push((kind, p)),
        }
        a = rest;
    }
    if !ports.is_empty() && !net_host {
        return Err("--connect-tcp needs --net host".into());
    }
    if let Some(sc) = &scratch {
        if net_host {
            return Err("--scratch is refused with --net host (the dialer keeps its tmpfs)".into());
        }
        // The bind lands at `/scratch`, never inside another bind, so a socket
        // folder strictly above it is fine; any other overlap is refused.
        let listed = paths
            .iter()
            .map(|(k, q)| (Some(*k), q))
            .chain(shares.iter().map(|s| (None, &s.path)));
        for (kind, q) in listed {
            let under_sock = kind == Some(Kind::Sock) && sc.starts_with(q) && sc != q;
            if overlaps(q, sc) && !under_sock {
                return Err(format!("listed paths overlap: {} and --scratch {}", q.display(), sc.display()));
            }
        }
    }
    let net = if net_host { Net::Host { connect_tcp: ports } } else { Net::None };
    Ok(Confine {
        parent,
        inner_id,
        net,
        paths,
        shares,
        scratch,
        cmd: command(a)?,
    })
}

/// `UID:GID`, two decimal ids, neither 0 (root) nor the invalid id `u32::MAX`.
fn id_pair(v: &OsStr) -> Result<(u32, u32), String> {
    let bad = || format!("--inner-id must be UID:GID, two decimal ids other than 0: {}", show(v));
    let id = |s: &str| {
        Some(s)
            .filter(|s| !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|n| *n != 0 && *n != u32::MAX)
    };
    let text = v.to_str().ok_or_else(bad)?;
    let (u, g) = text.split_once(':').ok_or_else(bad)?;
    match (id(u), id(g)) {
        (Some(u), Some(g)) => Ok((u, g)),
        _ => Err(bad()),
    }
}

/// `[a-z0-9-]{1,32}`: one plain path component, never `.` or `..`.
fn share_name(n: &OsStr) -> Result<String, String> {
    let b = n.as_bytes();
    let ok = !b.is_empty() && b.len() <= SHARE_NAME_MAX && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-');
    if ok {
        Ok(n.to_string_lossy().into_owned())
    } else {
        Err(format!("share name must match [a-z0-9-]{{1,{SHARE_NAME_MAX}}}: {}", show(n)))
    }
}

fn parse_lock(a: &[OsString]) -> Result<Lock, String> {
    let (file, a) = a.split_first().ok_or("missing LOCKFILE")?;
    let file = absolute(file)?;
    let (sep, a) = a.split_first().ok_or("missing -- before the command")?;
    if sep.as_bytes() != b"--" {
        return Err(format!("unknown option {}", show(sep)));
    }
    Ok(Lock { file, cmd: command(a)? })
}

fn command(a: &[OsString]) -> Result<Vec<CString>, String> {
    let first = a.first().ok_or("missing command")?;
    if !first.as_bytes().starts_with(b"/") {
        return Err(format!("command must be an absolute path: {}", show(first)));
    }
    a.iter()
        .map(|s| CString::new(s.as_bytes()).map_err(|_| "NUL in an argument".to_string()))
        .collect()
}

/// Absolute and normalized: no `.`, `..`, empty components or trailing `/`.
/// The host passes resolved paths; anything else is a caller bug, refused.
fn absolute(p: &OsStr) -> Result<PathBuf, String> {
    let b = p.as_bytes();
    let ok =
        b.len() > 1 && b[0] == b'/' && !b.contains(&0) && b[1..].split(|c| *c == b'/').all(|c| !c.is_empty() && c != b"." && c != b"..");
    if ok {
        Ok(PathBuf::from(p))
    } else {
        Err(format!("path must be absolute and normalized: {}", show(p)))
    }
}

fn listed_path(p: &OsStr) -> Result<PathBuf, String> {
    let p = absolute(p)?;
    let top = p.as_os_str().as_bytes()[1..].split(|c| *c == b'/').next().unwrap_or_default();
    if RESERVED.iter().any(|r| r.as_bytes() == top) {
        return Err(format!("path is reserved inside the sandbox: {}", p.display()));
    }
    Ok(p)
}

/// Equal, or one beneath the other. Nested binds would create mount points
/// inside an earlier bind, which writes to the host tree; so they are refused.
fn overlaps(a: &std::path::Path, b: &std::path::Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn show(s: &OsStr) -> String {
    format!("{:?}", s.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(v: &[&str]) -> Result<Mode, String> {
        parse(&v.iter().map(OsString::from).collect::<Vec<_>>())
    }
    fn refused(v: &[&str], needle: &str) {
        match p(v) {
            Err(e) => assert!(e.contains(needle), "{v:?}: error {e:?} lacks {needle:?}"),
            Ok(m) => panic!("{v:?} was accepted: {m:?}"),
        }
    }

    #[test]
    fn accepts_a_full_run_line() {
        let m = p(&[
            "run", "42", "--ro", "/usr", "--rw", "/tmp/s", "--dev", "/dev/kvm", "--sock", "/tmp/k", "--", "/bin/q", "-x",
        ])
        .unwrap();
        assert_eq!(
            m,
            Mode::Run(Confine {
                parent: 42,
                inner_id: None,
                net: Net::None,
                paths: vec![
                    (Kind::Ro, "/usr".into()),
                    (Kind::Rw, "/tmp/s".into()),
                    (Kind::Dev, "/dev/kvm".into()),
                    (Kind::Sock, "/tmp/k".into())
                ],
                shares: vec![],
                scratch: None,
                cmd: vec![CString::new("/bin/q").unwrap(), CString::new("-x").unwrap()],
            })
        );
    }

    #[test]
    fn inner_id_parses_two_nonzero_ids_once() {
        match p(&["run", "1", "--inner-id", "1000:1001", "--", "/x"]).unwrap() {
            Mode::Run(c) => assert_eq!(c.inner_id, Some((1000, 1001))),
            m => panic!("{m:?}"),
        }
        for bad in [
            "1000",
            "a:b",
            "1000:1000:1",
            ":1000",
            "1000:",
            "0:1000",
            "1000:0",
            "-1:1000",
            "+1:1",
            "4294967295:1",
            "99999999999:1",
            "",
        ] {
            refused(&["run", "1", "--inner-id", bad, "--", "/x"], "--inner-id must be UID:GID");
        }
        refused(
            &["run", "1", "--inner-id", "1:1", "--inner-id", "1:1", "--", "/x"],
            "duplicate --inner-id",
        );
        refused(&["run", "1", "--inner-id"], "--inner-id needs UID:GID");
    }

    #[test]
    fn accepts_a_lock_line_and_passes_dashes_after_the_separator() {
        let m = p(&["lock", "/s/projectd.lock", "--", "/bin/node", "--ro", "--"]).unwrap();
        let Mode::Lock(l) = m else { panic!() };
        assert_eq!(l.file, PathBuf::from("/s/projectd.lock"));
        assert_eq!(l.cmd.len(), 3);
    }

    #[test]
    fn refuses_unknown_modes_and_options() {
        refused(&[], "missing mode");
        refused(&["confine", "1", "--", "/x"], "unknown mode");
        refused(&["run", "1", "--test-landlock-only", "--", "/x"], "unknown option");
        refused(&["run", "1", "--rO", "/a", "--", "/x"], "unknown option");
        refused(&["run", "1", "-ro", "/a", "--", "/x"], "unknown option");
        refused(&["lock", "/l", "--ro", "/a", "--", "/x"], "unknown option");
    }

    #[test]
    fn refuses_bad_parent_pids() {
        for pid in ["0", "-1", "+5", "", "x", "99999999999", " 5"] {
            refused(&["run", pid, "--", "/x"], "bad PARENT_PID");
        }
        refused(&["run"], "missing PARENT_PID");
    }

    #[test]
    fn refuses_missing_values_separator_and_command() {
        refused(&["run", "1", "--ro"], "needs a path");
        refused(&["run", "1", "--ro", "/a"], "missing --");
        refused(&["run", "1", "--"], "missing command");
        refused(&["lock", "/l"], "missing --");
        refused(&["lock", "/l", "--"], "missing command");
        refused(&["lock"], "missing LOCKFILE");
    }

    #[test]
    fn refuses_relative_or_unnormalized_paths() {
        for bad in ["a", "./a", "/", "//a", "/a/", "/a//b", "/a/./b", "/a/../b", "/..", "/."] {
            refused(&["run", "1", "--rw", bad, "--", "/x"], "absolute and normalized");
            refused(&["lock", bad, "--", "/x"], "absolute and normalized");
        }
    }

    #[test]
    fn refuses_a_relative_command() {
        refused(&["run", "1", "--", "qemu"], "absolute path");
        refused(&["lock", "/l", "--", "node"], "absolute path");
    }

    #[test]
    fn refuses_reserved_and_overlapping_paths() {
        refused(&["run", "1", "--ro", "/proc", "--", "/x"], "reserved");
        refused(&["run", "1", "--rw", "/scratch/a", "--", "/x"], "reserved");
        refused(&["run", "1", "--ro", "/a", "--rw", "/a", "--", "/x"], "overlap");
        refused(&["run", "1", "--ro", "/a", "--rw", "/a/b", "--", "/x"], "overlap");
        refused(&["run", "1", "--rw", "/a/b", "--ro", "/a", "--", "/x"], "overlap");
        // A shared prefix that is not a parent is fine.
        assert!(p(&["run", "1", "--ro", "/a/b", "--rw", "/a/bc", "--", "/x"]).is_ok());
        assert!(p(&["run", "1", "--ro", "/procfs", "--", "/x"]).is_ok());
    }

    #[test]
    fn accepts_net_host_with_connect_ports() {
        let Mode::Run(c) = p(&[
            "run",
            "1",
            "--net",
            "host",
            "--connect-tcp",
            "443",
            "--ro",
            "/a",
            "--connect-tcp",
            "53",
            "--",
            "/x",
        ])
        .unwrap() else {
            panic!()
        };
        assert_eq!(
            c.net,
            Net::Host {
                connect_tcp: vec![443, 53]
            }
        );
        assert_eq!(c.paths, vec![(Kind::Ro, "/a".into())]);
        let Mode::Run(c) = p(&["run", "1", "--net", "host", "--", "/x"]).unwrap() else {
            panic!()
        };
        assert_eq!(c.net, Net::Host { connect_tcp: vec![] });
    }

    #[test]
    fn refuses_bad_net_options() {
        refused(&["run", "1", "--net", "none", "--", "/x"], "--net takes only host");
        refused(&["run", "1", "--net", "Host", "--", "/x"], "--net takes only host");
        refused(&["run", "1", "--net"], "--net needs a value");
        refused(&["run", "1", "--net", "host", "--net", "host", "--", "/x"], "duplicate --net");
        refused(&["run", "1", "--connect-tcp", "443", "--", "/x"], "needs --net host");
        for bad in ["0", "65536", "-1", "+443", "", "4 43", "0443x", "443/udp", "000443"] {
            refused(
                &["run", "1", "--net", "host", "--connect-tcp", bad, "--", "/x"],
                "bad --connect-tcp port",
            );
        }
        refused(
            &[
                "run",
                "1",
                "--net",
                "host",
                "--connect-tcp",
                "443",
                "--connect-tcp",
                "443",
                "--",
                "/x",
            ],
            "duplicate --connect-tcp",
        );
        refused(&["run", "1", "--net", "host", "--connect-tcp"], "needs a port");
        refused(&["lock", "/l", "--net", "host", "--", "/x"], "unknown option");
    }

    #[test]
    fn accepts_shares() {
        let Mode::Run(c) = p(&[
            "run",
            "1",
            "--ro",
            "/a",
            "--share-rw",
            "ws",
            "/w",
            "--share-ro",
            "git-common-0",
            "/g",
            "--",
            "/x",
        ])
        .unwrap() else {
            panic!()
        };
        assert_eq!(c.paths, vec![(Kind::Ro, "/a".into())]);
        assert_eq!(
            c.shares,
            vec![
                Share {
                    name: "ws".into(),
                    kind: Kind::Rw,
                    path: "/w".into()
                },
                Share {
                    name: "git-common-0".into(),
                    kind: Kind::Ro,
                    path: "/g".into()
                },
            ]
        );
    }

    #[test]
    fn refuses_bad_and_duplicate_share_names() {
        let long = "a".repeat(33);
        for bad in ["", ".", "..", "a/b", "/a", "A", "a_b", "a.b", "a b", long.as_str()] {
            refused(&["run", "1", "--share-rw", bad, "/w", "--", "/x"], "share name must match");
        }
        assert!(p(&["run", "1", "--share-rw", &"a".repeat(32), "/w", "--", "/x"]).is_ok());
        refused(
            &["run", "1", "--share-rw", "ws", "/a", "--share-ro", "ws", "/b", "--", "/x"],
            "duplicate share name",
        );
        refused(&["run", "1", "--share-ro", "ws"], "needs a path");
        refused(&["run", "1", "--share-ro"], "needs a name and a path");
        refused(&["run", "1", "--share", "ws", "/a", "--", "/x"], "unknown option");
    }

    #[test]
    fn scratch_is_one_folder_bound_at_slash_scratch() {
        let Mode::Run(c) = p(&["run", "1", "--sock", "/v/s", "--scratch", "/v/s/scratch", "--", "/x"]).unwrap() else {
            panic!()
        };
        assert_eq!(c.scratch, Some(PathBuf::from("/v/s/scratch")));
        assert_eq!(c.paths, vec![(Kind::Sock, "/v/s".into())]);
        // Order does not matter, and no parent is needed.
        assert!(p(&["run", "1", "--scratch", "/v/s/scratch", "--sock", "/v/s", "--", "/x"]).is_ok());
        assert!(p(&["run", "1", "--scratch", "/d", "--", "/x"]).is_ok());
        let Mode::Run(c) = p(&["run", "1", "--", "/x"]).unwrap() else {
            panic!()
        };
        assert_eq!(c.scratch, None);
    }

    #[test]
    fn scratch_is_refused_for_the_dialer_twice_or_overlapping() {
        // The dialer (the only `--net host` helper) keeps its tmpfs.
        refused(
            &["run", "1", "--net", "host", "--scratch", "/d", "--", "/x"],
            "--scratch is refused with --net host",
        );
        refused(
            &["run", "1", "--scratch", "/d", "--net", "host", "--", "/x"],
            "--scratch is refused with --net host",
        );
        refused(
            &["run", "1", "--scratch", "/a", "--scratch", "/b", "--", "/x"],
            "duplicate --scratch",
        );
        refused(&["run", "1", "--scratch"], "--scratch needs a path");
        refused(&["run", "1", "--scratch", "/scratch", "--", "/x"], "reserved");
        refused(&["run", "1", "--scratch", "a", "--", "/x"], "absolute and normalized");
        // Only a strict parent that is a socket folder may hold it.
        refused(&["run", "1", "--sock", "/v/s", "--scratch", "/v/s", "--", "/x"], "overlap");
        for kind in ["--ro", "--rw", "--dev"] {
            refused(&["run", "1", kind, "/v/s", "--scratch", "/v/s/scratch", "--", "/x"], "overlap");
            refused(&["run", "1", "--scratch", "/v/s/scratch", kind, "/v/s", "--", "/x"], "overlap");
            refused(
                &["run", "1", kind, "/v/s/scratch/a", "--scratch", "/v/s/scratch", "--", "/x"],
                "overlap",
            );
        }
        refused(
            &["run", "1", "--sock", "/v/s/scratch/a", "--scratch", "/v/s/scratch", "--", "/x"],
            "overlap",
        );
        refused(
            &["run", "1", "--share-rw", "w", "/v/s", "--scratch", "/v/s/scratch", "--", "/x"],
            "overlap",
        );
        refused(
            &[
                "run",
                "1",
                "--scratch",
                "/v/s/scratch",
                "--share-ro",
                "w",
                "/v/s/scratch",
                "--",
                "/x",
            ],
            "overlap",
        );
        // A shared prefix that is not a parent is fine.
        assert!(p(&["run", "1", "--rw", "/v/s", "--scratch", "/v/sx", "--", "/x"]).is_ok());
    }

    #[test]
    fn refuses_overlapping_or_reserved_share_paths() {
        refused(
            &["run", "1", "--share-rw", "a", "/w", "--share-ro", "b", "/w/sub", "--", "/x"],
            "overlap",
        );
        refused(
            &["run", "1", "--share-ro", "a", "/w", "--share-rw", "b", "/w", "--", "/x"],
            "overlap",
        );
        refused(&["run", "1", "--ro", "/w/sub", "--share-rw", "a", "/w", "--", "/x"], "overlap");
        refused(&["run", "1", "--share-rw", "a", "/w", "--ro", "/w", "--", "/x"], "overlap");
        refused(&["run", "1", "--share-rw", "a", "/w/", "--", "/x"], "absolute and normalized");
        refused(&["run", "1", "--share-rw", "a", "/share", "--", "/x"], "reserved");
        refused(&["run", "1", "--ro", "/share/a", "--", "/x"], "reserved");
    }
}
