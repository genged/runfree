//! Host-service listeners of the proxy VM bridge, set at run time (VM runtime
//! spec §7, §11, VM-PX-5 `hostsvc`; plan WP2.4).
//!
//!   host `hostsvc {ports}` ─▶ vm-entry ─stdin "ports P...\n"─▶ here ─▶ 127.2.0.1:P listeners
//!                             vm-entry ◀─stdout "ok" | "err <why>"─┘
//!
//! Each listener opens host-service stream 200000+P for every connection.
//! Not a security control: the host mux refuses a guest open for a port the
//! active policy does not approve before any forward or connect (VM-MX-5,
//! SEC-6), and the proxy checks host services itself. This only lets the
//! proxy reach an approved port. A new list is all or nothing: every new port
//! is bound first; if one bind fails, the new ones are dropped and the old
//! set stays. Removed ports stop accepting; their live connections are cut
//! by the host, which closes them when it drops the port (VM-HS-2).

use crate::mux::Mux;
use crate::rules::HOST_SERVICE_BASE;
use crate::services;
use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// Most ports one list names (the policy's `hostServices` cap).
pub const MAX_PORTS: usize = 64;
/// Longest request line taken; a longer one is refused.
const MAX_LINE: usize = 1024;
pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(127, 2, 0, 1);

/// `ports P...`: strictly increasing ports 1..65535, no leading zero, at most 64.
pub fn parse_ports_line(line: &str) -> Result<Vec<u16>, String> {
    if line.len() > MAX_LINE {
        return Err("line too long".into());
    }
    let mut words = line.split(' ');
    if words.next() != Some("ports") {
        return Err("expected: ports P...".into());
    }
    let mut out: Vec<u16> = Vec::new();
    for w in words {
        let digits = !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit()) && !w.starts_with('0');
        let p = match w.parse::<u16>() {
            Ok(p) if digits && p > 0 => p,
            _ => return Err(format!("not a port 1..65535: {:.16}", w)),
        };
        if out.last().is_some_and(|&last| p <= last) {
            return Err("ports must be strictly increasing".into());
        }
        out.push(p);
        if out.len() > MAX_PORTS {
            return Err(format!("more than {MAX_PORTS} ports"));
        }
    }
    Ok(out)
}

/// One live listener.
pub trait Listener: Send {
    /// Stops accepting; idempotent.
    fn stop(self: Box<Self>);
}

pub type Binder = Box<dyn FnMut(u16) -> io::Result<Box<dyn Listener>> + Send>;

/// The live listeners, by port.
pub struct Set {
    live: BTreeMap<u16, Box<dyn Listener>>,
    bind: Binder,
}

impl Set {
    pub fn new(bind: Binder) -> Set {
        Set {
            live: BTreeMap::new(),
            bind,
        }
    }

    #[cfg(test)]
    pub fn ports(&self) -> Vec<u16> {
        self.live.keys().copied().collect()
    }

    /// Exactly `wanted` afterwards, or (on a failed bind) unchanged.
    pub fn apply(&mut self, wanted: &[u16]) -> Result<(), String> {
        let mut added: Vec<(u16, Box<dyn Listener>)> = Vec::new();
        for &p in wanted {
            if self.live.contains_key(&p) {
                continue;
            }
            match (self.bind)(p) {
                Ok(l) => added.push((p, l)),
                Err(e) => {
                    for (_, l) in added {
                        l.stop();
                    }
                    return Err(format!("bind {GATEWAY}:{p}: {e}"));
                }
            }
        }
        let removed: Vec<u16> = self.live.keys().filter(|p| !wanted.contains(p)).copied().collect();
        for p in removed {
            if let Some(l) = self.live.remove(&p) {
                l.stop();
            }
        }
        self.live.extend(added);
        Ok(())
    }
}

/// Reads `ports` lines until end of input, answering each with `ok` or `err <why>`.
pub fn serve_lines<R: BufRead, W: Write>(input: R, mut out: W, set: &mut Set) {
    for line in input.lines() {
        let Ok(line) = line else { break };
        let reply = parse_ports_line(&line).and_then(|ports| set.apply(&ports));
        let written = match reply {
            Ok(()) => writeln!(out, "ok"),
            Err(e) => writeln!(out, "err {}", e.replace('\n', " ")),
        };
        if written.and_then(|()| out.flush()).is_err() {
            break;
        }
    }
}

struct Tcp {
    alive: Arc<AtomicBool>,
    addr: SocketAddrV4,
}

impl Listener for Tcp {
    fn stop(self: Box<Self>) {
        self.alive.store(false, Ordering::SeqCst);
        // Wakes the accept; the loop sees the flag and drops the listener.
        let _ = TcpStream::connect_timeout(&self.addr.into(), Duration::from_millis(500));
    }
}

/// Real listeners on 127.2.0.1:P, each opening host-service stream 200000+P on `mux`.
pub fn tcp_binder(mux: Arc<Mux>) -> Binder {
    Box::new(move |p| {
        let addr = SocketAddrV4::new(GATEWAY, p);
        let l = TcpListener::bind(addr)?;
        let alive = Arc::new(AtomicBool::new(true));
        let (m, a) = (mux.clone(), alive.clone());
        thread::spawn(move || {
            for c in l.incoming() {
                if !a.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(c) = c else { continue };
                let Ok(stream) = m.open(HOST_SERVICE_BASE + u32::from(p)) else {
                    continue;
                };
                let _ = c.set_nodelay(true);
                thread::spawn(move || services::splice(stream, c));
            }
        });
        Ok(Box::new(Tcp { alive, addr }) as Box<dyn Listener>)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn parses_strict_port_lists() {
        assert_eq!(parse_ports_line("ports"), Ok(vec![]));
        assert_eq!(parse_ports_line("ports 22 8080 65535"), Ok(vec![22, 8080, 65535]));
        for bad in [
            "",
            "port 1",
            "ports 0",
            "ports 01",
            "ports 65536",
            "ports 8080 22",
            "ports 22 22",
            "ports +1",
            "ports  1",
            "ports 1 ",
            "ports -1",
        ] {
            assert!(parse_ports_line(bad).is_err(), "{bad:?} parsed");
        }
        let many = (1..=65).map(|p| p.to_string()).collect::<Vec<_>>().join(" ");
        assert!(parse_ports_line(&format!("ports {many}")).is_err());
        assert!(parse_ports_line(&format!("ports {}", "1".repeat(2000))).is_err());
    }

    struct Fake {
        port: u16,
        log: Arc<Mutex<Vec<String>>>,
    }
    impl Listener for Fake {
        fn stop(self: Box<Self>) {
            self.log.lock().unwrap().push(format!("stop {}", self.port));
        }
    }

    fn fake_set(fail: Option<u16>) -> (Set, Arc<Mutex<Vec<String>>>) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let l = log.clone();
        let set = Set::new(Box::new(move |p| {
            if Some(p) == fail {
                return Err(io::Error::new(io::ErrorKind::AddrInUse, "in use"));
            }
            l.lock().unwrap().push(format!("bind {p}"));
            Ok(Box::new(Fake { port: p, log: l.clone() }) as Box<dyn Listener>)
        }));
        (set, log)
    }

    #[test]
    fn apply_binds_new_ports_and_stops_removed_ones() {
        let (mut set, log) = fake_set(None);
        set.apply(&[22, 80]).unwrap();
        set.apply(&[80, 443]).unwrap();
        assert_eq!(set.ports(), vec![80, 443]);
        assert_eq!(*log.lock().unwrap(), vec!["bind 22", "bind 80", "bind 443", "stop 22"]);
    }

    #[test]
    fn a_failed_bind_leaves_the_old_set() {
        let (mut set, log) = fake_set(Some(9));
        set.apply(&[1]).unwrap();
        assert!(set.apply(&[2, 9]).unwrap_err().contains("127.2.0.1:9"));
        assert_eq!(set.ports(), vec![1]);
        assert_eq!(*log.lock().unwrap(), vec!["bind 1", "bind 2", "stop 2"]);
    }

    #[test]
    fn serve_lines_answers_each_line() {
        let (mut set, _) = fake_set(Some(9));
        let mut out = Vec::new();
        serve_lines(&b"ports 1 2\nbogus\nports 9\nports\n"[..], &mut out, &mut set);
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "ok");
        assert!(lines[1].starts_with("err expected"));
        assert!(lines[2].starts_with("err bind 127.2.0.1:9"));
        assert_eq!(lines[3], "ok");
        assert!(set.ports().is_empty());
    }

    #[test]
    fn a_stopped_tcp_listener_stops_accepting() {
        // Real sockets on loopback (127.0.0.1 here: 127.2.0.1 is loopback too on Linux).
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = match l.local_addr().unwrap() {
            std::net::SocketAddr::V4(a) => a,
            _ => unreachable!(),
        };
        let alive = Arc::new(AtomicBool::new(true));
        let a = alive.clone();
        let done = thread::spawn(move || {
            for c in l.incoming() {
                if !a.load(Ordering::SeqCst) {
                    break;
                }
                drop(c);
            }
        });
        Box::new(Tcp { alive, addr }).stop();
        done.join().unwrap();
        assert!(TcpStream::connect_timeout(&addr.into(), Duration::from_millis(200)).is_err());
    }
}
