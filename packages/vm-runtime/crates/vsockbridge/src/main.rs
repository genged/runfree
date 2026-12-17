//! Guest bridge of the Runfree VM runtime (spec §7, D21, D29): the guest
//! side of the stream mux on the VM's two virtio-serial ports `rf.ctl` and
//! `rf.net`, and the services those streams reach.
//!
//!   vsockbridge agent [--ctl DEV] [--net DEV] [--egress-listen ADDR]
//!   vsockbridge converter [--ctl DEV]
//!   vsockbridge proxy --control-socket PATH --session-target ADDR
//!                     [--dialer-listen ADDR] [--host-service P]... [--ctl DEV] [--net DEV]
//!
//! DEV defaults to the `/dev/vport*` whose `/sys/class/virtio-ports/*/name`
//! is `rf.ctl` or `rf.net`. In the agent VM nothing here is a security
//! control (guest root can replace this binary); the host mux is. In the proxy
//! VM the bridge serves control and session streams only when the host opened
//! them. Host-service listeners: a fixed list at start (`--host-service`), and
//! in the proxy role the list on stdin (`hostsvc.rs`, plan WP2.4), which
//! vm-entry sets whenever the host sends `hostsvc`.

mod exec;
mod exec_frames;
mod hostsvc;
mod mux;
mod rules;
mod services;
#[cfg(test)]
mod testjson;
#[cfg(test)]
mod tests;
mod wire;

use mux::{Config, Mux};
use rules::{Port, Vm, DEFAULT_LIMITS, DIALER, EGRESS, HOST_SERVICE_BASE};
use services::{RealNet, Targets};
use std::fs::OpenOptions;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::{env, fs, process, thread};

const USAGE: &str = "usage: vsockbridge agent [--ctl DEV] [--net DEV] [--egress-listen ADDR]
       vsockbridge converter [--ctl DEV]
       vsockbridge proxy --control-socket PATH --session-target ADDR [--dialer-listen ADDR] [--host-service P]... [--ctl DEV] [--net DEV]";

fn usage(why: &str) -> ! {
    eprintln!("vsockbridge: {why}\n{USAGE}");
    process::exit(2)
}

#[derive(Default)]
struct Args {
    ctl: Option<PathBuf>,
    net: Option<PathBuf>,
    egress_listen: Option<SocketAddrV4>,
    control_socket: Option<PathBuf>,
    session_target: Option<SocketAddrV4>,
    dialer_listen: Option<SocketAddrV4>,
    host_services: Vec<u16>,
}

fn parse(role: &str, rest: &[String]) -> Args {
    let mut a = Args::default();
    let allowed: &[&str] = match role {
        "agent" => &["--ctl", "--net", "--egress-listen"],
        "converter" => &["--ctl"],
        _ => &[
            "--ctl",
            "--net",
            "--control-socket",
            "--session-target",
            "--dialer-listen",
            "--host-service",
        ],
    };
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        if !allowed.contains(&flag.as_str()) {
            usage(&format!("unknown option {flag} for {role}"));
        }
        let Some(v) = it.next() else {
            usage(&format!("{flag} needs a value"))
        };
        let addr = || {
            v.parse::<SocketAddrV4>()
                .unwrap_or_else(|_| usage(&format!("{flag}: not an IPv4 address:port: {v}")))
        };
        let once = |set: bool| {
            if set {
                usage(&format!("{flag} given twice"))
            }
        };
        match flag.as_str() {
            "--ctl" => {
                once(a.ctl.is_some());
                a.ctl = Some(v.into())
            }
            "--net" => {
                once(a.net.is_some());
                a.net = Some(v.into())
            }
            "--egress-listen" => {
                once(a.egress_listen.is_some());
                a.egress_listen = Some(addr())
            }
            "--control-socket" => {
                once(a.control_socket.is_some());
                a.control_socket = Some(v.into())
            }
            "--session-target" => {
                once(a.session_target.is_some());
                a.session_target = Some(addr())
            }
            "--dialer-listen" => {
                once(a.dialer_listen.is_some());
                a.dialer_listen = Some(addr())
            }
            _ => match v.parse::<u16>() {
                Ok(p) if p > 0 && !v.starts_with('0') => a.host_services.push(p),
                _ => usage(&format!("--host-service: not a port 1..65535: {v}")),
            },
        }
    }
    if role == "proxy" && (a.control_socket.is_none() || a.session_target.is_none()) {
        usage("proxy needs --control-socket and --session-target");
    }
    a
}

/// The virtio-serial device whose port name is `name`.
fn find_port(name: &str) -> io::Result<PathBuf> {
    for e in fs::read_dir("/sys/class/virtio-ports")? {
        let e = e?;
        if fs::read_to_string(e.path().join("name")).is_ok_and(|n| n.trim_end() == name) {
            return Ok(PathBuf::from("/dev").join(e.file_name()));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no virtio-serial port named {name}"),
    ))
}

fn start(dev: Option<PathBuf>, name: &str, vm: Vm, port: Port, targets: Targets) -> io::Result<Arc<Mux>> {
    let dev = match dev {
        Some(d) => d,
        None => find_port(name)?,
    };
    let f = OpenOptions::new().read(true).write(true).open(&dev)?;
    let w = f.try_clone()?;
    let h = services::handler(Arc::new(RealNet), targets);
    Ok(Mux::start(
        f,
        w,
        Config {
            vm,
            port,
            limits: DEFAULT_LIMITS,
        },
        h,
    ))
}

fn serve(mux: &Arc<Mux>, addr: SocketAddrV4, service: u32) -> io::Result<thread::JoinHandle<()>> {
    let l = TcpListener::bind(addr)?;
    let m = mux.clone();
    Ok(thread::spawn(move || services::listen(m, l, service)))
}

fn run(role: &str, a: Args) -> io::Result<()> {
    let mut threads = Vec::new();
    match role {
        "agent" => {
            start(a.ctl, "rf.ctl", Vm::Agent, Port::Ctl, Targets::default())?;
            let net = start(a.net, "rf.net", Vm::Agent, Port::Net, Targets::default())?;
            threads.push(serve(
                &net,
                a.egress_listen.unwrap_or(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 61080)),
                EGRESS,
            )?);
        }
        "converter" => {
            start(a.ctl, "rf.ctl", Vm::Converter, Port::Ctl, Targets::default())?;
        }
        _ => {
            let t = Targets {
                session_target: a.session_target,
                control_socket: a.control_socket,
            };
            start(a.ctl, "rf.ctl", Vm::Proxy, Port::Ctl, t.clone())?;
            let net = start(a.net, "rf.net", Vm::Proxy, Port::Net, t)?;
            threads.push(serve(
                &net,
                a.dialer_listen.unwrap_or(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9201)),
                DIALER,
            )?);
            for p in a.host_services {
                threads.push(serve(
                    &net,
                    SocketAddrV4::new(hostsvc::GATEWAY, p),
                    HOST_SERVICE_BASE + u32::from(p),
                )?);
            }
            let binder = hostsvc::tcp_binder(net.clone());
            thread::spawn(move || {
                let mut set = hostsvc::Set::new(binder);
                hostsvc::serve_lines(io::stdin().lock(), io::stdout(), &mut set);
            });
        }
    }
    for t in threads {
        let _ = t.join();
    }
    loop {
        thread::park();
    }
}

fn main() {
    let a: Vec<String> = env::args().collect();
    let role = match a.get(1).map(String::as_str) {
        Some(r @ ("agent" | "converter" | "proxy")) => r.to_string(),
        _ => usage("missing or unknown role"),
    };
    let args = parse(&role, &a[2..]);
    if let Err(e) = run(&role, args) {
        eprintln!("vsockbridge: {e}");
        process::exit(1);
    }
}
