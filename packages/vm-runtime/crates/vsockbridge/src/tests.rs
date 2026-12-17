//! Shared vectors (mux and exec) and engine tests over a socketpair with a
//! raw-frame fake host.

use crate::exec_frames::{encode_out, parse_start, Direction, ExecDecoder, ExecFrame, Start};
use crate::mux::{Config, Handler, Mux, Stream};
use crate::rules::{Approved, Limits, Port, Refusal, Rules, Side, Verdict, Vm, DEFAULT_LIMITS};
use crate::services::{self, Net, RealNet, Targets};
use crate::testjson::{hex, parse, J};
use crate::wire::{self, Decoder, ErrorCode, Frame, Item, MAGIC};
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn fixture(name: &str) -> J {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../runtime-contracts/fixtures")
        .join(name);
    parse(&std::fs::read_to_string(p).expect("fixture"))
}

// ------------------------------------------------------------ mux vectors

fn vector_bytes(v: &J, key: &str) -> Vec<u8> {
    let mut b = hex(v.at(key).str());
    if let Some(r) = v.get("repeat") {
        let byte = hex(r.at("hex").str())[0];
        b.extend(std::iter::repeat_n(byte, r.at("count").num() as usize));
    }
    b
}

fn item_json(i: &Item) -> String {
    match i {
        Item::Sync => "sync".into(),
        Item::Frame(Frame::Open { id, service }) => format!("open {id} {service}"),
        Item::Frame(Frame::Data { id, data }) => format!("data {id} {}", data.iter().map(|b| format!("{b:02x}")).collect::<String>()),
        Item::Frame(Frame::Credit { id, credit }) => format!("credit {id} {credit}"),
        Item::Frame(Frame::Fin { id }) => format!("fin {id}"),
        Item::Frame(Frame::Rst { id }) => format!("rst {id}"),
    }
}

fn expected_item(j: &J) -> String {
    let id = || j.at("id").num();
    match j.at("type").str() {
        "sync" => "sync".into(),
        "open" => format!("open {} {}", id(), j.at("service").num()),
        "data" => {
            let mut b = j.get("hex").map(|h| hex(h.str())).unwrap_or_default();
            if let Some(r) = j.get("repeat") {
                b.extend(std::iter::repeat_n(hex(r.at("hex").str())[0], r.at("count").num() as usize));
            }
            format!("data {} {}", id(), b.iter().map(|b| format!("{b:02x}")).collect::<String>())
        }
        "credit" => format!("credit {} {}", id(), j.at("credit").num()),
        "fin" => format!("fin {}", id()),
        "rst" => format!("rst {}", id()),
        t => panic!("unknown item type {t}"),
    }
}

#[test]
fn mux_limits_match_the_shared_vectors() {
    let f = fixture("vm-mux-frames.json");
    let l = f.at("limits");
    assert_eq!(l.at("maxPayloadBytes").num() as usize, wire::MAX_PAYLOAD);
    assert_eq!(l.at("maxStreams").num() as usize, wire::MAX_STREAMS);
    assert_eq!(l.at("initialWindow").num() as u32, wire::INITIAL_WINDOW);
    assert_eq!(l.at("maxWindow").num() as u32, wire::MAX_WINDOW);
    assert_eq!(l.at("budget").num(), wire::MEMORY_BUDGET);
    let s = f.at("sync");
    assert_eq!(hex(s.at("magicHex").str()), MAGIC.to_vec());
    assert_eq!(s.at("fillerBytes").num() as usize, wire::FILLER_BYTES);
}

#[test]
fn mux_valid_frame_vectors_decode_and_encode() {
    let f = fixture("vm-mux-frames.json");
    for v in f.at("frames").at("valid").arr() {
        let name = v.at("name").str();
        let bytes = vector_bytes(v, "hex");
        let (items, rest) = wire::decode_all(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let got: Vec<String> = items.iter().map(item_json).collect();
        let want: Vec<String> = v.at("items").arr().iter().map(expected_item).collect();
        assert_eq!(got, want, "{name}");
        assert_eq!(rest, v.get("rest").map(|r| hex(r.str())).unwrap_or_default(), "{name} rest");
        // Byte at a time decodes the same.
        let mut d = Decoder::new();
        let mut one = Vec::new();
        for b in &bytes {
            if d.stopped() {
                break;
            }
            one.extend(d.push(&[*b]).unwrap());
        }
        assert_eq!(one.iter().map(item_json).collect::<Vec<_>>(), want, "{name} bytewise");
        if !items.contains(&Item::Sync) {
            let enc: Vec<u8> = items
                .iter()
                .flat_map(|i| match i {
                    Item::Frame(f) => wire::encode(f),
                    Item::Sync => unreachable!(),
                })
                .collect();
            assert_eq!(enc, bytes, "{name} encode");
        }
    }
}

#[test]
fn mux_invalid_frame_vectors_are_refused() {
    let f = fixture("vm-mux-frames.json");
    for v in f.at("frames").at("invalid").arr() {
        let name = v.at("name").str();
        let bytes = hex(v.at("hex").str());
        let err = wire::decode_all(&bytes).expect_err(name);
        assert_eq!(err.code(), v.at("error").str(), "{name}");
        if v.get("headerOnly").is_some_and(J::bool) {
            assert_eq!(bytes.len(), wire::HEADER_BYTES, "{name}");
            let mut d = Decoder::new();
            assert_eq!(d.push(&bytes).unwrap_err().code(), v.at("error").str());
            assert_eq!(d.buffered(), 0, "{name}: refused at the header, nothing buffered");
            assert!(d.push(&[0]).is_err(), "{name}: stays failed");
        }
    }
}

fn peer_frame(j: &J) -> Frame {
    let id = |k: &str| j.at(k).num() as u32;
    if j.get("open").is_some() {
        Frame::Open {
            id: id("open"),
            service: id("service"),
        }
    } else if j.get("data").is_some() {
        Frame::Data {
            id: id("data"),
            data: vec![0x61; j.at("bytes").num() as usize],
        }
    } else if j.get("credit").is_some() {
        Frame::Credit {
            id: id("credit"),
            credit: id("value"),
        }
    } else if j.get("fin").is_some() {
        Frame::Fin { id: id("fin") }
    } else {
        Frame::Rst { id: id("rst") }
    }
}

fn verdict_json(v: &Verdict) -> String {
    match v {
        Verdict::Open { id, service } => format!("open {id} {service}"),
        Verdict::Refuse { id, reason } => format!("refuse {id} {}", reason.code()),
        Verdict::Data { id, data } => format!("data {id} {}", data.len()),
        Verdict::Credit { id } => format!("credit {id}"),
        Verdict::Fin { id } => format!("fin {id}"),
        Verdict::Reset { id } => format!("reset {id}"),
        Verdict::Dropped { id } => format!("dropped {id}"),
    }
}

fn expected_verdict(j: &J) -> String {
    let (k, v) = &j.obj()[0];
    match k.as_str() {
        "open" => format!("open {} {}", v.num(), j.at("service").num()),
        "refuse" => format!("refuse {} {}", v.num(), j.at("reason").str()),
        "data" => format!("data {} {}", v.num(), j.at("bytes").num()),
        "fatal" => format!("fatal {}", v.str()),
        k => format!("{k} {}", v.num()),
    }
}

#[test]
fn mux_rule_scripts() {
    let f = fixture("vm-mux-frames.json");
    for sc in f.at("scripts").arr() {
        let name = sc.at("name").str();
        let side = if sc.at("side").str() == "host" { Side::Host } else { Side::Guest };
        let vm = match sc.at("vm").str() {
            "agent" => Vm::Agent,
            "proxy" => Vm::Proxy,
            _ => Vm::Converter,
        };
        let port = if sc.at("port").str() == "rf.ctl" { Port::Ctl } else { Port::Net };
        let approved = match sc.get("approved") {
            Some(a) => {
                let set: HashSet<u32> = a.arr().iter().map(|p| p.num() as u32).collect();
                Approved::Set(Arc::new(move || set.clone()))
            }
            None if side == Side::Host => Approved::Set(Arc::new(HashSet::new)),
            None => Approved::Any,
        };
        let limits = sc.get("limits").map_or(DEFAULT_LIMITS, |l| Limits {
            max_streams: l.at("maxStreams").num() as usize,
            initial_window: l.at("initialWindow").num() as u32,
            max_window: l.at("maxWindow").num() as u32,
            budget: l.at("budget").num(),
        });
        let mut r = Rules::new(side, vm, port, approved, limits);
        'steps: for (si, st) in sc.at("steps").arr().iter().enumerate() {
            let ctx = format!("{name} step {si}");
            if let Some(peer) = st.get("peer") {
                let want: Vec<String> = st.at("expect").arr().iter().map(expected_verdict).collect();
                let mut got = Vec::new();
                for pf in peer.arr() {
                    // Through the codec, as on the wire.
                    let bytes = wire::encode(&peer_frame(pf));
                    let (items, _) = wire::decode_all(&bytes).unwrap();
                    let Item::Frame(fr) = items.into_iter().next().unwrap() else {
                        panic!()
                    };
                    match r.peer_frame(fr) {
                        Ok(v) => got.push(verdict_json(&v)),
                        Err(e) => {
                            got.push(format!("fatal {}", e.code()));
                            assert_eq!(got, want, "{ctx}");
                            break 'steps;
                        }
                    }
                }
                assert_eq!(got, want, "{ctx}");
            } else if let Some(local) = st.get("local") {
                match local.str() {
                    "open" => {
                        let res = r.local_open(st.at("service").num() as u32);
                        match st.get("refuse") {
                            Some(reason) => assert_eq!(res.map_err(Refusal::code), Err(reason.str()), "{ctx}"),
                            None => assert_eq!(res, Ok(st.at("id").num() as u32), "{ctx}"),
                        }
                    }
                    "consume" => {
                        let c = r.consumed(st.at("id").num() as u32, st.at("bytes").num() as u32);
                        assert_eq!(c as u64, st.at("credit").num(), "{ctx}");
                    }
                    "data" => r.local_data(st.at("id").num() as u32, st.at("bytes").num() as u32),
                    "fin" => r.local_fin(st.at("id").num() as u32),
                    "reset" => r.local_reset(st.at("id").num() as u32),
                    l => panic!("{ctx}: unknown local {l}"),
                }
            } else if let Some(m) = st.get("openMany") {
                let (first, count, service) = (m.at("first").num() as u32, m.at("count").num() as u32, m.at("service").num() as u32);
                for k in 0..count {
                    let id = first + 2 * k;
                    assert_eq!(
                        r.peer_frame(Frame::Open { id, service }),
                        Ok(Verdict::Open { id, service }),
                        "{ctx}"
                    );
                }
            } else if let Some(n) = st.get("live") {
                assert_eq!(r.size() as u64, n.num(), "{ctx} live");
            } else if let Some(n) = st.get("budget") {
                assert_eq!(r.budget_used(), n.num(), "{ctx} budget");
            } else {
                panic!("{ctx}: unknown step");
            }
        }
    }
}

// ------------------------------------------------------------ exec vectors

fn exec_frame_json(f: &ExecFrame) -> String {
    let h = |d: &[u8]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    match f {
        ExecFrame::S(s) => format!(
            "S tty={} rows={} cols={} uid={} gid={} cwd={:?} env={:?} argv={:?}",
            s.tty,
            s.rows,
            s.cols,
            s.uid,
            s.gid,
            String::from_utf8_lossy(&s.cwd),
            s.env
                .iter()
                .map(|(k, v)| (String::from_utf8_lossy(k).into_owned(), String::from_utf8_lossy(v).into_owned()))
                .collect::<Vec<_>>(),
            s.argv.iter().map(|a| String::from_utf8_lossy(a).into_owned()).collect::<Vec<_>>()
        ),
        ExecFrame::I(d) => format!("I {}", h(d)),
        ExecFrame::O(d) => format!("O {}", h(d)),
        ExecFrame::R(d) => format!("R {}", h(d)),
        ExecFrame::E => "E".into(),
        ExecFrame::W { rows, cols } => format!("W {rows} {cols}"),
        ExecFrame::K(s) => format!("K {s}"),
        ExecFrame::X(s) => format!("X {s}"),
    }
}

fn exec_from_json(j: &J) -> ExecFrame {
    let n = |k: &str| j.at(k).num();
    let d = || hex(j.at("hex").str());
    match j.at("type").str() {
        "S" => {
            let s = j.at("start");
            let n = |k: &str| s.at(k).num();
            ExecFrame::S(Start {
                tty: s.at("tty").bool(),
                rows: n("rows") as u16,
                cols: n("cols") as u16,
                uid: n("uid") as u32,
                gid: n("gid") as u32,
                cwd: s.at("cwd").str().as_bytes().to_vec(),
                env: s
                    .at("env")
                    .arr()
                    .iter()
                    .map(|e| (e.arr()[0].str().into(), e.arr()[1].str().into()))
                    .collect(),
                argv: s.at("argv").arr().iter().map(|a| a.str().into()).collect(),
            })
        }
        "I" => ExecFrame::I(d()),
        "O" => ExecFrame::O(d()),
        "R" => ExecFrame::R(d()),
        "E" => ExecFrame::E,
        "W" => ExecFrame::W {
            rows: n("rows") as u16,
            cols: n("cols") as u16,
        },
        "K" => ExecFrame::K(n("signal") as u8),
        "X" => ExecFrame::X(n("status") as i32),
        t => panic!("unknown exec type {t}"),
    }
}

/// The host's S encoding (fixed key order), held to the canonical vectors.
fn encode_start(s: &Start) -> Vec<u8> {
    let mut fields: Vec<Vec<u8>> = vec![
        format!("tty={}", u8::from(s.tty)).into(),
        format!("rows={}", s.rows).into(),
        format!("cols={}", s.cols).into(),
        format!("uid={}", s.uid).into(),
        format!("gid={}", s.gid).into(),
        [b"cwd=".to_vec(), s.cwd.clone()].concat(),
    ];
    for (k, v) in &s.env {
        fields.push([b"env=".to_vec(), k.clone(), b"=".to_vec(), v.clone()].concat());
    }
    for a in &s.argv {
        fields.push([b"arg=".to_vec(), a.clone()].concat());
    }
    let p = fields.join(&0u8);
    let mut v = vec![b'S'];
    v.extend_from_slice(&(p.len() as u32).to_be_bytes());
    v.extend_from_slice(&p);
    v
}

fn encode_host(f: &ExecFrame) -> Vec<u8> {
    let fr = |t: u8, p: &[u8]| [vec![t], (p.len() as u32).to_be_bytes().to_vec(), p.to_vec()].concat();
    match f {
        ExecFrame::S(s) => encode_start(s),
        ExecFrame::I(d) => fr(b'I', d),
        ExecFrame::E => fr(b'E', &[]),
        ExecFrame::W { rows, cols } => fr(b'W', &[rows.to_be_bytes(), cols.to_be_bytes()].concat()),
        ExecFrame::K(s) => fr(b'K', &[*s]),
        other => encode_out(other),
    }
}

#[test]
fn exec_vectors() {
    let f = fixture("vm-exec-frames.json");
    assert_eq!(f.at("maxPayloadBytes").num() as usize, crate::exec_frames::MAX_PAYLOAD);
    for v in f.at("valid").arr() {
        let name = v.at("name").str();
        let dir = if v.at("direction").str() == "host-to-guest" {
            Direction::HostToGuest
        } else {
            Direction::GuestToHost
        };
        let stderr = v.get("stderr").is_none_or(J::bool);
        let bytes = hex(v.at("hex").str());
        let mut d = ExecDecoder::new(dir, stderr);
        let got = d.push(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        d.end().unwrap();
        let want: Vec<ExecFrame> = v.at("frames").arr().iter().map(exec_from_json).collect();
        assert_eq!(
            got.iter().map(exec_frame_json).collect::<Vec<_>>(),
            want.iter().map(exec_frame_json).collect::<Vec<_>>(),
            "{name}"
        );
        if v.get("canonical").is_none_or(J::bool) {
            let enc: Vec<u8> = want.iter().flat_map(encode_host).collect();
            assert_eq!(enc, bytes, "{name} encode");
        }
        // Byte at a time too.
        let mut d = ExecDecoder::new(dir, stderr);
        let one: Vec<ExecFrame> = bytes.iter().flat_map(|b| d.push(&[*b]).unwrap()).collect();
        assert_eq!(one, got, "{name} bytewise");
    }
    for v in f.at("invalid").arr() {
        let name = v.at("name").str();
        let dir = if v.at("direction").str() == "host-to-guest" {
            Direction::HostToGuest
        } else {
            Direction::GuestToHost
        };
        let stderr = v.get("stderr").is_none_or(J::bool);
        let mut d = ExecDecoder::new(dir, stderr);
        let err = d.push(&hex(v.at("hex").str())).and_then(|_| d.end()).expect_err(name);
        assert_eq!(err.code(), v.at("error").str(), "{name}");
    }
}

#[test]
fn start_payload_round_trips() {
    let s = Start {
        tty: true,
        rows: 1,
        cols: 2,
        uid: 3,
        gid: 4,
        cwd: b"/w".to_vec(),
        env: vec![(b"A".to_vec(), b"=b".to_vec())],
        argv: vec![b"x".to_vec(), b"".to_vec()],
    };
    assert_eq!(parse_start(&encode_start(&s)[5..]).unwrap(), s);
}

// ------------------------------------------------------------ engine

const T: Duration = Duration::from_secs(5);

struct Host {
    s: UnixStream,
    d: Decoder,
    q: std::collections::VecDeque<Frame>,
    next_id: u32,
}

impl Host {
    fn read_exact(&mut self, n: usize) -> Vec<u8> {
        let mut b = vec![0u8; n];
        self.s.read_exact(&mut b).expect("guest bytes");
        b
    }
    fn expect_sync_request(&mut self) {
        let b = self.read_exact(wire::FILLER_BYTES + 32);
        assert!(b[..wire::FILLER_BYTES].iter().all(|x| *x == 0xFF));
        assert_eq!(&b[wire::FILLER_BYTES..wire::FILLER_BYTES + 16], MAGIC);
        assert!(b[wire::FILLER_BYTES + 16..].iter().all(|x| *x == 0));
    }
    fn sync(&mut self, nonce: u8) {
        self.s.write_all(&wire::sync_bytes(&[nonce; 16])).unwrap();
        let e = self.read_exact(32);
        assert_eq!(&e[..16], MAGIC);
        assert_eq!(&e[16..], &[nonce; 16]);
        self.d = Decoder::new();
        self.q.clear();
    }
    fn send(&mut self, f: Frame) {
        self.s.write_all(&wire::encode(&f)).unwrap();
    }
    fn open(&mut self, service: u32) -> u32 {
        let id = self.next_id;
        self.next_id += 2;
        self.send(Frame::Open { id, service });
        id
    }
    fn data(&mut self, id: u32, d: &[u8]) {
        for c in d.chunks(wire::MAX_PAYLOAD) {
            self.send(Frame::Data { id, data: c.to_vec() });
        }
    }
    fn recv(&mut self) -> Frame {
        loop {
            if let Some(f) = self.q.pop_front() {
                return f;
            }
            let mut b = [0u8; 65536];
            // A signal (a child of another test exiting) may interrupt the read: try again.
            let n = loop {
                match self.s.read(&mut b) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    r => break r.expect("guest frame within the timeout"),
                }
            };
            assert!(n > 0, "guest closed");
            for it in self.d.push(&b[..n]).expect("guest frames decode") {
                match it {
                    Item::Frame(f) => self.q.push_back(f),
                    Item::Sync => panic!("unexpected guest sync"),
                }
            }
        }
    }
    /// The next frame that is not a CREDIT.
    fn recv_skip_credit(&mut self) -> Frame {
        loop {
            match self.recv() {
                Frame::Credit { .. } => {}
                f => return f,
            }
        }
    }
    /// Collects DATA on `id` (returning credit) until its FIN or RST.
    fn collect(&mut self, id: u32) -> (Vec<u8>, &'static str) {
        let mut out = Vec::new();
        loop {
            match self.recv() {
                Frame::Data { id: i, data } if i == id => {
                    self.send(Frame::Credit {
                        id,
                        credit: data.len() as u32,
                    });
                    out.extend(data);
                }
                Frame::Fin { id: i } if i == id => return (out, "fin"),
                Frame::Rst { id: i } if i == id => return (out, "rst"),
                _ => {}
            }
        }
    }
}

fn boot(vm: Vm, port: Port, h: Handler) -> (Host, Arc<Mux>) {
    let (host, guest) = UnixStream::pair().unwrap();
    host.set_read_timeout(Some(T)).unwrap();
    let m = Mux::start(
        guest.try_clone().unwrap(),
        guest,
        Config {
            vm,
            port,
            limits: DEFAULT_LIMITS,
        },
        h,
    );
    let mut h = Host {
        s: host,
        d: Decoder::new(),
        q: Default::default(),
        next_id: 2,
    };
    h.expect_sync_request();
    h.sync(7);
    (h, m)
}

type Calls = Arc<Mutex<Vec<(u32, Stream)>>>;

fn recording() -> (Handler, Calls) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let c = calls.clone();
    (Arc::new(move |svc, s| c.lock().unwrap().push((svc, s))), calls)
}

#[test]
fn sync_echoes_the_host_nonce_and_ignores_a_zero_nonce() {
    let (h, _calls) = recording();
    let (mut host, _m) = boot(Vm::Agent, Port::Ctl, h);
    host.s.write_all(&wire::sync_bytes(&[0; 16])).unwrap();
    host.sync(9);
}

#[test]
fn forbidden_host_opens_get_rst_and_no_handler_call() {
    let cases: &[(Vm, Port, &[u32])] = &[
        (Vm::Agent, Port::Ctl, &[8080, 930, 9200, 100_001, 200_443, 0]),
        (Vm::Agent, Port::Net, &[8080, 7000, 7001, 9200]),
        (Vm::Proxy, Port::Ctl, &[100_001, 7000, 9200, 8080]),
        (Vm::Proxy, Port::Net, &[930, 9200, 7000, 208_443, 100_000, 104_097]),
        (Vm::Converter, Port::Ctl, &[7001, 8080, 930]),
        (Vm::Converter, Port::Net, &[7000, 8080]),
    ];
    for (vm, port, services) in cases {
        let (h, calls) = recording();
        let (mut host, m) = boot(*vm, *port, h);
        for svc in *services {
            let id = host.open(*svc);
            assert_eq!(host.recv(), Frame::Rst { id }, "{vm:?} {port:?} {svc}");
        }
        // An odd (guest) id from the host is refused too.
        host.send(Frame::Open { id: 101, service: 7000 });
        assert_eq!(host.recv(), Frame::Rst { id: 101 });
        assert!(calls.lock().unwrap().is_empty(), "{vm:?} {port:?}: no handler ran");
        assert_eq!(m.live_streams(), 0);
    }
}

#[derive(Default)]
struct Rec {
    calls: Mutex<Vec<String>>,
}

impl Net for Rec {
    fn tcp(&self, dst: SocketAddrV4, src: Option<Ipv4Addr>) -> std::io::Result<TcpStream> {
        self.calls.lock().unwrap().push(format!("tcp {dst} {src:?}"));
        RealNet.tcp(dst, src)
    }
    fn unix(&self, path: &Path) -> std::io::Result<UnixStream> {
        self.calls.lock().unwrap().push(format!("unix {}", path.display()));
        RealNet.unix(path)
    }
    fn set_clock(&self, unix_ms: u64) -> std::io::Result<()> {
        self.calls.lock().unwrap().push(format!("clock {unix_ms}"));
        Ok(())
    }
}

#[test]
fn time_bad_lines_reset_before_any_clock_write_and_a_good_line_sets_it() {
    for (vm, port) in [(Vm::Agent, Port::Ctl), (Vm::Proxy, Port::Ctl)] {
        let net = Arc::new(Rec::default());
        let (mut host, _m) = boot(vm, port, services::handler(net.clone(), Targets::default()));
        for (line, fin) in [
            ("0\n", false),
            ("abc\n", false),
            ("01796113242743\n", false),
            ("-1796113242743\n", false),
            ("1796113242743 \n", false),
            // Before 2020 and from 2100 on.
            ("1577836799999\n", false),
            ("4102444800000\n", false),
            ("99999999999999\n", false),
            // Too long without a newline, bytes after the line, and an early end.
            ("17961132427430", false),
            ("1796113242743\nx", false),
            ("1796113242743", true),
            ("", true),
        ] {
            let id = host.open(7002);
            if !line.is_empty() {
                host.data(id, line.as_bytes());
            }
            if fin {
                host.send(Frame::Fin { id });
            }
            let (got, end) = host.collect(id);
            assert_eq!((got.as_slice(), end), (&b""[..], "rst"), "{line:?}");
        }
        assert!(net.calls.lock().unwrap().is_empty(), "no clock write for a bad line");
        let id = host.open(7002);
        host.data(id, b"1796113242743\n");
        let (got, end) = host.collect(id);
        assert_eq!((got.as_slice(), end), (&b"ok\n"[..], "fin"));
        assert_eq!(*net.calls.lock().unwrap(), ["clock 1796113242743"]);
    }
}

#[test]
fn time_is_host_opened_on_the_agent_and_proxy_control_ports_only() {
    use crate::rules::{may_open, Approved, Side, TIME};
    for (vm, port, opener, want) in [
        (Vm::Agent, Port::Ctl, Side::Host, true),
        (Vm::Proxy, Port::Ctl, Side::Host, true),
        (Vm::Agent, Port::Ctl, Side::Guest, false),
        (Vm::Proxy, Port::Ctl, Side::Guest, false),
        (Vm::Agent, Port::Net, Side::Host, false),
        (Vm::Agent, Port::Net, Side::Guest, false),
        (Vm::Proxy, Port::Net, Side::Host, false),
        (Vm::Proxy, Port::Net, Side::Guest, false),
        (Vm::Converter, Port::Ctl, Side::Host, false),
        (Vm::Converter, Port::Net, Side::Host, false),
    ] {
        assert_eq!(may_open(vm, port, opener, TIME, &Approved::Any), want, "{vm:?} {port:?} {opener:?}");
    }
}

#[test]
fn ingress_bad_lines_reset_before_any_connect() {
    let net = Arc::new(Rec::default());
    let (mut host, _m) = boot(Vm::Agent, Port::Ctl, services::handler(net.clone(), Targets::default()));
    for (line, fin) in [
        ("0\n", false),
        ("65536\n", false),
        ("abc\n", false),
        ("080\n", false),
        ("123456", false),
        ("12", true),
        ("", true),
        ("-1\n", false),
    ] {
        let id = host.open(7001);
        if !line.is_empty() {
            host.data(id, line.as_bytes());
        }
        if fin {
            host.send(Frame::Fin { id });
        }
        let (got, end) = host.collect(id);
        assert_eq!((got.as_slice(), end), (&b""[..], "rst"), "{line:?}");
    }
    assert!(net.calls.lock().unwrap().is_empty(), "no connect for a bad line");
    // A good line connects, and bytes after the newline reach the target.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let id = host.open(7001);
    host.data(id, format!("{port}\nhello").as_bytes());
    host.send(Frame::Fin { id });
    let (mut c, _) = l.accept().unwrap();
    let mut got = String::new();
    c.read_to_string(&mut got).unwrap();
    assert_eq!(got, "hello");
    assert_eq!(net.calls.lock().unwrap().len(), 1);
}

#[test]
fn stream_cap_resets_the_513th_open() {
    let (h, calls) = recording();
    let (mut host, m) = boot(Vm::Agent, Port::Ctl, h);
    for _ in 0..512 {
        host.open(7000);
    }
    let id = host.open(7000);
    assert_eq!(host.recv(), Frame::Rst { id });
    let deadline = Instant::now() + T;
    while calls.lock().unwrap().len() < 512 {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(m.live_streams(), 512);
}

fn echo_handler(stall: u32) -> Handler {
    Arc::new(move |svc, s: Stream| {
        let (mut r, mut w) = s.split();
        if svc == stall {
            // Never read: this stream's inbox fills to its window.
            thread::sleep(Duration::from_secs(30));
            return;
        }
        let mut b = vec![0u8; 65536];
        loop {
            match r.read(&mut b) {
                Ok(0) => return w.finish(),
                Ok(n) => {
                    if w.write_all(&b[..n]).is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    })
}

#[test]
fn stalled_stream_does_not_block_another() {
    // Proxy rf.net: host opens session streams; slot 1 stalls, slot 2 echoes.
    let (mut host, _m) = boot(Vm::Proxy, Port::Net, echo_handler(100_001));
    let a = host.open(100_001);
    let b = host.open(100_002);
    host.data(a, &vec![1u8; wire::INITIAL_WINDOW as usize]);
    let payload: Vec<u8> = (0..1_000_000u32).map(|i| i as u8).collect();
    // Send B within its credit, reading the echo and the guest's CREDIT as they come.
    let mut credit = wire::INITIAL_WINDOW as usize;
    let (mut sent, mut back) = (0usize, Vec::new());
    while back.len() < payload.len() {
        while sent < payload.len() && credit > 0 {
            let n = credit.min(wire::MAX_PAYLOAD).min(payload.len() - sent);
            host.data(b, &payload[sent..sent + n]);
            sent += n;
            credit -= n;
        }
        if sent == payload.len() && credit > 0 {
            credit = 0;
            host.send(Frame::Fin { id: b });
        }
        match host.recv() {
            Frame::Credit { id, credit: c } if id == b => credit += c as usize,
            Frame::Data { id, data } if id == b => {
                host.send(Frame::Credit {
                    id: b,
                    credit: data.len() as u32,
                });
                back.extend(data);
            }
            Frame::Credit { id, .. } if id == a => panic!("the stalled stream returned credit"),
            _ => {}
        }
    }
    assert_eq!(back, payload);
}

#[test]
fn half_close_both_ways_through_tcp() {
    let net = Arc::new(Rec::default());
    let (mut host, _m) = boot(Vm::Agent, Port::Ctl, services::handler(net, Targets::default()));
    // Host ends first: the target reads to EOF, then still answers.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let srv = thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        c.write_all(format!("got {}", got.len()).as_bytes()).unwrap();
    });
    let id = host.open(7001);
    host.data(id, format!("{port}\nabc").as_bytes());
    host.send(Frame::Fin { id });
    assert_eq!(host.collect(id), (b"got 3".to_vec(), "fin"));
    srv.join().unwrap();
    // Target ends first: the host still sends after the guest's FIN.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        c.write_all(b"hi").unwrap();
        c.shutdown(Shutdown::Write).unwrap();
        let mut got = Vec::new();
        c.read_to_end(&mut got).unwrap();
        tx.send(got).unwrap();
    });
    let id = host.open(7001);
    host.data(id, format!("{port}\n").as_bytes());
    assert_eq!(host.collect(id), (b"hi".to_vec(), "fin"));
    host.data(id, b"late");
    host.send(Frame::Fin { id });
    assert_eq!(rx.recv_timeout(T).unwrap(), b"late");
}

fn reset_watch() -> (Handler, mpsc::Receiver<&'static str>) {
    let (tx, rx) = mpsc::channel();
    let tx = Mutex::new(tx);
    let h: Handler = Arc::new(move |_svc, s: Stream| {
        let (mut r, mut w) = s.split();
        let mut b = [0u8; 1024];
        loop {
            match r.read(&mut b) {
                Ok(0) => {
                    w.finish();
                    let _ = tx.lock().unwrap().send("fin");
                    return;
                }
                Ok(n) => {
                    if w.write_all(&b[..n]).is_err() {
                        let _ = tx.lock().unwrap().send("write-reset");
                        return;
                    }
                }
                Err(_) => {
                    let _ = tx.lock().unwrap().send("reset");
                    return;
                }
            }
        }
    });
    (h, rx)
}

#[test]
fn host_resync_resets_live_streams_and_new_streams_work() {
    let (h, rx) = reset_watch();
    let (mut host, m) = boot(Vm::Agent, Port::Ctl, h);
    let id = host.open(7000);
    host.data(id, b"x");
    assert_eq!(host.recv_skip_credit(), Frame::Data { id, data: b"x".to_vec() });
    host.sync(8);
    assert_eq!(rx.recv_timeout(T).unwrap(), "reset");
    assert_eq!(m.live_streams(), 0);
    // The guest accepts the host's ids from the start again.
    host.next_id = 2;
    let id = host.open(7000);
    host.data(id, b"y");
    host.send(Frame::Fin { id });
    assert_eq!(host.collect(id), (b"y".to_vec(), "fin"));
}

/// Reads empty as many times as asked: a virtio-serial port with no host
/// attached reads empty every time; a Virtualization.framework port reads
/// empty once in the middle of a stream.
struct Flaky {
    s: UnixStream,
    eof: Arc<AtomicU32>,
}

impl Read for Flaky {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        // Only this reader lowers the count; the test only raises it from zero.
        let left = self.eof.load(Ordering::SeqCst);
        if left > 0 {
            self.eof.store(left - 1, Ordering::SeqCst);
            return Ok(0);
        }
        self.s.read(b)
    }
}

#[test]
fn one_empty_read_in_the_middle_of_a_frame_keeps_the_frame_and_the_streams() {
    let (h, rx) = reset_watch();
    let (hs, guest) = UnixStream::pair().unwrap();
    hs.set_read_timeout(Some(T)).unwrap();
    let eof = Arc::new(AtomicU32::new(0));
    let rd = Flaky {
        s: guest.try_clone().unwrap(),
        eof: eof.clone(),
    };
    let m = Mux::start(
        rd,
        guest,
        Config {
            vm: Vm::Agent,
            port: Port::Ctl,
            limits: DEFAULT_LIMITS,
        },
        h,
    );
    let mut host = Host {
        s: hs,
        d: Decoder::new(),
        q: Default::default(),
        next_id: 2,
    };
    host.expect_sync_request();
    host.sync(5);
    let id = host.open(7000);
    host.data(id, b"x");
    assert_eq!(host.recv_skip_credit(), Frame::Data { id, data: b"x".to_vec() });
    // A DATA frame in two deliveries, with one and then two empty reads between them.
    for (empties, text) in [(1u32, &b"hello, guest"[..]), (2, &b"and once more"[..])] {
        let bytes = wire::encode(&Frame::Data { id, data: text.to_vec() });
        let (a, b) = bytes.split_at(bytes.len() / 2);
        // The reader is blocked in read: it sees the count on its next call, after the first half.
        eof.store(empties, Ordering::SeqCst);
        host.s.write_all(a).unwrap();
        while eof.load(Ordering::SeqCst) != 0 {
            thread::sleep(Duration::from_millis(5));
        }
        host.s.write_all(b).unwrap();
        assert_eq!(host.recv_skip_credit(), Frame::Data { id, data: text.to_vec() });
    }
    assert!(rx.recv_timeout(Duration::from_millis(200)).is_err(), "no stream was reset");
    assert_eq!(m.live_streams(), 1);
}

#[test]
fn host_gone_resets_streams_then_a_new_sync_works() {
    let (h, rx) = reset_watch();
    let (hs, guest) = UnixStream::pair().unwrap();
    hs.set_read_timeout(Some(T)).unwrap();
    let eof = Arc::new(AtomicU32::new(0));
    let rd = Flaky {
        s: guest.try_clone().unwrap(),
        eof: eof.clone(),
    };
    let m = Mux::start(
        rd,
        guest,
        Config {
            vm: Vm::Agent,
            port: Port::Ctl,
            limits: DEFAULT_LIMITS,
        },
        h,
    );
    let mut host = Host {
        s: hs,
        d: Decoder::new(),
        q: Default::default(),
        next_id: 2,
    };
    host.expect_sync_request();
    host.sync(5);
    let id = host.open(7000);
    host.data(id, b"x");
    assert_eq!(host.recv_skip_credit(), Frame::Data { id, data: b"x".to_vec() });
    // Empty every time, as with no host: three in a row is "host gone".
    eof.store(3, Ordering::SeqCst);
    host.s.write_all(&[0]).unwrap(); // wakes the blocked read; the next reads are empty
    assert_eq!(rx.recv_timeout(T).unwrap(), "reset");
    assert_eq!(m.live_streams(), 0);
    host.sync(6);
    host.next_id = 2;
    let id = host.open(7000);
    host.data(id, b"z");
    host.send(Frame::Fin { id });
    assert_eq!(host.collect(id), (b"z".to_vec(), "fin"));
}

#[test]
fn host_protocol_violation_drops_streams_and_asks_for_a_sync() {
    let (h, rx) = reset_watch();
    let (mut host, m) = boot(Vm::Agent, Port::Ctl, h);
    let id = host.open(7000);
    host.data(id, b"x");
    assert_eq!(host.recv_skip_credit(), Frame::Data { id, data: b"x".to_vec() });
    // Oversize header: refused at the header.
    host.s.write_all(&[0, 0, 0, 2, wire::DATA, 0x01, 0x00, 0x01]).unwrap();
    assert_eq!(rx.recv_timeout(T).unwrap(), "reset");
    host.expect_sync_request();
    assert_eq!(m.live_streams(), 0);
    host.sync(3);
}

#[test]
fn guest_open_is_refused_without_a_synced_host_and_over_the_table() {
    let (h, _c) = recording();
    let (hs, guest) = UnixStream::pair().unwrap();
    let m = Mux::start(
        guest.try_clone().unwrap(),
        guest,
        Config {
            vm: Vm::Agent,
            port: Port::Net,
            limits: DEFAULT_LIMITS,
        },
        h,
    );
    assert!(m.open(8080).is_err(), "no host yet");
    let mut host = Host {
        s: hs,
        d: Decoder::new(),
        q: Default::default(),
        next_id: 2,
    };
    host.s.set_read_timeout(Some(T)).unwrap();
    host.expect_sync_request();
    host.sync(4);
    assert!(m.open(7000).map(|_| ()).is_err_and(|r| r == Refusal::Forbidden));
    let s = m.open(8080).ok().unwrap();
    assert_eq!(host.recv(), Frame::Open { id: 1, service: 8080 });
    drop(s);
    assert_eq!(host.recv(), Frame::Rst { id: 1 });
}

#[test]
fn tcp_listener_closes_clients_over_the_cap() {
    let (h, _c) = recording();
    let (hs, guest) = UnixStream::pair().unwrap();
    let limits = Limits {
        max_streams: 1,
        ..DEFAULT_LIMITS
    };
    let m = Mux::start(
        guest.try_clone().unwrap(),
        guest,
        Config {
            vm: Vm::Agent,
            port: Port::Net,
            limits,
        },
        h,
    );
    let mut host = Host {
        s: hs,
        d: Decoder::new(),
        q: Default::default(),
        next_id: 2,
    };
    host.s.set_read_timeout(Some(T)).unwrap();
    host.expect_sync_request();
    host.sync(4);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let m2 = m.clone();
    thread::spawn(move || services::listen(m2, l, 8080));
    let mut c1 = TcpStream::connect(addr).unwrap();
    assert_eq!(host.recv(), Frame::Open { id: 1, service: 8080 });
    c1.write_all(b"q").unwrap();
    assert_eq!(
        host.recv(),
        Frame::Data {
            id: 1,
            data: b"q".to_vec()
        }
    );
    let mut c2 = TcpStream::connect(addr).unwrap();
    c2.set_read_timeout(Some(T)).unwrap();
    let mut b = [0u8; 1];
    assert_eq!(c2.read(&mut b).unwrap_or(0), 0, "closed at once");
    // Nothing was sent for the refused client.
    host.s.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let mut buf = [0u8; 64];
    assert!(host.s.read(&mut buf).is_err(), "no frame for the refused client");
}

// ------------------------------------------------------------ exec engine

static N: AtomicUsize = AtomicUsize::new(0);

fn tmpdir() -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "vsockbridge-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn ids() -> (u32, u32) {
    unsafe { (libc::getuid(), libc::getgid()) }
}

fn start(argv: &[&str], path: &str, tty: bool) -> Start {
    let (uid, gid) = ids();
    Start {
        tty,
        rows: 24,
        cols: 80,
        uid,
        gid,
        cwd: b"/".to_vec(),
        env: vec![(b"PATH".to_vec(), path.as_bytes().to_vec())],
        argv: argv.iter().map(|a| a.as_bytes().to_vec()).collect(),
    }
}

struct ExecRun {
    out: Vec<u8>,
    err: Vec<u8>,
    status: Option<i32>,
    end: &'static str,
}

fn exec_host() -> Host {
    boot(
        Vm::Agent,
        Port::Ctl,
        services::handler(Arc::new(Rec::default()), Targets::default()),
    )
    .0
}

/// Runs one command; `on_out` may send more frames once some output arrived.
fn run_exec(host: &mut Host, s: Start, input: &[ExecFrame], mut on_out: impl FnMut(&mut Host, u32, &[u8])) -> ExecRun {
    let tty = s.tty;
    let id = host.open(7000);
    let mut bytes = encode_host(&ExecFrame::S(s));
    for f in input {
        bytes.extend(encode_host(f));
    }
    host.data(id, &bytes);
    let mut d = ExecDecoder::new(Direction::GuestToHost, !tty);
    let mut r = ExecRun {
        out: vec![],
        err: vec![],
        status: None,
        end: "",
    };
    loop {
        match host.recv() {
            Frame::Data { id: i, data } if i == id => {
                host.send(Frame::Credit {
                    id,
                    credit: data.len() as u32,
                });
                for f in d.push(&data).expect("guest exec frames") {
                    match f {
                        ExecFrame::O(o) => {
                            r.out.extend(&o);
                            on_out(host, id, &r.out.clone());
                        }
                        ExecFrame::R(e) => r.err.extend(e),
                        ExecFrame::X(x) => r.status = Some(x),
                        _ => unreachable!(),
                    }
                }
            }
            Frame::Fin { id: i } if i == id => {
                r.end = "fin";
                host.send(Frame::Fin { id });
                return r;
            }
            Frame::Rst { id: i } if i == id => {
                r.end = "rst";
                return r;
            }
            _ => {}
        }
    }
}

#[test]
fn exec_pipes_stdout_stderr_and_exit_code() {
    let mut h = exec_host();
    let r = run_exec(
        &mut h,
        start(&["sh", "-c", "echo out; echo err >&2; exit 3"], "/usr/bin:/bin", false),
        &[],
        |_, _, _| {},
    );
    assert_eq!(
        (r.out.as_slice(), r.err.as_slice(), r.status, r.end),
        (&b"out\n"[..], &b"err\n"[..], Some(3), "fin")
    );
    let r = run_exec(
        &mut h,
        start(&["cat"], "/usr/bin:/bin", false),
        &[ExecFrame::I(b"abc".to_vec()), ExecFrame::E],
        |_, _, _| {},
    );
    assert_eq!((r.out.as_slice(), r.status), (&b"abc"[..], Some(0)));
}

#[test]
fn exec_path_comes_from_the_request_env() {
    let d = tmpdir();
    let tool = d.join("rf-test-tool");
    std::fs::write(&tool, "#!/bin/sh\necho tool\n").unwrap();
    std::fs::set_permissions(&tool, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let mut h = exec_host();
    let r = run_exec(
        &mut h,
        start(&["rf-test-tool"], &format!("{}:/bin", d.display()), false),
        &[],
        |_, _, _| {},
    );
    assert_eq!((r.out.as_slice(), r.status), (&b"tool\n"[..], Some(0)));
    let r = run_exec(
        &mut h,
        start(&["rf-test-tool"], "/nonexistent:/usr/bin:/bin", false),
        &[],
        |_, _, _| {},
    );
    assert_eq!(r.status, Some(127));
}

#[test]
fn exec_privilege_drop_or_chdir_failure_is_126_before_execve() {
    let d = tmpdir();
    let marker = d.join("ran");
    let script = format!("touch {}", marker.display());
    let mut h = exec_host();
    if unsafe { libc::geteuid() } != 0 {
        let mut s = start(&["sh", "-c", &script], "/usr/bin:/bin", false);
        s.uid = 0;
        s.gid = 0;
        assert_eq!(run_exec(&mut h, s, &[], |_, _, _| {}).status, Some(126));
    }
    let mut s = start(&["sh", "-c", &script], "/usr/bin:/bin", false);
    s.cwd = b"/nonexistent-vsockbridge-dir".to_vec();
    assert_eq!(run_exec(&mut h, s, &[], |_, _, _| {}).status, Some(126));
    assert!(!marker.exists(), "the command never ran");
}

#[test]
fn exec_pty_mode() {
    let mut h = exec_host();
    let r = run_exec(
        &mut h,
        start(&["sh", "-c", "test -t 0 && test -t 1 && echo tty-yes"], "/usr/bin:/bin", true),
        &[],
        |_, _, _| {},
    );
    assert_eq!(r.status, Some(0));
    assert!(
        String::from_utf8_lossy(&r.out).contains("tty-yes"),
        "{:?}",
        String::from_utf8_lossy(&r.out)
    );
}

#[test]
fn exec_signal_frame_reaches_the_process_group() {
    let mut h = exec_host();
    let mut sent = false;
    let r = run_exec(
        &mut h,
        start(&["sh", "-c", "echo r; sleep 5"], "/usr/bin:/bin", false),
        &[],
        |h, id, out| {
            if !sent && out.starts_with(b"r\n") {
                sent = true;
                h.data(id, &encode_host(&ExecFrame::K(15)));
            }
        },
    );
    assert_eq!(r.status, Some(143));
}

#[test]
fn exec_host_drop_sends_sighup() {
    let d = tmpdir();
    let marker = d.join("hup");
    let script = format!(
        "trap 'touch {}; exit 0' HUP; echo ready; while :; do sleep 0.05; done",
        marker.display()
    );
    let mut h = exec_host();
    let id = h.open(7000);
    h.data(
        id,
        &encode_host(&ExecFrame::S(start(&["sh", "-c", &script], "/usr/bin:/bin", false))),
    );
    loop {
        if let Frame::Data { id: i, .. } = h.recv() {
            if i == id {
                break;
            }
        }
    }
    h.send(Frame::Rst { id });
    let deadline = Instant::now() + T;
    while !marker.exists() {
        assert!(Instant::now() < deadline, "SIGHUP reached the command");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn exec_drain_is_bounded_with_a_background_child_holding_output() {
    let mut h = exec_host();
    let t0 = Instant::now();
    let r = run_exec(
        &mut h,
        start(&["sh", "-c", "sleep 3 & echo hi"], "/usr/bin:/bin", false),
        &[],
        |_, _, _| {},
    );
    assert_eq!((r.out.as_slice(), r.status), (&b"hi\n"[..], Some(0)));
    assert!(
        t0.elapsed() < Duration::from_millis(2000),
        "X after the 300 ms drain, took {:?}",
        t0.elapsed()
    );
}

#[test]
fn exec_refused_first_frame_resets_the_stream() {
    let mut h = exec_host();
    let id = h.open(7000);
    h.data(id, &[b'Z', 0, 0, 0, 0]);
    assert_eq!(h.collect(id), (vec![], "rst"));
    let id = h.open(7000);
    h.data(id, &encode_host(&ExecFrame::E));
    assert_eq!(h.collect(id), (vec![], "rst"));
}

#[test]
fn session_stream_connects_from_its_fixed_source() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = match l.local_addr().unwrap() {
        std::net::SocketAddr::V4(a) => a,
        _ => unreachable!(),
    };
    let net = Arc::new(Rec::default());
    let (mut host, _m) = boot(
        Vm::Proxy,
        Port::Net,
        services::handler(
            net.clone(),
            Targets {
                session_target: Some(target),
                control_socket: None,
            },
        ),
    );
    let id = host.open(100_000 + 258);
    let (c, peer) = l.accept().unwrap();
    assert_eq!(peer.ip(), std::net::IpAddr::V4(Ipv4Addr::new(127, 1, 1, 2)));
    drop(c);
    assert_eq!(host.collect(id).1, "fin");
    assert_eq!(net.calls.lock().unwrap().len(), 1);
}

#[test]
fn ingress_port_parser() {
    for (l, want) in [
        ("1\n", Some(1)),
        ("65535\n", Some(65535)),
        ("65536\n", None),
        ("0\n", None),
        ("01\n", None),
        ("1", None),
        ("+1\n", None),
    ] {
        assert_eq!(services::ingress_port(l.as_bytes()), want, "{l:?}");
    }
    let _ = ErrorCode::Oversize;
}
