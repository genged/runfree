//! Guest side of the stream mux over one virtio-serial port (spec §7, D21,
//! D29). Ported from the serial-mux spike; the rules live in `rules.rs`.
//!
//! Threads: one reader that never blocks on a write or a consumer (inbound
//! DATA goes into the stream's inbox, bounded by the credit it granted), one
//! writer fed by an unbounded queue of (generation, bytes), and the service
//! threads. The queue stays bounded by the protocol: DATA by the host's
//! credit, CREDIT by DATA received, RST by OPENs received. Generation 0 is
//! link bytes (sync request, echo), always written; frames of an older
//! generation are dropped, so a stale stream's bytes never reach the new link.
//!
//! Link: at start the bridge sends a sync request (filler, MAGIC, 16 zero
//! bytes). It scans for MAGIC plus a non-zero host nonce, drops every stream,
//! echoes MAGIC plus the nonce, and serves frames. A 0xFF header (the host's
//! next sync) drops every stream and scans again; so does a host protocol
//! error, after a fresh sync request; so does EOF (no host connected).

use crate::rules::{Approved, Limits, Port, Refusal, Rules, Side, Verdict, Vm};
use crate::wire::{self, Decoder, Frame, Item, MAGIC, MAX_PAYLOAD, NONCE_BYTES};
use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

/// Called in a new thread for every host-opened stream the rules accepted.
pub type Handler = Arc<dyn Fn(u32, Stream) + Send + Sync>;

#[derive(Default)]
struct Inner {
    inbox: VecDeque<u8>,
    peer_fin: bool,
    local_fin: bool,
    reset: bool,
    credit: bool,
}

struct Cell {
    id: u32,
    gen: u64,
    m: Mutex<Inner>,
    cv: Condvar,
}

impl Cell {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.m.lock().unwrap_or_else(|p| p.into_inner())
    }
    fn mark_reset(&self) {
        self.lock().reset = true;
        self.cv.notify_all();
    }
}

struct State {
    rules: Rules,
    cells: HashMap<u32, Arc<Cell>>,
    synced: bool,
}

pub struct Mux {
    state: Mutex<State>,
    gen: AtomicU64,
    out: mpsc::Sender<(u64, Vec<u8>)>,
    handler: Handler,
}

/// Which VM and port this mux serves, and its limits.
pub struct Config {
    pub vm: Vm,
    pub port: Port,
    pub limits: Limits,
}

impl Mux {
    /// Starts the mux on a device (any read half and write half of one byte link).
    pub fn start<R, W>(rd: R, wr: W, cfg: Config, handler: Handler) -> Arc<Mux>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let (tx, rx) = mpsc::channel::<(u64, Vec<u8>)>();
        let rules = Rules::new(Side::Guest, cfg.vm, cfg.port, Approved::Any, cfg.limits);
        let m = Arc::new(Mux {
            state: Mutex::new(State {
                rules,
                cells: HashMap::new(),
                synced: false,
            }),
            gen: AtomicU64::new(1),
            out: tx,
            handler,
        });
        let m2 = m.clone();
        thread::spawn(move || writer(m2, rx, wr));
        m.ask_sync();
        let m3 = m.clone();
        thread::spawn(move || reader(m3, rd));
        m
    }

    fn st(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn send(&self, gen: u64, b: Vec<u8>) {
        let _ = self.out.send((gen, b));
    }

    fn ask_sync(&self) {
        self.send(0, wire::sync_bytes(&[0; NONCE_BYTES]));
    }

    /// Every stream ends (link sync or loss); handles see a reset.
    fn drop_all(&self) {
        self.gen.fetch_add(1, Ordering::SeqCst);
        let cells: Vec<_> = {
            let mut s = self.st();
            s.synced = false;
            s.rules.clear();
            s.cells.drain().map(|(_, c)| c).collect()
        };
        for c in cells {
            c.mark_reset();
        }
    }

    /// Opens a guest-side stream (tcp-to-stream). Refused (table, cap, budget,
    /// or no synced host) → `Err`, and nothing is sent.
    pub fn open(self: &Arc<Self>, service: u32) -> Result<Stream, Refusal> {
        let mut s = self.st();
        // No synced host: the client is closed at once rather than parked.
        if !s.synced {
            return Err(Refusal::Cap);
        }
        let id = s.rules.local_open(service)?;
        let gen = self.gen.load(Ordering::SeqCst);
        let cell = Arc::new(Cell {
            id,
            gen,
            m: Mutex::new(Inner::default()),
            cv: Condvar::new(),
        });
        s.cells.insert(id, cell.clone());
        self.send(gen, wire::encode(&Frame::Open { id, service }));
        Ok(Stream::new(self.clone(), cell))
    }

    fn live(s: &State, c: &Arc<Cell>) -> bool {
        s.cells.get(&c.id).is_some_and(|x| Arc::ptr_eq(x, c))
    }

    fn forget_if_gone(s: &mut State, id: u32) {
        if !s.rules.has(id) {
            s.cells.remove(&id);
        }
    }

    fn on_frame(self: &Arc<Self>, f: Frame) -> Result<(), wire::ErrorCode> {
        let gen = self.gen.load(Ordering::SeqCst);
        let mut s = self.st();
        match s.rules.peer_frame(f)? {
            Verdict::Open { id, service } => {
                let cell = Arc::new(Cell {
                    id,
                    gen,
                    m: Mutex::new(Inner::default()),
                    cv: Condvar::new(),
                });
                s.cells.insert(id, cell.clone());
                drop(s);
                let (m, h) = (self.clone(), self.handler.clone());
                thread::spawn(move || h(service, Stream::new(m, cell)));
            }
            // Refusal before any side effect: RST, nothing else.
            Verdict::Refuse { id, .. } => self.send(gen, wire::encode(&Frame::Rst { id })),
            Verdict::Data { id, data } => {
                if let Some(c) = s.cells.get(&id) {
                    c.lock().inbox.extend(data);
                    c.cv.notify_all();
                }
            }
            Verdict::Credit { id } => {
                if let Some(c) = s.cells.get(&id) {
                    c.lock().credit = true;
                    c.cv.notify_all();
                }
            }
            Verdict::Fin { id } => {
                if let Some(c) = s.cells.get(&id) {
                    c.lock().peer_fin = true;
                    c.cv.notify_all();
                }
                Self::forget_if_gone(&mut s, id);
            }
            Verdict::Reset { id } => {
                if let Some(c) = s.cells.remove(&id) {
                    c.mark_reset();
                }
            }
            Verdict::Dropped { .. } => {}
        }
        Ok(())
    }

    /// Live streams (tests).
    #[cfg(test)]
    pub fn live_streams(&self) -> usize {
        self.st().rules.size()
    }
}

fn writer<W: Write>(m: Arc<Mux>, rx: mpsc::Receiver<(u64, Vec<u8>)>, mut w: W) {
    for (g, b) in rx {
        if g != 0 && g != m.gen.load(Ordering::SeqCst) {
            continue;
        }
        let _ = w.write_all(&b);
    }
}

/// Empty reads in a row (20 ms apart after the first) that mean the host left the port.
const HOST_GONE_EMPTY_READS: u32 = 3;

enum Mode {
    Scan(Vec<u8>),
    Synced(Decoder),
}

fn reader<R: Read>(m: Arc<Mux>, mut r: R) {
    let mut mode = Mode::Scan(Vec::new());
    let mut buf = vec![0u8; MAX_PAYLOAD + wire::HEADER_BYTES];
    let mut empty = 0u32;
    loop {
        let n = match r.read(&mut buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok(0) | Err(_) => {
                // One empty read is not "no host". Under QEMU a port with no
                // client reads empty every time, at once. Under
                // Virtualization.framework a port also reads empty once in
                // the middle of a stream (seen after a delivery of whole
                // 4096-byte pages), and the next read has the rest of the
                // frame: dropping the link there loses the frame and leaves
                // both sides waiting, since that host sends no new sync.
                empty += 1;
                if empty < HOST_GONE_EMPTY_READS {
                    if empty > 1 {
                        thread::sleep(Duration::from_millis(20));
                    }
                    continue;
                }
                // No host on the chardev: every stream ends; the host's sync starts the link again.
                if matches!(mode, Mode::Synced(_)) {
                    m.drop_all();
                    eprintln!("[vsockbridge] host gone");
                }
                mode = Mode::Scan(Vec::new());
                thread::sleep(Duration::from_millis(20));
                continue;
            }
            Ok(n) => n,
        };
        empty = 0;
        let mut chunk = buf[..n].to_vec();
        loop {
            match &mut mode {
                Mode::Scan(acc) => {
                    acc.extend_from_slice(&chunk);
                    chunk.clear();
                    match scan(acc) {
                        Some((nonce, rest)) => {
                            m.drop_all();
                            let mut echo = MAGIC.to_vec();
                            echo.extend_from_slice(&nonce);
                            // One step under the state lock: once the host
                            // has the echo, a guest open is never refused for
                            // a missing sync, and no OPEN is queued before it.
                            let mut st = m.st();
                            m.send(0, echo);
                            st.synced = true;
                            drop(st);
                            mode = Mode::Synced(Decoder::new());
                            chunk = rest;
                        }
                        None => break,
                    }
                }
                Mode::Synced(d) => match d.push(&chunk) {
                    Err(e) => {
                        eprintln!("[vsockbridge] host protocol error {}; asking for a sync", e.code());
                        m.drop_all();
                        m.ask_sync();
                        mode = Mode::Scan(Vec::new());
                        break;
                    }
                    Ok(items) => {
                        let mut violated = false;
                        let mut resync = false;
                        for it in items {
                            match it {
                                Item::Frame(f) => {
                                    if let Err(e) = m.on_frame(f) {
                                        eprintln!("[vsockbridge] host protocol error {}; asking for a sync", e.code());
                                        violated = true;
                                        break;
                                    }
                                }
                                Item::Sync => resync = true,
                            }
                        }
                        if violated {
                            m.drop_all();
                            m.ask_sync();
                            mode = Mode::Scan(Vec::new());
                            break;
                        }
                        if resync {
                            m.drop_all();
                            chunk = d.take_rest();
                            mode = Mode::Scan(Vec::new());
                            continue;
                        }
                        break;
                    }
                },
            }
        }
    }
}

/// Finds MAGIC plus a non-zero nonce; returns it and the bytes after. Keeps
/// at most 31 bytes when nothing is found, so a scan never grows.
fn scan(acc: &mut Vec<u8>) -> Option<([u8; NONCE_BYTES], Vec<u8>)> {
    loop {
        let Some(i) = acc.windows(MAGIC.len()).position(|w| w == MAGIC) else {
            let keep = acc.len().min(MAGIC.len() + NONCE_BYTES - 1);
            acc.drain(..acc.len() - keep);
            return None;
        };
        if acc.len() - i < MAGIC.len() + NONCE_BYTES {
            acc.drain(..i);
            return None;
        }
        let mut nonce = [0u8; NONCE_BYTES];
        nonce.copy_from_slice(&acc[i + MAGIC.len()..i + MAGIC.len() + NONCE_BYTES]);
        let rest = acc.split_off(i + MAGIC.len() + NONCE_BYTES);
        acc.clear();
        if nonce.iter().all(|b| *b == 0) {
            // A sync request (ours looped back, or a confused peer): not a host sync.
            *acc = rest;
            continue;
        }
        return Some((nonce, rest));
    }
}

struct Handle {
    mux: Arc<Mux>,
    cell: Arc<Cell>,
}

impl Drop for Handle {
    // The last handle gone while the stream is live: RST, so the host is not left waiting.
    fn drop(&mut self) {
        self.reset();
    }
}

impl Handle {
    fn reset(&self) {
        let mut s = self.mux.st();
        if Mux::live(&s, &self.cell) {
            s.rules.local_reset(self.cell.id);
            s.cells.remove(&self.cell.id);
            self.mux.send(self.cell.gen, wire::encode(&Frame::Rst { id: self.cell.id }));
        }
        drop(s);
        self.cell.mark_reset();
    }
}

/// One mux stream; `split` gives a reader and a writer for two threads.
pub struct Stream {
    h: Arc<Handle>,
}

pub struct StreamReader {
    h: Arc<Handle>,
}

pub struct StreamWriter {
    h: Arc<Handle>,
}

impl Stream {
    fn new(mux: Arc<Mux>, cell: Arc<Cell>) -> Stream {
        Stream {
            h: Arc::new(Handle { mux, cell }),
        }
    }
    pub fn split(self) -> (StreamReader, StreamWriter) {
        (StreamReader { h: self.h.clone() }, StreamWriter { h: self.h })
    }
}

impl StreamReader {
    /// Resets the stream (both halves) at once.
    pub fn reset(&self) {
        self.h.reset();
    }
}

impl Read for StreamReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let c = &self.h.cell;
        let n = {
            let mut i = c.lock();
            loop {
                if i.reset {
                    return Err(io::ErrorKind::ConnectionReset.into());
                }
                if !i.inbox.is_empty() {
                    let n = out.len().min(i.inbox.len());
                    for (o, b) in out.iter_mut().zip(i.inbox.drain(..n)) {
                        *o = b;
                    }
                    break n;
                }
                if i.peer_fin {
                    return Ok(0);
                }
                i = c.cv.wait(i).unwrap_or_else(|p| p.into_inner());
            }
        };
        let mut s = self.h.mux.st();
        if Mux::live(&s, c) {
            let credit = s.rules.consumed(c.id, n as u32);
            if credit > 0 {
                self.h.mux.send(c.gen, wire::encode(&Frame::Credit { id: c.id, credit }));
            }
        }
        Ok(n)
    }
}

impl StreamWriter {
    /// Ends this side's sending half (FIN); the other half stays open.
    pub fn finish(&self) {
        let c = &self.h.cell;
        let mut s = self.h.mux.st();
        let mut i = c.lock();
        if Mux::live(&s, c) && !i.local_fin {
            i.local_fin = true;
            drop(i);
            s.rules.local_fin(c.id);
            self.h.mux.send(c.gen, wire::encode(&Frame::Fin { id: c.id }));
            Mux::forget_if_gone(&mut s, c.id);
        }
    }

    pub fn reset(&self) {
        self.h.reset();
    }
}

impl Write for StreamWriter {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if b.is_empty() {
            return Ok(0);
        }
        let c = &self.h.cell;
        loop {
            {
                let mut i = c.lock();
                if i.reset || i.local_fin {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                i.credit = false;
            }
            {
                let mut s = self.h.mux.st();
                if !Mux::live(&s, c) {
                    return Err(io::ErrorKind::ConnectionReset.into());
                }
                let credit = s.rules.send_credit(c.id) as usize;
                if credit > 0 {
                    let n = b.len().min(credit).min(MAX_PAYLOAD);
                    s.rules.local_data(c.id, n as u32);
                    self.h.mux.send(c.gen, wire::encode_data(c.id, &b[..n]));
                    return Ok(n);
                }
            }
            let mut i = c.lock();
            while !i.credit && !i.reset {
                i = c.cv.wait(i).unwrap_or_else(|p| p.into_inner());
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
