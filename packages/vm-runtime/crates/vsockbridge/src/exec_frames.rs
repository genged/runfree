//! Exec channel frame codec (spec §8), guest side. Mirrors
//! `packages/runtime-contracts/src/vm-exec-frames.ts`; the shared vectors in
//! `fixtures/vm-exec-frames.json` hold both to the same bytes.
//!
//!   [type u8][length u32 BE][payload], payload at most 1 MiB
//!   host -> guest: S start (first only), I stdin, E end of stdin, W rows/cols u16, K signal u8
//!   guest -> host: O stdout, R stderr (pipe mode only), X status i32 (last)
//!
//! The decoder refuses before it buffers: an unknown type on the first header
//! byte, an oversize length on the fifth.

pub const HEADER: usize = 5;
pub const MAX_PAYLOAD: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Start {
    pub tty: bool,
    pub rows: u16,
    pub cols: u16,
    pub uid: u32,
    pub gid: u32,
    pub cwd: Vec<u8>,
    /// `NAME=VALUE` entries, in order.
    pub env: Vec<(Vec<u8>, Vec<u8>)>,
    pub argv: Vec<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecFrame {
    S(Start),
    I(Vec<u8>),
    E,
    W { rows: u16, cols: u16 },
    K(u8),
    O(Vec<u8>),
    R(Vec<u8>),
    X(i32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecError {
    Oversize,
    UnknownType,
    Malformed,
    Order,
    #[cfg(test)]
    Truncated,
}

impl ExecError {
    #[cfg(test)]
    pub fn code(self) -> &'static str {
        match self {
            ExecError::Oversize => "oversize",
            ExecError::UnknownType => "unknown-type",
            ExecError::Malformed => "malformed",
            ExecError::Order => "order",
            ExecError::Truncated => "truncated",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    HostToGuest,
    #[cfg_attr(not(test), allow(dead_code))]
    GuestToHost,
}

fn frame(t: u8, p: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(HEADER + p.len());
    v.push(t);
    v.extend_from_slice(&(p.len() as u32).to_be_bytes());
    v.extend_from_slice(p);
    v
}

/// Guest-to-host frames the bridge sends (O, R up to 1 MiB each, X).
pub fn encode_out(f: &ExecFrame) -> Vec<u8> {
    match f {
        ExecFrame::O(d) => frame(b'O', d),
        ExecFrame::R(d) => frame(b'R', d),
        ExecFrame::X(s) => frame(b'X', &s.to_be_bytes()),
        _ => unreachable!("the guest sends only O, R and X"),
    }
}

fn canonical(v: &[u8], max: u64) -> Option<u64> {
    if v.is_empty() || v.len() > 10 || !v.iter().all(u8::is_ascii_digit) || (v[0] == b'0' && v.len() > 1) {
        return None;
    }
    let n: u64 = std::str::from_utf8(v).ok()?.parse().ok()?;
    (n <= max).then_some(n)
}

/// Strict S payload: each single key once, env `NAME=VALUE`, at least one non-empty arg 0.
pub fn parse_start(p: &[u8]) -> Result<Start, ExecError> {
    let m = ExecError::Malformed;
    let mut single: [Option<&[u8]>; 6] = [None; 6];
    const KEYS: [&[u8]; 6] = [b"tty", b"rows", b"cols", b"uid", b"gid", b"cwd"];
    let (mut env, mut argv) = (Vec::new(), Vec::new());
    for f in p.split(|b| *b == 0) {
        if f.is_empty() || std::str::from_utf8(f).is_err() {
            return Err(m);
        }
        let eq = f.iter().position(|b| *b == b'=').filter(|i| *i > 0).ok_or(m)?;
        let (k, v) = (&f[..eq], &f[eq + 1..]);
        if k == b"env" {
            let ne = v.iter().position(|b| *b == b'=').filter(|i| *i > 0).ok_or(m)?;
            env.push((v[..ne].to_vec(), v[ne + 1..].to_vec()));
        } else if k == b"arg" {
            argv.push(v.to_vec());
        } else {
            let i = KEYS.iter().position(|x| *x == k).ok_or(m)?;
            if single[i].replace(v).is_some() {
                return Err(m);
            }
        }
    }
    let [Some(tty), Some(rows), Some(cols), Some(uid), Some(gid), Some(cwd)] = single else {
        return Err(m);
    };
    let tty = match tty {
        b"0" => false,
        b"1" => true,
        _ => return Err(m),
    };
    if !cwd.starts_with(b"/") || argv.is_empty() || argv[0].is_empty() {
        return Err(m);
    }
    Ok(Start {
        tty,
        rows: canonical(rows, 0xffff).ok_or(m)? as u16,
        cols: canonical(cols, 0xffff).ok_or(m)? as u16,
        uid: canonical(uid, 0xffff_ffff).ok_or(m)? as u32,
        gid: canonical(gid, 0xffff_ffff).ok_or(m)? as u32,
        cwd: cwd.to_vec(),
        env,
        argv,
    })
}

fn payload(t: u8, p: Vec<u8>) -> Result<ExecFrame, ExecError> {
    let m = ExecError::Malformed;
    Ok(match t {
        b'S' => ExecFrame::S(parse_start(&p)?),
        b'I' => ExecFrame::I(p),
        b'O' => ExecFrame::O(p),
        b'R' => ExecFrame::R(p),
        b'E' if p.is_empty() => ExecFrame::E,
        b'W' if p.len() == 4 => ExecFrame::W {
            rows: u16::from_be_bytes([p[0], p[1]]),
            cols: u16::from_be_bytes([p[2], p[3]]),
        },
        b'K' if p.len() == 1 && (1..=64).contains(&p[0]) => ExecFrame::K(p[0]),
        b'X' if p.len() == 4 => {
            let s = i32::from_be_bytes([p[0], p[1], p[2], p[3]]);
            if !(0..=255).contains(&s) {
                return Err(m);
            }
            ExecFrame::X(s)
        }
        _ => return Err(m),
    })
}

/// Incremental decoder for one direction of one exec stream; fails for good on the first error.
pub struct ExecDecoder {
    dir: Direction,
    stderr: bool,
    head: [u8; HEADER],
    fill: usize,
    pending: Option<(u8, usize)>,
    buf: Vec<u8>,
    frames: usize,
    finished: bool,
    failed: Option<ExecError>,
}

impl ExecDecoder {
    pub fn new(dir: Direction, stderr: bool) -> Self {
        ExecDecoder {
            dir,
            stderr,
            head: [0; HEADER],
            fill: 0,
            pending: None,
            buf: Vec::new(),
            frames: 0,
            finished: false,
            failed: None,
        }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<ExecFrame>, ExecError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let r = self.push_inner(chunk);
        if let Err(e) = r {
            self.failed = Some(e);
        }
        r
    }

    /// The peer ended the stream: an error if it ended inside a frame.
    #[cfg(test)]
    pub fn end(&mut self) -> Result<(), ExecError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if self.fill > 0 || self.pending.is_some() {
            self.failed = Some(ExecError::Truncated);
            return Err(ExecError::Truncated);
        }
        Ok(())
    }

    fn check_type(&self, t: u8) -> Result<(), ExecError> {
        let ok = match self.dir {
            Direction::HostToGuest => b"SIEWK".contains(&t),
            Direction::GuestToHost => b"OX".contains(&t) || (t == b'R' && self.stderr),
        };
        if !ok {
            return Err(ExecError::UnknownType);
        }
        if self.dir == Direction::HostToGuest && ((self.frames == 0) != (t == b'S')) {
            return Err(ExecError::Order);
        }
        Ok(())
    }

    fn push_inner(&mut self, chunk: &[u8]) -> Result<Vec<ExecFrame>, ExecError> {
        let mut out = Vec::new();
        let mut off = 0;
        while off < chunk.len() {
            if self.finished {
                return Err(ExecError::Order);
            }
            match self.pending {
                None => {
                    let b = chunk[off];
                    if self.fill == 0 {
                        self.check_type(b)?;
                    }
                    self.head[self.fill] = b;
                    self.fill += 1;
                    off += 1;
                    if self.fill < HEADER {
                        continue;
                    }
                    self.fill = 0;
                    let len = u32::from_be_bytes([self.head[1], self.head[2], self.head[3], self.head[4]]) as usize;
                    if len > MAX_PAYLOAD {
                        return Err(ExecError::Oversize);
                    }
                    self.pending = Some((self.head[0], len));
                    self.buf = Vec::with_capacity(len.min(64 * 1024));
                }
                Some((_, len)) => {
                    let take = (len - self.buf.len()).min(chunk.len() - off);
                    self.buf.extend_from_slice(&chunk[off..off + take]);
                    off += take;
                }
            }
            if let Some((t, len)) = self.pending {
                if self.buf.len() == len {
                    self.pending = None;
                    let f = payload(t, std::mem::take(&mut self.buf))?;
                    self.frames += 1;
                    if matches!(f, ExecFrame::X(_)) {
                        self.finished = true;
                    }
                    out.push(f);
                }
            }
        }
        Ok(out)
    }
}
