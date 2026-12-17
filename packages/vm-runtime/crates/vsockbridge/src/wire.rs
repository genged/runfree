//! Mux frame codec (spec §7, D21, D29). Mirrors
//! `packages/runtime-contracts/src/vm-mux-frames.ts`; the shared vectors in
//! `fixtures/vm-mux-frames.json` hold both to the same bytes.
//!
//!   frame = [stream id u32 BE][type u8][length u24 BE][payload]
//!   OPEN 1 (service u32 BE), DATA 2 (1..64 KiB), CREDIT 3 (u32 BE, 1..MAX_WINDOW),
//!   FIN 4 (empty), RST 5 (empty)
//!   sync  = 65,544 x 0xFF filler, 16-byte MAGIC, 16-byte nonce
//!
//! Every check is made on the 8 header bytes, before a payload byte is held.
//! A header whose type byte is 0xFF is sync filler: the decoder stops and
//! hands the rest of the chunk to the link's MAGIC scan.

pub const HEADER_BYTES: usize = 8;
pub const MAX_PAYLOAD: usize = 64 * 1024;
pub const INITIAL_WINDOW: u32 = 32 * 1024;
pub const MAX_WINDOW: u32 = 256 * 1024;
pub const MEMORY_BUDGET: u64 = 32 * 1024 * 1024;
pub const MAX_STREAMS: usize = 512;
pub const MAGIC: &[u8; 16] = b"RFMUX-SYNC-v1\0\0\0";
pub const NONCE_BYTES: usize = 16;
pub const FILLER_BYTES: usize = HEADER_BYTES + MAX_PAYLOAD;
pub const FILLER_BYTE: u8 = 0xFF;

pub const OPEN: u8 = 1;
pub const DATA: u8 = 2;
pub const CREDIT: u8 = 3;
pub const FIN: u8 = 4;
pub const RST: u8 = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Open { id: u32, service: u32 },
    Data { id: u32, data: Vec<u8> },
    Credit { id: u32, credit: u32 },
    Fin { id: u32 },
    Rst { id: u32 },
}

impl Frame {
    pub fn id(&self) -> u32 {
        match self {
            Frame::Open { id, .. } | Frame::Data { id, .. } | Frame::Credit { id, .. } | Frame::Fin { id } | Frame::Rst { id } => *id,
        }
    }
}

/// Fatal protocol errors; `code()` is the shared vector string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    Oversize,
    UnknownType,
    Malformed,
    #[cfg(test)]
    Truncated,
    DuplicateId,
    CreditOverrun,
    BadCredit,
    AfterFin,
}

impl ErrorCode {
    pub fn code(self) -> &'static str {
        match self {
            ErrorCode::Oversize => "oversize",
            ErrorCode::UnknownType => "unknown-type",
            ErrorCode::Malformed => "malformed",
            #[cfg(test)]
            ErrorCode::Truncated => "truncated",
            ErrorCode::DuplicateId => "duplicate-id",
            ErrorCode::CreditOverrun => "credit-overrun",
            ErrorCode::BadCredit => "bad-credit",
            ErrorCode::AfterFin => "after-fin",
        }
    }
}

fn header(id: u32, t: u8, len: usize) -> [u8; HEADER_BYTES] {
    let i = id.to_be_bytes();
    let l = (len as u32).to_be_bytes();
    [i[0], i[1], i[2], i[3], t, l[1], l[2], l[3]]
}

/// Encodes one frame. Panics on a value the peer would refuse (a local bug).
pub fn encode(f: &Frame) -> Vec<u8> {
    let (id, t, p): (u32, u8, &[u8]);
    let tmp;
    match f {
        Frame::Open { id: i, service } => {
            tmp = service.to_be_bytes();
            (id, t, p) = (*i, OPEN, &tmp[..]);
        }
        Frame::Data { id: i, data } => {
            assert!(!data.is_empty() && data.len() <= MAX_PAYLOAD, "DATA payload size");
            (id, t, p) = (*i, DATA, &data[..]);
        }
        Frame::Credit { id: i, credit } => {
            assert!((1..=MAX_WINDOW).contains(credit), "CREDIT value");
            tmp = credit.to_be_bytes();
            (id, t, p) = (*i, CREDIT, &tmp[..]);
        }
        Frame::Fin { id: i } => (id, t, p) = (*i, FIN, &[][..]),
        Frame::Rst { id: i } => (id, t, p) = (*i, RST, &[][..]),
    }
    let mut v = Vec::with_capacity(HEADER_BYTES + p.len());
    v.extend_from_slice(&header(id, t, p.len()));
    v.extend_from_slice(p);
    v
}

/// One DATA frame without copying the payload twice.
pub fn encode_data(id: u32, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(HEADER_BYTES + data.len());
    v.extend_from_slice(&header(id, DATA, data.len()));
    v.extend_from_slice(data);
    v
}

/// Sync bytes: filler, MAGIC, nonce (16 zero bytes for a guest's sync request).
pub fn sync_bytes(nonce: &[u8; NONCE_BYTES]) -> Vec<u8> {
    let mut v = vec![FILLER_BYTE; FILLER_BYTES];
    v.extend_from_slice(MAGIC);
    v.extend_from_slice(nonce);
    v
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Item {
    Frame(Frame),
    Sync,
}

fn check_header(t: u8, len: usize) -> Result<(), ErrorCode> {
    if !(OPEN..=RST).contains(&t) {
        return Err(ErrorCode::UnknownType);
    }
    if len > MAX_PAYLOAD {
        return Err(ErrorCode::Oversize);
    }
    let ok = match t {
        DATA => len >= 1,
        OPEN | CREDIT => len == 4,
        _ => len == 0,
    };
    if ok {
        Ok(())
    } else {
        Err(ErrorCode::Malformed)
    }
}

fn u32_of(p: &[u8]) -> u32 {
    u32::from_be_bytes([p[0], p[1], p[2], p[3]])
}

fn payload(t: u8, id: u32, p: Vec<u8>) -> Result<Frame, ErrorCode> {
    Ok(match t {
        OPEN => Frame::Open { id, service: u32_of(&p) },
        DATA => Frame::Data { id, data: p },
        CREDIT => {
            let credit = u32_of(&p);
            if !(1..=MAX_WINDOW).contains(&credit) {
                return Err(ErrorCode::Malformed);
            }
            Frame::Credit { id, credit }
        }
        FIN => Frame::Fin { id },
        _ => Frame::Rst { id },
    })
}

/// Incremental decoder for one direction of one port. Holds at most one
/// header and one payload. After an error it stays failed; after a sync item
/// it stops and `rest()` holds the bytes after that header.
#[derive(Default)]
pub struct Decoder {
    head: [u8; HEADER_BYTES],
    fill: usize,
    pending: Option<(u32, u8, usize)>,
    buf: Vec<u8>,
    rest: Option<Vec<u8>>,
    failed: Option<ErrorCode>,
}

impl Decoder {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub fn stopped(&self) -> bool {
        self.rest.is_some()
    }

    #[cfg(test)]
    pub fn in_frame(&self) -> bool {
        self.fill > 0 || self.pending.is_some()
    }

    pub fn take_rest(&mut self) -> Vec<u8> {
        self.rest.take().unwrap_or_default()
    }

    /// Bytes buffered now (header and payload), for the "nothing buffered" checks.
    #[cfg(test)]
    pub fn buffered(&self) -> usize {
        self.fill + self.buf.len()
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<Item>, ErrorCode> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let r = self.push_inner(chunk);
        if let Err(e) = r {
            self.failed = Some(e);
        }
        r
    }

    fn push_inner(&mut self, chunk: &[u8]) -> Result<Vec<Item>, ErrorCode> {
        assert!(self.rest.is_none(), "mux decoder stopped at a sync");
        let mut out = Vec::new();
        let mut off = 0;
        while off < chunk.len() {
            match self.pending {
                None => {
                    let take = (HEADER_BYTES - self.fill).min(chunk.len() - off);
                    self.head[self.fill..self.fill + take].copy_from_slice(&chunk[off..off + take]);
                    self.fill += take;
                    off += take;
                    if self.fill < HEADER_BYTES {
                        break;
                    }
                    self.fill = 0;
                    let t = self.head[4];
                    if t == FILLER_BYTE {
                        self.rest = Some(chunk[off..].to_vec());
                        out.push(Item::Sync);
                        return Ok(out);
                    }
                    let len = u32::from_be_bytes([0, self.head[5], self.head[6], self.head[7]]) as usize;
                    check_header(t, len)?;
                    self.pending = Some((u32_of(&self.head), t, len));
                    self.buf = Vec::with_capacity(len);
                }
                Some((_, _, len)) => {
                    let take = (len - self.buf.len()).min(chunk.len() - off);
                    self.buf.extend_from_slice(&chunk[off..off + take]);
                    off += take;
                }
            }
            if let Some((id, t, len)) = self.pending {
                if self.buf.len() == len {
                    self.pending = None;
                    out.push(Item::Frame(payload(t, id, std::mem::take(&mut self.buf))?));
                }
            }
        }
        Ok(out)
    }
}

/// Decodes a complete byte run (tests); a run that ends inside a frame is `truncated`.
#[cfg(test)]
pub fn decode_all(bytes: &[u8]) -> Result<(Vec<Item>, Vec<u8>), ErrorCode> {
    let mut d = Decoder::new();
    let items = d.push(bytes)?;
    if d.in_frame() {
        return Err(ErrorCode::Truncated);
    }
    Ok((items, d.take_rest()))
}
