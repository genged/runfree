//! Stream table and rules of one mux (spec VM-MX-1..9, VM-BR-3). Mirrors
//! `MuxRules` in `packages/runtime-contracts/src/vm-mux-frames.ts` check for
//! check; the shared script vectors run against both.
//!
//! In the agent VM this code is not a security control (guest root can
//! replace the bridge); the host mux is. It still refuses before any side
//! effect, so a host bug cannot make the guest connect or exec where the
//! table says no.

use crate::wire::{ErrorCode, Frame, INITIAL_WINDOW, MAX_STREAMS, MAX_WINDOW, MEMORY_BUDGET};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

pub const EXEC: u32 = 7000;
pub const INGRESS: u32 = 7001;
pub const TIME: u32 = 7002;
pub const EGRESS: u32 = 8080;
pub const CONTROL: u32 = 930;
pub const DIALER: u32 = 9200;
pub const SESSION_BASE: u32 = 100_000;
pub const SESSION_SLOTS: u32 = 4096;
pub const HOST_SERVICE_BASE: u32 = 200_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Host,
    Guest,
}

impl Side {
    fn other(self) -> Side {
        match self {
            Side::Host => Side::Guest,
            Side::Guest => Side::Host,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Vm {
    Agent,
    Proxy,
    Converter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Port {
    Ctl,
    Net,
}

/// Host ports approved as host services. The guest is not a control and uses `Any`.
#[derive(Clone)]
pub enum Approved {
    Any,
    #[cfg_attr(not(test), allow(dead_code))]
    Set(Arc<dyn Fn() -> HashSet<u32> + Send + Sync>),
}

pub fn session_slot(service: u32) -> Option<u32> {
    let slot = service.checked_sub(SESSION_BASE)?;
    (1..=SESSION_SLOTS).contains(&slot).then_some(slot)
}

pub fn host_service_port(service: u32) -> Option<u32> {
    let p = service.checked_sub(HOST_SERVICE_BASE)?;
    (1..=65535).contains(&p).then_some(p)
}

/// VM-MX-7: may `opener` open `service` on this VM's port?
pub fn may_open(vm: Vm, port: Port, opener: Side, service: u32, approved: &Approved) -> bool {
    match (vm, port) {
        (Vm::Agent, Port::Ctl) => opener == Side::Host && (service == EXEC || service == INGRESS || service == TIME),
        (Vm::Agent, Port::Net) => opener == Side::Guest && service == EGRESS,
        (Vm::Proxy, Port::Ctl) => opener == Side::Host && (service == CONTROL || service == TIME),
        (Vm::Proxy, Port::Net) => {
            if opener == Side::Host {
                return session_slot(service).is_some();
            }
            if service == DIALER {
                return true;
            }
            match (host_service_port(service), approved) {
                (None, _) => false,
                (Some(_), Approved::Any) => true,
                (Some(p), Approved::Set(f)) => f().contains(&p),
            }
        }
        (Vm::Converter, Port::Ctl) => opener == Side::Host && service == EXEC,
        (Vm::Converter, Port::Net) => false,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Forbidden,
    Parity,
    StaleId,
    Cap,
    Budget,
    IdsExhausted,
}

impl Refusal {
    #[cfg(test)]
    pub fn code(self) -> &'static str {
        match self {
            Refusal::Forbidden => "forbidden",
            Refusal::Parity => "parity",
            Refusal::StaleId => "stale-id",
            Refusal::Cap => "cap",
            Refusal::Budget => "budget",
            Refusal::IdsExhausted => "ids-exhausted",
        }
    }
}

/// What one peer frame means. `Refuse`: the caller sends RST and does nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Open { id: u32, service: u32 },
    Refuse { id: u32, reason: Refusal },
    Data { id: u32, data: Vec<u8> },
    Credit { id: u32 },
    Fin { id: u32 },
    Reset { id: u32 },
    Dropped { id: u32 },
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_streams: usize,
    pub initial_window: u32,
    pub max_window: u32,
    pub budget: u64,
}

pub const DEFAULT_LIMITS: Limits = Limits {
    max_streams: MAX_STREAMS,
    initial_window: INITIAL_WINDOW,
    max_window: MAX_WINDOW,
    budget: MEMORY_BUDGET,
};

struct Entry {
    recv_window: u32,
    recv_avail: u32,
    send_credit: u32,
    local_fin: bool,
    peer_fin: bool,
}

pub struct Rules {
    pub side: Side,
    pub vm: Vm,
    pub port: Port,
    pub limits: Limits,
    approved: Approved,
    streams: HashMap<u32, Entry>,
    last_peer_id: u32,
    next_local_id: u64,
    budget_used: u64,
}

impl Rules {
    pub fn new(side: Side, vm: Vm, port: Port, approved: Approved, limits: Limits) -> Self {
        let next_local_id = if side == Side::Host { 2 } else { 1 };
        Rules {
            side,
            vm,
            port,
            limits,
            approved,
            streams: HashMap::new(),
            last_peer_id: 0,
            next_local_id,
            budget_used: 0,
        }
    }

    #[cfg(test)]
    pub fn size(&self) -> usize {
        self.streams.len()
    }

    #[cfg(test)]
    pub fn budget_used(&self) -> u64 {
        self.budget_used
    }

    pub fn has(&self, id: u32) -> bool {
        self.streams.contains_key(&id)
    }

    pub fn send_credit(&self, id: u32) -> u32 {
        self.streams.get(&id).map_or(0, |e| e.send_credit)
    }

    /// A sync: every stream is gone and the peer's ids start over; local ids keep rising.
    pub fn clear(&mut self) {
        self.streams.clear();
        self.budget_used = 0;
        self.last_peer_id = 0;
    }

    fn peer_parity(&self, id: u32) -> bool {
        match self.side {
            Side::Host => id % 2 == 1,
            Side::Guest => id % 2 == 0,
        }
    }

    fn admit(&self) -> Option<Refusal> {
        if self.streams.len() >= self.limits.max_streams {
            return Some(Refusal::Cap);
        }
        if self.budget_used + u64::from(self.limits.initial_window) > self.limits.budget {
            return Some(Refusal::Budget);
        }
        None
    }

    fn add(&mut self, id: u32) {
        let w = self.limits.initial_window;
        self.streams.insert(
            id,
            Entry {
                recv_window: w,
                recv_avail: w,
                send_credit: w,
                local_fin: false,
                peer_fin: false,
            },
        );
        self.budget_used += u64::from(w);
    }

    fn remove(&mut self, id: u32) {
        if let Some(e) = self.streams.remove(&id) {
            self.budget_used -= u64::from(e.recv_window);
        }
    }

    pub fn peer_frame(&mut self, f: Frame) -> Result<Verdict, ErrorCode> {
        let id = f.id();
        if let Frame::Open { service, .. } = f {
            if self.streams.contains_key(&id) {
                return Err(ErrorCode::DuplicateId);
            }
            if let Some(reason) = self.open_refusal(id, service) {
                return Ok(Verdict::Refuse { id, reason });
            }
            self.last_peer_id = id;
            self.add(id);
            return Ok(Verdict::Open { id, service });
        }
        let Some(e) = self.streams.get_mut(&id) else {
            return Ok(Verdict::Dropped { id });
        };
        match f {
            Frame::Data { data, .. } => {
                if e.peer_fin {
                    return Err(ErrorCode::AfterFin);
                }
                if data.len() > e.recv_avail as usize {
                    return Err(ErrorCode::CreditOverrun);
                }
                e.recv_avail -= data.len() as u32;
                Ok(Verdict::Data { id, data })
            }
            Frame::Credit { credit, .. } => {
                if u64::from(e.send_credit) + u64::from(credit) > u64::from(self.limits.max_window) {
                    return Err(ErrorCode::BadCredit);
                }
                e.send_credit += credit;
                Ok(Verdict::Credit { id })
            }
            Frame::Fin { .. } => {
                if e.peer_fin {
                    return Err(ErrorCode::AfterFin);
                }
                e.peer_fin = true;
                if e.local_fin {
                    self.remove(id);
                }
                Ok(Verdict::Fin { id })
            }
            Frame::Rst { .. } => {
                self.remove(id);
                Ok(Verdict::Reset { id })
            }
            Frame::Open { .. } => unreachable!(),
        }
    }

    fn open_refusal(&mut self, id: u32, service: u32) -> Option<Refusal> {
        if !self.peer_parity(id) {
            return Some(Refusal::Parity);
        }
        if id <= self.last_peer_id {
            return Some(Refusal::StaleId);
        }
        // From here the id counts as used, refused or not: ids only increase.
        self.last_peer_id = id;
        if !may_open(self.vm, self.port, self.side.other(), service, &self.approved) {
            return Some(Refusal::Forbidden);
        }
        self.admit()
    }

    pub fn local_open(&mut self, service: u32) -> Result<u32, Refusal> {
        if !may_open(self.vm, self.port, self.side, service, &self.approved) {
            return Err(Refusal::Forbidden);
        }
        if let Some(r) = self.admit() {
            return Err(r);
        }
        let id = self.next_local_id;
        if id > u64::from(u32::MAX) {
            return Err(Refusal::IdsExhausted);
        }
        self.next_local_id += 2;
        self.add(id as u32);
        Ok(id as u32)
    }

    /// This side sends `n` DATA bytes; panics past the credit (a local bug, never a peer error).
    pub fn local_data(&mut self, id: u32, n: u32) {
        let e = self.streams.get_mut(&id).expect("local data on a live stream");
        assert!(!e.local_fin && n <= e.send_credit, "local data within credit");
        e.send_credit -= n;
    }

    /// The consumer took `n` bytes: the CREDIT value to send now (0: none), growing the window within the budget.
    pub fn consumed(&mut self, id: u32, n: u32) -> u32 {
        // Growth never takes the budget that opens up to the stream cap still
        // need (review R5): an idle grown window would otherwise refuse opens.
        let reserve = (self.limits.max_streams.saturating_sub(self.streams.len()) as u64) * u64::from(self.limits.initial_window);
        let free = self.limits.budget.saturating_sub(self.budget_used).saturating_sub(reserve);
        let max_window = self.limits.max_window;
        let Some(e) = self.streams.get_mut(&id) else { return 0 };
        if e.peer_fin || n == 0 {
            return 0;
        }
        let growth = u64::from(e.recv_window).min(u64::from(max_window - e.recv_window)).min(free) as u32;
        e.recv_window += growth;
        let credit = n + growth;
        e.recv_avail += credit;
        self.budget_used += u64::from(growth);
        credit
    }

    pub fn local_fin(&mut self, id: u32) {
        if let Some(e) = self.streams.get_mut(&id) {
            e.local_fin = true;
            if e.peer_fin {
                self.remove(id);
            }
        }
    }

    pub fn local_reset(&mut self, id: u32) {
        self.remove(id);
    }
}
