// Stream multiplexer frames and rules (VM runtime spec §7, VM-MX-1..9,
// VM-BR-3, D21, D29). Pure code, no I/O: the host link (`packages/cli/src/vm/
// mux.ts`) and the guest bridge (`vsockbridge`, Rust) both implement exactly
// these rules, and `fixtures/vm-mux-frames.json` holds the shared vectors both
// test suites run.
//
// Wire format, one virtio-serial port per mux:
//
//   frame  = [stream id u32 BE][type u8][length u24 BE][payload]
//   types  = OPEN 1 (payload: service u32 BE), DATA 2 (1..65536 bytes),
//            CREDIT 3 (u32 BE, 1..MAX_WINDOW), FIN 4 (empty), RST 5 (empty)
//   sync   = 65,544 bytes of 0xFF filler, 16-byte MAGIC, 16-byte nonce
//
// A header whose type byte is 0xFF is the filler in front of a sync: the link
// layer leaves frame mode and scans for MAGIC. It is not an error. Every
// other check happens on the 8 header bytes, before any payload is buffered:
// an unknown type, a length over 64 KiB, or a length the type never carries
// fails there.
//
// Stream rules (`MuxRules`), the same on both sides:
//
// - Host-opened ids are even, guest-opened ids odd; a side's ids only
//   increase until the next sync. OPEN of a live id is fatal (VM-MX-3); OPEN
//   with the wrong parity or an old id is refused with RST.
// - Who may open what is a fixed table per VM kind and port (VM-MX-5,
//   VM-MX-7). A refused open gets RST and the caller makes no forward or
//   connect: the verdict comes before any side effect.
// - Credit (VM-MX-1, VM-MX-9): each stream starts with INITIAL_WINDOW of
//   credit each way. The receiver returns credit only for bytes its consumer
//   took, and may grow a stream's window up to MAX_WINDOW, within a per-mux
//   budget of granted-but-unconsumed bytes. DATA beyond the credit, or CREDIT
//   that would lift the sender over MAX_WINDOW, is fatal. A stalled stream
//   holds at most its window, so it never blocks another stream.
// - Half-close (VM-MX-4): FIN ends one sending half; the stream is gone when
//   both halves ended or either side sent RST. DATA or FIN after the peer's
//   FIN is fatal. Frames for an unknown id are dropped (they were in flight
//   when the stream ended).
// - At most MAX_STREAMS live streams per mux (VM-BR-3); an extra open is
//   refused with RST.
//
// What a fatal error does is the link's choice: the host closes the mux and
// stops the VM (VM-MX-2); the guest drops every stream and asks for a sync.

export const MUX_HEADER_BYTES = 8;
export const MUX_MAX_PAYLOAD_BYTES = 64 * 1024;
/** Credit each side holds for a new stream, each way, before any CREDIT frame. */
export const MUX_INITIAL_WINDOW_BYTES = 32 * 1024;
/** Largest window a receiver may grant one stream (the bulk-speed knob). */
export const MUX_MAX_WINDOW_BYTES = 256 * 1024;
/**
 * Per-mux budget of granted-but-unconsumed receive bytes (VM-MX-9): 512
 * stalled streams hold 16 MiB, and the other 16 MiB lets 64 busy streams run
 * at the full window. Was about 128 MiB with a fixed 256 KiB window.
 */
export const MUX_MEMORY_BUDGET_BYTES = 32 * 1024 * 1024;
export const MUX_MAX_STREAMS = 512;
export const MUX_SYNC_MAGIC = Buffer.from("RFMUX-SYNC-v1\0\0\0", "latin1");
export const MUX_SYNC_NONCE_BYTES = 16;
/** One full frame of filler: a reader in the middle of a frame swallows its rest, then sees a 0xFF type. */
export const MUX_SYNC_FILLER_BYTES = MUX_HEADER_BYTES + MUX_MAX_PAYLOAD_BYTES;
export const MUX_FILLER_BYTE = 0xff;
const MAX_ID = 0xffff_ffff;

export const MUX_FRAME_TYPES = Object.freeze({ open: 1, data: 2, credit: 3, fin: 4, rst: 5 });
type FrameTypeName = keyof typeof MUX_FRAME_TYPES;
const TYPE_NAMES: ReadonlyMap<number, FrameTypeName> = new Map(
  Object.entries(MUX_FRAME_TYPES).map(([name, code]) => [code, name as FrameTypeName]),
);

/** Stream services; ids keep the old vsock port numbers as names (spec §2). */
export const MUX_SERVICES = Object.freeze({
  exec: 7000,
  ingress: 7001,
  /** The host's clock for the guest: one line of Unix milliseconds, answered `ok` (guest-time.ts). */
  time: 7002,
  egress: 8080,
  control: 930,
  dialer: 9200,
  /** Session slot i is service 100000 + i, i in 1..4096 (VM-BR-5). */
  sessionBase: 100_000,
  /** Host service on host port P is service 200000 + P, P in 1..65535. */
  hostServiceBase: 200_000,
});
export const MUX_SESSION_SLOT_MIN = 1;
export const MUX_SESSION_SLOT_MAX = 4096;

export type MuxFrame =
  | Readonly<{ type: "open"; id: number; service: number }>
  | Readonly<{ type: "data"; id: number; data: Buffer }>
  | Readonly<{ type: "credit"; id: number; credit: number }>
  | Readonly<{ type: "fin"; id: number }>
  | Readonly<{ type: "rst"; id: number }>;

/**
 * Fatal protocol errors. Frame level: `oversize` (length over 64 KiB),
 * `unknown-type`, `malformed` (a length or value the type never carries).
 * Stream level: `duplicate-id` (OPEN of a live id), `credit-overrun` (DATA
 * beyond the credit), `bad-credit` (CREDIT lifting the sender over the
 * largest window), `after-fin` (DATA or FIN after the peer's FIN).
 */
export type MuxErrorCode =
  | "oversize"
  | "unknown-type"
  | "malformed"
  | "truncated"
  | "duplicate-id"
  | "credit-overrun"
  | "bad-credit"
  | "after-fin";

export class MuxProtocolError extends Error {
  readonly code: MuxErrorCode;
  constructor(code: MuxErrorCode, message: string) {
    super(`mux protocol error (${code}): ${message}`);
    this.name = "MuxProtocolError";
    this.code = code;
  }
}

// ---------------------------------------------------------------- codec

function isId(value: number): boolean {
  return Number.isInteger(value) && value >= 0 && value <= MAX_ID;
}

/** Encodes one frame. Throws on a value the peer would refuse. */
export function encodeMuxFrame(frame: MuxFrame): Buffer {
  if (!isId(frame.id)) throw new RangeError(`mux stream id ${frame.id} is not a u32`);
  let payload: Buffer;
  switch (frame.type) {
    case "open":
      if (!isId(frame.service)) throw new RangeError(`mux service ${frame.service} is not a u32`);
      payload = Buffer.alloc(4);
      payload.writeUInt32BE(frame.service, 0);
      break;
    case "data":
      if (frame.data.length === 0 || frame.data.length > MUX_MAX_PAYLOAD_BYTES) {
        throw new RangeError(`mux DATA payload is ${frame.data.length} bytes, allowed 1..${MUX_MAX_PAYLOAD_BYTES}`);
      }
      payload = frame.data;
      break;
    case "credit":
      if (!Number.isInteger(frame.credit) || frame.credit < 1 || frame.credit > MUX_MAX_WINDOW_BYTES) {
        throw new RangeError(`mux CREDIT ${frame.credit} is outside 1..${MUX_MAX_WINDOW_BYTES}`);
      }
      payload = Buffer.alloc(4);
      payload.writeUInt32BE(frame.credit, 0);
      break;
    case "fin":
    case "rst":
      payload = Buffer.alloc(0);
      break;
  }
  const header = Buffer.alloc(MUX_HEADER_BYTES);
  header.writeUInt32BE(frame.id, 0);
  header[4] = MUX_FRAME_TYPES[frame.type];
  header.writeUIntBE(payload.length, 5, 3);
  return Buffer.concat([header, payload]);
}

/** Header checks, before any payload byte is held. */
function checkHeader(type: FrameTypeName | undefined, typeByte: number, length: number): FrameTypeName {
  if (type === undefined) throw new MuxProtocolError("unknown-type", `type byte 0x${typeByte.toString(16).padStart(2, "0")}`);
  if (length > MUX_MAX_PAYLOAD_BYTES) throw new MuxProtocolError("oversize", `length ${length} is over ${MUX_MAX_PAYLOAD_BYTES}`);
  const ok =
    type === "data" ? length >= 1 : type === "open" || type === "credit" ? length === 4 : /* fin, rst */ length === 0;
  if (!ok) throw new MuxProtocolError("malformed", `${type.toUpperCase()} with length ${length}`);
  return type;
}

function decodePayload(type: FrameTypeName, id: number, payload: Buffer): MuxFrame {
  switch (type) {
    case "open":
      return { type, id, service: payload.readUInt32BE(0) };
    case "data":
      return { type, id, data: payload };
    case "credit": {
      const credit = payload.readUInt32BE(0);
      if (credit < 1 || credit > MUX_MAX_WINDOW_BYTES) throw new MuxProtocolError("malformed", `CREDIT ${credit} is outside 1..${MUX_MAX_WINDOW_BYTES}`);
      return { type, id, credit };
    }
    case "fin":
    case "rst":
      return { type, id };
  }
}

/** A decoded item: a frame, or the start of the peer's sync filler. */
export type MuxDecoded = MuxFrame | Readonly<{ type: "sync" }>;

/**
 * Incremental frame decoder for one direction of one port. `push` returns the
 * items a chunk completed. After a `sync` item the decoder stops: the bytes
 * after that header are in `rest()`, for the link to scan for MAGIC. After a
 * throw the decoder stays failed. It never holds more than one header and one
 * payload of at most 64 KiB.
 */
export class MuxFrameDecoder {
  #header = Buffer.alloc(MUX_HEADER_BYTES);
  #headerFill = 0;
  #pending: { id: number; type: FrameTypeName; length: number } | undefined;
  #chunks: Buffer[] = [];
  #buffered = 0;
  #rest: Buffer | undefined;
  #failure: MuxProtocolError | undefined;

  /** True once a sync header was seen; `push` then refuses more input. */
  get stopped(): boolean {
    return this.#rest !== undefined;
  }

  /** True while a header or payload is partly read. */
  get inFrame(): boolean {
    return this.#headerFill > 0 || this.#pending !== undefined;
  }

  /** Bytes after the sync header (empty until a sync is seen). */
  rest(): Buffer {
    return this.#rest ?? Buffer.alloc(0);
  }

  push(chunk: Buffer): MuxDecoded[] {
    if (this.#failure) throw this.#failure;
    if (this.#rest !== undefined) throw new Error("mux decoder stopped at a sync");
    try {
      return this.#push(chunk);
    } catch (error) {
      if (error instanceof MuxProtocolError) this.#failure = error;
      throw error;
    }
  }

  #push(chunk: Buffer): MuxDecoded[] {
    const out: MuxDecoded[] = [];
    let offset = 0;
    while (offset < chunk.length) {
      if (this.#pending === undefined) {
        const take = Math.min(MUX_HEADER_BYTES - this.#headerFill, chunk.length - offset);
        chunk.copy(this.#header, this.#headerFill, offset, offset + take);
        this.#headerFill += take;
        offset += take;
        if (this.#headerFill < MUX_HEADER_BYTES) break;
        this.#headerFill = 0;
        const typeByte = this.#header[4] as number;
        if (typeByte === MUX_FILLER_BYTE) {
          this.#rest = Buffer.from(chunk.subarray(offset));
          out.push({ type: "sync" });
          return out;
        }
        const length = this.#header.readUIntBE(5, 3);
        const type = checkHeader(TYPE_NAMES.get(typeByte), typeByte, length);
        this.#pending = { id: this.#header.readUInt32BE(0), type, length };
      } else {
        const take = Math.min(this.#pending.length - this.#buffered, chunk.length - offset);
        this.#chunks.push(chunk.subarray(offset, offset + take));
        this.#buffered += take;
        offset += take;
      }
      if (this.#pending !== undefined && this.#buffered === this.#pending.length) {
        const payload = this.#chunks.length === 1 ? Buffer.from(this.#chunks[0] as Buffer) : Buffer.concat(this.#chunks, this.#buffered);
        out.push(decodePayload(this.#pending.type, this.#pending.id, payload));
        this.#pending = undefined;
        this.#chunks = [];
        this.#buffered = 0;
      }
    }
    return out;
  }
}

/** Decodes a complete byte run (tests and vectors); a run that ends inside a frame is `truncated`. */
export function decodeMuxFrames(bytes: Buffer): MuxDecoded[] {
  const decoder = new MuxFrameDecoder();
  const items = decoder.push(bytes);
  if (decoder.inFrame) throw new MuxProtocolError("truncated", "bytes end inside a frame");
  return items;
}

/** The sync bytes a side sends: filler, MAGIC, nonce (16 zero bytes for a guest's sync request). */
export function encodeMuxSync(nonce: Buffer): Buffer {
  if (nonce.length !== MUX_SYNC_NONCE_BYTES) throw new RangeError("mux sync nonce must be 16 bytes");
  return Buffer.concat([Buffer.alloc(MUX_SYNC_FILLER_BYTES, MUX_FILLER_BYTE), MUX_SYNC_MAGIC, nonce]);
}

// ---------------------------------------------------------------- open table

export type MuxSide = "host" | "guest";
export type MuxVmKind = "agent" | "proxy" | "converter";
export type MuxPortName = "rf.ctl" | "rf.net";

export function sessionService(slot: number): number {
  if (!Number.isInteger(slot) || slot < MUX_SESSION_SLOT_MIN || slot > MUX_SESSION_SLOT_MAX) throw new RangeError(`session slot ${slot} is outside 1..4096`);
  return MUX_SERVICES.sessionBase + slot;
}

export function hostServiceService(port: number): number {
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new RangeError(`host service port ${port} is outside 1..65535`);
  return MUX_SERVICES.hostServiceBase + port;
}

/** The session slot of a service, or undefined. */
export function sessionSlotOf(service: number): number | undefined {
  const slot = service - MUX_SERVICES.sessionBase;
  return slot >= MUX_SESSION_SLOT_MIN && slot <= MUX_SESSION_SLOT_MAX ? slot : undefined;
}

/** The host port of a host-service service, or undefined. */
export function hostServicePortOf(service: number): number | undefined {
  const port = service - MUX_SERVICES.hostServiceBase;
  return port >= 1 && port <= 65535 ? port : undefined;
}

/**
 * Host ports approved as host services right now. The host passes the
 * active policy's set, read at OPEN time so a reload applies to new streams
 * (VM-HS-1). The guest bridge is not a control and passes `"any"`.
 */
export type ApprovedHostServices = (() => ReadonlySet<number>) | "any";

/** VM-MX-7: may `opener` open `service` on this VM's port? */
export function muxMayOpen(vm: MuxVmKind, port: MuxPortName, opener: MuxSide, service: number, approved: ApprovedHostServices): boolean {
  if (vm === "agent" && port === "rf.ctl") return opener === "host" && (service === MUX_SERVICES.exec || service === MUX_SERVICES.ingress || service === MUX_SERVICES.time);
  if (vm === "agent" && port === "rf.net") return opener === "guest" && service === MUX_SERVICES.egress;
  if (vm === "proxy" && port === "rf.ctl") return opener === "host" && (service === MUX_SERVICES.control || service === MUX_SERVICES.time);
  if (vm === "proxy" && port === "rf.net") {
    if (opener === "host") return sessionSlotOf(service) !== undefined;
    if (service === MUX_SERVICES.dialer) return true;
    const hostPort = hostServicePortOf(service);
    return hostPort !== undefined && (approved === "any" || approved().has(hostPort));
  }
  if (vm === "converter" && port === "rf.ctl") return opener === "host" && service === MUX_SERVICES.exec;
  return false;
}

// ---------------------------------------------------------------- stream rules

/**
 * Why an open was refused with RST (no side effect). `forbidden`: not in the
 * VM-MX-7 table. `parity`: the id has the other side's parity. `stale-id`:
 * not above the last id this side opened. `cap`: MAX_STREAMS live.
 * `budget`: the mux's memory budget cannot cover one more initial window.
 * `ids-exhausted`: the local id space ran out (a sync starts it over).
 */
export type MuxRefusal = "forbidden" | "parity" | "stale-id" | "cap" | "budget" | "ids-exhausted";

/** What one peer frame means. `refuse`: the caller sends RST for `id`. */
export type MuxVerdict =
  | Readonly<{ kind: "open"; id: number; service: number }>
  | Readonly<{ kind: "refuse"; id: number; reason: MuxRefusal }>
  | Readonly<{ kind: "data"; id: number; data: Buffer }>
  | Readonly<{ kind: "credit"; id: number }>
  | Readonly<{ kind: "fin"; id: number }>
  | Readonly<{ kind: "reset"; id: number }>
  | Readonly<{ kind: "dropped"; id: number }>;

export type MuxLimits = Readonly<{
  maxStreams: number;
  initialWindow: number;
  maxWindow: number;
  budget: number;
}>;

export const MUX_DEFAULT_LIMITS: MuxLimits = Object.freeze({
  maxStreams: MUX_MAX_STREAMS,
  initialWindow: MUX_INITIAL_WINDOW_BYTES,
  maxWindow: MUX_MAX_WINDOW_BYTES,
  budget: MUX_MEMORY_BUDGET_BYTES,
});

export type MuxRulesOptions = Readonly<{
  side: MuxSide;
  vm: MuxVmKind;
  port: MuxPortName;
  approved: ApprovedHostServices;
  limits?: MuxLimits;
}>;

type StreamEntry = {
  readonly service: number;
  readonly opener: MuxSide;
  /** Receive window this side granted (initial plus growth). */
  recvWindow: number;
  /** Bytes the peer may still send. */
  recvAvail: number;
  /** Bytes this side may still send. */
  sendCredit: number;
  localFin: boolean;
  peerFin: boolean;
};

export class MuxRefusedError extends Error {
  readonly reason: MuxRefusal;
  constructor(reason: MuxRefusal, message: string) {
    super(`mux open refused (${reason}): ${message}`);
    this.name = "MuxRefusedError";
    this.reason = reason;
  }
}

/** One mux's stream table and the rules above. No I/O; the link layer acts on the verdicts. */
export class MuxRules {
  readonly side: MuxSide;
  readonly vm: MuxVmKind;
  readonly port: MuxPortName;
  readonly limits: MuxLimits;
  readonly #approved: ApprovedHostServices;
  readonly #streams = new Map<number, StreamEntry>();
  #lastPeerId = 0;
  #nextLocalId: number;
  #budgetUsed = 0;

  constructor(options: MuxRulesOptions) {
    this.side = options.side;
    this.vm = options.vm;
    this.port = options.port;
    this.#approved = options.approved;
    this.limits = options.limits ?? MUX_DEFAULT_LIMITS;
    this.#nextLocalId = this.side === "host" ? 2 : 1;
  }

  get size(): number {
    return this.#streams.size;
  }

  /** Granted-but-unconsumed receive bytes over all live streams. */
  get budgetUsed(): number {
    return this.#budgetUsed;
  }

  has(id: number): boolean {
    return this.#streams.has(id);
  }

  sendCredit(id: number): number {
    return this.#streams.get(id)?.sendCredit ?? 0;
  }

  /** A sync: every stream is gone, the peer's ids start over. Local ids keep rising. */
  clear(): void {
    this.#streams.clear();
    this.#budgetUsed = 0;
    this.#lastPeerId = 0;
  }

  #peerParity(id: number): boolean {
    return this.side === "host" ? id % 2 === 1 : id % 2 === 0;
  }

  #peer(): MuxSide {
    return this.side === "host" ? "guest" : "host";
  }

  #admit(): MuxRefusal | undefined {
    if (this.#streams.size >= this.limits.maxStreams) return "cap";
    if (this.#budgetUsed + this.limits.initialWindow > this.limits.budget) return "budget";
    return undefined;
  }

  #add(id: number, service: number, opener: MuxSide): void {
    const w = this.limits.initialWindow;
    this.#streams.set(id, { service, opener, recvWindow: w, recvAvail: w, sendCredit: w, localFin: false, peerFin: false });
    this.#budgetUsed += w;
  }

  #remove(id: number): void {
    const entry = this.#streams.get(id);
    if (!entry) return;
    this.#budgetUsed -= entry.recvWindow;
    this.#streams.delete(id);
  }

  /** Applies one peer frame. Throws `MuxProtocolError` on a fatal error. */
  peerFrame(frame: MuxFrame): MuxVerdict {
    const entry = this.#streams.get(frame.id);
    if (frame.type === "open") {
      if (entry) throw new MuxProtocolError("duplicate-id", `OPEN for live stream ${frame.id}`);
      const reason = this.#openRefusal(frame.id, frame.service);
      if (reason !== undefined) return { kind: "refuse", id: frame.id, reason };
      this.#lastPeerId = frame.id;
      this.#add(frame.id, frame.service, this.#peer());
      return { kind: "open", id: frame.id, service: frame.service };
    }
    if (!entry) return { kind: "dropped", id: frame.id };
    switch (frame.type) {
      case "data":
        if (entry.peerFin) throw new MuxProtocolError("after-fin", `DATA after FIN on stream ${frame.id}`);
        if (frame.data.length > entry.recvAvail) {
          throw new MuxProtocolError("credit-overrun", `${frame.data.length} bytes with ${entry.recvAvail} credit on stream ${frame.id}`);
        }
        entry.recvAvail -= frame.data.length;
        return { kind: "data", id: frame.id, data: frame.data };
      case "credit":
        if (entry.sendCredit + frame.credit > this.limits.maxWindow) {
          throw new MuxProtocolError("bad-credit", `CREDIT ${frame.credit} lifts stream ${frame.id} over ${this.limits.maxWindow}`);
        }
        entry.sendCredit += frame.credit;
        return { kind: "credit", id: frame.id };
      case "fin":
        if (entry.peerFin) throw new MuxProtocolError("after-fin", `second FIN on stream ${frame.id}`);
        entry.peerFin = true;
        if (entry.localFin) this.#remove(frame.id);
        return { kind: "fin", id: frame.id };
      case "rst":
        this.#remove(frame.id);
        return { kind: "reset", id: frame.id };
    }
  }

  #openRefusal(id: number, service: number): MuxRefusal | undefined {
    if (!this.#peerParity(id)) return "parity";
    if (id <= this.#lastPeerId) return "stale-id";
    // From here the id counts as used, refused or not: ids only increase.
    this.#lastPeerId = id;
    if (!muxMayOpen(this.vm, this.port, this.#peer(), service, this.#approved)) return "forbidden";
    return this.#admit();
  }

  /** Opens a local stream; throws `MuxRefusedError` when this side may not. */
  localOpen(service: number): number {
    if (!muxMayOpen(this.vm, this.port, this.side, service, this.#approved)) {
      throw new MuxRefusedError("forbidden", `${this.side} may not open service ${service} on ${this.vm} ${this.port}`);
    }
    const reason = this.#admit();
    if (reason !== undefined) throw new MuxRefusedError(reason, `service ${service}`);
    const id = this.#nextLocalId;
    if (id > MAX_ID) throw new MuxRefusedError("ids-exhausted", "no stream id left before the next sync");
    this.#nextLocalId += 2;
    this.#add(id, service, this.side);
    return id;
  }

  /** This side sends `n` DATA bytes on `id`. Throws if that exceeds the credit (a bug, not a peer error). */
  localData(id: number, n: number): void {
    const entry = this.#streams.get(id);
    if (!entry || entry.localFin || n > entry.sendCredit) throw new Error(`mux: ${n} bytes on stream ${id} exceed its credit or state`);
    entry.sendCredit -= n;
  }

  /** This side's consumer took `n` bytes: the CREDIT value to send now (0: none), with window growth under the budget. */
  consumed(id: number, n: number): number {
    const entry = this.#streams.get(id);
    if (!entry || entry.peerFin || n <= 0) return 0;
    // Growth never takes the budget that opens up to the stream cap still
    // need: grown windows stay granted while a stream idles, so without this
    // a few bulk streams would refuse every later open, the proxy VM's dialer
    // opens included (review R5).
    const reserve = Math.max(0, this.limits.maxStreams - this.#streams.size) * this.limits.initialWindow;
    const free = Math.max(0, this.limits.budget - this.#budgetUsed - reserve);
    const growth = Math.max(0, Math.min(entry.recvWindow, this.limits.maxWindow - entry.recvWindow, free));
    entry.recvWindow += growth;
    this.#budgetUsed += growth;
    const credit = n + growth;
    entry.recvAvail += credit;
    return credit;
  }

  localFin(id: number): void {
    const entry = this.#streams.get(id);
    if (!entry) return;
    entry.localFin = true;
    if (entry.peerFin) this.#remove(id);
  }

  /** This side resets `id` (the caller sends RST). */
  localReset(id: number): void {
    this.#remove(id);
  }

  serviceOf(id: number): number | undefined {
    return this.#streams.get(id)?.service;
  }
}
