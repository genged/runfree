// Host side of the stream mux over one virtio-serial chardev socket (VM
// runtime spec §7, VM-MX-1..11, VM-BR-3, D21, D29; plan WP1.7).
//
// projectd is the only client of every VM's chardev sockets (VM-MX-8). One
// `HostMux` holds one port (`rf.ctl` or `rf.net`) of one VM. The frame codec
// and the stream rules are the shared contract in
// `@runfree/runtime-contracts/vm-mux-frames`; this file adds the link:
//
//   connect ─▶ send filler + MAGIC + random nonce ─▶ scan for MAGIC + nonce
//       ▲                                                    │ echo matches
//       │ chardev closed (link loss, VM-MX-11):              ▼
//       └── every stream reset, reconnect, re-sync ◀──── ready (frames)
//
// - The guest is untrusted (agent VM) or hostile after an escape. Every rule
//   is checked on the frame before any forward, connect or buffering: a
//   guest open outside the VM-MX-7 table is refused with RST and `onOpen` is
//   never called (VM-MX-5).
// - A protocol violation (oversize or unknown frame, credit overrun,
//   duplicate id, ...) closes this mux for good and calls `onViolation`; the
//   owner stops the VM (VM-MX-2). There is no reconnect after a violation.
// - Link loss is not a violation: QEMU may drop the client when the guest
//   bridge closes the port, and a restarted bridge asks for a sync. Either
//   way every stream ends with an error and new streams work after the
//   re-sync. `resync()` is the hook for QMP `VSERPORT_CHANGE` (VM-MX-10).
// - Only bytes after the guest echoed this connection's nonce count, so a
//   process that queued on the socket (spike T14) cannot speak for the guest
//   without the 0700 folder (VM-CF-2) already being broken.
// - Memory: each stream's inbox holds at most its receive window, and the
//   rules cap all windows together at the per-mux budget (VM-MX-9). Node's
//   own read buffer adds at most one high-water mark plus one frame per
//   stream. When the socket's write side backs up, reading from the guest
//   pauses, so frames the host owes in reply cannot pile up either. A
//   guest sync request queues a 64 KiB filler only when the write queue is
//   empty; otherwise the sync is owed and sent on drain (review R2).

import net from "node:net";
import { randomBytes } from "node:crypto";
import { Duplex } from "node:stream";

import {
  type ApprovedHostServices,
  encodeMuxFrame,
  encodeMuxSync,
  MUX_MAX_PAYLOAD_BYTES,
  MUX_SYNC_MAGIC,
  MUX_SYNC_NONCE_BYTES,
  type MuxFrame,
  MuxFrameDecoder,
  type MuxLimits,
  type MuxPortName,
  MuxProtocolError,
  MuxRules,
  type MuxSide,
  type MuxVerdict,
  type MuxVmKind,
} from "@runfree/runtime-contracts/vm-mux-frames";

const SYNC_RECORD_BYTES = MUX_SYNC_MAGIC.length + MUX_SYNC_NONCE_BYTES;
const ZERO_NONCE = Buffer.alloc(MUX_SYNC_NONCE_BYTES);
/** Node's read buffer per stream; the mux inbox (bounded by credit) holds the rest. */
const STREAM_READ_HIGH_WATER = 16 * 1024;
/** While not synced, the sync is sent again this often (only when the socket has nothing queued). */
export const MUX_SYNC_RETRY_MS = 1_000;
export const MUX_RECONNECT_MIN_MS = 50;
export const MUX_RECONNECT_MAX_MS = 1_000;

export type HostMuxState = "idle" | "connecting" | "syncing" | "ready" | "closed" | "violated";

/** A stream ended by RST from the guest, by a link re-sync, or by the mux closing. */
export class MuxStreamResetError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MuxStreamResetError";
  }
}

/** `open()` before the link synced, or after the mux closed. */
export class MuxNotReadyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MuxNotReadyError";
  }
}

export type MuxSocket = Duplex & { readonly connecting?: boolean; setNoDelay?(noDelay?: boolean): unknown };

export type HostMuxDeps = Readonly<{
  connect(path: string): MuxSocket;
  nonce(): Buffer;
  setTimeout(fn: () => void, ms: number): unknown;
  clearTimeout(handle: unknown): void;
}>;

export const DEFAULT_HOST_MUX_DEPS: HostMuxDeps = Object.freeze({
  connect: (path: string) => net.connect(path),
  nonce: () => randomBytes(MUX_SYNC_NONCE_BYTES),
  setTimeout: (fn: () => void, ms: number) => setTimeout(fn, ms),
  clearTimeout: (handle: unknown) => clearTimeout(handle as NodeJS.Timeout),
});

export type HostMuxStats = {
  syncs: number;
  reconnects: number;
  guestSyncRequests: number;
  refusedOpens: number;
  droppedFrames: number;
};

export type HostMuxOptions = Readonly<{
  /** The chardev socket in the VM's 0700 folder. */
  path: string;
  vm: MuxVmKind;
  port: MuxPortName;
  /** Proxy VM `rf.net`: the active policy's approved host-service ports, read at each OPEN (VM-HS-1). */
  approvedHostServices?: () => ReadonlySet<number>;
  /**
   * A guest-opened stream the VM-MX-7 table allows. The callee owns it and
   * must listen for `error` (a reset arrives as one). Never called for a
   * refused open.
   */
  onOpen(stream: MuxStream): void;
  /** VM-MX-2: the mux is already closed; the owner stops the VM. */
  onViolation(error: MuxProtocolError): void;
  /** A refused guest open (logged by the owner; the guest got RST). */
  onRefused?(verdict: Extract<MuxVerdict, { kind: "refuse" }>, service: number): void;
  /** Link loss or a re-sync ended every stream (VM-MX-11). */
  onLinkReset?(reason: string): void;
  limits?: MuxLimits;
  deps?: HostMuxDeps;
}>;

type Waiter = { resolve(): void; reject(error: Error): void };

/** Internal surface a stream uses; not part of the public API. */
type StreamHost = {
  readonly rules: MuxRules;
  generation(): number;
  sendFrame(generation: number, frame: MuxFrame): void;
  whenWritable(cb: () => void): void;
  forget(stream: MuxStream): void;
};

/**
 * One mux stream as a Node Duplex with half-close: `end()` sends FIN, the
 * guest's FIN ends the readable side, `destroy()` sends RST. A reset from
 * the guest or a link re-sync destroys it with `MuxStreamResetError`.
 */
export class MuxStream extends Duplex {
  readonly id: number;
  readonly service: number;
  readonly opener: MuxSide;
  readonly #host: StreamHost;
  readonly #generation: number;
  #inbox: Buffer[] = [];
  #peerEnded = false;
  #wantsRead = false;
  #pending: { data: Buffer; cb: (error?: Error | null) => void } | undefined;

  constructor(host: StreamHost, id: number, service: number, opener: MuxSide) {
    super({ allowHalfOpen: true, readableHighWaterMark: STREAM_READ_HIGH_WATER });
    this.#host = host;
    this.#generation = host.generation();
    this.id = id;
    this.service = service;
    this.opener = opener;
  }

  /** Bytes received but not yet handed to Node's read buffer (bounded by the window). */
  get inboxBytes(): number {
    return this.#inbox.reduce((n, b) => n + b.length, 0);
  }

  override _read(): void {
    this.#wantsRead = true;
    this.#drainInbox();
  }

  // Bytes leave the inbox only when Node asks for them; credit goes back for
  // exactly those bytes, so a stream nobody reads stops at its window.
  #drainInbox(): void {
    while (this.#wantsRead && this.#inbox.length > 0) {
      const chunk = this.#inbox.shift() as Buffer;
      const credit = this.#host.rules.consumed(this.id, chunk.length);
      if (credit > 0) this.#host.sendFrame(this.#generation, { type: "credit", id: this.id, credit });
      this.#wantsRead = this.push(chunk);
    }
    if (this.#wantsRead && this.#peerEnded && this.#inbox.length === 0) {
      this.#wantsRead = false;
      this.push(null);
    }
  }

  /** @internal DATA from the guest, already checked against the credit. */
  deliver(data: Buffer): void {
    this.#inbox.push(data);
    this.#drainInbox();
  }

  /** @internal FIN from the guest. */
  peerEnd(): void {
    this.#peerEnded = true;
    this.#forgetIfGone();
    this.#drainInbox();
  }

  /** @internal CREDIT from the guest. */
  flush(): void {
    const pending = this.#pending;
    if (!pending || this.destroyed) return;
    const rules = this.#host.rules;
    while (pending.data.length > 0) {
      const credit = rules.sendCredit(this.id);
      if (credit <= 0) return;
      const n = Math.min(pending.data.length, credit, MUX_MAX_PAYLOAD_BYTES);
      rules.localData(this.id, n);
      this.#host.sendFrame(this.#generation, { type: "data", id: this.id, data: pending.data.subarray(0, n) });
      pending.data = pending.data.subarray(n);
    }
    this.#pending = undefined;
    this.#host.whenWritable(() => pending.cb());
  }

  override _write(chunk: Buffer, _encoding: BufferEncoding, cb: (error?: Error | null) => void): void {
    if (!this.#host.rules.has(this.id)) {
      cb(new MuxStreamResetError(`mux stream ${this.id} is closed`));
      return;
    }
    this.#pending = { data: chunk, cb };
    this.flush();
  }

  override _final(cb: (error?: Error | null) => void): void {
    if (this.#host.rules.has(this.id)) {
      this.#host.sendFrame(this.#generation, { type: "fin", id: this.id });
      this.#host.rules.localFin(this.id);
    }
    this.#forgetIfGone();
    cb();
  }

  override _destroy(error: Error | null, cb: (error?: Error | null) => void): void {
    this.#pending = undefined;
    this.#inbox = [];
    const rules = this.#host.rules;
    // Still live in this generation: tell the guest. After a guest RST or a re-sync it is already gone.
    if (this.#generation === this.#host.generation() && rules.has(this.id)) {
      rules.localReset(this.id);
      this.#host.sendFrame(this.#generation, { type: "rst", id: this.id });
    }
    this.#host.forget(this);
    cb(error);
  }

  #forgetIfGone(): void {
    if (!this.#host.rules.has(this.id)) this.#host.forget(this);
  }
}

export class HostMux {
  readonly vm: MuxVmKind;
  readonly port: MuxPortName;
  readonly stats: HostMuxStats = { syncs: 0, reconnects: 0, guestSyncRequests: 0, refusedOpens: 0, droppedFrames: 0 };
  readonly #o: HostMuxOptions;
  readonly #deps: HostMuxDeps;
  readonly #rules: MuxRules;
  readonly #streams = new Map<number, MuxStream>();
  readonly #streamHost: StreamHost;
  #state: HostMuxState = "idle";
  #socket: MuxSocket | undefined;
  #decoder = new MuxFrameDecoder();
  #scan: Buffer = Buffer.alloc(0);
  #nonce: Buffer = Buffer.alloc(MUX_SYNC_NONCE_BYTES);
  #generation = 0;
  #waiters: Waiter[] = [];
  #drainQueue: (() => void)[] = [];
  #corked = false;
  /** A sync was due while the write queue held bytes (review R2). */
  #syncOwed = false;
  #reconnectDelay = MUX_RECONNECT_MIN_MS;
  #timer: unknown;

  constructor(options: HostMuxOptions) {
    if (options.vm === "proxy" && options.port === "rf.net" && !options.approvedHostServices) {
      throw new Error("the proxy VM rf.net mux needs the approved host-service ports");
    }
    this.#o = options;
    this.#deps = options.deps ?? DEFAULT_HOST_MUX_DEPS;
    this.vm = options.vm;
    this.port = options.port;
    const approved: ApprovedHostServices = options.approvedHostServices ?? (() => new Set<number>());
    this.#rules = new MuxRules({ side: "host", vm: options.vm, port: options.port, approved, limits: options.limits });
    this.#streamHost = {
      rules: this.#rules,
      generation: () => this.#generation,
      sendFrame: (generation, frame) => this.#sendFrame(generation, frame),
      whenWritable: (cb) => this.#whenWritable(cb),
      forget: (stream) => {
        if (this.#streams.get(stream.id) === stream) this.#streams.delete(stream.id);
      },
    };
  }

  get state(): HostMuxState {
    return this.#state;
  }

  /** Live streams (both halves not yet ended). */
  get liveStreams(): number {
    return this.#rules.size;
  }

  /** Granted-but-unconsumed receive bytes (VM-MX-9). */
  get budgetUsed(): number {
    return this.#rules.budgetUsed;
  }

  start(): void {
    if (this.#state !== "idle") throw new Error(`mux already ${this.#state}`);
    this.#connect();
  }

  /** Resolves when the link is (next) synced; rejects once the mux is closed or violated. */
  whenReady(): Promise<void> {
    if (this.#state === "ready") return Promise.resolve();
    if (this.#state === "closed" || this.#state === "violated") return Promise.reject(new MuxNotReadyError(`mux ${this.#state}`));
    return new Promise((resolve, reject) => this.#waiters.push({ resolve, reject }));
  }

  /** A host-opened stream (exec, ingress, control, sessions). Throws `MuxRefusedError` outside the table or over a limit. */
  open(service: number): MuxStream {
    if (this.#state !== "ready") throw new MuxNotReadyError(`mux ${this.vm} ${this.port} is ${this.#state}`);
    const id = this.#rules.localOpen(service);
    const stream = new MuxStream(this.#streamHost, id, service, "host");
    this.#streams.set(id, stream);
    this.#sendFrame(this.#generation, { type: "open", id, service });
    return stream;
  }

  /** Ends every stream and re-syncs the link (QMP `VSERPORT_CHANGE`, VM-MX-10). */
  resync(reason: string): void {
    if (this.#state !== "ready" && this.#state !== "syncing") return;
    this.#resetStreams(`mux re-sync: ${reason}`);
    this.#o.onLinkReset?.(reason);
    this.#startSync();
  }

  /** Closes the mux for good (VM stopped). */
  close(): void {
    if (this.#state === "closed" || this.#state === "violated") return;
    this.#state = "closed";
    this.#shutdown("mux closed");
  }

  // ------------------------------------------------------------ link

  #connect(): void {
    this.#state = "connecting";
    const socket = this.#deps.connect(this.#o.path);
    this.#socket = socket;
    socket.setNoDelay?.(true);
    socket.on("data", (chunk: Buffer) => this.#onData(socket, chunk));
    socket.on("drain", () => this.#onDrain(socket));
    socket.on("error", () => {
      // `close` follows; the reconnect happens there.
    });
    socket.on("close", () => this.#onClose(socket));
    if (socket.connecting) socket.once("connect", () => this.#onConnected(socket));
    else this.#onConnected(socket);
  }

  #onConnected(socket: MuxSocket): void {
    if (socket !== this.#socket || this.#state !== "connecting") return;
    this.#reconnectDelay = MUX_RECONNECT_MIN_MS;
    this.#startSync();
  }

  #onClose(socket: MuxSocket): void {
    if (socket !== this.#socket) return;
    this.#socket = undefined;
    if (this.#state === "closed" || this.#state === "violated") return;
    // Link loss (VM-MX-11): not a violation. Every stream ends; reconnect and re-sync.
    this.#resetStreams("mux link lost");
    this.#o.onLinkReset?.("chardev closed");
    this.#state = "connecting";
    this.#clearTimer();
    const delay = this.#reconnectDelay;
    this.#reconnectDelay = Math.min(this.#reconnectDelay * 2, MUX_RECONNECT_MAX_MS);
    this.#timer = this.#deps.setTimeout(() => {
      this.#timer = undefined;
      if (this.#state !== "connecting") return;
      this.stats.reconnects += 1;
      this.#connect();
    }, delay);
  }

  #startSync(): void {
    this.#state = "syncing";
    this.#rules.clear();
    this.#decoder = new MuxFrameDecoder();
    this.#scan = Buffer.alloc(0);
    this.#nonce = this.#deps.nonce();
    if (this.#nonce.length !== MUX_SYNC_NONCE_BYTES || this.#nonce.equals(ZERO_NONCE)) throw new Error("mux nonce must be 16 non-zero bytes");
    this.stats.syncs += 1;
    // At most one sync in the write queue (review R2): each guest sync
    // request would otherwise queue a 64 KiB filler, so one 64 KiB chunk of
    // 32-byte requests could queue about 134 MB. With bytes still queued,
    // the sync is owed: it goes out on drain or at the retry, with the
    // newest nonce.
    if ((this.#socket?.writableLength ?? 0) === 0) this.#sendSync();
    else this.#syncOwed = true;
    this.#armSyncRetry();
  }

  #sendSync(): void {
    this.#syncOwed = false;
    this.#rawWrite(encodeMuxSync(this.#nonce));
  }

  #armSyncRetry(): void {
    this.#clearTimer();
    this.#timer = this.#deps.setTimeout(() => {
      this.#timer = undefined;
      if (this.#state !== "syncing") return;
      // Only when the last sync left the socket: a guest that does not read must not grow our queue.
      if (this.#nonce.equals(ZERO_NONCE)) {
        this.#startSync();
        return;
      }
      if ((this.#socket?.writableLength ?? 1) === 0) this.#sendSync();
      this.#armSyncRetry();
    }, MUX_SYNC_RETRY_MS);
  }

  #clearTimer(): void {
    if (this.#timer !== undefined) this.#deps.clearTimeout(this.#timer);
    this.#timer = undefined;
  }

  #onData(socket: MuxSocket, chunk: Buffer): void {
    if (socket !== this.#socket) return;
    try {
      if (this.#state === "syncing") this.#scanForEcho(chunk);
      else if (this.#state === "ready") this.#readFrames(chunk);
    } catch (error) {
      if (error instanceof MuxProtocolError) this.#violation(error);
      else throw error;
    }
    if (socket === this.#socket && socket.writableNeedDrain) socket.pause();
  }

  #onDrain(socket: MuxSocket): void {
    if (socket !== this.#socket) return;
    if (this.#syncOwed && this.#state === "syncing" && !this.#nonce.equals(ZERO_NONCE)) this.#sendSync();
    const queue = this.#drainQueue;
    this.#drainQueue = [];
    for (const cb of queue) cb();
    if (!socket.writableNeedDrain) socket.resume();
  }

  // Scans for MAGIC + 16 bytes. Our nonce: synced. Zeros: a guest bridge
  // asks for a sync (fresh start or its own framing error). Anything else
  // (an old echo, noise) is skipped. Holds at most one partial record.
  #scanForEcho(chunk: Buffer): void {
    let buf = this.#scan.length > 0 ? Buffer.concat([this.#scan, chunk]) : chunk;
    for (;;) {
      const at = buf.indexOf(MUX_SYNC_MAGIC);
      if (at < 0) {
        this.#scan = Buffer.from(buf.subarray(Math.max(0, buf.length - (MUX_SYNC_MAGIC.length - 1))));
        return;
      }
      if (buf.length - at < SYNC_RECORD_BYTES) {
        this.#scan = Buffer.from(buf.subarray(at));
        return;
      }
      const nonce = buf.subarray(at + MUX_SYNC_MAGIC.length, at + SYNC_RECORD_BYTES);
      const rest = buf.subarray(at + SYNC_RECORD_BYTES);
      if (nonce.equals(ZERO_NONCE)) {
        this.stats.guestSyncRequests += 1;
        this.#startSync();
        buf = rest;
        continue;
      }
      if (nonce.equals(this.#nonce)) {
        this.#scan = Buffer.alloc(0);
        this.#clearTimer();
        this.#state = "ready";
        this.#generation += 1;
        const waiters = this.#waiters;
        this.#waiters = [];
        for (const w of waiters) w.resolve();
        if (rest.length > 0) this.#readFrames(rest);
        return;
      }
      buf = rest;
    }
  }

  #readFrames(chunk: Buffer): void {
    const items = this.#decoder.push(chunk);
    for (const item of items) {
      if (this.#state !== "ready") return;
      if (item.type === "sync") {
        // The guest's filler: a fresh bridge, or one that lost framing. Not an error (spec §7).
        // Its MAGIC + zeros follows; the scan answers that with a fresh sync.
        const rest = this.#decoder.rest();
        this.#resetStreams("mux re-sync requested by the guest");
        this.#o.onLinkReset?.("guest sync request");
        this.#state = "syncing";
        this.#scan = Buffer.alloc(0);
        this.#nonce = ZERO_NONCE;
        this.#armSyncRetry();
        this.#scanForEcho(rest);
        return;
      }
      this.#dispatch(item, this.#rules.peerFrame(item));
    }
  }

  #dispatch(frame: MuxFrame, verdict: MuxVerdict): void {
    switch (verdict.kind) {
      case "open": {
        const stream = new MuxStream(this.#streamHost, verdict.id, verdict.service, "guest");
        this.#streams.set(verdict.id, stream);
        try {
          this.#o.onOpen(stream);
        } catch {
          stream.destroy();
        }
        return;
      }
      case "refuse":
        this.stats.refusedOpens += 1;
        this.#sendFrame(this.#generation, { type: "rst", id: verdict.id });
        this.#o.onRefused?.(verdict, frame.type === "open" ? frame.service : -1);
        return;
      case "dropped":
        this.stats.droppedFrames += 1;
        return;
      case "data":
        this.#streams.get(verdict.id)?.deliver(verdict.data);
        return;
      case "credit":
        this.#streams.get(verdict.id)?.flush();
        return;
      case "fin":
        this.#streams.get(verdict.id)?.peerEnd();
        return;
      case "reset": {
        const stream = this.#streams.get(verdict.id);
        this.#streams.delete(verdict.id);
        stream?.destroy(new MuxStreamResetError(`mux stream ${verdict.id} reset by the guest`));
        return;
      }
    }
  }

  #violation(error: MuxProtocolError): void {
    if (this.#state === "closed" || this.#state === "violated") return;
    this.#state = "violated";
    this.#shutdown(`mux closed: guest protocol violation (${error.code})`);
    this.#o.onViolation(error);
  }

  #shutdown(reason: string): void {
    this.#clearTimer();
    this.#resetStreams(reason);
    const socket = this.#socket;
    this.#socket = undefined;
    socket?.destroy();
    this.#drainQueue = [];
    const waiters = this.#waiters;
    this.#waiters = [];
    for (const w of waiters) w.reject(new MuxNotReadyError(reason));
  }

  #resetStreams(reason: string): void {
    this.#rules.clear();
    this.#generation += 1;
    const streams = [...this.#streams.values()];
    this.#streams.clear();
    for (const stream of streams) stream.destroy(new MuxStreamResetError(reason));
  }

  // ------------------------------------------------------------ writes

  #sendFrame(generation: number, frame: MuxFrame): void {
    if (this.#state !== "ready" || generation !== this.#generation) return;
    this.#rawWrite(encodeMuxFrame(frame));
  }

  #rawWrite(bytes: Buffer): void {
    const socket = this.#socket;
    if (!socket || socket.destroyed) return;
    if (!this.#corked) {
      this.#corked = true;
      socket.cork();
      process.nextTick(() => {
        this.#corked = false;
        socket.uncork();
      });
    }
    socket.write(bytes);
  }

  #whenWritable(cb: () => void): void {
    if (this.#socket?.writableNeedDrain) this.#drainQueue.push(cb);
    else cb();
  }
}
