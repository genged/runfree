// Egress relay core (VM runtime spec VM-BR-3, VM-BR-4, VM-MX-9; plan WP1.7,
// extended by WP2.6 with slots and session lifecycle).
//
//   agent VM rf.net mux                      proxy VM rf.net mux
//   guest-opened egress (8080) ──relay──▶ host-opened session stream 100000+slot
//
// The relay accepts only egress streams from agent VMs and forwards only to
// the proxy VM's session stream of that agent's slot (VM-BR-4). Before any
// proxy stream is opened it checks two caps: at most 256 relayed streams in
// all (VM-BR-3), half the proxy VM's 512-stream `rf.net` mux, so sessions
// can never take the streams the proxy needs for its own dialer and
// host-service opens (review R5); and at most 64 per session, so one agent
// cannot use up the relay (VM-MX-9). A refused stream is reset; nothing is
// opened on the proxy side. Half-close passes through both ways; a reset on
// either side resets the other.

import type net from "node:net";
import type { Duplex } from "node:stream";

import { MUX_MAX_STREAMS, MUX_SERVICES, sessionService } from "@runfree/runtime-contracts/vm-mux-frames";

import type { MuxStream } from "../mux.ts";

/** Half the proxy VM's mux: the other half stays for its dialer and host-service opens (review R5). */
export const RELAY_MAX_STREAMS = MUX_MAX_STREAMS / 2;
export const RELAY_SESSION_MAX_STREAMS = 64;

/** The proxy VM's rf.net mux, as the relay uses it. */
export type ProxySessionOpener = Readonly<{ open(service: number): Duplex }>;

export type RelayRefusal = "not-egress" | "detached" | "relay-cap" | "session-cap" | "proxy-refused";

export type EgressRelayOptions = Readonly<{
  proxy: ProxySessionOpener;
  maxStreams?: number;
  perSessionMax?: number;
  onRefused?(slot: number, reason: RelayRefusal, detail?: string): void;
}>;

/** One agent session's attachment to the relay. */
export type RelaySession = Readonly<{
  slot: number;
  /** Pass as the agent rf.net mux's `onOpen`. */
  onGuestOpen(stream: MuxStream): void;
  /** Live relayed streams of this session. */
  readonly live: number;
  /** Cuts the session (SESS-8): every relayed stream is reset, later opens are refused. */
  detach(): void;
}>;

/** A cancellable timer, as `Dialer`'s injected clock makes them. */
export type DrainTimer = (fn: () => void, ms: number) => { cancel(): void };

const realDrainTimer: DrainTimer = (fn, ms) => {
  const timer = setTimeout(fn, ms);
  timer.unref();
  return { cancel: () => clearTimeout(timer) };
};

/** The longest a drained socket waits for its peer's end before it is destroyed. */
export const DRAIN_LINGER_MAX_MS = 30_000;

/**
 * Lingering close of `socket` after the other side of its splice closed
 * cleanly. It is ended, so the bytes still queued for it go out, and what
 * the peer still sends is read and dropped (nothing would forward it). Once
 * the end is written it waits for the peer's own end, then destroys it.
 * Destroying a socket with unread bytes sends a reset, and a reset can make
 * the peer drop the tail it has not read yet (over projectd: an EPIPE there
 * resets the mux stream, and the guest drops what it has not read). Bounded:
 * destroyed after `idleMs` without progress (the queued byte count not going
 * down while draining, no byte from the peer while lingering), and
 * `lingerMaxMs` after the end is written. A cut still destroys it at once.
 *
 * A `net.Socket` only: a `MuxStream` destroyed after `finish` sends a reset.
 */
export function endThenDestroy(
  socket: net.Socket,
  idleMs: number,
  setTimer: DrainTimer = realDrainTimer,
  lingerMaxMs: number = DRAIN_LINGER_MAX_MS,
): void {
  if (socket.destroyed) return;
  let idle: { cancel(): void } | undefined;
  let cap: { cancel(): void } | undefined;
  const destroy = (): void => {
    socket.destroy();
  };
  let lingering = false;
  // Read and drop the peer's bytes from now on: the splice's other side is
  // gone, and a peer blocked on a full window might never read our tail.
  socket.unpipe();
  socket.on("data", () => {
    if (!lingering) return;
    idle?.cancel();
    idle = setTimer(destroy, idleMs);
  });
  // A peer that half-closes while our tail is still queued gets the tail
  // first: `linger` sees the end once the tail is written.
  socket.once("end", () => {
    if (lingering) destroy();
  });
  socket.once("close", () => {
    idle?.cancel();
    cap?.cancel();
  });
  socket.resume();
  const linger = (): void => {
    if (socket.destroyed) return;
    lingering = true;
    idle?.cancel();
    if (socket.readableEnded) {
      destroy();
      return;
    }
    idle = setTimer(destroy, idleMs);
    cap = setTimer(destroy, lingerMaxMs);
  };
  socket.end();
  if (socket.writableFinished) {
    linger();
    return;
  }
  let queued = socket.writableLength;
  const check = (): void => {
    if (socket.destroyed || lingering) return;
    if (socket.writableLength >= queued) {
      destroy();
      return;
    }
    queued = socket.writableLength;
    idle = setTimer(check, idleMs);
  };
  idle = setTimer(check, idleMs);
  socket.once("finish", linger);
}

function cleanlyDone(stream: Duplex): boolean {
  return stream.readableEnded && stream.writableFinished;
}

/** Joins two streams with half-close; a reset or error on one resets the other. */
export function spliceStreams(a: Duplex, b: Duplex, onDone: () => void): void {
  let open = 2;
  const settle = () => {
    open -= 1;
    if (open === 0) onDone();
  };
  for (const [from, to] of [
    [a, b],
    [b, a],
  ] as const) {
    from.pipe(to);
    from.on("error", () => {
      if (!to.destroyed) to.destroy();
    });
    from.once("close", () => {
      if (!cleanlyDone(from) && !to.destroyed) to.destroy();
      settle();
    });
  }
}

export class EgressRelay {
  readonly #o: EgressRelayOptions;
  readonly #maxStreams: number;
  readonly #perSessionMax: number;
  #live = 0;

  constructor(options: EgressRelayOptions) {
    this.#o = options;
    this.#maxStreams = options.maxStreams ?? RELAY_MAX_STREAMS;
    this.#perSessionMax = options.perSessionMax ?? RELAY_SESSION_MAX_STREAMS;
  }

  /** Relayed streams over all sessions. */
  get live(): number {
    return this.#live;
  }

  attach(slot: number): RelaySession {
    const service = sessionService(slot);
    const streams = new Set<Duplex>();
    let detached = false;
    const refuse = (stream: MuxStream, reason: RelayRefusal, detail?: string) => {
      stream.on("error", () => {});
      stream.destroy();
      this.#o.onRefused?.(slot, reason, detail);
    };
    return {
      slot,
      get live() {
        return streams.size;
      },
      onGuestOpen: (stream: MuxStream) => {
        // VM-BR-4: the agent mux already refuses every other open; checked again here, before any proxy open.
        if (stream.opener !== "guest" || stream.service !== MUX_SERVICES.egress) return refuse(stream, "not-egress");
        if (detached) return refuse(stream, "detached");
        if (this.#live >= this.#maxStreams) return refuse(stream, "relay-cap");
        if (streams.size >= this.#perSessionMax) return refuse(stream, "session-cap");
        let upstream: Duplex;
        try {
          upstream = this.#o.proxy.open(service);
        } catch (error) {
          return refuse(stream, "proxy-refused", error instanceof Error ? error.message : String(error));
        }
        this.#live += 1;
        streams.add(stream);
        spliceStreams(stream, upstream, () => {
          this.#live -= 1;
          streams.delete(stream);
        });
      },
      detach: () => {
        detached = true;
        for (const stream of [...streams]) stream.destroy();
      },
    };
  }
}
