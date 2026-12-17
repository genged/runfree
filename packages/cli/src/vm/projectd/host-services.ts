// Host services on the VM backend (VM runtime spec §11 VM-HS-1, VM-HS-2,
// SEC-6; plan WP2.5).
//
//   proxy VM 127.2.0.1:P ─ guest-opened stream 200000+P ─ projectd ─▶ host 127.0.0.1:P
//
// The proxy VM's rf.net mux asks `approvedPorts()` on every OPEN and resets
// a stream for an unapproved port before `onGuestOpen` runs (VM-MX-5). This
// module checks the port again, then connects only to host `127.0.0.1:P`.
// There is no host listener at all: a port that is not in the active policy
// gets no `connect` (SEC-6). The proxy's own host-service check (name, port,
// session) stays as today, so this is the second of two cuts.
//
// Limits (VM-HS-1): at most 64 concurrent connections per port, pending ones
// included; 5 s connect timeout. Removing a port from the policy stops new
// streams and closes its open connections (VM-HS-2).

import net from "node:net";
import type { Duplex } from "node:stream";

import type { HostServicesJson } from "@runfree/runtime-contracts/host-services";
import { hostServicePortOf } from "@runfree/runtime-contracts/vm-mux-frames";

import type { MuxStream } from "../mux.ts";
import { spliceStreams } from "./relay.ts";

export const HOST_SERVICE_LOOPBACK = "127.0.0.1";
export const HOST_SERVICE_MAX_PER_PORT = 64;
export const HOST_SERVICE_CONNECT_TIMEOUT_MS = 5_000;

/** The approved host ports of an effective policy's `hostServices`. */
export function approvedHostServicePorts(hostServices: Readonly<HostServicesJson>): ReadonlySet<number> {
  const ports = new Set<number>();
  for (const entry of Object.values(hostServices)) {
    if (entry.target === "host-loopback" && Number.isInteger(entry.port) && entry.port >= 1 && entry.port <= 65535) ports.add(entry.port);
  }
  return ports;
}

export type HostServiceRefusal = "not-host-service" | "not-approved" | "port-cap" | "connect-failed" | "connect-timeout" | "closed";

export type HostServiceDeps = Readonly<{
  /** Connects to host `127.0.0.1:port`; the only network call here. */
  connect(host: typeof HOST_SERVICE_LOOPBACK, port: number): net.Socket;
  setTimeout(fn: () => void, ms: number): { cancel(): void };
}>;

export const DEFAULT_HOST_SERVICE_DEPS: HostServiceDeps = Object.freeze({
  connect: (host: typeof HOST_SERVICE_LOOPBACK, port: number) => net.connect({ host, port, noDelay: true }),
  setTimeout: (fn: () => void, ms: number) => {
    const t = setTimeout(fn, ms);
    t.unref?.();
    return { cancel: () => clearTimeout(t) };
  },
});

export type HostServicesOptions = Readonly<{
  deps?: HostServiceDeps;
  maxPerPort?: number;
  connectTimeoutMs?: number;
  onRefused?(port: number | undefined, reason: HostServiceRefusal, detail?: string): void;
}>;

type GuestStream = Duplex & Pick<MuxStream, "service" | "opener">;

export class HostServices {
  readonly #deps: HostServiceDeps;
  readonly #maxPerPort: number;
  readonly #connectTimeoutMs: number;
  readonly #onRefused: NonNullable<HostServicesOptions["onRefused"]>;
  #approved: ReadonlySet<number> = new Set();
  /** Live and pending connections by port: the guest stream and its host socket. */
  readonly #live = new Map<number, Set<{ stream: Duplex; socket: net.Socket }>>();
  #closed = false;

  constructor(options: HostServicesOptions = {}) {
    this.#deps = options.deps ?? DEFAULT_HOST_SERVICE_DEPS;
    this.#maxPerPort = options.maxPerPort ?? HOST_SERVICE_MAX_PER_PORT;
    this.#connectTimeoutMs = options.connectTimeoutMs ?? HOST_SERVICE_CONNECT_TIMEOUT_MS;
    this.#onRefused = options.onRefused ?? (() => {});
  }

  /** Pass as the proxy VM rf.net mux's `approvedHostServices`. */
  readonly approvedPorts = (): ReadonlySet<number> => this.#approved;

  /** Open and pending connections to `port`. */
  live(port: number): number {
    return this.#live.get(port)?.size ?? 0;
  }

  /**
   * Replaces the approved ports and closes every connection to a removed
   * port before returning the count (VM-HS-2).
   */
  setApproved(ports: Iterable<number>): number {
    const next = new Set<number>();
    for (const port of ports) {
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error(`bad host-service port ${port}`);
      next.add(port);
    }
    this.#approved = next;
    let cut = 0;
    for (const port of [...this.#live.keys()]) if (!next.has(port)) cut += this.#closePort(port);
    return cut;
  }

  /** Stops every connection and refuses new ones. */
  close(): void {
    this.#closed = true;
    this.#approved = new Set();
    for (const port of [...this.#live.keys()]) this.#closePort(port);
  }

  /** A guest-opened host-service stream from the proxy VM's rf.net mux. */
  onGuestOpen(stream: GuestStream): void {
    stream.on("error", () => {});
    const port = stream.opener === "guest" ? hostServicePortOf(stream.service) : undefined;
    const refusal: HostServiceRefusal | undefined =
      port === undefined ? "not-host-service" : this.#closed ? "closed" : !this.#approved.has(port) ? "not-approved" : (this.#live.get(port)?.size ?? 0) >= this.#maxPerPort ? "port-cap" : undefined;
    if (port === undefined || refusal !== undefined) {
      this.#refuse(stream, port, refusal ?? "not-host-service");
      return;
    }
    let conns = this.#live.get(port);
    if (!conns) {
      conns = new Set();
      this.#live.set(port, conns);
    }

    const socket = this.#deps.connect(HOST_SERVICE_LOOPBACK, port);
    const conn = { stream, socket };
    conns.add(conn);
    const forget = () => {
      const set = this.#live.get(port);
      if (!set?.delete(conn)) return;
      if (set.size === 0) this.#live.delete(port);
    };
    let settled = false;
    const fail = (reason: HostServiceRefusal, detail?: string) => {
      if (settled) return;
      settled = true;
      timer.cancel();
      forget();
      socket.destroy();
      this.#refuse(stream, port, reason, detail);
    };
    const timer = this.#deps.setTimeout(() => fail("connect-timeout"), this.#connectTimeoutMs);
    socket.once("error", (error: Error) => fail("connect-failed", error.message));
    socket.once("close", () => fail("connect-failed", "closed"));
    stream.once("close", () => {
      if (settled) return;
      settled = true;
      timer.cancel();
      forget();
      socket.destroy();
    });
    socket.once("connect", () => {
      if (settled) return;
      settled = true;
      timer.cancel();
      socket.on("error", () => {});
      spliceStreams(stream, socket, forget);
    });
  }

  #closePort(port: number): number {
    const conns = this.#live.get(port);
    if (!conns) return 0;
    this.#live.delete(port);
    for (const { stream, socket } of conns) {
      socket.destroy();
      stream.destroy();
    }
    return conns.size;
  }

  #refuse(stream: Duplex, port: number | undefined, reason: HostServiceRefusal, detail?: string): void {
    if (!stream.destroyed) stream.destroy();
    this.#onRefused(port, reason, detail);
  }
}
