// Host port forwards held by the project daemon (VM runtime spec D36, VM-PD-3
// `forward`/`unforward`/`listForwards`, §14 ingress rows; plan WP6.5).
//
//   runfree forward / vnc ──▶ projectd `forward {key, hostPort, guestPort, purpose}`
//     fields, live session, purpose clash        ── refusals: nothing bound
//     registered host-service port (HS7, A4)     ── refusal before the bind
//     ─▶ a same-purpose forward on that host port is replaced (closed first)
//     ─▶ listenIngress: 127.0.0.1:hostPort only (checked after the bind)
//          each connection ─▶ an ingress stream on that session's VM ─▶ guest 127.0.0.1:guestPort
//
// A forward ends with its session (the session table calls `endSession`
// before it cuts the session's relay), on `unforward`, and when the daemon
// stops: the listener goes with the process that holds it, so nothing is left
// to reclaim. A connection never moves to another session: the listener keeps
// its session key, and an open for a session that is gone is refused.
//
// `purpose` keeps today's split between `runfree forward` and `runfree vnc`:
// `forward stop` never closes a VNC forward (Docker names its forwarders by
// purpose). Every client of projectd.sock is the user (0700 folder), so the
// table holds no authority beyond what that user already has.

import type { Duplex } from "node:stream";

import { type ProjectdError, projectdError, type ProjectdForward, PROJECTD_FORWARD_PURPOSES, type ProjectdForwardPurpose } from "@runfree/runtime-contracts/projectd-api";

import { type IngressListener, type IngressListenerOptions, IngressPortInUse } from "../ingress.ts";
import { reservedGuestPortRefusal } from "../session-env.ts";

export type ForwardSession = Readonly<{ sessionId: string }>;

export type ForwardTableDeps = Readonly<{
  /** `listenIngress` (binds 127.0.0.1 only). */
  listen(o: IngressListenerOptions): Promise<IngressListener>;
  /** An ingress stream on a live session's VM; rejects when the session is gone or the VM refuses. */
  open(key: string, guestPort: number): Promise<Duplex>;
  /** The live session with this key, or undefined. */
  session(key: string): ForwardSession | undefined;
  /** Why this host port may not be bound (another project's host service, or an unreadable registry); undefined when it may. */
  hostPortRefusal(port: number): string | undefined;
  log(line: string): void;
}>;

type Entry = { readonly forward: ProjectdForward; readonly listener: IngressListener };

const KEY = /^[a-f0-9]{64}$/;

function port(value: unknown): number | undefined {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1 && value <= 65535 ? value : undefined;
}

function purposeOf(value: unknown): ProjectdForwardPurpose | undefined {
  return typeof value === "string" && (PROJECTD_FORWARD_PURPOSES as readonly string[]).includes(value) ? value as ProjectdForwardPurpose : undefined;
}

function unknownField(body: Readonly<Record<string, unknown>>, op: string, allowed: readonly string[]): ProjectdError | undefined {
  for (const field of Object.keys(body)) {
    if (!allowed.includes(field)) return projectdError("bad-request", `${op} has an unknown field ${JSON.stringify(field.slice(0, 64))}`);
  }
  return undefined;
}

export class ForwardTable {
  readonly #d: ForwardTableDeps;
  readonly #byPort = new Map<number, Entry>();
  /** Host ports being bound or closed: one change per port at a time. */
  readonly #busy = new Map<number, Promise<void>>();
  #closed = false;

  constructor(deps: ForwardTableDeps) {
    this.#d = deps;
  }

  /** `forward {key, hostPort, guestPort, purpose}`: every refusal comes before any bind. */
  async forward(body: Readonly<Record<string, unknown>>): Promise<Readonly<Record<string, unknown>>> {
    const unknown = unknownField(body, "forward", ["key", "hostPort", "guestPort", "purpose"]);
    if (unknown) return unknown;
    const { key } = body;
    const hostPort = port(body.hostPort);
    const guestPort = port(body.guestPort);
    const purpose = purposeOf(body.purpose);
    if (typeof key !== "string" || !KEY.test(key)) return projectdError("bad-request", "forward needs a session key");
    if (hostPort === undefined) return projectdError("bad-request", "forward needs a hostPort 1-65535");
    if (guestPort === undefined) return projectdError("bad-request", "forward needs a guestPort 1-65535");
    if (purpose === undefined) return projectdError("bad-request", `forward purpose must be ${PROJECTD_FORWARD_PURPOSES.join(" or ")}`);
    const reserved = reservedGuestPortRefusal(guestPort);
    if (reserved !== undefined) return projectdError("port-refused", reserved);
    if (this.#closed) return projectdError("stopping", "the project daemon is stopping");
    return this.#onPort(hostPort, async () => {
      const session = this.#d.session(key);
      if (session === undefined) return projectdError("unknown-session", "no such live session");
      const existing = this.#byPort.get(hostPort);
      if (existing !== undefined && existing.forward.purpose !== purpose) {
        return projectdError("forward-conflict", `host port ${hostPort} is held by this project's ${existing.forward.purpose} forward; close it first`);
      }
      // HS7 / A4: before any close or bind, so a port another project
      // approved as a host service is never shadowed, not even while a
      // forward of this project is replaced.
      const refusal = this.#d.hostPortRefusal(hostPort);
      if (refusal !== undefined) return projectdError("port-refused", refusal);
      if (existing !== undefined) await this.#close(hostPort, existing, "replaced");
      if (this.#closed || this.#d.session(key) === undefined) return projectdError("unknown-session", "the session ended while its forward was set up");
      let listener: IngressListener;
      try {
        listener = await this.#d.listen({ hostPort, agentPort: guestPort, open: (p) => this.#d.open(key, p) });
      } catch (error) {
        if (error instanceof IngressPortInUse) return projectdError("port-in-use", error.message);
        return projectdError("forward-failed", `could not bind host port ${hostPort}: ${(error as Error).message}`);
      }
      // The session or the daemon may have ended during the bind.
      if (this.#closed || this.#d.session(key) === undefined) {
        await listener.close();
        return projectdError("unknown-session", "the session ended while its forward was set up");
      }
      const forward: ProjectdForward = Object.freeze({ hostPort: listener.port, guestPort, key, sessionId: session.sessionId, purpose });
      this.#byPort.set(hostPort, { forward, listener });
      this.#d.log(`forward ${purpose} 127.0.0.1:${hostPort} -> session ${key.slice(0, 12)} :${guestPort}`);
      return { ok: true, forward };
    });
  }

  /** `unforward {hostPort?, purpose?}`: one host port, or every forward of a purpose (or all). */
  async unforward(body: Readonly<Record<string, unknown>>): Promise<Readonly<Record<string, unknown>>> {
    const unknown = unknownField(body, "unforward", ["hostPort", "purpose"]);
    if (unknown) return unknown;
    const hostPort = body.hostPort === undefined ? undefined : port(body.hostPort);
    if (body.hostPort !== undefined && hostPort === undefined) return projectdError("bad-request", "unforward hostPort must be 1-65535");
    const purpose = body.purpose === undefined ? undefined : purposeOf(body.purpose);
    if (body.purpose !== undefined && purpose === undefined) return projectdError("bad-request", `unforward purpose must be ${PROJECTD_FORWARD_PURPOSES.join(" or ")}`);
    const ports = hostPort !== undefined ? [hostPort] : [...this.#byPort.keys()];
    const closed: number[] = [];
    for (const p of ports) {
      await this.#onPort(p, async () => {
        const entry = this.#byPort.get(p);
        if (entry === undefined || (purpose !== undefined && entry.forward.purpose !== purpose)) return;
        await this.#close(p, entry, "unforward");
        closed.push(p);
      });
    }
    return { ok: true, closed: closed.sort((a, b) => a - b) };
  }

  /** `listForwards {purpose?}`. */
  list(body: Readonly<Record<string, unknown>>): Readonly<Record<string, unknown>> {
    const unknown = unknownField(body, "listForwards", ["purpose"]);
    if (unknown) return unknown;
    const purpose = body.purpose === undefined ? undefined : purposeOf(body.purpose);
    if (body.purpose !== undefined && purpose === undefined) return projectdError("bad-request", `listForwards purpose must be ${PROJECTD_FORWARD_PURPOSES.join(" or ")}`);
    return { ok: true, forwards: this.forwards(purpose) };
  }

  forwards(purpose?: ProjectdForwardPurpose): ProjectdForward[] {
    return [...this.#byPort.values()]
      .map((entry) => entry.forward)
      .filter((f) => purpose === undefined || f.purpose === purpose)
      .sort((a, b) => a.hostPort - b.hostPort);
  }

  /** The session is ending: its forwards go first (before its relay is cut and its VM killed). */
  async endSession(key: string): Promise<void> {
    const ports = [...this.#byPort.entries()].filter(([, e]) => e.forward.key === key).map(([p]) => p);
    await Promise.all(ports.map((p) => this.#onPort(p, async () => {
      const entry = this.#byPort.get(p);
      if (entry !== undefined && entry.forward.key === key) await this.#close(p, entry, "its session ended");
    })));
  }

  /** Daemon stop: no new forward; every listener closed. */
  async closeAll(): Promise<void> {
    this.#closed = true;
    await Promise.all([...this.#byPort.keys()].map((p) => this.#onPort(p, async () => {
      const entry = this.#byPort.get(p);
      if (entry !== undefined) await this.#close(p, entry, "the daemon stopped");
    })));
  }

  async #close(hostPort: number, entry: Entry, why: string): Promise<void> {
    this.#byPort.delete(hostPort);
    await entry.listener.close();
    this.#d.log(`forward ${entry.forward.purpose} 127.0.0.1:${hostPort} closed: ${why}`);
  }

  #onPort<T>(hostPort: number, step: () => Promise<T>): Promise<T> {
    const before = this.#busy.get(hostPort) ?? Promise.resolve();
    const run = before.then(step);
    const settled = run.then(() => undefined, () => undefined);
    this.#busy.set(hostPort, settled);
    void settled.then(() => {
      if (this.#busy.get(hostPort) === settled) this.#busy.delete(hostPort);
    });
    return run;
  }
}
