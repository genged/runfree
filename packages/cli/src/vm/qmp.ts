// QMP events of one VM (VM runtime spec VM-MX-10, VM-MX-8, VM-CF-3; plan WP2.4).
//
//   QEMU qmp socket (VM folder, 0700) ──greeting──▶ projectd
//                                    ◀─qmp_capabilities──
//                                    ──VSERPORT_CHANGE {id, open}──▶ onPortChange
//
// A guest bridge crash is not seen in-band (spike T10): QEMU reports the
// guest opening or closing a serial port as `VSERPORT_CHANGE` (only for a
// port device with an id, `MUX_PORT_DEVICE_IDS`). The owner then re-syncs
// that port's mux, which resets its streams (VM-MX-11). projectd is the only
// client (VM-MX-8). Events only: the one command sent is the handshake.
//
// The lines come from QEMU, which runs guest-driven code: each is bounded,
// parsed as JSON, and acted on only when it is exactly the event expected.
// A dropped connection is reconnected with a backoff until `close()`.

import net from "node:net";

/** Longest QMP line kept; a longer one drops the connection. */
export const QMP_MAX_LINE_BYTES = 64 * 1024;
const RECONNECT_MIN_MS = 100;
const RECONNECT_MAX_MS = 2_000;

export type QmpSocket = Pick<net.Socket, "on" | "once" | "write" | "destroy" | "setEncoding">;

export type QmpDeps = Readonly<{
  connect(path: string): QmpSocket;
  setTimeout(fn: () => void, ms: number): { cancel(): void };
}>;

export const DEFAULT_QMP_DEPS: QmpDeps = Object.freeze({
  connect: (path: string) => net.connect(path),
  setTimeout: (fn: () => void, ms: number) => {
    const t = setTimeout(fn, ms);
    t.unref();
    return { cancel: () => clearTimeout(t) };
  },
});

export type QmpEvents = Readonly<{
  /** The guest opened or closed the serial port with this device id. */
  onPortChange(id: string, open: boolean): void;
  /** Handshake done on a (new) connection. */
  onReady?(): void;
  log?(line: string): void;
}>;

/** One `VSERPORT_CHANGE` line, or undefined for anything else. */
export function parseVserportChange(line: string): Readonly<{ id: string; open: boolean }> | undefined {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return undefined;
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) return undefined;
  const { event, data } = value as Record<string, unknown>;
  if (event !== "VSERPORT_CHANGE" || data === null || typeof data !== "object" || Array.isArray(data)) return undefined;
  const { id, open } = data as Record<string, unknown>;
  if (typeof id !== "string" || !/^[A-Za-z][A-Za-z0-9._-]{0,63}$/.test(id) || typeof open !== "boolean") return undefined;
  return Object.freeze({ id, open });
}

export class QmpEventClient {
  readonly #path: string;
  readonly #events: QmpEvents;
  readonly #deps: QmpDeps;
  #socket: QmpSocket | undefined;
  #timer: { cancel(): void } | undefined;
  #delay = RECONNECT_MIN_MS;
  #closed = false;

  constructor(path: string, events: QmpEvents, deps: QmpDeps = DEFAULT_QMP_DEPS) {
    this.#path = path;
    this.#events = events;
    this.#deps = deps;
  }

  start(): void {
    if (this.#closed || this.#socket !== undefined) return;
    this.#connect();
  }

  close(): void {
    this.#closed = true;
    this.#timer?.cancel();
    this.#timer = undefined;
    this.#socket?.destroy();
    this.#socket = undefined;
  }

  #connect(): void {
    const socket = this.#deps.connect(this.#path);
    this.#socket = socket;
    socket.setEncoding("utf8");
    let buffer = "";
    let state: "greeting" | "capabilities" | "events" = "greeting";
    socket.on("data", (chunk: string) => {
      buffer += chunk;
      for (let nl = buffer.indexOf("\n"); nl >= 0; nl = buffer.indexOf("\n")) {
        const line = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        if (line === "") continue;
        if (state === "greeting") {
          // {"QMP": {...}}: then the one command.
          if (!line.startsWith('{"QMP"')) return this.#drop(socket, "QMP greeting missing");
          state = "capabilities";
          socket.write('{"execute":"qmp_capabilities"}\n');
          continue;
        }
        if (state === "capabilities") {
          if (line.startsWith('{"return"')) {
            state = "events";
            this.#delay = RECONNECT_MIN_MS;
            this.#events.onReady?.();
          } else if (!line.startsWith('{"event"')) {
            return this.#drop(socket, "QMP handshake refused");
          }
          continue;
        }
        const change = parseVserportChange(line);
        if (change !== undefined) this.#events.onPortChange(change.id, change.open);
      }
      if (buffer.length > QMP_MAX_LINE_BYTES) this.#drop(socket, "QMP line over the limit");
    });
    socket.on("error", () => {});
    socket.once("close", () => this.#onClose(socket));
  }

  #drop(socket: QmpSocket, why: string): void {
    this.#events.log?.(`qmp: ${why}; reconnecting`);
    socket.destroy();
  }

  #onClose(socket: QmpSocket): void {
    if (socket !== this.#socket) return;
    this.#socket = undefined;
    if (this.#closed) return;
    const delay = this.#delay;
    this.#delay = Math.min(this.#delay * 2, RECONNECT_MAX_MS);
    this.#timer = this.#deps.setTimeout(() => {
      this.#timer = undefined;
      if (!this.#closed) this.#connect();
    }, delay);
  }
}
