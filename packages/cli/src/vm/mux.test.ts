import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { Duplex } from "node:stream";

import { afterEach, beforeEach, describe, expect, test } from "vitest";

import {
  encodeMuxFrame,
  encodeMuxSync,
  MUX_HEADER_BYTES,
  MUX_INITIAL_WINDOW_BYTES,
  MUX_SERVICES,
  MUX_SYNC_MAGIC,
  type MuxFrame,
  MuxFrameDecoder,
  type MuxPortName,
  type MuxProtocolError,
  MuxRefusedError,
  type MuxVmKind,
} from "@runfree/runtime-contracts/vm-mux-frames";

import { openExec } from "./exec-client.ts";
import { HostMux, type HostMuxOptions, MuxNotReadyError, type MuxStream, MuxStreamResetError } from "./mux.ts";

const ZERO = Buffer.alloc(16);

// Waits for a fact, never for a time: a fixed sleep before a positive check
// fails under load (the guest's bytes may still be in flight). The timeout
// only stops a hang; it is well above any loaded-host delay and below the
// 30 s test timeout.
async function until(check: () => boolean, what: string, timeoutMs = 15_000): Promise<void> {
  const start = Date.now();
  while (!check()) {
    if (Date.now() - start > timeoutMs) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 2));
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** QEMU's side of one chardev socket, driven as a scripted (possibly hostile) guest bridge. */
class FakeGuest {
  readonly frames: MuxFrame[] = [];
  readonly nonces: Buffer[] = [];
  synced = false;
  echo = true;
  #scan = Buffer.alloc(0);
  #decoder = new MuxFrameDecoder();
  readonly socket: net.Socket;

  constructor(socket: net.Socket) {
    this.socket = socket;
    socket.on("data", (chunk: Buffer) => this.#onData(chunk));
    socket.on("error", () => {});
  }

  #onData(chunk: Buffer): void {
    if (!this.synced) {
      const buf = Buffer.concat([this.#scan, chunk]);
      const at = buf.indexOf(MUX_SYNC_MAGIC);
      if (at < 0 || buf.length - at < 32) {
        this.#scan = at < 0 ? buf.subarray(Math.max(0, buf.length - 15)) : buf.subarray(at);
        return;
      }
      const nonce = Buffer.from(buf.subarray(at + 16, at + 32));
      this.nonces.push(nonce);
      this.#scan = Buffer.alloc(0);
      if (!this.echo) return;
      this.socket.write(Buffer.concat([MUX_SYNC_MAGIC, nonce]));
      this.synced = true;
      this.#decoder = new MuxFrameDecoder();
      const rest = buf.subarray(at + 32);
      if (rest.length > 0) this.#onData(rest);
      return;
    }
    for (const item of this.#decoder.push(chunk)) {
      if (item.type === "sync") {
        this.synced = false;
        this.#onData(this.#decoder.rest());
        return;
      }
      this.frames.push(item);
    }
  }

  send(...frames: MuxFrame[]): void {
    this.socket.write(Buffer.concat(frames.map(encodeMuxFrame)));
  }

  raw(bytes: Buffer): void {
    this.socket.write(bytes);
  }

  /** Frames of one type for one id. */
  of(type: MuxFrame["type"], id?: number): MuxFrame[] {
    return this.frames.filter((f) => f.type === type && (id === undefined || f.id === id));
  }

  dataFor(id: number): Buffer {
    return Buffer.concat(this.of("data", id).map((f) => (f as Extract<MuxFrame, { type: "data" }>).data));
  }
}

type Harness = {
  mux: HostMux;
  guests: FakeGuest[];
  opened: MuxStream[];
  violations: MuxProtocolError[];
  refused: number[];
  linkResets: string[];
  guest(): FakeGuest;
};

let dir: string;
let servers: net.Server[] = [];
let muxes: HostMux[] = [];

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "rf-mux-"));
});

afterEach(async () => {
  for (const m of muxes) m.close();
  for (const s of servers) s.close();
  muxes = [];
  servers = [];
  fs.rmSync(dir, { recursive: true, force: true });
});

async function harness(vm: MuxVmKind, port: MuxPortName, extra: Partial<HostMuxOptions> = {}): Promise<Harness> {
  const sockPath = path.join(dir, `${vm}-${port}.sock`);
  const guests: FakeGuest[] = [];
  const server = net.createServer((s) => guests.push(new FakeGuest(s)));
  servers.push(server);
  await new Promise<void>((r) => server.listen(sockPath, r));
  const h: Harness = {
    mux: undefined as unknown as HostMux,
    guests,
    opened: [],
    violations: [],
    refused: [],
    linkResets: [],
    guest: () => guests[guests.length - 1] as FakeGuest,
  };
  h.mux = new HostMux({
    path: sockPath,
    vm,
    port,
    onOpen: (s) => {
      s.on("error", () => {});
      h.opened.push(s);
    },
    onViolation: (e) => h.violations.push(e),
    onRefused: (v) => h.refused.push(v.id),
    onLinkReset: (r) => h.linkResets.push(r),
    ...extra,
  });
  muxes.push(h.mux);
  h.mux.start();
  await h.mux.whenReady();
  return h;
}

function collect(stream: MuxStream): { data: Buffer[]; ended: boolean; error?: Error } {
  const out: { data: Buffer[]; ended: boolean; error?: Error } = { data: [], ended: false };
  stream.on("data", (d: Buffer) => out.data.push(d));
  stream.on("end", () => {
    out.ended = true;
  });
  stream.on("error", (e) => {
    out.error = e;
  });
  return out;
}

describe("link sync (VM-MX-8, VM-MX-11)", () => {
  test("host sends filler + MAGIC + nonce; frames count only after the guest echoes that nonce", async () => {
    const sockPath = path.join(dir, "s.sock");
    let guest: FakeGuest | undefined;
    const server = net.createServer((s) => {
      guest = new FakeGuest(s);
      guest.echo = false;
    });
    servers.push(server);
    await new Promise<void>((r) => server.listen(sockPath, r));
    const opened: MuxStream[] = [];
    const mux = new HostMux({
      path: sockPath,
      vm: "agent",
      port: "rf.net",
      onOpen: (s) => {
        s.on("error", () => {});
        opened.push(s);
      },
      onViolation: () => {},
    });
    muxes.push(mux);
    mux.start();
    await until(() => (guest?.nonces.length ?? 0) === 1, "host sync");
    expect(mux.state).toBe("syncing");
    const g = guest as FakeGuest;
    // A queued process that does not know the nonce: an echo with another nonce, then frames.
    g.raw(Buffer.concat([MUX_SYNC_MAGIC, Buffer.alloc(16, 9), encodeMuxFrame({ type: "open", id: 1, service: MUX_SERVICES.egress })]));
    await sleep(30);
    expect(mux.state).toBe("syncing");
    expect(opened).toHaveLength(0);
    expect(() => mux.open(MUX_SERVICES.egress)).toThrow(MuxNotReadyError);
    g.raw(Buffer.concat([MUX_SYNC_MAGIC, g.nonces[0] as Buffer, encodeMuxFrame({ type: "open", id: 1, service: MUX_SERVICES.egress })]));
    await mux.whenReady();
    await until(() => opened.length === 1, "open after echo");
  });

  test("a guest sync request (filler + MAGIC + zeros) resets every stream; new streams work after the re-sync", async () => {
    const h = await harness("agent", "rf.ctl");
    const g = h.guest();
    const exec = h.mux.open(MUX_SERVICES.exec);
    const got = collect(exec);
    await until(() => g.of("open").length === 1, "open");
    g.raw(encodeMuxSync(ZERO));
    g.synced = false;
    await until(() => got.error !== undefined, "stream reset");
    expect(got.error).toBeInstanceOf(MuxStreamResetError);
    await h.mux.whenReady();
    // Two or more: on a slow host the 1 s sync retry may resend the same nonce.
    expect(g.nonces.length).toBeGreaterThanOrEqual(2);
    expect(h.linkResets).toEqual(["guest sync request"]);
    const again = h.mux.open(MUX_SERVICES.exec);
    again.on("error", () => {});
    expect(again.id).toBeGreaterThan(exec.id);
    again.write("x");
    await until(() => g.dataFor(again.id).toString() === "x", "data after re-sync");
    expect(h.violations).toHaveLength(0);
  });

  test("link loss: QEMU drops the client → streams reset, host reconnects and re-syncs", async () => {
    const h = await harness("agent", "rf.net");
    const first = h.guest();
    first.send({ type: "open", id: 1, service: MUX_SERVICES.egress });
    await until(() => h.opened.length === 1, "egress open");
    const got = collect(h.opened[0] as MuxStream);
    first.socket.destroy();
    await until(() => got.error !== undefined, "stream reset");
    await until(() => h.guests.length === 2 && h.guest().synced, "reconnect");
    await h.mux.whenReady();
    expect(h.mux.stats.reconnects).toBe(1);
    // The restarted bridge's ids start over.
    h.guest().send({ type: "open", id: 1, service: MUX_SERVICES.egress }, { type: "data", id: 1, data: Buffer.from("hi") });
    await until(() => h.opened.length === 2, "egress open after reconnect");
    const again = collect(h.opened[1] as MuxStream);
    await until(() => Buffer.concat(again.data).toString() === "hi", "data after reconnect");
    expect(h.violations).toHaveLength(0);
  });

  test("resync() (QMP VSERPORT_CHANGE hook) resets streams and syncs again", async () => {
    const h = await harness("agent", "rf.ctl");
    const s = h.mux.open(MUX_SERVICES.exec);
    const got = collect(s);
    h.mux.resync("guest port closed");
    await until(() => got.error !== undefined, "reset");
    await until(() => h.guest().nonces.length >= 2, "second sync");
    await h.mux.whenReady();
    expect(h.mux.state).toBe("ready");
  });
});

/** A chardev whose guest never reads: every write stays queued until `release()`. */
class StalledChardev extends Duplex {
  readonly connecting = false;
  readonly written: Buffer[] = [];
  #held: (() => void)[] = [];
  override _read(): void {}
  override _write(chunk: Buffer, _encoding: BufferEncoding, cb: () => void): void {
    this.written.push(chunk);
    this.#held.push(cb);
  }
  release(): void {
    const held = this.#held;
    this.#held = [];
    for (const cb of held) cb();
  }
}

function nonceOf(n: number): Buffer {
  const b = Buffer.alloc(16, 0xaa);
  b.writeUInt32BE(n, 0);
  return b;
}

describe("guest sync request storm (review R2, VM-MX-9)", () => {
  test("a 64 KiB chunk of sync requests queues at most one sync; the owed sync goes out with the newest nonce once the queue drains", async () => {
    const chardev = new StalledChardev();
    let n = 0;
    const mux = new HostMux({
      path: "/unused",
      vm: "proxy",
      port: "rf.net",
      approvedHostServices: () => new Set(),
      onOpen: () => {},
      onViolation: () => {},
      deps: {
        connect: () => chardev,
        nonce: () => {
          n += 1;
          return nonceOf(n);
        },
        setTimeout: () => undefined,
        clearTimeout: () => {},
      },
    });
    muxes.push(mux);
    mux.start();
    const one = encodeMuxSync(nonceOf(1)).length;
    expect(chardev.writableLength).toBe(one);
    const request = Buffer.concat([MUX_SYNC_MAGIC, ZERO]);
    chardev.push(Buffer.concat(Array.from({ length: 2048 }, () => request)));
    await until(() => mux.stats.guestSyncRequests === 2048, "every request read");
    // Before the fix: 2049 queued syncs, about 134 MB, for this one chunk.
    expect(chardev.writableLength).toBe(one);
    expect(chardev.written).toHaveLength(1);
    chardev.release();
    await until(() => chardev.written.length === 2, "the owed sync on drain");
    const last = chardev.written[1] as Buffer;
    expect(last.subarray(last.length - 16)).toEqual(nonceOf(n));
    // The guest reads the owed sync and echoes it.
    chardev.release();
    chardev.push(Buffer.concat([MUX_SYNC_MAGIC, nonceOf(n)]));
    await mux.whenReady();
  });
});

describe("who may open what, before any forward (VM-MX-5, SEC-1, SEC-2)", () => {
  const cases: [MuxVmKind, MuxPortName, number[]][] = [
    ["agent", "rf.net", [MUX_SERVICES.exec, MUX_SERVICES.ingress, MUX_SERVICES.control, MUX_SERVICES.dialer, 100_001, 200_443, 0]],
    ["agent", "rf.ctl", [MUX_SERVICES.exec, MUX_SERVICES.ingress, MUX_SERVICES.egress, MUX_SERVICES.control]],
    ["proxy", "rf.ctl", [MUX_SERVICES.control, MUX_SERVICES.exec]],
    ["proxy", "rf.net", [100_001, 104_096, MUX_SERVICES.control, MUX_SERVICES.exec, MUX_SERVICES.egress, 200_080]],
  ];
  for (const [vm, port, services] of cases) {
    test(`${vm} ${port}: every forbidden guest open gets RST and onOpen is never called`, async () => {
      const h = await harness(vm, port, vm === "proxy" && port === "rf.net" ? { approvedHostServices: () => new Set([8443]) } : {});
      const g = h.guest();
      const ids = services.map((_, i) => 2 * i + 1);
      g.send(...services.map((service, i) => ({ type: "open" as const, id: ids[i] as number, service })));
      // Data the guest sends right after its refused open is dropped, never forwarded.
      g.send({ type: "data", id: 1, data: Buffer.from("payload") });
      await until(() => g.of("rst").length === services.length, "resets");
      expect(g.of("rst").map((f) => f.id)).toEqual(ids);
      expect(h.opened).toHaveLength(0);
      expect(h.refused).toEqual(ids);
      expect(h.mux.liveStreams).toBe(0);
      expect(h.violations).toHaveLength(0);
    });
  }

  test("proxy rf.net: dialer and approved host services reach onOpen; approval is read at OPEN time", async () => {
    const approved = new Set<number>();
    const h = await harness("proxy", "rf.net", { approvedHostServices: () => approved });
    const g = h.guest();
    g.send({ type: "open", id: 1, service: MUX_SERVICES.dialer }, { type: "open", id: 3, service: 208_443 });
    await until(() => h.opened.length === 1 && g.of("rst").length === 1, "dialer open, host service refused");
    approved.add(8443);
    g.send({ type: "open", id: 5, service: 208_443 });
    await until(() => h.opened.length === 2, "host service open");
    expect(h.opened.map((s) => s.service)).toEqual([MUX_SERVICES.dialer, 208_443]);
  });

  test("the host itself cannot open outside the table", async () => {
    const h = await harness("agent", "rf.net");
    expect(() => h.mux.open(MUX_SERVICES.exec)).toThrow(MuxRefusedError);
    expect(() => h.mux.open(MUX_SERVICES.egress)).toThrow(MuxRefusedError);
    await sleep(20);
    expect(h.guest().frames).toHaveLength(0);
  });

  test("a proxy rf.net mux without the approved set is refused at construction", () => {
    expect(() => new HostMux({ path: "/x", vm: "proxy", port: "rf.net", onOpen: () => {}, onViolation: () => {} })).toThrow(/approved/);
  });
});

describe("protocol violations close the mux and stop the VM (VM-MX-2)", () => {
  const header = (id: number, type: number, length: number) => {
    const b = Buffer.alloc(MUX_HEADER_BYTES);
    b.writeUInt32BE(id, 0);
    b[4] = type;
    b.writeUIntBE(length, 5, 3);
    return b;
  };
  const cases: [string, (g: FakeGuest) => void, string][] = [
    ["oversize header, no payload sent", (g) => g.raw(header(201, 2, 65537)), "oversize"],
    ["unknown frame type", (g) => g.raw(header(201, 9, 0)), "unknown-type"],
    ["malformed OPEN", (g) => g.raw(header(201, 1, 3)), "malformed"],
    [
      "credit overrun",
      (g) =>
        g.send(
          { type: "open", id: 201, service: MUX_SERVICES.egress },
          { type: "data", id: 201, data: Buffer.alloc(MUX_INITIAL_WINDOW_BYTES) },
          { type: "data", id: 201, data: Buffer.alloc(1) },
        ),
      "credit-overrun",
    ],
    ["duplicate live id", (g) => g.send({ type: "open", id: 201, service: MUX_SERVICES.egress }, { type: "open", id: 201, service: MUX_SERVICES.egress }), "duplicate-id"],
    ["CREDIT over the largest window", (g) => g.send({ type: "open", id: 201, service: MUX_SERVICES.egress }, { type: "credit", id: 201, credit: 262_144 }), "bad-credit"],
    ["DATA after FIN", (g) => g.send({ type: "open", id: 201, service: MUX_SERVICES.egress }, { type: "fin", id: 201 }, { type: "data", id: 201, data: Buffer.from("x") }), "after-fin"],
  ];
  for (const [name, hostile, code] of cases) {
    test(`${name} → violation ${code}, streams reset, no reconnect`, async () => {
      const h = await harness("agent", "rf.net");
      const g = h.guest();
      g.send({ type: "open", id: 101, service: MUX_SERVICES.egress });
      await until(() => h.opened.length === 1, "first stream");
      const live = collect(h.opened[0] as MuxStream);
      hostile(g);
      await until(() => h.violations.length === 1, "violation");
      expect(h.violations[0]?.code).toBe(code);
      expect(h.mux.state).toBe("violated");
      await until(() => live.error !== undefined, "live stream reset");
      await sleep(150);
      expect(h.guests).toHaveLength(1);
      await expect(h.mux.whenReady()).rejects.toThrow(MuxNotReadyError);
      expect(() => h.mux.open(MUX_SERVICES.egress)).toThrow(MuxNotReadyError);
    });
  }
});

describe("stream cap (VM-BR-3)", () => {
  test("513th open is reset at once; the mux keeps serving", async () => {
    const h = await harness("agent", "rf.net");
    const g = h.guest();
    const frames: MuxFrame[] = [];
    for (let i = 0; i < 513; i += 1) frames.push({ type: "open", id: 2 * i + 1, service: MUX_SERVICES.egress });
    g.send(...frames);
    await until(() => h.opened.length === 512 && g.of("rst").length === 1, "cap");
    expect(g.of("rst")[0]?.id).toBe(1025);
    expect(h.mux.liveStreams).toBe(512);
    (h.opened[0] as MuxStream).destroy();
    await until(() => g.of("rst").length === 2, "local reset frees a slot");
    g.send({ type: "open", id: 1027, service: MUX_SERVICES.egress });
    await until(() => h.opened.length === 513, "open after a slot freed");
    expect(h.violations).toHaveLength(0);
  });
});

describe("flow control and half-close (VM-MX-1, VM-MX-4)", () => {
  test("credit goes back only for consumed bytes; the window grows while the consumer keeps up", async () => {
    const h = await harness("agent", "rf.net");
    const g = h.guest();
    g.send({ type: "open", id: 1, service: MUX_SERVICES.egress }, { type: "data", id: 1, data: Buffer.alloc(MUX_INITIAL_WINDOW_BYTES, 1) });
    await until(() => h.opened.length === 1, "open");
    const s = h.opened[0] as MuxStream;
    // The OPEN can arrive in an earlier read than the 32 KiB DATA after it.
    await until(() => s.inboxBytes === MUX_INITIAL_WINDOW_BYTES, "the whole window in the inbox");
    expect(g.of("credit", 1)).toHaveLength(0);
    const got = collect(s);
    await until(() => g.of("credit", 1).length > 0, "credit");
    const total = g.of("credit", 1).reduce((n, f) => n + (f as Extract<MuxFrame, { type: "credit" }>).credit, 0);
    expect(total).toBeGreaterThan(MUX_INITIAL_WINDOW_BYTES);
    expect(Buffer.concat(got.data).length).toBe(MUX_INITIAL_WINDOW_BYTES);
  });

  test("head of line: a stalled stream does not block another stream, either way", async () => {
    const h = await harness("agent", "rf.ctl");
    const g = h.guest();
    const stalled = h.mux.open(MUX_SERVICES.exec);
    const other = h.mux.open(MUX_SERVICES.exec);
    stalled.on("error", () => {});
    // Host → guest: the guest grants no credit on `stalled`, so its 1 MiB write waits at the window.
    stalled.write(Buffer.alloc(1024 * 1024, 7));
    other.write(Buffer.from("ping"));
    await until(() => g.dataFor(other.id).toString() === "ping", "other stream's data");
    expect(g.dataFor(stalled.id).length).toBe(MUX_INITIAL_WINDOW_BYTES);
    // Guest → host: nobody reads `stalled`; the guest fills its window, then `other` still flows.
    g.send({ type: "data", id: stalled.id, data: Buffer.alloc(MUX_INITIAL_WINDOW_BYTES) }, { type: "data", id: other.id, data: Buffer.from("pong") });
    const got = collect(other);
    await until(() => Buffer.concat(got.data).toString() === "pong", "other stream's reply");
    expect(stalled.inboxBytes).toBe(MUX_INITIAL_WINDOW_BYTES);
    // Credit for `stalled` releases its pending write.
    g.send({ type: "credit", id: stalled.id, credit: MUX_INITIAL_WINDOW_BYTES });
    await until(() => g.dataFor(stalled.id).length === 2 * MUX_INITIAL_WINDOW_BYTES, "stalled stream resumes");
  });

  test("guest ends first: host reads the end and still writes, then ends", async () => {
    const h = await harness("agent", "rf.net");
    const g = h.guest();
    g.send({ type: "open", id: 1, service: MUX_SERVICES.egress }, { type: "data", id: 1, data: Buffer.from("request") }, { type: "fin", id: 1 });
    await until(() => h.opened.length === 1, "open");
    const s = h.opened[0] as MuxStream;
    const got = collect(s);
    await until(() => got.ended, "end");
    expect(Buffer.concat(got.data).toString()).toBe("request");
    s.end("reply");
    await until(() => g.of("fin", 1).length === 1, "host FIN");
    expect(g.dataFor(1).toString()).toBe("reply");
    expect(g.of("rst")).toHaveLength(0);
    await until(() => s.destroyed, "auto destroy");
    expect(h.mux.liveStreams).toBe(0);
    expect(g.of("rst")).toHaveLength(0);
  });

  test("host ends first: the guest half stays open", async () => {
    const h = await harness("agent", "rf.ctl");
    const g = h.guest();
    const s = h.mux.open(MUX_SERVICES.exec);
    const got = collect(s);
    s.end("stdin");
    await until(() => g.of("fin", s.id).length === 1, "host FIN");
    g.send({ type: "data", id: s.id, data: Buffer.from("still talking") }, { type: "fin", id: s.id });
    await until(() => got.ended, "guest end");
    expect(Buffer.concat(got.data).toString()).toBe("still talking");
    expect(g.of("rst")).toHaveLength(0);
  });

  test("guest RST destroys the stream with MuxStreamResetError; host destroy sends RST", async () => {
    const h = await harness("agent", "rf.ctl");
    const g = h.guest();
    const a = h.mux.open(MUX_SERVICES.exec);
    const b = h.mux.open(MUX_SERVICES.ingress);
    const gotA = collect(a);
    g.send({ type: "rst", id: a.id });
    await until(() => gotA.error !== undefined, "reset");
    expect(gotA.error).toBeInstanceOf(MuxStreamResetError);
    expect(g.of("rst", a.id)).toHaveLength(0);
    b.destroy();
    await until(() => g.of("rst", b.id).length === 1, "host RST");
    expect(h.mux.liveStreams).toBe(0);
  });
});

describe("exec over the mux", () => {
  test("the exec client runs on a host-opened exec stream", async () => {
    const h = await harness("agent", "rf.ctl");
    const g = h.guest();
    const stream = h.mux.open(MUX_SERVICES.exec);
    const output: Buffer[] = [];
    const channel = openExec(
      stream,
      { argv: ["true"], uid: 1000, gid: 1000, cwd: "/workspace", env: {} },
      { tty: false, stdout: { write: (b: Buffer) => output.push(b) > 0 }, stderr: { write: () => true } },
    );
    await until(() => g.dataFor(stream.id).length > 5, "S frame");
    expect(g.dataFor(stream.id)[0]).toBe("S".charCodeAt(0));
    // O "ok", X 0, FIN: the guest bridge's reply.
    const reply = Buffer.from([0x4f, 0, 0, 0, 2, 0x6f, 0x6b, 0x58, 0, 0, 0, 4, 0, 0, 0, 0]);
    g.send({ type: "data", id: stream.id, data: reply }, { type: "fin", id: stream.id });
    expect(await channel.exit).toEqual({ kind: "exited", status: 0 });
    expect(Buffer.concat(output).toString()).toBe("ok");
  });
});
