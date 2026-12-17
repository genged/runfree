import net from "node:net";
import { Duplex } from "node:stream";

import { afterEach, describe, expect, test } from "vitest";

import { hostServiceService, MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";

import { approvedHostServicePorts, HOST_SERVICE_MAX_PER_PORT, HostServices, type HostServiceRefusal } from "./host-services.ts";

class End extends Duplex {
  peer!: End;
  received: Buffer[] = [];
  constructor() {
    super({ allowHalfOpen: true });
  }
  override _read(): void {}
  override _write(chunk: Buffer, _e: BufferEncoding, cb: () => void): void {
    if (!this.peer.destroyed) this.peer.push(chunk);
    cb();
  }
  override _final(cb: () => void): void {
    if (!this.peer.destroyed) this.peer.push(null);
    cb();
  }
  override _destroy(error: Error | null, cb: (error?: Error | null) => void): void {
    if (!this.peer.destroyed) this.peer.destroy();
    cb(error);
  }
}

function pipePair(): [End, End] {
  const a = new End();
  const b = new End();
  a.peer = b;
  b.peer = a;
  for (const e of [a, b]) e.on("error", () => {});
  b.on("data", (d: Buffer) => b.received.push(d));
  return [a, b];
}

async function settle(rounds = 10): Promise<void> {
  for (let i = 0; i < rounds; i++) await new Promise((r) => setImmediate(r));
}

function harness(autoConnect = true) {
  const connects: Array<{ host: string; port: number; socket: End; server: End }> = [];
  const refusals: Array<[number | undefined, HostServiceRefusal]> = [];
  const timers: Array<{ fn: () => void; ms: number; live: boolean }> = [];
  const hs = new HostServices({
    onRefused: (port, reason) => refusals.push([port, reason]),
    deps: {
      connect: (host, port) => {
        const [socket, server] = pipePair();
        connects.push({ host, port, socket, server });
        if (autoConnect) queueMicrotask(() => socket.emit("connect"));
        return socket as unknown as net.Socket;
      },
      setTimeout: (fn, ms) => {
        const t = { fn, ms, live: true };
        timers.push(t);
        return {
          cancel: () => {
            t.live = false;
          },
        };
      },
    },
  });
  /** A guest-opened stream: host-services sees `stream`, the test drives `guest`. */
  const open = (service: number, opener: "guest" | "host" = "guest") => {
    const [stream, guest] = pipePair();
    Object.assign(stream, { service, opener });
    hs.onGuestOpen(stream as unknown as Parameters<HostServices["onGuestOpen"]>[0]);
    return { stream, guest };
  };
  return { hs, connects, refusals, timers, open };
}

describe("host services (VM-HS-1, VM-HS-2, SEC-6)", () => {
  test("a port not in the active policy gets no connect", async () => {
    const h = harness();
    h.hs.setApproved([5432]);
    const { stream } = h.open(hostServiceService(6379));
    await settle();
    expect(stream.destroyed).toBe(true);
    expect(h.connects).toEqual([]);
    expect(h.refusals).toEqual([[6379, "not-approved"]]);
    expect(h.hs.approvedPorts().has(6379)).toBe(false);
  });

  test("a non-host-service or host-opened stream gets no connect", async () => {
    const h = harness();
    h.hs.setApproved([5432]);
    h.open(MUX_SERVICES.dialer);
    h.open(MUX_SERVICES.egress);
    h.open(hostServiceService(5432), "host");
    await settle();
    expect(h.connects).toEqual([]);
    expect(h.refusals.map(([, r]) => r)).toEqual(["not-host-service", "not-host-service", "not-host-service"]);
  });

  test("an approved port connects to host 127.0.0.1:P only and splices both ways", async () => {
    const h = harness();
    h.hs.setApproved(approvedHostServicePorts({ db: { target: "host-loopback", port: 5432 } }));
    const { guest } = h.open(hostServiceService(5432));
    await settle();
    expect(h.connects.map((c) => [c.host, c.port])).toEqual([["127.0.0.1", 5432]]);
    guest.write("ping");
    h.connects[0].server.write("pong");
    await settle();
    expect(Buffer.concat(h.connects[0].server.received).toString()).toBe("ping");
    expect(Buffer.concat(guest.received).toString()).toBe("pong");
    expect(h.hs.live(5432)).toBe(1);
  });

  test("at most 64 connections per port, pending ones included; other ports unaffected", async () => {
    const h = harness(false);
    h.hs.setApproved([5432, 6379]);
    for (let i = 0; i < HOST_SERVICE_MAX_PER_PORT; i++) h.open(hostServiceService(5432));
    const over = h.open(hostServiceService(5432));
    h.open(hostServiceService(6379));
    await settle();
    expect(over.stream.destroyed).toBe(true);
    expect(h.connects.filter((c) => c.port === 5432)).toHaveLength(64);
    expect(h.connects.filter((c) => c.port === 6379)).toHaveLength(1);
    expect(h.refusals).toEqual([[5432, "port-cap"]]);
  });

  test("connect timeout (5 s) resets the stream and destroys the socket", async () => {
    const h = harness(false);
    h.hs.setApproved([5432]);
    const { stream } = h.open(hostServiceService(5432));
    expect(h.timers.map((t) => t.ms)).toEqual([5_000]);
    h.timers[0].fn();
    await settle();
    expect(stream.destroyed).toBe(true);
    expect(h.connects[0].socket.destroyed).toBe(true);
    expect(h.hs.live(5432)).toBe(0);
    expect(h.refusals).toEqual([[5432, "connect-timeout"]]);
  });

  test("removal stops new streams and closes open ones, other ports stay", async () => {
    const h = harness();
    h.hs.setApproved([5432, 6379]);
    const a = h.open(hostServiceService(5432));
    const b = h.open(hostServiceService(6379));
    await settle();
    expect(h.hs.setApproved([6379])).toBe(1);
    await settle();
    expect(a.stream.destroyed).toBe(true);
    expect(h.connects[0].socket.destroyed).toBe(true);
    expect(b.stream.destroyed).toBe(false);
    h.open(hostServiceService(5432));
    await settle();
    expect(h.connects).toHaveLength(2);
    expect(h.refusals).toEqual([[5432, "not-approved"]]);
  });

  test("a stream closed by the guest frees its slot", async () => {
    const h = harness();
    h.hs.setApproved([5432]);
    const { guest } = h.open(hostServiceService(5432));
    await settle();
    guest.destroy();
    await settle();
    expect(h.hs.live(5432)).toBe(0);
  });

  test("setApproved refuses ports outside 1..65535", () => {
    const h = harness();
    expect(() => h.hs.setApproved([0])).toThrow();
    expect(() => h.hs.setApproved([65536])).toThrow();
  });
});

describe("host services: live smoke against a local server", () => {
  const servers: net.Server[] = [];
  afterEach(() => {
    for (const s of servers.splice(0)) s.close();
  });

  test("bytes reach a real 127.0.0.1 listener; removal cuts the live connection", async () => {
    const server = net.createServer((s) => s.on("data", (d) => s.write(`echo:${d.toString()}`)).on("error", () => {}));
    servers.push(server);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const port = (server.address() as net.AddressInfo).port;
    const hs = new HostServices();
    hs.setApproved([port]);
    const [stream, guest] = pipePair();
    Object.assign(stream, { service: hostServiceService(port), opener: "guest" });
    hs.onGuestOpen(stream as unknown as Parameters<HostServices["onGuestOpen"]>[0]);
    guest.write("hi");
    const start = Date.now();
    while (Buffer.concat(guest.received).toString() !== "echo:hi" && Date.now() - start < 2_000) await new Promise((r) => setTimeout(r, 5));
    expect(Buffer.concat(guest.received).toString()).toBe("echo:hi");
    expect(hs.setApproved([])).toBe(1);
    expect(stream.destroyed).toBe(true);
  });
});
