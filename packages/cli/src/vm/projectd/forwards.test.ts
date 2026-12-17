// projectd host forwards (spec D36, VM-PD-3; plan WP6.5). Refusals come
// before any bind: the listener fake records every bind it was asked for.

import net from "node:net";
import { Duplex } from "node:stream";

import { describe, expect, test } from "vitest";

import { secondLoopbackIsLocal } from "../../../../../tests/support/loopback.ts";

import { type IngressListener, type IngressListenerOptions, IngressPortInUse, listenIngress } from "../ingress.ts";
import { ForwardTable, type ForwardTableDeps } from "./forwards.ts";

const KEY_A = "a".repeat(64);
const KEY_B = "b".repeat(64);

function fakeTable(o: { live?: Set<string>; refuse?: Set<number>; inUse?: Set<number> } = {}) {
  const live = o.live ?? new Set([KEY_A, KEY_B]);
  const binds: number[] = [];
  const closes: number[] = [];
  const opens: Array<{ key: string; port: number }> = [];
  const deps: ForwardTableDeps = {
    listen: async (x: IngressListenerOptions): Promise<IngressListener> => {
      binds.push(x.hostPort);
      if (o.inUse?.has(x.hostPort)) throw new IngressPortInUse(x.hostPort);
      return { host: "127.0.0.1", port: x.hostPort, agentPort: x.agentPort, connections: () => 0, close: async () => void closes.push(x.hostPort) };
    },
    open: async (key, port) => {
      opens.push({ key, port });
      return new Duplex({ read() {}, write(_c, _e, cb) { cb(); } });
    },
    session: (key) => (live.has(key) ? { sessionId: `rf-20261125-${key.slice(0, 6)}` } : undefined),
    hostPortRefusal: (port) => (o.refuse?.has(port) ? `port ${port} is already approved as a host service for the project at /other` : undefined),
    log: () => undefined,
  };
  return { table: new ForwardTable(deps), binds, closes, opens, live };
}

describe("ForwardTable", () => {
  test("a registered host-service port is refused before any bind or close", async () => {
    const t = fakeTable({ refuse: new Set([5432]) });
    const reply = await t.table.forward({ key: KEY_A, hostPort: 5432, guestPort: 5432, purpose: "port" });
    expect(reply).toMatchObject({ ok: false, code: "port-refused" });
    expect(String(reply.message)).toContain("host service");
    expect(t.binds).toEqual([]);
    // Reclaim: another host port forwards as usual.
    expect(await t.table.forward({ key: KEY_A, hostPort: 15432, guestPort: 5432, purpose: "port" })).toMatchObject({ ok: true });
    expect(t.binds).toEqual([15432]);
  });

  test("a registered port refusal keeps an existing forward on that port open (no close before the check)", async () => {
    const refuse = new Set<number>();
    const t = fakeTable({ refuse });
    await t.table.forward({ key: KEY_A, hostPort: 3000, guestPort: 3000, purpose: "port" });
    refuse.add(3000);
    expect(await t.table.forward({ key: KEY_A, hostPort: 3000, guestPort: 4000, purpose: "port" })).toMatchObject({ ok: false, code: "port-refused" });
    expect(t.closes).toEqual([]);
    expect(t.table.forwards().map((f) => f.guestPort)).toEqual([3000]);
  });

  test("review L1: Runfree's own guest proxy port (61080) is never a forward target, refused before the bind", async () => {
    const t = fakeTable();
    expect(await t.table.forward({ key: KEY_A, hostPort: 3000, guestPort: 61080, purpose: "port" })).toMatchObject({ ok: false, code: "port-refused" });
    expect(t.binds).toEqual([]);
  });

  test("a session that is not live is refused before the bind", async () => {
    const t = fakeTable({ live: new Set() });
    expect(await t.table.forward({ key: KEY_A, hostPort: 3000, guestPort: 3000, purpose: "port" })).toMatchObject({ ok: false, code: "unknown-session" });
    expect(t.binds).toEqual([]);
  });

  test.each([
    [{ key: "x", hostPort: 1, guestPort: 1, purpose: "port" }, "session key"],
    [{ key: KEY_A, hostPort: 0, guestPort: 1, purpose: "port" }, "hostPort"],
    [{ key: KEY_A, hostPort: 1, guestPort: 70000, purpose: "port" }, "guestPort"],
    [{ key: KEY_A, hostPort: 1, guestPort: 1, purpose: "mcp" }, "purpose"],
    [{ key: KEY_A, hostPort: 1, guestPort: 1, purpose: "port", host: "0.0.0.0" }, "unknown field"],
  ])("a bad body %j is refused before the bind", async (body, text) => {
    const t = fakeTable();
    const reply = await t.table.forward(body);
    expect(reply).toMatchObject({ ok: false, code: "bad-request" });
    expect(String(reply.message)).toContain(text);
    expect(t.binds).toEqual([]);
  });

  test("a forward ends with its session; the other session's forward stays", async () => {
    const t = fakeTable();
    await t.table.forward({ key: KEY_A, hostPort: 3000, guestPort: 3000, purpose: "port" });
    await t.table.forward({ key: KEY_B, hostPort: 3001, guestPort: 3000, purpose: "port" });
    await t.table.endSession(KEY_A);
    expect(t.closes).toEqual([3000]);
    expect(t.table.forwards().map((f) => f.hostPort)).toEqual([3001]);
    // Reclaim: the freed host port binds again for a live session.
    expect(await t.table.forward({ key: KEY_B, hostPort: 3000, guestPort: 3000, purpose: "port" })).toMatchObject({ ok: true });
  });

  test("purposes stay apart: forward stop never closes a vnc forward; a clash is refused", async () => {
    const t = fakeTable();
    await t.table.forward({ key: KEY_A, hostPort: 5901, guestPort: 5901, purpose: "vnc" });
    await t.table.forward({ key: KEY_A, hostPort: 3000, guestPort: 3000, purpose: "port" });
    expect(await t.table.forward({ key: KEY_A, hostPort: 5901, guestPort: 80, purpose: "port" })).toMatchObject({ ok: false, code: "forward-conflict" });
    expect(await t.table.unforward({ purpose: "port" })).toEqual({ ok: true, closed: [3000] });
    expect(t.table.forwards().map((f) => `${f.purpose}:${f.hostPort}`)).toEqual(["vnc:5901"]);
    expect(await t.table.unforward({ hostPort: 5901, purpose: "port" })).toEqual({ ok: true, closed: [] });
    expect(await t.table.unforward({ hostPort: 5901 })).toEqual({ ok: true, closed: [5901] });
  });

  test("a same-purpose forward on a held port is replaced (restart)", async () => {
    const t = fakeTable();
    await t.table.forward({ key: KEY_A, hostPort: 5901, guestPort: 5901, purpose: "vnc" });
    const reply = await t.table.forward({ key: KEY_B, hostPort: 5901, guestPort: 5902, purpose: "vnc" });
    expect(reply).toMatchObject({ ok: true, forward: { hostPort: 5901, guestPort: 5902, key: KEY_B } });
    expect(t.closes).toEqual([5901]);
  });

  test("a port in use is reported; nothing is held", async () => {
    const t = fakeTable({ inUse: new Set([3000]) });
    expect(await t.table.forward({ key: KEY_A, hostPort: 3000, guestPort: 3000, purpose: "port" })).toMatchObject({ ok: false, code: "port-in-use" });
    expect(t.table.forwards()).toEqual([]);
  });

  test("closeAll (daemon stop) closes every forward and refuses new ones", async () => {
    const t = fakeTable();
    await t.table.forward({ key: KEY_A, hostPort: 3000, guestPort: 3000, purpose: "port" });
    await t.table.closeAll();
    expect(t.closes).toEqual([3000]);
    expect(await t.table.forward({ key: KEY_A, hostPort: 3001, guestPort: 3000, purpose: "port" })).toMatchObject({ ok: false, code: "stopping" });
  });

  test("the real listener binds 127.0.0.1 only and ends with its session", async () => {
    const t = fakeTable();
    const table = new ForwardTable({
      listen: listenIngress,
      open: async () => {
        const d: Duplex = new Duplex({ read() {}, write(c: Buffer, _e, cb) { d.push(c.toString().toUpperCase()); cb(); } });
        return d;
      },
      session: (key) => (t.live.has(key) ? { sessionId: "rf-20261125-aaaaaa" } : undefined),
      hostPortRefusal: () => undefined,
      log: () => undefined,
    });
    const probe = net.createServer();
    await new Promise<void>((r) => probe.listen(0, "127.0.0.1", () => r()));
    const free = (probe.address() as net.AddressInfo).port;
    await new Promise<void>((r) => probe.close(() => r()));
    const reply = await table.forward({ key: KEY_A, hostPort: free, guestPort: 80, purpose: "port" });
    expect(reply).toMatchObject({ ok: true });
    const echoed = await new Promise<string>((resolve, reject) => {
      const c = net.connect(free, "127.0.0.1", () => c.write("hi"));
      c.on("data", (d) => { resolve(d.toString()); c.destroy(); });
      c.on("error", reject);
    });
    expect(echoed).toBe("HI");
    // Not reachable on another address of this host (skipped where 127.0.0.2 is not local: macOS without an lo0 alias).
    if (await secondLoopbackIsLocal()) {
      const other = await new Promise<string>((resolve) => {
        const c = net.connect({ port: free, host: "127.0.0.2" });
        c.on("connect", () => { resolve("connected"); c.destroy(); });
        c.on("error", (e: NodeJS.ErrnoException) => resolve(e.code ?? "error"));
      });
      expect(other).not.toBe("connected");
    }
    await table.endSession(KEY_A);
    const after = await new Promise<string>((resolve) => {
      const c = net.connect(free, "127.0.0.1");
      c.on("connect", () => { resolve("connected"); c.destroy(); });
      c.on("error", (e: NodeJS.ErrnoException) => resolve(e.code ?? "error"));
    });
    expect(after).toBe("ECONNREFUSED");
  });
});
