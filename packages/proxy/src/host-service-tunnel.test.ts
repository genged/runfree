import net from "node:net";
import { afterEach, describe, expect, test, vi } from "vitest";

import type { HostServiceGatewayStatus } from "@runfree/runtime-contracts/proxy-status";
import { createHostServiceTunnels, endThenDestroy, type HostServiceAdmitInput } from "./host-service-tunnel.ts";

const GENERATION = "sha256:gen";
const gateway: HostServiceGatewayStatus = {
  schemaVersion: 1,
  policyGeneration: GENERATION,
  gatewayIp: "127.0.0.1",
  writtenAt: "2026-10-04T00:00:00.000Z",
};

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
});

// A connected loopback pair: `server` plays the agent's client socket as the
// proxy sees it; `peer` is the agent end.
async function socketPair(): Promise<{ server: net.Socket; peer: net.Socket; received: () => string }> {
  const listener = net.createServer();
  await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", () => resolve()));
  const { port } = listener.address() as net.AddressInfo;
  const accepted = new Promise<net.Socket>((resolve) => listener.once("connection", resolve));
  const peer = net.connect({ host: "127.0.0.1", port });
  peer.on("error", () => {});
  let received = "";
  peer.on("data", (chunk: Buffer) => {
    received += chunk.toString("latin1");
  });
  const server = await accepted;
  server.on("error", () => {});
  cleanups.push(() => {
    peer.destroy();
    server.destroy();
    listener.close();
  });
  return { server, peer, received: () => received };
}

function admitInput(client: net.Socket, overrides: Partial<HostServiceAdmitInput> = {}): HostServiceAdmitInput & {
  rejections: Array<{ reason: string; denial: string }>;
} {
  const rejections: Array<{ reason: string; denial: string }> = [];
  return {
    clientSocket: client,
    sessionKey: "session-a",
    name: "echo",
    port: 9,
    policyGeneration: GENERATION,
    remainder: Buffer.alloc(0),
    reject: (reason, denial) => {
      rejections.push({ reason, denial });
    },
    rejections,
    ...overrides,
  };
}

// An upstream socket that never connects, standing in for a gateway port
// that silently drops SYNs.
function neverConnecting(): typeof net.connect & { calls: () => number } {
  let calls = 0;
  const connect = (() => {
    calls += 1;
    const socket = new net.Socket();
    cleanups.push(() => socket.destroy());
    return socket;
  }) as unknown as typeof net.connect & { calls: () => number };
  connect.calls = () => calls;
  return connect;
}

describe("host-service tunnels", () => {
  test("a dial timeout refuses unavailable and never writes a 200", async () => {
    const tunnels = createHostServiceTunnels({
      readGateway: () => gateway,
      maxPerSession: 4,
      maxGlobal: 4,
      maxPendingDials: 4,
      dialTimeoutMs: 50,
      connect: neverConnecting(),
    });
    const pair = await socketPair();
    const input = admitInput(pair.server);
    tunnels.admit(input);
    expect(tunnels.spliceCounts()).toEqual({ echo: 1 });
    await vi.waitFor(() => expect(input.rejections).toHaveLength(1), { timeout: 2_000 });
    expect(input.rejections[0].denial).toBe("host-service-unavailable");
    expect(pair.received()).not.toContain("200");
    // The refused dial frees its pending and per-session slots.
    expect(tunnels.spliceCounts()).toEqual({});
  });

  test("the pending-dial cap refuses before dialling and frees when the dial ends", async () => {
    const connect = neverConnecting();
    const tunnels = createHostServiceTunnels({
      readGateway: () => gateway,
      maxPerSession: 4,
      maxGlobal: 4,
      maxPendingDials: 1,
      dialTimeoutMs: 60_000,
      connect,
    });
    const first = await socketPair();
    tunnels.admit(admitInput(first.server));
    const second = await socketPair();
    const secondInput = admitInput(second.server);
    tunnels.admit(secondInput);
    expect(secondInput.rejections).toEqual([{
      reason: expect.stringContaining("pending") as string,
      denial: "host-service-capacity",
    }]);
    expect(connect.calls()).toBe(1);

    // Reclaim: the agent abandons the first dial.
    first.server.destroy();
    await vi.waitFor(() => expect(tunnels.spliceCounts()).toEqual({}));
    const third = await socketPair();
    const thirdInput = admitInput(third.server);
    tunnels.admit(thirdInput);
    expect(thirdInput.rejections).toEqual([]);
    expect(connect.calls()).toBe(2);
  });

  test("the global cap refuses across sessions", async () => {
    const tunnels = createHostServiceTunnels({
      readGateway: () => gateway,
      maxPerSession: 4,
      maxGlobal: 1,
      maxPendingDials: 4,
      dialTimeoutMs: 60_000,
      connect: neverConnecting(),
    });
    tunnels.admit(admitInput((await socketPair()).server, { sessionKey: "session-a" }));
    const other = admitInput((await socketPair()).server, { sessionKey: "session-b" });
    tunnels.admit(other);
    expect(other.rejections.map((entry) => entry.denial)).toEqual(["host-service-capacity"]);
  });

  test.each([
    ["no gateway status", undefined],
    ["another policy generation", { ...gateway, policyGeneration: "sha256:other" }],
    ["an unavailable gateway", { schemaVersion: 1 as const, policyGeneration: GENERATION, unavailableReason: "suspect", writtenAt: gateway.writtenAt }],
  ])("refuses unavailable with %s and never dials", async (_label, status) => {
    const connect = neverConnecting();
    const tunnels = createHostServiceTunnels({
      readGateway: () => status,
      maxPerSession: 4,
      maxGlobal: 4,
      maxPendingDials: 4,
      dialTimeoutMs: 60_000,
      connect,
    });
    const input = admitInput((await socketPair()).server);
    tunnels.admit(input);
    expect(input.rejections.map((entry) => entry.denial)).toEqual(["host-service-unavailable"]);
    expect(connect.calls()).toBe(0);
  });

  test("cutRemoved cuts removed names and changed ports, and keeps unchanged pairs", async () => {
    const tunnels = createHostServiceTunnels({
      readGateway: () => gateway,
      maxPerSession: 8,
      maxGlobal: 8,
      maxPendingDials: 8,
      dialTimeoutMs: 60_000,
      connect: neverConnecting(),
    });
    const removed = await socketPair();
    const moved = await socketPair();
    const kept = await socketPair();
    tunnels.admit(admitInput(removed.server, { name: "gone", port: 1001 }));
    tunnels.admit(admitInput(moved.server, { name: "moved", port: 1002 }));
    tunnels.admit(admitInput(kept.server, { name: "kept", port: 1003 }));

    const cut = tunnels.cutRemoved({
      moved: { target: "host-loopback", port: 2002 },
      kept: { target: "host-loopback", port: 1003 },
    });
    expect(cut).toBe(2);
    expect(removed.server.destroyed).toBe(true);
    expect(moved.server.destroyed).toBe(true);
    expect(kept.server.destroyed).toBe(false);
    expect(tunnels.spliceCounts()).toEqual({ kept: 1 });
    kept.server.destroy();
  });

  // R16: the request proxy's own cut on a gateway withdrawal or address
  // change. Each splice is judged against the address it was dialled to.
  async function tunnelsDialledTo(addresses: string[]) {
    let current: HostServiceGatewayStatus | undefined = gateway;
    const tunnels = createHostServiceTunnels({
      readGateway: () => current,
      maxPerSession: 8,
      maxGlobal: 8,
      maxPendingDials: 8,
      dialTimeoutMs: 60_000,
      connect: neverConnecting(),
    });
    const pairs: Array<Awaited<ReturnType<typeof socketPair>>> = [];
    for (const [index, address] of addresses.entries()) {
      current = { ...gateway, gatewayIp: address };
      const pair = await socketPair();
      tunnels.admit(admitInput(pair.server, { name: `svc${index}`, port: 1000 + index }));
      pairs.push(pair);
    }
    return { tunnels, pairs };
  }

  test.each([
    ["a missing or invalid status", undefined, "missing or invalid"],
    ["an unavailable status", {
      schemaVersion: 1 as const,
      policyGeneration: GENERATION,
      unavailableReason: "gateway address changed",
      writtenAt: gateway.writtenAt,
    }, "unavailable: gateway address changed"],
  ])("cutForGateway cuts every splice on %s", async (_label, status, reason) => {
    const { tunnels, pairs } = await tunnelsDialledTo(["127.0.0.1", "127.0.0.2"]);
    const result = tunnels.cutForGateway(status);
    expect(result.count).toBe(2);
    expect(result.reason).toContain(reason);
    expect(pairs.every((pair) => pair.server.destroyed)).toBe(true);
    expect(tunnels.spliceCounts()).toEqual({});
  });

  test("cutForGateway cuts only splices dialled to another address", async () => {
    const { tunnels, pairs } = await tunnelsDialledTo(["127.0.0.1", "127.0.0.2"]);
    const result = tunnels.cutForGateway({ ...gateway, gatewayIp: "127.0.0.2" });
    expect(result.count).toBe(1);
    expect(result.reason).toContain("address changed");
    expect(pairs[0].server.destroyed).toBe(true);
    expect(pairs[1].server.destroyed).toBe(false);
    expect(tunnels.spliceCounts()).toEqual({ svc1: 1 });
  });

  test("cutForGateway keeps a splice on the same address under another policy generation", async () => {
    const { tunnels, pairs } = await tunnelsDialledTo(["127.0.0.1"]);
    const result = tunnels.cutForGateway({ ...gateway, policyGeneration: "sha256:next" });
    expect(result).toEqual({ count: 0 });
    expect(pairs[0].server.destroyed).toBe(false);
    expect(tunnels.spliceCounts()).toEqual({ svc0: 1 });
  });

  test("cutForGateway with no splices cuts nothing", async () => {
    const { tunnels } = await tunnelsDialledTo([]);
    expect(tunnels.cutForGateway(undefined)).toEqual({ count: 0 });
  });
});

// A host service on loopback that answers each connection with `respond`.
async function hostService(respond: (socket: net.Socket) => void): Promise<number> {
  const listener = net.createServer((socket) => {
    socket.on("error", () => {});
    respond(socket);
  });
  await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", () => resolve()));
  cleanups.push(() => listener.close());
  return (listener.address() as net.AddressInfo).port;
}

// A dialler that records the upstream sockets the tunnels open.
function recordingConnect(): typeof net.connect & { sockets: net.Socket[] } {
  const sockets: net.Socket[] = [];
  const connect = ((options: net.NetConnectOpts) => {
    const socket = net.connect(options);
    sockets.push(socket);
    cleanups.push(() => socket.destroy());
    return socket;
  }) as unknown as typeof net.connect & { sockets: net.Socket[] };
  connect.sockets = sockets;
  return connect;
}

function connectedTunnels(connect?: typeof net.connect, drainIdleMs?: number) {
  return createHostServiceTunnels({
    readGateway: () => gateway,
    maxPerSession: 4,
    maxGlobal: 4,
    maxPendingDials: 4,
    dialTimeoutMs: 5_000,
    ...(connect === undefined ? {} : { connect }),
    ...(drainIdleMs === undefined ? {} : { drainIdleMs }),
  });
}

describe("host-service tunnel close: the client gets every byte the host service sent", () => {
  test("a host service that sends N bytes and closes delivers exactly N bytes to a slow reader", async () => {
    const total = 4096 + 11;
    const port = await hostService((socket) => socket.end(Buffer.alloc(total, 7)));
    const pair = await socketPair();
    // A reader that has fallen behind: it reads nothing yet, and the
    // proxy's socket to it already holds a few unsent bytes, so the 200 and
    // the host service's N bytes queue behind them in the proxy.
    pair.peer.pause();
    let filler = 0;
    const part = Buffer.alloc(1024, 120);
    while (pair.server.writableLength === 0) {
      pair.server.write(part);
      filler += part.length;
      if (filler % (256 * 1024) === 0) await new Promise((resolve) => setImmediate(resolve));
    }
    const connect = recordingConnect();
    const tunnels = connectedTunnels(connect);
    tunnels.admit(admitInput(pair.server, { port }));
    // The host service's connection has sent everything and closed.
    await vi.waitFor(() => expect(connect.sockets[0]?.closed).toBe(true), { timeout: 5_000 });
    let received = 0;
    pair.peer.removeAllListeners("data");
    pair.peer.on("data", (chunk: Buffer) => {
      received += chunk.length;
    });
    const closed = new Promise((resolve) => pair.peer.once("close", resolve));
    pair.peer.resume();
    await closed;
    const head = "HTTP/1.1 200 Connection Established\r\n\r\n".length;
    expect(received - filler - head, "bytes of the host service's response that reached the client").toBe(total);
    // The proxy's socket closes once the client's own end reaches it.
    await vi.waitFor(() => expect(tunnels.spliceCounts()).toEqual({}));
  }, 30_000);

  test("after the host service closes, a client that stops reading is closed once it makes no progress for the idle bound, and the splice is freed", async () => {
    const port = await hostService((socket) => {
      // Far more than the socket buffers hold, so the client side backs up.
      const chunk = Buffer.alloc(1024 * 1024, 1);
      const pump = () => {
        while (socket.write(chunk)) { /* fill */ }
      };
      pump();
      socket.on("drain", pump);
    });
    const connect = recordingConnect();
    const tunnels = connectedTunnels(connect, 200);
    const pair = await socketPair();
    pair.peer.pause();
    tunnels.admit(admitInput(pair.server, { port }));
    await vi.waitFor(() => expect(pair.server.writableLength).toBeGreaterThan(0), { timeout: 10_000 });
    // The host service's connection ends while bytes are still queued for the client.
    connect.sockets[0].destroy();
    await new Promise((resolve) => setTimeout(resolve, 50));
    // Still draining: the client is ended, not destroyed, and the splice still counts.
    expect(pair.server.destroyed).toBe(false);
    expect(tunnels.spliceCounts()).toEqual({ echo: 1 });
    await vi.waitFor(() => expect(pair.server.destroyed).toBe(true), { timeout: 2_000 });
    await vi.waitFor(() => expect(tunnels.spliceCounts()).toEqual({}));
  }, 30_000);

  test("a cut still destroys a splice that is draining", async () => {
    const port = await hostService((socket) => {
      const chunk = Buffer.alloc(1024 * 1024, 1);
      const pump = () => {
        while (socket.write(chunk)) { /* fill */ }
      };
      pump();
      socket.on("drain", pump);
    });
    const connect = recordingConnect();
    const tunnels = connectedTunnels(connect, 60_000);
    const pair = await socketPair();
    pair.peer.pause();
    tunnels.admit(admitInput(pair.server, { port }));
    await vi.waitFor(() => expect(pair.server.writableLength).toBeGreaterThan(0), { timeout: 10_000 });
    connect.sockets[0].destroy();
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(pair.server.destroyed).toBe(false);
    expect(tunnels.cutRemoved({})).toBe(1);
    expect(pair.server.destroyed).toBe(true);
    expect(tunnels.spliceCounts()).toEqual({});
  }, 30_000);
});

// Writes `part` to `socket` until the peer's receive window is full and
// bytes queue in `socket` itself. Returns the bytes written.
function fillUntilQueued(socket: net.Socket, part = Buffer.alloc(64 * 1024, 2)): number {
  let written = 0;
  while (socket.writableLength === 0) {
    socket.write(part);
    written += part.length;
  }
  return written;
}

describe("endThenDestroy: a lingering close", () => {
  test("a peer still sending after our end gets our whole tail and a clean end, not a reset", async () => {
    const pair = await socketPair();
    const tail = 256 * 1024;
    // Our side never reads; the peer sends until its bytes back up unread
    // in our socket, as a proxy still uploading would.
    pair.server.pause();
    pair.peer.pause();
    fillUntilQueued(pair.peer);
    pair.server.write(Buffer.alloc(tail, 1));
    const errors: string[] = [];
    pair.peer.on("error", (error: NodeJS.ErrnoException) => errors.push(error.code ?? "error"));
    endThenDestroy(pair.server, { idleMs: 2_000 });
    await vi.waitFor(() => expect(pair.server.writableFinished).toBe(true), { timeout: 5_000 });
    // Our end is written while the peer's bytes are unread: destroying now
    // would reset the connection and the peer would lose the tail.
    await new Promise((resolve) => setTimeout(resolve, 50));
    let received = 0;
    pair.peer.removeAllListeners("data");
    pair.peer.on("data", (chunk: Buffer) => {
      received += chunk.length;
    });
    const ended = new Promise<void>((resolve) => pair.peer.once("end", () => resolve()));
    const closed = new Promise<void>((resolve) => pair.server.once("close", () => resolve()));
    pair.peer.resume();
    await ended;
    await closed;
    expect(received, "bytes of our tail that reached the peer").toBe(tail);
    expect(errors).toEqual([]);
  }, 30_000);

  test("a peer that never ends is destroyed once it is quiet for the idle bound", async () => {
    const pair = await socketPair();
    // The peer reads our end but never sends its own.
    pair.peer.end = (() => pair.peer) as typeof pair.peer.end;
    const started = Date.now();
    endThenDestroy(pair.server, { idleMs: 200, lingerMaxMs: 60_000 });
    // Timers fire in expiry order, so this check runs before the idle bound
    // however loaded the host is.
    await new Promise((resolve) => setTimeout(resolve, 80));
    expect(pair.server.destroyed).toBe(false);
    // A hang guard well short of the 60 s cap, the only other way it ends.
    await vi.waitFor(() => expect(pair.server.destroyed).toBe(true), { timeout: 10_000 });
    expect(Date.now() - started).toBeLessThan(10_000);
  });

  test("a peer that keeps sending and never ends is destroyed at the linger cap", async () => {
    const pair = await socketPair();
    pair.peer.end = (() => pair.peer) as typeof pair.peer.end;
    const trickle = setInterval(() => {
      if (!pair.peer.destroyed) pair.peer.write("x");
    }, 20);
    cleanups.push(() => clearInterval(trickle));
    // The idle bound is 100 trickle intervals long, so a stalled event loop
    // cannot let it fire between two bytes; only the cap ends this.
    endThenDestroy(pair.server, { idleMs: 2_000, lingerMaxMs: 600 });
    // Timers fire in expiry order, so this check runs before the cap.
    await new Promise((resolve) => setTimeout(resolve, 400));
    // Each byte from the peer is progress, so the idle bound alone never fires.
    expect(pair.server.destroyed).toBe(false);
    // A hang guard: without the cap the trickle keeps it open for ever.
    await vi.waitFor(() => expect(pair.server.destroyed).toBe(true), { timeout: 10_000 });
  });

  test("a cut still destroys a splice that is lingering, and the splice counts until then", async () => {
    const port = await hostService((socket) => socket.end("bye"));
    const connect = recordingConnect();
    const tunnels = connectedTunnels(connect, 60_000);
    const pair = await socketPair();
    // The client reads everything but never ends its own side.
    pair.peer.end = (() => pair.peer) as typeof pair.peer.end;
    tunnels.admit(admitInput(pair.server, { port }));
    await vi.waitFor(() => expect(pair.received()).toContain("bye"), { timeout: 5_000 });
    await vi.waitFor(() => expect(pair.server.writableFinished).toBe(true));
    expect(pair.server.destroyed).toBe(false);
    expect(tunnels.spliceCounts()).toEqual({ echo: 1 });
    expect(tunnels.cutRemoved({})).toBe(1);
    expect(pair.server.destroyed).toBe(true);
    expect(tunnels.spliceCounts()).toEqual({});
  });
});
