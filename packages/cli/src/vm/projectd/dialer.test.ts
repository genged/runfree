import type net from "node:net";
import { Duplex } from "node:stream";

import { describe, expect, test } from "vitest";

import { checkTargetName, DIALER_AUDIT_MAX_MS, Dialer, type DialerLimits, type DnsAnswer, refusedAddressReason } from "./dialer.ts";
import { DRAIN_LINGER_MAX_MS } from "./relay.ts";

// ---------------------------------------------------------------- fakes

/** One end of an in-memory byte pipe with half-close. */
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
  text(): string {
    return Buffer.concat(this.received).toString("latin1");
  }
}

/** An End whose writes wait for `release()`, as a socket to a reader that has fallen behind. */
class HeldEnd extends End {
  #held = true;
  #queued: Array<[Buffer, () => void]> = [];
  override _write(chunk: Buffer, e: BufferEncoding, cb: () => void): void {
    if (this.#held) this.#queued.push([chunk, cb]);
    else super._write(chunk, e, cb);
  }
  release(): void {
    this.#held = false;
    for (const [chunk, cb] of this.#queued.splice(0)) super._write(chunk, "latin1", cb);
  }
}

function pipePair(first: End = new End()): [End, End] {
  const a = first;
  const b = new End();
  a.peer = b;
  b.peer = a;
  b.on("data", (d: Buffer) => b.received.push(d));
  b.on("error", () => {});
  a.on("error", () => {});
  return [a, b];
}

class FakeClock {
  t = 1_000;
  /** Wall clock; `advance` moves both, a test moves this alone to model a sleep or a clock change. */
  wall = 1_700_000_000_000;
  wallNow = () => this.wall;
  timers: Array<{ at: number; fn: () => void; live: boolean }> = [];
  now = () => this.t;
  setTimeout = (fn: () => void, ms: number) => {
    const timer = { at: this.t + ms, fn, live: true };
    this.timers.push(timer);
    return {
      cancel: () => {
        timer.live = false;
      },
    };
  };
  advance(ms: number): void {
    this.t += ms;
    this.wall += ms;
    for (const timer of [...this.timers]) {
      if (timer.live && timer.at <= this.t) {
        timer.live = false;
        timer.fn();
      }
    }
  }
}

/** Upstream socket stand-in: `server` is what the remote side sees. */
type Upstream = { ip: string; port: number; socket: End; server: End };

function harness(options: { limits?: Partial<DialerLimits>; own?: string[]; autoConnect?: boolean; heldClient?: boolean } = {}) {
  const clock = new FakeClock();
  const lookups: string[] = [];
  const answers = new Map<string, readonly DnsAnswer[] | Promise<readonly DnsAnswer[]>>();
  const connects: Upstream[] = [];
  const events: unknown[] = [];
  const dialer = new Dialer({
    limits: options.limits,
    onEvent: (e) => events.push(e),
    deps: {
      clock,
      ownAddresses: () => new Set(options.own ?? []),
      resolve4: async (host) => {
        lookups.push(host);
        const a = answers.get(host);
        if (a === undefined) throw new Error("ENOTFOUND");
        return a;
      },
      connect: (ip, port) => {
        const [socket, server] = pipePair();
        // A TCP socket without half-open: the remote's FIN ends this side too.
        socket.once("end", () => socket.end());
        connects.push({ ip, port, socket, server });
        if (options.autoConnect !== false) queueMicrotask(() => socket.emit("connect"));
        return socket as unknown as net.Socket;
      },
    },
  });
  const open = (head: string | null = null) => {
    const [dialerEnd, client] = pipePair(options.heldClient === true ? new HeldEnd() : new End());
    dialer.handle(dialerEnd as unknown as net.Socket);
    if (head !== null) client.write(head);
    return { client, dialerEnd };
  };
  return { dialer, clock, lookups, answers, connects, events, open };
}

const CONNECT = (authority: string) => `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`;
const PUBLIC = [{ address: "93.184.216.34", ttl: 30 }];

async function settle(rounds = 20): Promise<void> {
  for (let i = 0; i < rounds; i++) await new Promise((r) => setImmediate(r));
}

function status(client: End): string {
  return client.text().split("\r\n")[0] ?? "";
}

function reason(client: End): string | undefined {
  return /x-runfree-dialer: ([^\r]+)/.exec(client.text())?.[1];
}

// ---------------------------------------------------------------- tests

describe("dialer: refusal before DNS (SEC-5)", () => {
  test.each([
    ["unlisted name", "other.example.com:443", "not-allowed"],
    ["IPv4 literal", "93.184.216.34:443", "ip-literal"],
    ["IPv6 literal", "[2606:2800:220:1::]:443", "ip-literal"],
    ["IPv6 loopback", "[::1]:443", "ip-literal"],
    ["numeric last label", "api.0x7f:443", "ip-literal"],
    ["decimal integer IP", "2130706433:443", "ip-literal"],
    ["port 80", "api.example.com:80", "port"],
    ["port 8443", "api.example.com:8443", "port"],
    ["trailing dot", "api.example.com.:443", "bad-name"],
    ["uppercase", "API.example.com:443", "bad-name"],
    ["wildcard", "*.example.com:443", "bad-name"],
    ["single label", "localhost:443", "bad-name"],
    ["reserved runfree.internal", "db.runfree.internal:443", "reserved-name"],
  ])("%s → 403, no lookup, no connect", async (_name, authority, why) => {
    const h = harness();
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", PUBLIC);
    const { client } = h.open(CONNECT(authority));
    await settle();
    expect(status(client)).toBe("HTTP/1.1 403 Forbidden");
    expect(reason(client)).toBe(why);
    expect(h.lookups).toEqual([]);
    expect(h.connects).toEqual([]);
  });

  test.each([
    ["GET", "GET https://api.example.com/ HTTP/1.1\r\n\r\n"],
    ["no port", "CONNECT api.example.com HTTP/1.1\r\n\r\n"],
    ["HTTP/2", "CONNECT api.example.com:443 HTTP/2\r\n\r\n"],
    ["extra space", "CONNECT  api.example.com:443 HTTP/1.1\r\n\r\n"],
  ])("malformed %s → 400, no lookup", async (_name, head) => {
    const h = harness();
    h.dialer.setAllowed(["api.example.com"]);
    const { client } = h.open(head);
    await settle();
    expect(status(client)).toBe("HTTP/1.1 400 Bad Request");
    expect(h.lookups).toEqual([]);
  });

  test("audit mode still refuses IP literals, other ports and reserved names before DNS", async () => {
    const h = harness();
    h.dialer.setAudit(60_000);
    for (const authority of ["93.184.216.34:443", "[::1]:443", "unlisted.example.com:80", "x.runfree.internal:443", "unlisted.example.com.:443"]) {
      const { client } = h.open(CONNECT(authority));
      await settle();
      expect(status(client), authority).toBe("HTTP/1.1 403 Forbidden");
    }
    expect(h.lookups).toEqual([]);
  });

  test("setAllowed refuses IP literals, wildcards, trailing dots and reserved names", () => {
    const h = harness();
    for (const bad of ["1.2.3.4", "*.example.com", "example.com.", "a.runfree.internal", "Example.com"]) {
      expect(() => h.dialer.setAllowed([bad]), bad).toThrow(/refused/);
    }
    expect(h.dialer.allowed.size).toBe(0);
  });

  test("a bad entry fails closed: the old list is dropped and its connections cut", async () => {
    const h = harness();
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", PUBLIC);
    const { client } = h.open(CONNECT("api.example.com:443"));
    await settle();
    expect(() => h.dialer.setAllowed(["api.example.com", "1.2.3.4"])).toThrow(/refused/);
    expect(h.dialer.allowed.size).toBe(0);
    await settle();
    expect(client.destroyed).toBe(true);
  });
});

describe("dialer: refusal before connect for bad answers (SEC-5)", () => {
  test.each([
    ["private 10/8", "10.1.2.3", "private"],
    ["private 172.16/12", "172.20.0.1", "private"],
    ["private 192.168/16", "192.168.1.1", "private"],
    ["loopback", "127.0.0.1", "loopback"],
    ["link-local", "169.254.1.1", "link-local"],
    ["metadata", "169.254.169.254", "link-local"],
    ["CGNAT", "100.64.0.1", "carrier-grade-nat"],
    ["multicast", "224.0.0.251", "multicast"],
    ["reserved", "240.0.0.1", "reserved"],
    ["broadcast", "255.255.255.255", "reserved"],
    ["this network", "0.0.0.0", "current-network"],
    ["IPv6", "2606:2800:220:1::1", "ipv6"],
    ["own address", "203.0.114.9", "own-address"],
  ])("%s answer → 403, lookup done, no connect", async (_name, ip, why) => {
    const h = harness({ own: ["203.0.114.9"] });
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", [{ address: ip, ttl: 30 }]);
    const { client } = h.open(CONNECT("api.example.com:443"));
    await settle();
    expect(status(client)).toBe("HTTP/1.1 403 Forbidden");
    expect(reason(client)).toBe("non-public");
    expect(refusedAddressReason(ip, new Set(["203.0.114.9"]))).toBe(why);
    expect(h.lookups).toEqual(["api.example.com"]);
    expect(h.connects).toEqual([]);
  });

  test("one bad answer among public ones refuses the whole name", async () => {
    const h = harness();
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", [...PUBLIC, { address: "10.0.0.1", ttl: 30 }]);
    const { client } = h.open(CONNECT("api.example.com:443"));
    await settle();
    expect(status(client)).toBe("HTTP/1.1 403 Forbidden");
    expect(h.connects).toEqual([]);
  });

  test("an empty or failed lookup → 502, no connect", async () => {
    const h = harness();
    h.dialer.setAllowed(["api.example.com", "gone.example.com"]);
    h.answers.set("api.example.com", []);
    const a = h.open(CONNECT("api.example.com:443"));
    const b = h.open(CONNECT("gone.example.com:443"));
    await settle();
    expect(status(a.client)).toBe("HTTP/1.1 502 Bad Gateway");
    expect(reason(b.client)).toBe("resolve-failed");
    expect(h.connects).toEqual([]);
  });
});

describe("dialer: allowed connection", () => {
  test("connects to the exact checked address on 443 and pipes both ways, early bytes included", async () => {
    const h = harness();
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", PUBLIC);
    const { client } = h.open(`${CONNECT("api.example.com:443")}EARLY`);
    await settle();
    expect(status(client)).toBe("HTTP/1.1 200 Connection Established");
    expect(h.connects.map((c) => [c.ip, c.port])).toEqual([["93.184.216.34", 443]]);
    const up = h.connects[0];
    client.write("hello");
    up.server.write("world");
    await settle();
    expect(up.server.text()).toBe("EARLYhello");
    expect(client.text()).toContain("\r\n\r\nworld");
    expect(h.dialer.live).toBe(1);
    client.destroy();
    await settle();
    expect(h.dialer.live).toBe(0);
  });
});

describe("dialer: upstream close keeps the client's tail", () => {
  test("an upstream that sends N bytes and closes delivers exactly N bytes to a client that has fallen behind", async () => {
    const h = harness({ heldClient: true });
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", PUBLIC);
    const { client, dialerEnd } = h.open(CONNECT("api.example.com:443"));
    await settle();
    const up = h.connects[0];
    // Under the client's high-water mark: every write is accepted and queued.
    const body = Buffer.alloc(4096 + 7, 9);
    up.server.end(body);
    await settle();
    expect(up.socket.destroyed, "the upstream connection has closed").toBe(true);
    (dialerEnd as HeldEnd).release();
    await settle();
    const received = Buffer.concat(client.received);
    expect(received.subarray(0, 39).toString("latin1")).toBe("HTTP/1.1 200 Connection Established\r\n\r\n");
    expect(received.length - 39, "bytes of the upstream's response that reached the client").toBe(body.length);
    // Lingering close: the end is written, and the dialer waits for the
    // client's own end rather than resetting a peer that may still send.
    expect(dialerEnd.destroyed).toBe(false);
    expect(h.dialer.live).toBe(1);
    client.end();
    await settle();
    expect(dialerEnd.destroyed).toBe(true);
    expect(h.dialer.live).toBe(0);
  });

  test("after its end is written, the dialer reads and drops what the client still sends, then closes on the client's end", async () => {
    const h = harness();
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", PUBLIC);
    const { client, dialerEnd } = h.open(CONNECT("api.example.com:443"));
    await settle();
    h.connects[0].server.end("bye");
    await settle();
    expect(dialerEnd.writableFinished).toBe(true);
    // Each byte is progress: the client is not cut while it still sends.
    for (let i = 0; i < 4; i++) {
      client.write("more");
      h.clock.advance(4_000);
      await settle();
      expect(dialerEnd.destroyed).toBe(false);
    }
    expect(dialerEnd.readableLength, "the client's late bytes are drained, not left unread").toBe(0);
    client.end();
    await settle();
    expect(dialerEnd.destroyed).toBe(true);
    expect(h.dialer.live).toBe(0);
  });

  test("a client that never ends is destroyed once quiet for the drain bound, or at the linger cap if it keeps sending", async () => {
    const quiet = harness({ limits: { drainIdleMs: 5_000 } });
    quiet.dialer.setAllowed(["api.example.com"]);
    quiet.answers.set("api.example.com", PUBLIC);
    const a = quiet.open(CONNECT("api.example.com:443"));
    await settle();
    quiet.connects[0].server.end("bye");
    await settle();
    quiet.clock.advance(4_999);
    expect(a.dialerEnd.destroyed).toBe(false);
    quiet.clock.advance(1);
    expect(a.dialerEnd.destroyed).toBe(true);
    await settle();
    expect(quiet.dialer.live).toBe(0);

    const chatty = harness({ limits: { drainIdleMs: 5_000 } });
    chatty.dialer.setAllowed(["api.example.com"]);
    chatty.answers.set("api.example.com", PUBLIC);
    const b = chatty.open(CONNECT("api.example.com:443"));
    await settle();
    chatty.connects[0].server.end("bye");
    await settle();
    for (let elapsed = 0; elapsed < DRAIN_LINGER_MAX_MS - 1_000; elapsed += 1_000) {
      b.client.write("x");
      await settle();
      chatty.clock.advance(1_000);
    }
    expect(b.dialerEnd.destroyed).toBe(false);
    b.client.write("x");
    await settle();
    chatty.clock.advance(1_000);
    expect(b.dialerEnd.destroyed).toBe(true);
  });

  test("a cut still destroys a client that is lingering", async () => {
    const h = harness();
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", PUBLIC);
    const { dialerEnd } = h.open(CONNECT("api.example.com:443"));
    await settle();
    h.connects[0].server.end("bye");
    await settle();
    expect(dialerEnd.writableFinished).toBe(true);
    expect(dialerEnd.destroyed).toBe(false);
    h.dialer.setAllowed([]);
    expect(dialerEnd.destroyed).toBe(true);
  });

  test("after the upstream closes, a client that makes no write progress is destroyed after the drain bound", async () => {
    const h = harness({ heldClient: true, limits: { drainIdleMs: 5_000 } });
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", PUBLIC);
    const { dialerEnd } = h.open(CONNECT("api.example.com:443"));
    await settle();
    h.connects[0].server.end(Buffer.alloc(4096, 9));
    await settle();
    expect(dialerEnd.destroyed, "still draining").toBe(false);
    expect(h.dialer.live).toBe(1);
    h.clock.advance(5_000);
    await settle();
    expect(dialerEnd.destroyed).toBe(true);
    expect(h.dialer.live).toBe(0);
  });

  test("a cut still destroys a client that is draining", async () => {
    const h = harness({ heldClient: true });
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", PUBLIC);
    const { dialerEnd } = h.open(CONNECT("api.example.com:443"));
    await settle();
    h.connects[0].server.end(Buffer.alloc(4096, 9));
    await settle();
    expect(dialerEnd.destroyed).toBe(false);
    h.dialer.setAllowed([]);
    expect(dialerEnd.destroyed).toBe(true);
  });
});

describe("dialer: DNS cache and rebinding (VM-DL-1)", () => {
  test("a second lookup that turns private is refused before connect", async () => {
    const h = harness();
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", [{ address: "93.184.216.34", ttl: 1 }]);
    const first = h.open(CONNECT("api.example.com:443"));
    await settle();
    expect(status(first.client)).toBe("HTTP/1.1 200 Connection Established");
    h.answers.set("api.example.com", [{ address: "127.0.0.1", ttl: 1 }]);
    h.clock.advance(1_001);
    const second = h.open(CONNECT("api.example.com:443"));
    await settle();
    expect(status(second.client)).toBe("HTTP/1.1 403 Forbidden");
    expect(h.lookups).toEqual(["api.example.com", "api.example.com"]);
    expect(h.connects).toHaveLength(1);
  });

  test("TTL is capped at 60 s on the monotonic clock; cached answers are checked again", async () => {
    const h = harness({ own: [] });
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", [{ address: "93.184.216.34", ttl: 3_600 }]);
    h.open(CONNECT("api.example.com:443"));
    await settle();
    h.clock.advance(59_000);
    h.open(CONNECT("api.example.com:443"));
    await settle();
    expect(h.lookups).toHaveLength(1);
    h.clock.advance(1_500);
    h.open(CONNECT("api.example.com:443"));
    await settle();
    expect(h.lookups).toHaveLength(2);
  });

  test("a cached answer that became an own address is refused on use", async () => {
    const own: string[] = [];
    const h = harness({ own });
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", [{ address: "93.184.216.34", ttl: 60 }]);
    h.open(CONNECT("api.example.com:443"));
    await settle();
    expect(h.connects).toHaveLength(1);
    own.push("93.184.216.34");
    const second = h.open(CONNECT("api.example.com:443"));
    await settle();
    expect(h.lookups).toHaveLength(1);
    expect(reason(second.client)).toBe("non-public");
    expect(h.connects).toHaveLength(1);
  });

  test("DNS timeout (5 s) → 502, no connect", async () => {
    const h = harness();
    h.dialer.setAllowed(["slow.example.com"]);
    h.answers.set("slow.example.com", new Promise(() => {}));
    const { client } = h.open(CONNECT("slow.example.com:443"));
    await settle();
    h.clock.advance(4_999);
    await settle();
    expect(client.text()).toBe("");
    h.clock.advance(1);
    await settle();
    expect(reason(client)).toBe("dns-timeout");
    expect(h.connects).toEqual([]);
  });
});

describe("dialer: policy changes cut connections (VM-DL-2)", () => {
  test("removing a host cuts its open connection and keeps others", async () => {
    const h = harness();
    h.dialer.setAllowed(["a.example.com", "b.example.com"]);
    h.answers.set("a.example.com", PUBLIC);
    h.answers.set("b.example.com", [{ address: "93.184.216.35", ttl: 30 }]);
    const a = h.open(CONNECT("a.example.com:443"));
    const b = h.open(CONNECT("b.example.com:443"));
    await settle();
    expect(h.dialer.live).toBe(2);
    expect(h.dialer.setAllowed(["b.example.com"])).toBe(1);
    await settle();
    expect(a.client.destroyed).toBe(true);
    expect(h.connects[0].socket.destroyed).toBe(true);
    expect(b.client.destroyed).toBe(false);
    expect(h.dialer.live).toBe(1);
  });

  test("a host removed while its lookup is in flight is never connected", async () => {
    const h = harness();
    h.dialer.setAllowed(["a.example.com"]);
    let release: (a: readonly DnsAnswer[]) => void = () => {};
    h.answers.set("a.example.com", new Promise((r) => (release = r)));
    const { client } = h.open(CONNECT("a.example.com:443"));
    await settle();
    expect(h.lookups).toEqual(["a.example.com"]);
    expect(h.dialer.setAllowed([])).toBe(1);
    release(PUBLIC);
    await settle();
    expect(client.destroyed).toBe(true);
    expect(h.connects).toEqual([]);
  });

  test("a host removed while connecting is cut and its socket destroyed", async () => {
    const h = harness({ autoConnect: false });
    h.dialer.setAllowed(["a.example.com"]);
    h.answers.set("a.example.com", PUBLIC);
    const { client } = h.open(CONNECT("a.example.com:443"));
    await settle();
    expect(h.connects).toHaveLength(1);
    h.dialer.setAllowed([]);
    h.connects[0].socket.emit("connect");
    await settle();
    expect(client.destroyed).toBe(true);
    expect(h.connects[0].socket.destroyed).toBe(true);
    expect(client.text()).not.toContain("200");
  });
});

describe("dialer: audit window (VM-DL-3, NET-8)", () => {
  test("unlisted names pass during the window and are cut when it ends", async () => {
    const h = harness();
    h.answers.set("unlisted.example.com", PUBLIC);
    h.dialer.setAudit(60_000);
    const { client } = h.open(CONNECT("unlisted.example.com:443"));
    await settle();
    expect(status(client)).toBe("HTTP/1.1 200 Connection Established");
    h.clock.advance(60_000);
    await settle();
    expect(client.destroyed).toBe(true);
    expect(h.events).toContainEqual({ kind: "audit-end", cut: 1 });
    const after = h.open(CONNECT("unlisted.example.com:443"));
    await settle();
    expect(reason(after.client)).toBe("not-allowed");
    expect(h.lookups).toHaveLength(1);
  });

  test("a wall-clock jump back cannot extend the window (monotonic end)", () => {
    const h = harness();
    h.dialer.setAudit(1_000);
    h.clock.wall -= 10 * DIALER_AUDIT_MAX_MS;
    h.clock.advance(999);
    expect(h.dialer.auditActive()).toBe(true);
    h.clock.advance(1);
    expect(h.dialer.auditActive()).toBe(false);
  });

  test("a host sleep cannot extend the window: wall end passed → refused at once, open conns cut within a minute", async () => {
    const h = harness();
    h.answers.set("unlisted.example.com", PUBLIC);
    h.dialer.setAudit(60 * 60_000);
    const { client } = h.open(CONNECT("unlisted.example.com:443"));
    await settle();
    expect(status(client)).toBe("HTTP/1.1 200 Connection Established");
    // Suspend: the monotonic clock stops, the wall clock moves 2 h.
    h.clock.wall += 2 * 60 * 60_000;
    expect(h.dialer.auditActive()).toBe(false);
    const after = h.open(CONNECT("other.example.com:443"));
    await settle();
    expect(reason(after.client)).toBe("not-allowed");
    expect(client.destroyed).toBe(false);
    h.clock.advance(60_000);
    await settle();
    expect(client.destroyed).toBe(true);
    expect(h.events).toContainEqual({ kind: "audit-end", cut: 1 });
  });

  test("setAudit(0) ends it at once; the window is capped at 8 h", () => {
    const h = harness();
    h.dialer.setAudit(100 * DIALER_AUDIT_MAX_MS);
    h.clock.advance(DIALER_AUDIT_MAX_MS - 1);
    expect(h.dialer.auditActive()).toBe(true);
    h.clock.advance(1);
    expect(h.dialer.auditActive()).toBe(false);
    h.dialer.setAudit(5_000);
    h.dialer.setAudit(0);
    expect(h.dialer.auditActive()).toBe(false);
    expect(() => h.dialer.setAudit(-1)).toThrow();
  });

  test("a policy change does not cut audited connections; listed ones survive the audit end", async () => {
    const h = harness();
    h.dialer.setAllowed(["listed.example.com"]);
    h.answers.set("listed.example.com", PUBLIC);
    h.answers.set("audited.example.com", PUBLIC);
    h.dialer.setAudit(10_000);
    const listed = h.open(CONNECT("listed.example.com:443"));
    const audited = h.open(CONNECT("audited.example.com:443"));
    await settle();
    expect(h.dialer.setAllowed(["listed.example.com"])).toBe(0);
    expect(h.dialer.setAudit(0)).toBe(1);
    await settle();
    expect(audited.client.destroyed).toBe(true);
    expect(listed.client.destroyed).toBe(false);
  });
});

describe("dialer: limits (VM-DL-4)", () => {
  test("the 513th concurrent connection is refused before reading or DNS", async () => {
    const h = harness();
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", PUBLIC);
    for (let i = 0; i < 512; i++) h.open();
    expect(h.dialer.live).toBe(512);
    const over = h.open(CONNECT("api.example.com:443"));
    await settle();
    expect(status(over.client)).toBe("HTTP/1.1 503 Service Unavailable");
    expect(reason(over.client)).toBe("over-limit");
    expect(h.lookups).toEqual([]);
    expect(h.dialer.live).toBe(512);
  });

  test("a slot frees when a connection closes", async () => {
    const h = harness({ limits: { maxConnections: 1 } });
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", PUBLIC);
    const first = h.open();
    first.client.destroy();
    await settle();
    const next = h.open(CONNECT("api.example.com:443"));
    await settle();
    expect(status(next.client)).toBe("HTTP/1.1 200 Connection Established");
  });

  test("connect timeout (10 s) → 502 and the upstream socket is destroyed", async () => {
    const h = harness({ autoConnect: false });
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", PUBLIC);
    const { client } = h.open(CONNECT("api.example.com:443"));
    await settle();
    h.clock.advance(9_999);
    await settle();
    expect(client.text()).toBe("");
    h.clock.advance(1);
    await settle();
    expect(reason(client)).toBe("upstream-timeout");
    expect(h.connects[0].socket.destroyed).toBe(true);
    expect(h.dialer.live).toBe(0);
  });

  test("a head over 8 KiB or not sent within 10 s is refused before DNS", async () => {
    const h = harness();
    h.dialer.setAllowed(["api.example.com"]);
    const big = h.open(`CONNECT api.example.com:443 HTTP/1.1\r\nx: ${"a".repeat(9_000)}\r\n\r\n`);
    const slow = h.open("CONNECT api.example.com:443 HTTP/1.1\r\n");
    await settle();
    expect(reason(big.client)).toBe("head-too-large");
    h.clock.advance(10_000);
    await settle();
    expect(reason(slow.client)).toBe("head-timeout");
    expect(h.lookups).toEqual([]);
  });

  test("close() cuts everything and refuses new connections", async () => {
    const h = harness();
    h.dialer.setAllowed(["api.example.com"]);
    h.answers.set("api.example.com", PUBLIC);
    const a = h.open(CONNECT("api.example.com:443"));
    await settle();
    h.dialer.close();
    const b = h.open(CONNECT("api.example.com:443"));
    await settle();
    expect(a.client.destroyed).toBe(true);
    expect(b.client.destroyed).toBe(true);
    expect(h.lookups).toHaveLength(1);
  });
});

describe("checkTargetName", () => {
  test("accepts exact lowercase names on 443 only", () => {
    expect(checkTargetName("api.example.com", 443)).toEqual({ ok: true, host: "api.example.com" });
    expect(checkTargetName("api.example.com", 444)).toEqual({ ok: false, reason: "port" });
  });
});
