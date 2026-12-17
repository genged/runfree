import { Duplex, PassThrough } from "node:stream";

import { describe, expect, test } from "vitest";

import { MUX_MAX_STREAMS, MUX_SERVICES, MuxRules } from "@runfree/runtime-contracts/vm-mux-frames";

import type { MuxStream } from "../mux.ts";
import { EgressRelay, RELAY_MAX_STREAMS, RELAY_SESSION_MAX_STREAMS, type RelayRefusal, spliceStreams } from "./relay.ts";

async function until(check: () => boolean, what: string, timeoutMs = 2_000): Promise<void> {
  const start = Date.now();
  while (!check()) {
    if (Date.now() - start > timeoutMs) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 2));
  }
}

/** One end of an in-memory byte pipe with half-close; `peer` is the other end. */
class End extends Duplex {
  peer!: End;
  received: Buffer[] = [];
  constructor() {
    super({ allowHalfOpen: true });
  }
  override _read(): void {}
  override _write(chunk: Buffer, _e: BufferEncoding, cb: () => void): void {
    this.peer.push(chunk);
    cb();
  }
  override _final(cb: () => void): void {
    this.peer.push(null);
    cb();
  }
}

function pipePair(): [End, End] {
  const a = new End();
  const b = new End();
  a.peer = b;
  b.peer = a;
  return [a, b];
}

/** A stand-in for a guest-opened MuxStream: the relay sees `relayEnd`, the test drives `guestEnd`. */
function guestStream(service: number, opener: "guest" | "host" = "guest"): { relayEnd: MuxStream; guestEnd: End } {
  const [relayEnd, guestEnd] = pipePair();
  Object.assign(relayEnd, { service, opener, id: 1 });
  return { relayEnd: relayEnd as unknown as MuxStream, guestEnd };
}

function fakeProxy(fail?: string) {
  const opens: number[] = [];
  const proxySides: End[] = [];
  return {
    opens,
    proxySides,
    open(service: number): Duplex {
      opens.push(service);
      if (fail) throw new Error(fail);
      const [hostEnd, proxyEnd] = pipePair();
      proxySides.push(proxyEnd);
      return hostEnd;
    },
  };
}

const read = (s: End): Promise<string> =>
  new Promise((resolve) => {
    const chunks: Buffer[] = [];
    s.on("data", (d: Buffer) => chunks.push(d));
    s.on("end", () => resolve(Buffer.concat(chunks).toString()));
  });

describe("egress relay (VM-BR-3, VM-BR-4)", () => {
  test("agent egress → that slot's proxy session stream, half-close both ways", async () => {
    const proxy = fakeProxy();
    const relay = new EgressRelay({ proxy });
    const session = relay.attach(7);
    const { relayEnd, guestEnd } = guestStream(MUX_SERVICES.egress);
    session.onGuestOpen(relayEnd);
    expect(proxy.opens).toEqual([100_007]);
    const proxySide = proxy.proxySides[0] as End;
    const atProxy = read(proxySide);
    guestEnd.end("CONNECT example.com:443");
    expect(await atProxy).toBe("CONNECT example.com:443");
    // The proxy still answers after the agent's FIN (VM-MX-4).
    const atAgent = read(guestEnd);
    proxySide.end("HTTP/1.1 200");
    expect(await atAgent).toBe("HTTP/1.1 200");
    await until(() => relay.live === 0, "relay slot freed");
  });

  test("only egress from the guest is relayed; nothing is opened on the proxy side otherwise", () => {
    const proxy = fakeProxy();
    const refused: RelayRefusal[] = [];
    const relay = new EgressRelay({ proxy, onRefused: (_slot, reason) => refused.push(reason) });
    const session = relay.attach(1);
    for (const service of [MUX_SERVICES.exec, MUX_SERVICES.ingress, MUX_SERVICES.control, MUX_SERVICES.dialer, 100_001, 200_443]) {
      const { relayEnd } = guestStream(service);
      session.onGuestOpen(relayEnd);
      expect(relayEnd.destroyed).toBe(true);
    }
    const { relayEnd: hostOpened } = guestStream(MUX_SERVICES.egress, "host");
    session.onGuestOpen(hostOpened);
    expect(proxy.opens).toEqual([]);
    expect(refused).toEqual(Array(7).fill("not-egress"));
  });

  test("per-session cap: one agent cannot use up the proxy VM's streams", () => {
    const proxy = fakeProxy();
    const refused: [number, RelayRefusal][] = [];
    const relay = new EgressRelay({ proxy, perSessionMax: 2, onRefused: (slot, reason) => refused.push([slot, reason]) });
    const a = relay.attach(1);
    const b = relay.attach(2);
    for (let i = 0; i < 3; i += 1) a.onGuestOpen(guestStream(MUX_SERVICES.egress).relayEnd);
    b.onGuestOpen(guestStream(MUX_SERVICES.egress).relayEnd);
    expect(proxy.opens).toEqual([100_001, 100_001, 100_002]);
    expect(refused).toEqual([[1, "session-cap"]]);
    expect(a.live).toBe(2);
    expect(b.live).toBe(1);
  });

  test("relay-wide cap of all sessions together", () => {
    const proxy = fakeProxy();
    const refused: RelayRefusal[] = [];
    const relay = new EgressRelay({ proxy, maxStreams: 3, onRefused: (_s, reason) => refused.push(reason) });
    const sessions = [relay.attach(1), relay.attach(2)];
    for (let i = 0; i < 4; i += 1) (sessions[i % 2] as ReturnType<typeof relay.attach>).onGuestOpen(guestStream(MUX_SERVICES.egress).relayEnd);
    expect(proxy.opens).toHaveLength(3);
    expect(refused).toEqual(["relay-cap"]);
  });

  test("review R5: sessions at every cap leave the proxy VM's rf.net mux room for its dialer opens, window growth included", () => {
    // The proxy VM's real host-side rules: relayed session streams and the guest's dialer opens share them.
    const rules = new MuxRules({ side: "host", vm: "proxy", port: "rf.net", approved: () => new Set() });
    const proxy = {
      open(service: number): Duplex {
        rules.localOpen(service);
        return pipePair()[0];
      },
    };
    const refused: RelayRefusal[] = [];
    const relay = new EgressRelay({ proxy, onRefused: (_s, reason) => refused.push(reason) });
    // Busy agents: twice the slots needed to fill the relay, each at its per-session cap.
    const sessions = Array.from({ length: (2 * RELAY_MAX_STREAMS) / RELAY_SESSION_MAX_STREAMS }, (_, i) => relay.attach(i + 1));
    for (const session of sessions) for (let i = 0; i < RELAY_SESSION_MAX_STREAMS; i += 1) session.onGuestOpen(guestStream(MUX_SERVICES.egress).relayEnd);
    expect(RELAY_MAX_STREAMS).toBeLessThanOrEqual(MUX_MAX_STREAMS / 2);
    expect(relay.live).toBe(RELAY_MAX_STREAMS);
    expect(refused.filter((r) => r === "relay-cap")).toHaveLength(RELAY_MAX_STREAMS);
    // Every session stream bulk-reads until its window stops growing (grown windows stay while idle).
    for (let id = 2; id <= 2 * RELAY_MAX_STREAMS; id += 2) for (let i = 0; i < 8; i += 1) rules.consumed(id, 1);
    // The proxy guest can still open a dialer stream for each remaining slot.
    for (let i = 0; i < MUX_MAX_STREAMS - RELAY_MAX_STREAMS; i += 1) {
      expect(rules.peerFrame({ type: "open", id: 2 * i + 1, service: MUX_SERVICES.dialer })).toMatchObject({ kind: "open" });
    }
  });

  test("a proxy-side refusal (cap, not ready) resets the agent stream", () => {
    const proxy = fakeProxy("mux open refused (cap)");
    const refused: RelayRefusal[] = [];
    const relay = new EgressRelay({ proxy, onRefused: (_s, reason) => refused.push(reason) });
    const { relayEnd } = guestStream(MUX_SERVICES.egress);
    relay.attach(1).onGuestOpen(relayEnd);
    expect(relayEnd.destroyed).toBe(true);
    expect(refused).toEqual(["proxy-refused"]);
    expect(relay.live).toBe(0);
  });

  test("detach (SESS-8) resets every relayed stream on both sides and refuses later opens", async () => {
    const proxy = fakeProxy();
    const refused: RelayRefusal[] = [];
    const relay = new EgressRelay({ proxy, onRefused: (_s, reason) => refused.push(reason) });
    const session = relay.attach(3);
    const { relayEnd } = guestStream(MUX_SERVICES.egress);
    session.onGuestOpen(relayEnd);
    session.detach();
    expect(relayEnd.destroyed).toBe(true);
    await until(() => relay.live === 0, "slot freed");
    const late = guestStream(MUX_SERVICES.egress);
    session.onGuestOpen(late.relayEnd);
    expect(proxy.opens).toHaveLength(1);
    expect(refused).toEqual(["detached"]);
  });
});

describe("spliceStreams", () => {
  test("a reset on one side resets the other", async () => {
    const a = new PassThrough();
    const b = new PassThrough();
    let done = false;
    spliceStreams(a, b, () => {
      done = true;
    });
    a.destroy(new Error("reset by peer"));
    await until(() => b.destroyed && done, "peer reset");
  });
});
