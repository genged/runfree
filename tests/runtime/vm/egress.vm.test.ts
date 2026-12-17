// Egress through the whole phase-2 path, live (VM runtime spec D28, VM-DL-1..3,
// VM-PX-1, VM-PX-8, VM-PD-4a, VM-BR-4, SEC-5; plan WP2.7, porting the
// spike's `shared`, `parity` and `dialer` check lists as far as they need no
// agent VM).
//
//   test "agent" (slot's egress stream) ─▶ relay ─▶ proxy VM (shipped proxy)
//     ─▶ dialer stream ─▶ projectd ─▶ dialer under rfconfine --net host
//     ─▶ test DNS table ─▶ address checks ─▶ local TLS upstream (127.77.x.y:443)
//
// Every process on the path is production code except the agent (a host
// client on the relay; phase 3 boots the real one) and the dialer's two
// injected deps (dialer-upstream.harness.ts: DNS table, route to the local
// upstream). The proxy verifies the upstream against the image's public CA
// bundle, so a request the proxy lets through ends in its upstream-failure
// answer (502, no `x-runfree-blocked`) after the upstream saw the TLS
// ClientHello: the upstream's SNI record proves the request left the proxy
// VM through the dialer. Not covered here (no trusted upstream without the
// internet): the injected token reaching the upstream (spike `shared`,
// `parity` "token injected"); proxy-side injection is unit-tested in
// packages/proxy.

import fs from "node:fs";
import net from "node:net";
import tls from "node:tls";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { DIALER_LIMITS } from "../../../packages/cli/src/vm/projectd/dialer.ts";
import { publishTestGeneration, type TestPolicy } from "../../../packages/cli/src/vm/projectd/proxy-authority.test-harness.ts";
import { leftoverFixtureState, processesMentioning, waitFor, waitForAsync } from "./fixture.ts";
import { uploadBody } from "./body-upload.ts";
import { addSession, agentRequest, connectThrough, type LiveClient, liveClient, LiveProject, LIVE_BUILD, sessionServed, TlsUpstream } from "./projectd-live.ts";

/** A fake public address (in no refused block); the harness routes it to the local upstream. */
const PUBLIC_IP = "93.184.215.14";
const ALLOWED = "allowed.rfvm.test";
const LATER = "later.rfvm.test";
const PRIVATE = "private.rfvm.test";
const UNLISTED = "unlisted.rfvm.test";
const ASK = "ask.rfvm.test";
const METHODS = "methods.rfvm.test";
/** Allowed, and looked up for the first time by the over-cap CONNECT (VM-DL-4). */
const CAP_NAME = "cap.rfvm.test";
const BASE = [ALLOWED, PRIVATE, ASK, METHODS, CAP_NAME];

const project = new LiveProject();
let upstream: TlsUpstream;
let c: LiveClient;
let slot1: number;

const policy = (hosts: readonly string[]): TestPolicy => ({
  hosts,
  requests: { [METHODS]: { methods: ["GET"] }, [ASK]: { writeAction: "ask" } },
});

async function applyPolicy(hosts: readonly string[]): Promise<void> {
  const generation = publishTestGeneration(project.paths.stateDir, policy(hosts));
  expect(await c.call("setPolicy", { build: LIVE_BUILD })).toMatchObject({ ok: true, controlGeneration: generation });
}

beforeAll(async () => {
  upstream = await TlsUpstream.start(project.root);
  project.prepare(policy(BASE));
  await project.start({
    policy: policy(BASE),
    dns: { [ALLOWED]: PUBLIC_IP, [LATER]: PUBLIC_IP, [ASK]: PUBLIC_IP, [METHODS]: PUBLIC_IP, [UNLISTED]: PUBLIC_IP, [CAP_NAME]: PUBLIC_IP, [PRIVATE]: "10.20.30.40" },
    routes: { [PUBLIC_IP]: upstream.address },
  });
  c = await liveClient(project.paths);
  expect(await c.call("setPolicy", { build: LIVE_BUILD })).toMatchObject({ ok: true });
  await project.dialerReady();
  slot1 = (await addSession(c, project, 1)).slot;
});

afterAll(async () => {
  c?.close();
  await project.stop();
  upstream?.close();
  await waitFor("every helper to be gone", () => processesMentioning(project.root).length === 0);
  fs.rmSync(project.root, { recursive: true, force: true });
  expect(leftoverFixtureState()).toEqual([]);
});

const harness = (what: "resolve" | "connect", target: string) => project.dialerLog.filter((l) => l === `[harness] ${what} ${target}`).length;
const dialerEvent = (text: string) => project.dialerLog.some((l) => l.includes(text));

let barriers = 0;
/**
 * The dialer's log arrives over its stderr, apart from its answers. A refused
 * CONNECT for a fresh unlisted name logs one deny line after everything the
 * dialer did before; once it is here, so is every earlier line.
 */
async function dialerBarrier(): Promise<void> {
  barriers += 1;
  const name = `barrier-${barriers}.rfvm.test`;
  // A connection the dialer has not yet counted as closed can still fill the cap (503, no name read): try again.
  await waitForAsync(`the dialer to read ${name}`, async () => {
    const { socket, head } = await dialerTunnel(`${name}:443`);
    socket.destroy();
    return !head.startsWith("HTTP/1.1 503");
  });
  await waitFor(`the dialer log up to ${name}`, () => dialerEvent(`"host":"${name}"`));
}

/** A CONNECT straight to the dialer socket: what projectd splices a proxy VM dialer stream to. */
async function dialerTunnel(authority: string): Promise<{ socket: net.Socket; head: string }> {
  const socket = net.connect(project.paths.dialerSocket);
  socket.on("error", () => {});
  await new Promise<void>((resolve) => socket.once("connect", resolve));
  const { head } = await connectThrough(socket, authority);
  return { socket, head };
}

describe("the dialer behind the proxy VM (VM-DL-1, SEC-5)", () => {
  test("an allowed name leaves the proxy VM through the dialer: looked up, checked, dialled at that exact address; the upstream sees its SNI", async () => {
    const answer = await agentRequest(project, slot1, ALLOWED);
    expect(answer).toMatchObject({ connect: "HTTP/1.1 200", trusted: true });
    expect(upstream.sni).toContain(ALLOWED);
    await dialerBarrier();
    expect(harness("resolve", ALLOWED)).toBeGreaterThan(0);
    expect(harness("connect", `${PUBLIC_IP}:443`)).toBeGreaterThan(0);
    expect(dialerEvent(`"kind":"allow","host":"${ALLOWED}","ip":"${PUBLIC_IP}"`)).toBe(true);
    // Not a denial: the proxy's upstream-failure answer (the test upstream's certificate is not in the image's bundle).
    expect(answer.headers["x-runfree-blocked"]).toBeUndefined();
    expect(answer.status).toBe(502);
  });

  test("an allowed name that resolves to a private address is refused by the dialer after DNS and before any connect", async () => {
    const answer = await agentRequest(project, slot1, PRIVATE);
    // The dialer's refusal, passed through by the proxy (not a proxy policy denial).
    expect(answer).toMatchObject({ trusted: true, status: 403 });
    expect(answer.headers["x-runfree-dialer"]).toBe("non-public");
    expect(answer.headers["x-runfree-blocked"]).toBeUndefined();
    await dialerBarrier();
    expect(harness("resolve", PRIVATE)).toBeGreaterThan(0);
    expect(dialerEvent(`"kind":"deny","host":"${PRIVATE}"`)).toBe(true);
    expect(project.dialerLog.filter((l) => l.startsWith("[harness] connect 10."))).toEqual([]);
    expect(upstream.sni).not.toContain(PRIVATE);
  });

  test("an unlisted name is refused by the proxy (structured denial); the dialer never sees it", async () => {
    const answer = await agentRequest(project, slot1, UNLISTED);
    // Refused inside TLS (no leaf for the name), and 403 with its reason to a client that goes on (curl -k).
    expect(answer).toMatchObject({ trusted: false, status: 403 });
    expect(answer.headers["x-runfree-blocked"]).toBe("host-not-allowlisted");
    await dialerBarrier();
    expect(harness("resolve", UNLISTED)).toBe(0);
    expect(project.dialerLog.some((l) => l.includes(UNLISTED))).toBe(false);
    const logged = await waitForAsync("the denial in the event log", async () => {
      const r = await c.call("logs", { match: `"host":"${UNLISTED}"` });
      return (r.lines as string[]).find((l) => l.includes("proxy-denial:"));
    });
    expect(logged).toContain('"reason":"host-not-allowlisted"');
  });

  test("the dialer's own refusals come before DNS: unlisted name, IP literal, trailing dot, other port", async () => {
    const resolves = project.dialerLog.filter((l) => l.startsWith("[harness] resolve ")).length;
    for (const [authority, reason] of [
      [`${UNLISTED}:443`, "not-allowed"],
      [`${PUBLIC_IP}:443`, "ip-literal"],
      [`${ALLOWED}.:443`, "bad-name"],
      [`${ALLOWED}:8443`, "port"],
    ] as const) {
      const { socket, head } = await dialerTunnel(authority);
      socket.destroy();
      expect(head.split("\r\n")[0], authority).toMatch(/^HTTP\/1\.1 (400|403) /);
      expect(head, authority).toContain(reason);
    }
    await dialerBarrier();
    expect(project.dialerLog.filter((l) => l.startsWith("[harness] resolve ")).length).toBe(resolves);
  });

  test("VM-DL-2: a policy change cuts a live tunnel to a removed host; the proxy refuses it and serves the added host; reclaim: put it back", async () => {
    const accepted = upstream.accepted;
    const { socket, head } = await dialerTunnel(`${ALLOWED}:443`);
    expect(head.split("\r\n")[0]).toBe("HTTP/1.1 200 Connection Established");
    await waitFor("the upstream to hold the tunnel", () => upstream.accepted > accepted);
    let closed = false;
    socket.once("close", () => (closed = true));

    await applyPolicy([LATER, PRIVATE, ASK, METHODS, CAP_NAME]);
    await waitFor("the removed host's tunnel to be cut", () => closed);
    await waitFor("the dialer to log the cut", () => dialerEvent('"kind":"policy","hosts":5,"cut":1'));

    const removed = await agentRequest(project, slot1, ALLOWED);
    expect(removed.headers["x-runfree-blocked"]).toBe("host-not-allowlisted");
    const added = await agentRequest(project, slot1, LATER);
    expect(added.status).toBe(502);
    expect(upstream.sni).toContain(LATER);

    await applyPolicy(BASE);
    expect((await agentRequest(project, slot1, ALLOWED)).status).toBe(502);
  });
});

describe("dialer limits (VM-DL-4)", () => {
  test(`at most ${DIALER_LIMITS.maxConnections} connections: the next is refused with 503 before its head is read or its name looked up; reclaim: one closes, the next works`, async () => {
    await waitFor("earlier upstream connections to close", () => upstream.sockets.size === 0);
    const open: net.Socket[] = [];
    try {
      for (let batch = 0; batch < DIALER_LIMITS.maxConnections / 64; batch += 1) {
        const tunnels = await Promise.all(Array.from({ length: 64 }, () => dialerTunnel(`${ALLOWED}:443`)));
        for (const t of tunnels) open.push(t.socket);
        for (const t of tunnels) expect(t.head.split("\r\n")[0]).toBe("HTTP/1.1 200 Connection Established");
      }
      await waitFor("the upstream to hold every tunnel", () => upstream.sockets.size === DIALER_LIMITS.maxConnections);

      const over = await dialerTunnel(`${CAP_NAME}:443`);
      over.socket.destroy();
      expect(over.head.split("\r\n")[0]).toMatch(/^HTTP\/1\.1 503 /);
      expect(upstream.sockets.size).toBe(DIALER_LIMITS.maxConnections);

      (open.pop() as net.Socket).destroy();
      await waitFor("the upstream to see one tunnel close", () => upstream.sockets.size < DIALER_LIMITS.maxConnections);
      const next = await waitForAsync("a tunnel under the cap again", async () => {
        const t = await dialerTunnel(`${CAP_NAME}:443`);
        if (t.head.startsWith("HTTP/1.1 200")) return t;
        t.socket.destroy();
        return undefined;
      });
      open.push(next.socket);
    } finally {
      for (const s of open) s.destroy();
    }
    await waitFor("every upstream tunnel to close", () => upstream.sockets.size === 0);
    // Only the tunnel under the cap looked the name up: the refused ones never had their head read.
    await dialerBarrier();
    expect(harness("resolve", CAP_NAME)).toBe(1);
  });
});

describe("request rules and write approval through the shipped proxy (spike `parity`)", () => {
  test("a method rule refuses POST and lets GET through", async () => {
    const post = await agentRequest(project, slot1, METHODS, { method: "POST", path: "/x", body: "{}" });
    expect(post.status).toBe(403);
    expect(post.headers["x-runfree-blocked"]).toBe("method-not-allowed");
    expect((await agentRequest(project, slot1, METHODS)).status).toBe(502);
  });

  test("a write on an ask host: refused at once with no approver; held with one, then approved (forwarded) or denied over projectd", async () => {
    const none = await agentRequest(project, slot1, ASK, { method: "POST", path: "/w", body: "{}" });
    expect(none.status).toBe(403);
    expect(none.headers["x-runfree-blocked"]).toBe("write-approval-required");
    expect((await agentRequest(project, slot1, ASK)).status).toBe(502);

    const held = async (decision: "approve" | "deny") => {
      expect(await c.call("pending", { heartbeat: true })).toMatchObject({ ok: true });
      const answer = agentRequest(project, slot1, ASK, { method: "POST", path: `/w-${decision}`, body: "{}" });
      const record = await waitForAsync("the held write in pending", async () => {
        const r = await c.call("pending", { heartbeat: true });
        return (r.records as { id: string; path: string; processEpoch: string }[]).find((x) => x.path === `/w-${decision}`);
      });
      expect(await c.call("decide", { record: { v: 1, id: record.id, decision, processEpoch: record.processEpoch } })).toMatchObject({ ok: true, decided: record.id });
      return answer;
    };
    const approved = await held("approve");
    expect(approved.status).toBe(502);
    expect(approved.headers["x-runfree-blocked"]).toBeUndefined();
    const denied = await held("deny");
    expect(denied.status).toBe(403);
  });
});

describe("request body limit through the shipped proxy (NET-10, D38)", () => {
  test("an upload declared over 64 MiB gets the 413 and the proxy's FIN mid-body through the relay and the mux; the client stops and the connection closes", async () => {
    const socket = await project.egress(slot1);
    try {
      expect((await connectThrough(socket, `${ALLOWED}:443`)).status).toBe(200);
      socket.resume();
      const secure = tls.connect({ socket, servername: ALLOWED, ca: project.caPem, rejectUnauthorized: false });
      secure.on("error", () => {});
      await new Promise<void>((resolve, reject) => {
        secure.once("secureConnect", resolve);
        secure.once("error", reject);
      });
      const bodyBytes = 256 * 1024 * 1024;
      // The timer is far past both linger caps (5 s idle, 30 s), so a pass
      // proves the close came from the proxy's FIN, not from a timer.
      const u = await uploadBody(secure, { host: ALLOWED, bodyBytes, timeoutMs: 60_000 });
      expect(u.status).toMatch(/^HTTP\/1\.1 413\b/);
      expect(u.endedBy).toBe("fin");
      // The FIN arrived while the body was still being sent, and stopped it.
      expect(u.bodySent).toBeLessThan(bodyBytes);
      expect(u.answeredMs).toBeDefined();
      expect(u.finMs).toBeDefined();
      expect(u.closedMs).toBeDefined();
      // The proxy ends its side right after the answer: the FIN is not held
      // for the 5 s linger, and the close follows the client's own end.
      expect((u.finMs ?? Infinity) - (u.answeredMs ?? 0)).toBeLessThan(5_000);
      expect((u.closedMs ?? Infinity) - (u.finMs ?? 0)).toBeLessThan(5_000);
    } finally {
      socket.destroy();
    }
    // The proxy and the relay still serve the session afterwards.
    expect((await agentRequest(project, slot1, ALLOWED)).status).toBe(502);
  });
});

describe("audit window and verbose marker (VM-DL-3, NET-8)", () => {
  test("audit on: an unlisted name passes the proxy and the dialer (audited); an IP literal is still refused; audit off refuses it again", async () => {
    expect(await c.call("audit", { on: true, durationMs: 120_000 })).toMatchObject({ ok: true, active: true });
    const audited = await agentRequest(project, slot1, UNLISTED);
    expect(audited.status).toBe(502);
    expect(upstream.sni).toContain(UNLISTED);
    await dialerBarrier();
    expect(dialerEvent(`"kind":"audit","host":"${UNLISTED}"`)).toBe(true);
    const accepted = upstream.accepted;
    const dialerLines = project.dialerLog.length;
    const literal = await agentRequest(project, slot1, PUBLIC_IP);
    expect(literal.connect).toMatch(/^HTTP\/1\.1 403 /);
    expect(upstream.accepted).toBe(accepted);
    await dialerBarrier();
    expect(project.dialerLog.slice(dialerLines).filter((l) => !l.includes("barrier-"))).toEqual([]);

    expect(await c.call("audit", { on: false })).toMatchObject({ ok: true, active: false });
    const after = await agentRequest(project, slot1, UNLISTED);
    expect(after.headers["x-runfree-blocked"]).toBe("host-not-allowlisted");
    const { socket, head } = await dialerTunnel(`${UNLISTED}:443`);
    socket.destroy();
    expect(head).toContain("not-allowed");
  });

  test("verbose marker: proxy-request lines appear in the event log while it is set", async () => {
    const since = new Date().toISOString();
    expect(await c.call("verbose", { on: true, name: "live" })).toMatchObject({ ok: true, active: true });
    await agentRequest(project, slot1, ALLOWED);
    const line = await waitForAsync("a proxy-request line for the request", async () => {
      const r = await c.call("logs", { since, match: "proxy-request: " });
      return (r.lines as string[]).find((l) => l.includes(`"host":"${ALLOWED}"`));
    });
    expect(line).toContain('"method":"GET"');
    expect(await c.call("verbose", { on: false, name: "live" })).toMatchObject({ ok: true, active: false });
  });
});

describe("one proxy VM shared by two sessions (spike `shared`, VM-PD-4a)", () => {
  test("each session is served on its own slot; closing one session's connection cuts its live stream and leaves the other served", async () => {
    const other = await liveClient(project.paths);
    const s2 = await addSession(other, project, 2);
    expect(s2.slot).not.toBe(slot1);
    const sni = upstream.sni.length;
    expect((await agentRequest(project, s2.slot, ALLOWED)).status).toBe(502);
    expect((await agentRequest(project, slot1, ALLOWED)).status).toBe(502);
    expect(upstream.sni.length).toBe(sni + 2);

    // A live tunnel on session 2, then its owner goes away.
    const live = await project.egress(s2.slot);
    const head = await connectThrough(live, `${ALLOWED}:443`);
    expect(head.status).toBe(200);
    live.resume();
    // The client side is half-open capable (like a mux stream): the cut arrives as end of stream.
    let closed = false;
    live.once("end", () => (closed = true));
    live.once("close", () => (closed = true));
    other.close();
    await waitFor("session 2's live stream to be cut", () => closed);
    await waitFor("session 2's stand-in VM to be killed", () => !project.agents.has(s2.slot));
    // The VM goes first (SESS-8); the file delete and the table entry follow it.
    await waitForAsync("session 2 to leave the table", async () => (await c.call("status")).sessions === 1);
    expect((await agentRequest(project, slot1, ALLOWED)).status).toBe(502);
  });

  test("SEC-16: a proxy VM restart with a live session re-publishes it; a session added after gets a fresh slot, never a used one", async () => {
    const before = (await c.call("status")).proxy as { bootId: string };
    expect(await c.call("restart")).toMatchObject({ ok: true });
    expect(((await c.call("status")).proxy as { bootId: string }).bootId).not.toBe(before.bootId);
    // projectd's own re-push after the boot (F1): eligibility first, then the IP binding and the session file.
    await waitForAsync("the restarted proxy VM to serve the live session", () => sessionServed(project, slot1));
    expect((await agentRequest(project, slot1, ALLOWED)).status).toBe(502);
    const third = await liveClient(project.paths);
    const s3 = await addSession(third, project, 3);
    expect(s3.slot).toBe(3);
    expect((await agentRequest(project, s3.slot, ALLOWED)).status).toBe(502);
    third.close();
  });
});
