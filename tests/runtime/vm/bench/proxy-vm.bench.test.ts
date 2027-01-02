// The proxy VM's numbers, live (VM runtime spec VM-PX-13, VM-DL-4, VM-HS-1,
// VM-BR-5, VM-PD-8, O2; plan WP7.3): boot-to-ready from the squashfs image,
// guest RAM against the 1 GiB cap under large uploads, the dialer at its
// 512-connection cap, host services at the 64-per-port cap, and the slot
// exhaustion reclaim. The daemon, proxy VM, relay, dialer and host services
// are production code (projectd-live.ts); the agent is a host client on the
// relay and the dialer runs the upstream harness (test DNS, route to a local
// TLS upstream), so nothing leaves this host.
//
// Guest memory is read from the host: QEMU's RssShmem is the guest RAM
// resident in its shared memfd, and the guest reports freed pages back
// (`free-page-reporting=on`), so the number follows the guest's use. The
// proxy's upstream-failure answer ends each in-VM upload (the image's CA
// bundle does not trust the local upstream); proxy-memory.bench.test.ts
// measures how much of the peak that path reaches. Uploads over the 64 MiB
// request body limit (D38) end in the proxy's 413 instead, before any body
// is buffered past the limit, so the cap is never reached.

import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import tls from "node:tls";

import { afterAll, beforeAll, describe, test } from "vitest";

import { QEMU_BINARY } from "../../../../packages/cli/src/vm/confine.ts";
import { confinedHelperPid } from "../../../../packages/cli/src/vm/helper-pid.ts";
import { PROXY_CONSOLE_FILE } from "../../../../packages/cli/src/vm/projectd/daemon.ts";
import { DIALER_LIMITS } from "../../../../packages/cli/src/vm/projectd/dialer.ts";
import { HOST_SERVICE_MAX_PER_PORT } from "../../../../packages/cli/src/vm/projectd/host-services.ts";
import { REQUEST_BODY_LIMIT_BYTES } from "../../../../packages/proxy/src/denial.ts";
import type { TestPolicy } from "../../../../packages/cli/src/vm/projectd/proxy-authority.test-harness.ts";
import { cmdline, leftoverFixtureState, processesMentioning, waitFor, waitForAsync } from "../fixture.ts";
import { addSession, connectThrough, type LiveClient, liveClient, LiveProject, LIVE_BUILD, sessionBody, TlsUpstream } from "../projectd-live.ts";
import { uploadBody } from "../body-upload.ts";
import { BENCH_DEADLINE_MS, MIB, pct, r1, record, rssMiB, rssShmemMiB, since, sleep } from "./support.ts";

const BENCH = "proxy-vm";
const PUBLIC_IP = "93.184.215.14";
const ALLOWED = "allowed.rfvm.test";
/** Slots this file may use before the exhaustion measurement (VM-PD-8): two upload sessions (re-added after each OOM restart), three host-service sessions, two download sessions (re-added after each restart), the rest for the exhaustion test. */
const MAX_SLOTS = 16;

class EchoServer {
  readonly sockets = new Set<net.Socket>();
  accepted = 0;
  port = 0;
  readonly #server = net.createServer((s) => {
    this.accepted += 1;
    this.sockets.add(s);
    s.on("error", () => {});
    s.once("close", () => this.sockets.delete(s));
    s.pipe(s);
  });

  async start(): Promise<this> {
    await new Promise<void>((resolve) => this.#server.listen(0, "127.0.0.1", resolve));
    this.port = (this.#server.address() as net.AddressInfo).port;
    return this;
  }

  close(): void {
    for (const s of this.sockets) s.destroy();
    this.#server.close();
  }
}

/**
 * A host listener that sends `mib` MiB on every connection, honouring the
 * socket's backpressure, and counts what it handed to its sockets: the
 * in-VM download source (see "guest RAM under large downloads" below).
 */
class BulkServer {
  readonly sockets = new Set<net.Socket>();
  sent = 0;
  port = 0;
  mib = 256;
  readonly #chunk = Buffer.alloc(64 * 1024, 120);
  readonly #server = net.createServer((s) => {
    this.sockets.add(s);
    s.on("error", () => {});
    s.once("close", () => this.sockets.delete(s));
    let left = this.mib * MIB;
    const pump = (): void => {
      while (left > 0 && !s.destroyed) {
        left -= this.#chunk.length;
        this.sent += this.#chunk.length;
        if (!s.write(this.#chunk)) {
          s.once("drain", pump);
          return;
        }
      }
      s.end();
    };
    pump();
  });

  async start(): Promise<this> {
    await new Promise<void>((resolve) => this.#server.listen(0, "127.0.0.1", resolve));
    this.port = (this.#server.address() as net.AddressInfo).port;
    return this;
  }

  close(): void {
    for (const s of this.sockets) s.destroy();
    this.#server.close();
  }
}

const project = new LiveProject();
const echo = new EchoServer();
const bulk = new BulkServer();
let upstream: TlsUpstream;
let c: LiveClient;
const owners: LiveClient[] = [];
/** Every slot handed out so far, in order. */
const slots: number[] = [];
let nextSession = 1;

/** Ends every live session, then adds `n` fresh ones; returns their slots. */
async function freshSessions(n: number): Promise<number[]> {
  for (const o of owners.splice(0)) o.close();
  try {
    await waitForAsync("every session to end", async () => (await c.call("status")).sessions === 0, 180_000);
  } catch (error) {
    const status = await c.call("status");
    throw new Error(`${(error as Error).message}; status: ${JSON.stringify(status)}; daemon log tail: ${fs.readFileSync(project.paths.log, "utf8").split("\n").slice(-12).join(" | ")}`);
  }
  const fresh: number[] = [];
  for (let i = 0; i < n; i += 1) {
    const owner = await liveClient(project.paths);
    owners.push(owner);
    nextSession += 1;
    const { slot } = await addSession(owner, project, nextSession);
    slots.push(slot);
    fresh.push(slot);
  }
  return fresh;
}

/** Host-stamped milestones of the latest proxy VM boot, as offsets from `fromIso` (ms): vm-entry lines from the event log, `proxy VM ready` from the daemon log. */
function bootMilestones(fromIso: string): Record<string, number> {
  const from = Date.parse(fromIso);
  const out: Record<string, number> = {};
  const scan = (file: string, pick: RegExp, name: (m: RegExpExecArray) => string): void => {
    let text: string;
    try {
      text = fs.readFileSync(file, "utf8");
    } catch {
      return;
    }
    for (const line of text.split("\n")) {
      const stamp = Date.parse(line.slice(0, 24));
      if (!Number.isFinite(stamp) || stamp < from) continue;
      const m = pick.exec(line);
      if (m) out[name(m)] = stamp - from;
    }
  };
  scan(path.join(project.paths.vmDir, "proxy-events.log"), /vm-entry: (oauth store|launched proxy server|control receiver ready)/, (m) => `vm-entry ${m[1]}`);
  scan(project.paths.log, /(proxy VM restart|proxy VM policy: generation|proxy VM ready)/, (m) => m[1] as string);
  return out;
}

const policy = (): TestPolicy => ({
  hosts: [ALLOWED],
  requests: { [ALLOWED]: { writeAction: "allow" } },
  hostServices: { devdb: { target: "host-loopback", port: echo.port }, bulk: { target: "host-loopback", port: bulk.port } },
});

type ProxyStatus = { state: string; bootId: string; boots: number };
const proxyStatus = async (): Promise<ProxyStatus> => (await c.call("status")).proxy as ProxyStatus;

/** The proxy VM's QEMU pid (the real one under its rfconfine waiter). */
function qemuPid(): number {
  for (const waiter of processesMentioning(project.root)) {
    if (cmdline(waiter)?.[1] !== "run") continue;
    const pid = confinedHelperPid(waiter, QEMU_BINARY);
    if (pid !== undefined) return pid;
  }
  throw new Error("no proxy VM QEMU found");
}

/** The dialer process's pid (node under its rfconfine waiter). */
function dialerPid(): number {
  for (const waiter of processesMentioning(project.root)) {
    if (cmdline(waiter)?.[1] !== "run") continue;
    const pid = confinedHelperPid(waiter, process.execPath);
    if (pid !== undefined) return pid;
  }
  throw new Error("no dialer process found");
}

const consoleText = (): string => {
  try {
    return fs.readFileSync(path.join(project.paths.vmDir, PROXY_CONSOLE_FILE), "latin1");
  } catch {
    return "";
  }
};
const oomLines = (): string[] => consoleText().split(/\r?\n/).filter((l) => /Out of memory|oom-kill|Killed process/i.test(l));

beforeAll(async () => {
  await echo.start();
  await bulk.start();
  upstream = await TlsUpstream.start(project.root);
  project.prepare(policy());
  await project.start({ policy: policy(), dns: { [ALLOWED]: PUBLIC_IP }, routes: { [PUBLIC_IP]: upstream.address }, maxSlots: MAX_SLOTS });
  c = await liveClient(project.paths);
}, BENCH_DEADLINE_MS);

afterAll(async () => {
  for (const o of owners) o.close();
  c?.close();
  await project.stop();
  upstream?.close();
  echo.close();
  bulk.close();
  await waitFor("every helper to be gone", () => processesMentioning(project.root).length === 0, 60_000);
  fs.rmSync(project.root, { recursive: true, force: true });
  if (leftoverFixtureState().length > 0) throw new Error(`leftover fixture state: ${leftoverFixtureState().join(", ")}`);
}, BENCH_DEADLINE_MS);

describe("boot-to-ready from the squashfs image (VM-PX-11, VM-PX-13)", () => {
  test(
    "first boot through setPolicy (CA, OAuth disk, payloads); guest RAM idle",
    async () => {
      const t0 = performance.now();
      const first = await c.call("setPolicy", { build: LIVE_BUILD });
      const firstMs = since(t0);
      if (first.ok !== true) throw new Error(`setPolicy refused: ${JSON.stringify(first)}`);
      await project.dialerReady();
      await sleep(3_000);
      const qemu = qemuPid();
      record({
        bench: BENCH,
        item: "proxy VM first boot",
        value: { firstBootMs: firstMs, idleGuestRamMiB: r1(rssShmemMiB(qemu)), idleQemuRssMiB: r1(rssMiB(qemu)) },
        method: "wall time of projectd setPolicy on a fresh daemon (QEMU spawn, [init] LOCKED, netns proof, muxes, hello, CA, payloads, start, status file); QEMU RssShmem 3 s later",
      });
    },
    BENCH_DEADLINE_MS,
  );
});

/** Three `restart` ops; the host-stamped milestones of the last one. */
async function restarts(): Promise<void> {
  const times: number[] = [];
  let milestones: Record<string, number> = {};
  for (let i = 0; i < 3; i += 1) {
    const startedAt = new Date().toISOString();
    const t = performance.now();
    const r = await c.call("restart");
    times.push(since(t));
    if (r.ok !== true) throw new Error(`restart refused: ${JSON.stringify(r)}`);
    milestones = bootMilestones(startedAt);
  }
  await sleep(3_000);
  const qemu = qemuPid();
  record({
    bench: BENCH,
    item: "proxy VM boot-to-ready (restart)",
    value: { restartMs: times, restartMedianMs: pct(times, 0.5), lastRestartMilestonesMs: milestones, idleGuestRamMiB: r1(rssShmemMiB(qemu)), idleQemuRssMiB: r1(rssMiB(qemu)) },
    method: "wall time of three projectd `restart` ops (stop + the same boot as the first); milestones are host-stamped log lines of the last restart; QEMU RssShmem 3 s after",
  });
}

/** The per-port cap measurement, run once on the first boot and once after a proxy VM restart. */
async function hostServiceCap(label: string): Promise<void> {
      // Three sessions: the proxy's own per-session cap (32) needs two to fill 64; the third tries the 65th.
      const [s1, s2, s3] = (await freshSessions(3)) as [number, number, number];
      const open: net.Socket[] = [];
      const openMs: number[] = [];
      const echoMs: number[] = [];
      let echoLost = 0;
      const lostDiagnostics: Record<string, unknown>[] = [];
      const tunnel = async (slot: number): Promise<{ status?: number; socket: net.Socket; ended: boolean }> => {
        const t = performance.now();
        const socket = await project.egress(slot);
        let ended = false;
        socket.once("end", () => (ended = true));
        socket.once("close", () => (ended = true));
        const head = await connectThrough(socket, `devdb.runfree.internal:${echo.port}`);
        socket.resume();
        if (head.status === 200) {
          let got = "";
          socket.on("data", (d: Buffer) => (got += d.toString()));
          const te = performance.now();
          socket.write("ping");
          try {
            // Over the cap the proxy still answers 200 (its own per-session cap is not reached) and projectd resets the stream: it ends without an echo.
            await waitFor("the echo", () => got === "ping" || ended, 20_000);
            if (ended) return { status: 200, socket, ended };
          } catch {
            // Seen after a proxy VM restart: the tunnel opened (200) but nothing came back. Recorded, then tried again.
            socket.destroy();
            echoLost += 1;
            lostDiagnostics.push({ got, hostAccepted: echo.accepted, hostSockets: echo.sockets.size, log: fs.readFileSync(project.paths.log, "utf8").split("\n").filter((l) => l.includes("host-service")).slice(-5) });
            if (echoLost > 3) {
              record({ bench: BENCH, item: `host services ${label}: echo lost`, value: { echoLost, lostDiagnostics }, method: "a CONNECT that the proxy answered 200 but whose first bytes never came back within 20 s, four times" });
              throw new Error(`the echo was lost more than three times: ${JSON.stringify(lostDiagnostics)}`);
            }
            return tunnel(slot);
          }
          echoMs.push(since(te));
        }
        openMs.push(since(t));
        return { ...(head.status === undefined ? {} : { status: head.status }), socket, ended };
      };
      const t0 = performance.now();
      for (const slot of [s1, s2]) {
        for (let i = 0; i < HOST_SERVICE_MAX_PER_PORT / 2; i += 1) {
          const t = await tunnel(slot);
          if (t.status !== 200 || t.ended) throw new Error(`tunnel ${open.length + 1} refused or ended: ${t.status}`);
          open.push(t.socket);
        }
      }
      const toCapMs = since(t0);
      const over = await tunnel(s3);
      const overEnded = over.ended;
      over.socket.destroy();
      record({
        bench: BENCH,
        item: `host services at ${HOST_SERVICE_MAX_PER_PORT} per port ${label}`,
        value: {
          established: open.length,
          hostConnections: echo.sockets.size,
          toCapMs,
          openP50Ms: pct(openMs, 0.5),
          openP95Ms: pct(openMs, 0.95),
          echoP50Ms: pct(echoMs, 0.5),
          echoP95Ms: pct(echoMs, 0.95),
          overCapStatus: over.status ?? null,
          overCapEnded: overEnded,
          hostAcceptedTotal: echo.accepted,
          echoLost,
          projectdLoggedPortCap: fs.readFileSync(project.paths.log, "utf8").includes(`host-service stream refused: port ${echo.port} port-cap`),
        },
        method: "CONNECT devdb.runfree.internal:<port> on two sessions' egress streams (32 each, the proxy's per-session cap) through the proxy VM to a host echo listener; one round trip each; the 65th on a third session",
      });
      if (echo.sockets.size !== HOST_SERVICE_MAX_PER_PORT) throw new Error(`${echo.sockets.size} host connections at the cap`);
      for (const s of open) s.destroy();
      await waitFor("every host connection to close", () => echo.sockets.size === 0, 60_000);
}

describe("host services at the per-port cap (VM-HS-1), then proxy VM restarts, then the cap again", () => {
  test(`${HOST_SERVICE_MAX_PER_PORT} tunnels on the first boot`, () => hostServiceCap("(first boot)"), BENCH_DEADLINE_MS);
  test("three restarts: boot-to-ready", () => restarts(), BENCH_DEADLINE_MS);
  test(`${HOST_SERVICE_MAX_PER_PORT} tunnels after a restart`, () => hostServiceCap("(after restarts)"), BENCH_DEADLINE_MS);
});

describe("dialer at its connection cap (VM-DL-4)", () => {
  test(
    `${DIALER_LIMITS.maxConnections} concurrent CONNECT tunnels on the dialer socket; the next is refused before DNS; open latency; dialer RSS`,
    async () => {
      const sockets: net.Socket[] = [];
      const openMs: number[] = [];
      const t0 = performance.now();
      const tunnel = async (): Promise<string> => {
        const t = performance.now();
        const socket = net.connect(project.paths.dialerSocket);
        socket.on("error", () => {});
        await new Promise<void>((resolve) => socket.once("connect", resolve));
        const { head } = await connectThrough(socket, `${ALLOWED}:443`);
        openMs.push(since(t));
        sockets.push(socket);
        return head.split("\r\n")[0] ?? "";
      };
      const dialer = dialerPid();
      const rssBefore = r1(rssMiB(dialer));
      // 32 at a time: the open latency is per tunnel, the total is the wall time to the cap.
      const heads: string[] = [];
      for (let i = 0; i < DIALER_LIMITS.maxConnections; i += 32) heads.push(...(await Promise.all(Array.from({ length: 32 }, tunnel))));
      const totalMs = since(t0);
      const ok = heads.filter((h) => h === "HTTP/1.1 200 Connection Established").length;
      const over = await tunnel();
      await waitFor("the upstream to hold every tunnel", () => upstream.sockets.size >= ok);
      record({
        bench: BENCH,
        item: `dialer at ${DIALER_LIMITS.maxConnections} connections`,
        value: {
          established: ok,
          toCapMs: totalMs,
          openP50Ms: pct(openMs, 0.5),
          openP95Ms: pct(openMs, 0.95),
          overCapAnswer: over,
          upstreamHeld: upstream.sockets.size,
          dialerRssBeforeMiB: rssBefore,
          dialerRssAtCapMiB: r1(rssMiB(dialer)),
        },
        method: "CONNECT allowed.rfvm.test:443 straight on the dialer socket (as projectd splices a proxy VM dialer stream), 32 at a time until the cap, each tunnel held open by the local TLS upstream; the 513th CONNECT's answer; dialer VmRSS",
      });
      if (ok !== DIALER_LIMITS.maxConnections) throw new Error(`${ok} of ${DIALER_LIMITS.maxConnections} tunnels established`);
      if (!over.startsWith("HTTP/1.1 503")) throw new Error(`the over-cap CONNECT was not refused: ${over}`);
      for (const s of sockets) s.destroy();
      await waitFor("the upstream connections to close", () => upstream.sockets.size === 0, 60_000);
      await sleep(1_000);
      record({ bench: BENCH, item: "dialer RSS after the cap test", value: { dialerRssMiB: r1(rssMiB(dialer)) }, method: "VmRSS 1 s after every tunnel closed" });
    },
    BENCH_DEADLINE_MS,
  );
});

type Upload = { ms: number; status: string; bodyBytes: number; finMs?: number; closedMs?: number; endedBy?: string };

/** One upload as the agent makes it: egress stream, CONNECT, TLS with the project CA, POST of `mib` MiB, the proxy's answer (body-upload.ts). */
async function upload(slot: number, mib: number): Promise<Upload> {
  const t0 = performance.now();
  const socket = await project.egress(slot);
  try {
    const connect = await connectThrough(socket, `${ALLOWED}:443`);
    if (connect.status !== 200) return { ms: since(t0), status: connect.head.split("\r\n")[0] ?? "", bodyBytes: 0 };
    socket.resume();
    const secure = tls.connect({ socket, servername: ALLOWED, ca: project.caPem, rejectUnauthorized: false });
    secure.on("error", () => {});
    await new Promise<void>((resolve, reject) => {
      secure.once("secureConnect", resolve);
      secure.once("error", reject);
    });
    const u = await uploadBody(secure, { host: ALLOWED, bodyBytes: mib * MIB, timeoutMs: 120_000 });
    return {
      ms: since(t0),
      status: u.status,
      bodyBytes: u.bodySent,
      endedBy: u.endedBy,
      ...(u.finMs === undefined ? {} : { finMs: u.finMs }),
      ...(u.closedMs === undefined ? {} : { closedMs: u.closedMs }),
    };
  } finally {
    socket.destroy();
  }
}

describe("guest RAM under large uploads against the 1 GiB cap, with the request body limit (VM-PX-13, D38)", () => {
  test(
    "64 MiB at the limit, two concurrent 64 MiB, then 128 MiB, 256 MiB and two concurrent 256 MiB (all over the limit: 413) through the relay and the proxy VM; the proxy VM must survive every one",
    async () => {
      let [s1, s2] = (await freshSessions(2)) as [number, number];
      let qemu = qemuPid();
      const limitMiB = REQUEST_BODY_LIMIT_BYTES / MIB;
      // The upstream is untrusted by the image's CA bundle, so an at-limit
      // upload ends in the proxy's 502 after the body; an upload over the
      // limit must end in the proxy's own 413 before any upstream connection.
      const scenarios: [string, (a: number, b: number) => Promise<Upload[]>, string][] = [
        [`upload ${limitMiB} MiB (at the limit)`, async (a) => [await upload(a, limitMiB)], "HTTP/1.1 502"],
        [`two concurrent ${limitMiB} MiB uploads (at the limit)`, (a, b) => Promise.all([upload(a, limitMiB), upload(b, limitMiB)]), "HTTP/1.1 502"],
        ["upload 128 MiB (refused)", async (a) => [await upload(a, 128)], "HTTP/1.1 413"],
        ["upload 256 MiB (refused)", async (a) => [await upload(a, 256)], "HTTP/1.1 413"],
        ["two concurrent 256 MiB uploads (refused)", (a, b) => Promise.all([upload(a, 256), upload(b, 256)]), "HTTP/1.1 413"],
      ];
      for (const [name, scenario, expectedStatus] of scenarios) {
        const run = () => scenario(s1, s2);
        const before = await proxyStatus();
        const idle = r1(rssShmemMiB(qemu));
        let peak = idle;
        const sampler = setInterval(() => {
          peak = Math.max(peak, rssShmemMiB(qemu));
        }, 20);
        const uploads = await run();
        clearInterval(sampler);
        await sleep(5_000);
        const after = await proxyStatus();
        record({
          bench: BENCH,
          item: `${name} (in the proxy VM)`,
          value: {
            guestRamBeforeMiB: idle,
            guestRamPeakMiB: r1(peak),
            guestRamAfter5sMiB: r1(rssShmemMiB(qemu)),
            uploads: uploads.map((u) => ({ s: r1(u.ms / 1000), status: u.status, sentMiB: r1(u.bodyBytes / MIB), endedBy: u.endedBy, finS: u.finMs === undefined ? undefined : r1(u.finMs / 1000), closedS: u.closedMs === undefined ? undefined : r1(u.closedMs / 1000) })),
            proxyBootsBefore: before.boots,
            proxyBootsAfter: after.boots,
            oomKilled: after.boots !== before.boots || after.bootId !== before.bootId,
            oomConsoleLines: oomLines(),
          },
          method: "agent-side POST through the slot's egress stream, relay, proxy VM (MITM; body buffered up to the 64 MiB limit, 413 past it) to an untrusted local upstream (502 after an at-limit body); QEMU RssShmem sampled every 20 ms",
        });
        if (after.bootId !== before.bootId) {
          // An OOM kill took the proxy VM and, with it, every session (the VM-PX-13 restart path the limit exists to prevent).
          await waitForAsync("the fresh proxy VM to be ready", async () => (await proxyStatus()).state === "ready", 120_000);
          [s1, s2] = (await freshSessions(2)) as [number, number];
          qemu = qemuPid();
          await sleep(2_000);
          throw new Error(`${name}: the proxy VM was restarted (boots ${before.boots} -> ${after.boots}); the request body limit did not hold the 1 GiB cap`);
        }
        for (const u of uploads) {
          if (!u.status.startsWith(expectedStatus)) throw new Error(`${name}: expected ${expectedStatus}, got ${u.status}`);
          if (u.endedBy !== "fin") throw new Error(`${name}: the proxy's FIN never reached the client (${u.endedBy} after ${r1(u.ms / 1000)} s)`);
        }
      }
    },
    BENCH_DEADLINE_MS,
  );
});

type VmDownload = { ms: number; status: string; bytes: number; stalledAheadMiB?: number; stalledGuestRamMiB?: number };

/** Bytes every in-VM download client in the current scenario has read so far. */
const vmRead = { n: 0 };

/**
 * One download as the agent makes it, on a host-service tunnel: egress
 * stream, CONNECT bulk.runfree.internal:<port>, then the host listener's
 * bytes back through the proxy VM. `rateMiBs`: read at most that many MiB/s
 * (0: as fast as possible); `stallMs`: read nothing for that long after the
 * first bytes.
 */
async function vmDownload(slot: number, o: { rateMiBs?: number; stallMs?: number; qemu?: number; baseline?: number } = {}): Promise<VmDownload> {
  const t0 = performance.now();
  const socket = await project.egress(slot);
  try {
    const connect = await connectThrough(socket, `bulk.runfree.internal:${bulk.port}`);
    const status = connect.head.split("\r\n")[0] ?? "";
    if (connect.status !== 200) return { ms: since(t0), status, bytes: 0 };
    const rate = (o.rateMiBs ?? 0) * MIB;
    let budget = rate > 0 ? rate / 10 : Number.POSITIVE_INFINITY;
    let stalled = false;
    let bytes = 0;
    const out: VmDownload = { ms: 0, status, bytes: 0 };
    const refill = rate > 0 ? setInterval(() => {
      budget = Math.min(budget + rate / 10, rate / 5);
      if (!stalled && budget > 0 && socket.isPaused()) socket.resume();
    }, 100) : undefined;
    await new Promise<void>((resolve) => {
      socket.on("data", (d: Buffer) => {
        bytes += d.length;
        vmRead.n += d.length;
        budget -= d.length;
        if (o.stallMs !== undefined && out.stalledAheadMiB === undefined && !stalled) {
          stalled = true;
          socket.pause();
          setTimeout(() => {
            out.stalledAheadMiB = r1((bulk.sent - (o.baseline ?? 0) - vmRead.n) / MIB);
            if (o.qemu !== undefined) out.stalledGuestRamMiB = r1(rssShmemMiB(o.qemu));
            stalled = false;
            socket.resume();
          }, o.stallMs);
          return;
        }
        if (budget <= 0) socket.pause();
      });
      socket.once("end", resolve);
      socket.once("close", resolve);
      socket.resume();
    });
    clearInterval(refill);
    return Object.assign(out, { ms: since(t0), bytes });
  } finally {
    socket.destroy();
  }
}

describe("guest RAM under large downloads against the 1 GiB cap: the VM transport (VM-PX-13)", () => {
  test(
    "256 MiB downloads on host-service tunnels through the relay and the proxy VM: one, two and four concurrent (1 GiB); one and four read at 4 MiB/s; one stalled 20 s; the proxy VM must survive every one",
    async () => {
      // Run alone (`-t`), the first-boot test above did not boot the proxy VM.
      if ((((await c.call("status")).proxy as ProxyStatus | undefined)?.state ?? "") !== "ready") {
        const first = await c.call("setPolicy", { build: LIVE_BUILD });
        if (first.ok !== true) throw new Error(`setPolicy refused: ${JSON.stringify(first)}`);
        await project.dialerReady();
        await sleep(3_000);
      }
      let [s1, s2] = (await freshSessions(2)) as [number, number];
      let qemu = qemuPid();
      // Two sessions, the streams spread over both (each session's host-service cap is 32).
      const on = (i: number): number => (i % 2 === 0 ? s1 : s2);
      const many = (n: number, o: { rateMiBs?: number } = {}) => (): Promise<VmDownload[]> => Promise.all(Array.from({ length: n }, (_, i) => vmDownload(on(i), o)));
      const scenarios: [string, (baseline: number) => Promise<VmDownload[]>][] = [
        ["download 256 MiB", many(1)],
        ["two concurrent 256 MiB downloads", many(2)],
        ["four concurrent 256 MiB downloads (1 GiB)", many(4)],
        ["download 256 MiB, slow reader 4 MiB/s", many(1, { rateMiBs: 4 })],
        ["four concurrent 256 MiB downloads, slow reader 4 MiB/s", many(4, { rateMiBs: 4 })],
        ["download 256 MiB, reader stalled 20 s after the first bytes", (baseline) => Promise.all([vmDownload(s1, { stallMs: 20_000, qemu, baseline })])],
      ];
      const incomplete: string[] = [];
      for (const [name, run] of scenarios) {
        const before = await proxyStatus();
        const idle = r1(rssShmemMiB(qemu));
        vmRead.n = 0;
        const baseline = bulk.sent;
        let peak = idle;
        let maxAhead = 0;
        const sampler = setInterval(() => {
          peak = Math.max(peak, rssShmemMiB(qemu));
          maxAhead = Math.max(maxAhead, bulk.sent - baseline - vmRead.n);
        }, 20);
        const downloads = await run(baseline);
        clearInterval(sampler);
        await sleep(5_000);
        const after = await proxyStatus();
        record({
          bench: BENCH,
          item: `${name} (host-service tunnel, in the proxy VM)`,
          value: {
            guestRamBeforeMiB: idle,
            guestRamPeakMiB: r1(peak),
            guestRamAfter5sMiB: r1(rssShmemMiB(qemu)),
            maxSourceAheadOfClientMiB: r1(maxAhead / MIB),
            downloads: downloads.map((d) => ({
              s: r1(d.ms / 1000),
              mib: r1(d.bytes / MIB),
              status: d.status,
              ...(d.bytes === bulk.mib * MIB ? {} : { shortBy: bulk.mib * MIB - d.bytes }),
              ...(d.stalledAheadMiB === undefined ? {} : { stalledAheadMiB: d.stalledAheadMiB, stalledGuestRamMiB: d.stalledGuestRamMiB }),
            })),
            proxyBootsBefore: before.boots,
            proxyBootsAfter: after.boots,
            oomKilled: after.boots !== before.boots || after.bootId !== before.bootId,
            oomConsoleLines: oomLines(),
          },
          method: "agent-side CONNECT bulk.runfree.internal:<port> on the slot's egress stream, relay, proxy VM (guard, host-service tunnel, bridge), host-service stream, projectd, host listener that writes 256 MiB with backpressure; ahead = listener bytes written minus client bytes read; QEMU RssShmem every 20 ms",
        });
        if (after.bootId !== before.bootId) {
          await waitForAsync("the fresh proxy VM to be ready", async () => (await proxyStatus()).state === "ready", 120_000);
          [s1, s2] = (await freshSessions(2)) as [number, number];
          qemu = qemuPid();
          await sleep(2_000);
          throw new Error(`${name}: the proxy VM was restarted (boots ${before.boots} -> ${after.boots})`);
        }
        // A short download is recorded (shortBy above) and fails the test at the end, so the later rows still run.
        for (const d of downloads) {
          if (d.bytes !== bulk.mib * MIB) incomplete.push(`${name}: ${d.status} ${d.bytes} bytes`);
        }
      }
      if (incomplete.length > 0) throw new Error(`incomplete downloads: ${incomplete.join("; ")}`);
    },
    BENCH_DEADLINE_MS,
  );
});

describe("slot use and exhaustion (VM-BR-5, VM-PD-8)", () => {
  test(
    "one slot per session, never reused; with every slot used and no live session the next addSession restarts the proxy VM: that reclaim's cost",
    async () => {
      // Use every slot left in this daemon lifetime (the ones above were never reused) while the
      // sessions above stay live, until one is refused; then end them all and take the reclaim.
      let refused: Record<string, unknown> | undefined;
      for (let n = 100; refused === undefined; n += 1) {
        const owner = await liveClient(project.paths);
        const reply = await owner.call("addSession", sessionBody(project.hash, n));
        if (reply.ok === true) {
          owners.push(owner);
          slots.push(reply.slot as number);
          if (slots.length > MAX_SLOTS) throw new Error(`more slots handed out than ${MAX_SLOTS}: ${slots.join(",")}`);
        } else {
          owner.close();
          refused = reply;
        }
      }
      await freshSessions(0);
      const before = await proxyStatus();
      const t0 = performance.now();
      const owner = await liveClient(project.paths);
      owners.push(owner);
      const reply = await owner.call("addSession", sessionBody(project.hash, 91));
      const reclaimMs = since(t0);
      const after = await proxyStatus();
      record({
        bench: BENCH,
        item: "slot use and exhaustion reclaim",
        value: {
          slotsHandedOut: slots,
          slotsPerSession: 1,
          refusedWhileLive: refused?.code ?? null,
          reclaimAddSessionMs: reclaimMs,
          reclaimedSlot: reply.slot ?? null,
          proxyBoots: [before.boots, after.boots],
        },
        method: `maxSlots=${MAX_SLOTS} (test-only); addSession per session until exhausted, one more refused while live; all end; the next addSession's wall time covers the proxy VM restart (VM-PD-8) and the new slot 1`,
      });
      if (reply.slot !== 1 || after.boots !== before.boots + 1) throw new Error(`the exhaustion reclaim did not restart to slot 1: ${JSON.stringify({ reply, before, after })}`);
    },
    BENCH_DEADLINE_MS,
  );
});
