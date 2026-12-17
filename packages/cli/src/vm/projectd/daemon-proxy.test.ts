// Proxy ops through the daemon's socket (VM runtime spec VM-PD-3, VM-PD-7,
// VM-PD-8, SEC-17, S11; plan WP2.4, WP2.6 leftovers). The proxy VM's side
// effects are the recording fakes of proxy-vm.test-harness.ts; the daemon,
// its socket, ProxyVm, ProxyOps, ProxyNet and the session table are real.

import fs from "node:fs";
import net from "node:net";

import { PROJECTD_PROTOCOL_VERSION } from "@runfree/runtime-contracts/projectd-api";
import { APPROVALS_DECISIONS_DIR, APPROVALS_PENDING_DIR } from "@runfree/runtime-contracts/write-approvals";
import { SESSION_ELIGIBILITY_PATH } from "@runfree/runtime-contracts/session-file";
import { PROXY_VM_PATHS } from "@runfree/runtime-contracts/vm-control";
import { afterEach, beforeEach, describe, expect, test } from "vitest";

import { mkShortTmp } from "../../../../../tests/support/short-tmp.ts";

import { Projectd, type ProjectdDeps } from "./daemon.ts";
import type { DialerHandle } from "./proxy-net.ts";
import { DialerSupervisor, ProxyNet } from "./proxy-net.ts";
import { BUILD, fakeProxyWorld, GEN_A, GEN_B, generation } from "./proxy-vm.test-harness.ts";
import { defaultSessionTableDeps, SessionTable } from "./sessions.ts";
import { ensureVmFolder, type ProjectdPaths, projectdPaths } from "./state.ts";

const HASH = "0123456789ab";
const TOKEN = "ghp_LIVE_SECRET_VALUE_0123456789";
const uid = process.getuid?.() ?? 0;
let root: string;
let paths: ProjectdPaths;
const daemons: Projectd[] = [];

beforeEach(() => {
  root = mkShortTmp("rf-pd-proxy-");
  paths = projectdPaths(HASH, { XDG_STATE_HOME: root });
  ensureVmFolder(paths, "linux", { uid });
});

afterEach(async () => {
  for (const d of daemons.splice(0)) await d.stop("test end");
  fs.rmSync(root, { recursive: true, force: true });
});

function harness(o: { proxy?: boolean; sessions?: boolean } = {}) {
  const fake = fakeProxyWorld();
  const dialerCalls: string[] = [];
  const handle = {
    setAllowed: async (hosts: readonly string[]) => {
      dialerCalls.push(`allow ${hosts.join(",")}`);
      fake.events.push(`dialer allow ${hosts.join(",")}`);
      return 0;
    },
    setAudit: async (ms: number) => {
      dialerCalls.push(`audit ${ms}`);
      return 0;
    },
    stop: () => {},
    kill: () => {},
    exited: false,
  } as unknown as DialerHandle;
  const deps: ProjectdDeps = {
    pid: process.pid,
    owner: { uid },
    holdsLock: () => true,
    startTime: () => "4242",
    randomHex: () => "abc123",
    proxyNet: (log) => new ProxyNet({ dialer: new DialerSupervisor({ socketPath: "/nowhere", start: async () => handle }, log), log }),
    ...(o.proxy === false ? {} : { proxyVm: () => fake.deps }),
    proxyVmDeadlines: { proofMs: 500, helperMs: 500, muxMs: 500, readyMs: 1000, exitMs: 50 },
    ...(o.sessions
      ? {
          sessions: (log, _net, proxy) =>
            new SessionTable(defaultSessionTableDeps({ proxy: proxy as never, launchAgentVm: async () => ({ openCtl: () => { throw new Error("no"); }, kill: async () => {}, exited: new Promise(() => {}) }) }, log, HASH)),
        }
      : {}),
  };
  return { fake, deps, dialerCalls };
}

async function start(deps: ProjectdDeps, build = BUILD): Promise<Projectd> {
  const d = await Projectd.start({ paths, build, idleMs: 60_000, platform: "linux" }, deps);
  daemons.push(d);
  return d;
}

async function client() {
  const socket = net.createConnection({ path: paths.socket });
  await new Promise<void>((resolve, reject) => {
    socket.once("connect", resolve);
    socket.once("error", reject);
  });
  let buf = "";
  const waiters: ((v: Record<string, unknown>) => void)[] = [];
  socket.on("data", (c: Buffer) => {
    buf += c.toString();
    for (let nl = buf.indexOf("\n"); nl >= 0; nl = buf.indexOf("\n")) {
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 1);
      waiters.shift()?.(JSON.parse(line) as Record<string, unknown>);
    }
  });
  const call = (op: string, body: Record<string, unknown> = {}) =>
    new Promise<Record<string, unknown>>((resolve) => {
      waiters.push(resolve);
      socket.write(`${JSON.stringify({ v: PROJECTD_PROTOCOL_VERSION, op, ...body })}\n`);
    });
  await call("hello", { build: BUILD });
  return { call, close: () => socket.destroy() };
}

describe("OLD-2 / VM-PD-7: a policy change reaches only a proxy of this CLI's build", () => {
  test("another build: build-mismatch, nothing booted or pushed, the message names the fix", async () => {
    const h = harness();
    await start(h.deps);
    const c = await client();
    const reply = await c.call("setPolicy", { build: "runfree-9.9.9" });
    expect(reply).toMatchObject({ ok: false, code: "build-mismatch" });
    expect(String(reply.message)).toContain("saved but this project daemon does not apply it");
    expect(String(reply.message)).toContain("runfree stop");
    expect(h.fake.events).toEqual([]);
  });

  test("the same build: dialer allowlist first, then the proxy VM boots with the saved generation; hello names the proxy build", async () => {
    const h = harness();
    await start(h.deps);
    const c = await client();
    expect(await c.call("hello", { build: BUILD })).toMatchObject({ proxyBuild: null });
    expect(await c.call("setPolicy", { build: BUILD, writeApprovalHoldSeconds: 30 })).toMatchObject({ ok: true, controlGeneration: GEN_A });
    expect(h.fake.events.indexOf("dialer allow api.example.com")).toBeLessThan(h.fake.events.indexOf("launch 1"));
    expect(await c.call("hello", { build: BUILD })).toMatchObject({ proxyBuild: BUILD });
    expect(await c.call("status")).toMatchObject({ proxy: { state: "ready", controlGeneration: GEN_A, boots: 1 } });
    // A changed generation reaches the live VM, dialer first.
    h.fake.setGeneration(generation(GEN_B, ["api.github.com"]));
    expect(await c.call("setPolicy", { build: BUILD })).toMatchObject({ ok: true, controlGeneration: GEN_B });
    const tail = h.fake.events.slice(h.fake.events.indexOf("dialer allow api.github.com"));
    expect(tail.some((e) => e.endsWith("/active.json"))).toBe(true);
  });

  test("no saved policy: no-policy, nothing launched", async () => {
    const h = harness();
    h.fake.setGeneration(undefined);
    await start(h.deps);
    const c = await client();
    expect(await c.call("setPolicy", { build: BUILD })).toMatchObject({ ok: false, code: "no-policy" });
    expect(h.fake.events.filter((e) => e.startsWith("launch"))).toEqual([]);
  });
});

describe("setToken (SEC-17, S11)", () => {
  test("bad shapes and a stale binding are refused before any write; the current one is pushed; the token is never logged", async () => {
    const h = harness();
    await start(h.deps);
    const c = await client();
    await c.call("setPolicy", { build: BUILD });
    const status = (await c.call("status")).proxy as { bootId: string; controlGeneration: string };
    const writes = () => h.fake.events.filter((e) => e.startsWith(`put ${PROXY_VM_PATHS.secretsDir}`));
    expect(await c.call("setToken", { name: "../x", data: TOKEN, bootId: status.bootId, controlGeneration: status.controlGeneration })).toMatchObject({ code: "bad-request" });
    expect(await c.call("setToken", { name: "github", data: TOKEN })).toMatchObject({ code: "bad-request" });
    expect(await c.call("setToken", { name: "github", data: TOKEN, bootId: "00000009-0000-4000-8000-000000000000", controlGeneration: status.controlGeneration })).toMatchObject({ ok: false, code: "binding-stale" });
    expect(writes()).toEqual([]);
    expect(await c.call("setToken", { name: "github", data: TOKEN, bootId: status.bootId, controlGeneration: status.controlGeneration })).toMatchObject({ ok: true, pushed: true });
    expect(writes()).toEqual([`put ${PROXY_VM_PATHS.secretsDir}/github`]);
    // After a restart the old binding is refused; reclaim: read status again and push.
    await c.call("restart");
    expect(await c.call("setToken", { name: "github", data: TOKEN, bootId: status.bootId, controlGeneration: status.controlGeneration })).toMatchObject({ code: "binding-stale" });
    const fresh = (await c.call("status")).proxy as { bootId: string; controlGeneration: string };
    expect(await c.call("setToken", { name: "github", data: TOKEN, bootId: fresh.bootId, controlGeneration: fresh.controlGeneration })).toMatchObject({ ok: true });
    expect(await c.call("setToken", { name: "github", data: null })).toMatchObject({ ok: true, removed: true });
    const logged = fs.readFileSync(paths.log, "utf8");
    expect(logged).toContain("token github pushed");
    expect(logged).not.toContain(TOKEN);
  });

  test("status lists the token names pushed into this proxy boot (names only); a refused push, a removal and a restart drop them", async () => {
    const h = harness();
    await start(h.deps);
    const c = await client();
    expect(await c.call("status")).toMatchObject({ tokens: [] });
    await c.call("setPolicy", { build: BUILD });
    const status = (await c.call("status")).proxy as { bootId: string; controlGeneration: string };
    const push = (name: string, bootId = status.bootId) => c.call("setToken", { name, data: TOKEN, bootId, controlGeneration: status.controlGeneration });
    expect(await push("github", "00000009-0000-4000-8000-000000000000")).toMatchObject({ code: "binding-stale" });
    expect(await c.call("status")).toMatchObject({ tokens: [] });
    await push("npm");
    await push("github");
    const listed = await c.call("status");
    expect(listed.tokens).toEqual(["github", "npm"]);
    expect(JSON.stringify(listed)).not.toContain(TOKEN);
    await c.call("setToken", { name: "npm", data: null });
    expect((await c.call("status")).tokens).toEqual(["github"]);
    // A fresh proxy VM holds no token: the list starts empty again.
    await c.call("restart");
    expect((await c.call("status")).tokens).toEqual([]);
  });
});

describe("approvals: pending, decide, clearDeny", () => {
  const EPOCH = "e".repeat(64);
  const ID = "1".repeat(32);
  const pendingRecord = {
    v: 1,
    id: ID,
    processEpoch: EPOCH,
    host: "api.github.com",
    method: "POST",
    path: "/repos/x/y/issues",
    category: "method",
    tokenNames: [],
    generation: "g",
    heldAt: "2026-11-23T10:00:00.000Z",
    expiresAt: "2099-11-23T10:02:00.000Z",
  };

  test("pending lists only well-formed records; decide writes once, bound to the epoch; clearDeny keeps one control file", async () => {
    const h = harness();
    await start(h.deps);
    const c = await client();
    expect(await c.call("pending")).toMatchObject({ ok: false, code: "proxy-down" });
    await c.call("setPolicy", { build: BUILD });
    const vm = h.fake.vms[0];
    vm?.files.set(`${APPROVALS_PENDING_DIR}/process-epoch`, EPOCH);
    vm?.files.set(`${APPROVALS_PENDING_DIR}/${ID}.json`, JSON.stringify(pendingRecord));
    vm?.files.set(`${APPROVALS_PENDING_DIR}/${"2".repeat(32)}.json`, "{not json");
    expect(await c.call("pending")).toMatchObject({ ok: true, writeApprovals: null });
    const snapshot = JSON.stringify({ held: 0, denyId: "3".repeat(32), grants: [], updatedAt: "2026-11-24T00:00:00.000Z" });
    vm?.files.set("/run/runfree-proxy-status/request-proxy/write-approvals.json", `${snapshot}\n`);
    const pending = await c.call("pending", { heartbeat: true });
    expect(pending).toMatchObject({ ok: true, processEpoch: EPOCH, writeApprovals: snapshot });
    expect((pending.records as { id: string }[]).map((r) => r.id)).toEqual([ID]);
    expect(vm?.files.get(`${APPROVALS_DECISIONS_DIR}/watcher-heartbeat`)).toBe(EPOCH);

    expect(await c.call("decide", { record: { v: 1, id: ID, decision: "approve", scope: "request", processEpoch: "f".repeat(64) } })).toMatchObject({ code: "not-pending" });
    expect(await c.call("decide", { record: { v: 1, id: ID, decision: "approve", scope: "request", processEpoch: EPOCH } })).toMatchObject({ ok: true });
    expect(JSON.parse(vm?.files.get(`${APPROVALS_DECISIONS_DIR}/${ID}.json`) ?? "{}")).toMatchObject({ id: ID, decision: "approve", processEpoch: EPOCH });
    expect(await c.call("decide", { record: { v: 1, id: ID, decision: "deny", processEpoch: EPOCH } })).toMatchObject({ code: "already-decided" });

    const first = await c.call("clearDeny", { denyId: "3".repeat(32) });
    const second = await c.call("clearDeny", { denyId: "3".repeat(32) });
    expect(first).toMatchObject({ ok: true });
    const controls = [...(vm?.files.keys() ?? [])].filter((k) => k.includes("/control-"));
    expect(controls).toHaveLength(1);
    expect(controls[0]).toContain(String(second.requestId));
  });
});

describe("audit, verbose, logs, restart", () => {
  test("audit: dialer window and marker; both kept and pushed again after a restart", async () => {
    const h = harness();
    await start(h.deps);
    const c = await client();
    await c.call("setPolicy", { build: BUILD });
    expect(await c.call("audit", { on: true, durationMs: 9 * 60 * 60 * 1000 })).toMatchObject({ code: "bad-request" });
    expect(await c.call("status")).toMatchObject({ audit: { active: false } });
    expect(await c.call("audit", { on: true, durationMs: 60_000 })).toMatchObject({ ok: true, active: true });
    const status = await c.call("status");
    expect(status).toMatchObject({ audit: { active: true } });
    expect(Date.parse(String((status.audit as { expiresAt?: string }).expiresAt))).toBeGreaterThan(Date.now());
    expect(await c.call("verbose", { on: true, name: "cli-1" })).toMatchObject({ ok: true });
    expect(h.dialerCalls).toContain("audit 60000");
    await c.call("restart");
    const vm2 = h.fake.vms[1];
    expect(vm2?.files.has("/run/runfree-proxy-audit/active.json")).toBe(true);
    expect(vm2?.files.has(`${PROXY_VM_PATHS.verboseDir}/cli-1`)).toBe(true);
    expect(await c.call("audit", { on: false })).toMatchObject({ ok: true, active: false });
    expect(await c.call("status")).toMatchObject({ audit: { active: false } });
    expect(vm2?.files.has("/run/runfree-proxy-audit/active.json")).toBe(false);
    expect(h.dialerCalls.at(-1)).toBe("audit 0");
  });

  test("logs reads the event log; restart gives a new boot id", async () => {
    const h = harness();
    await start(h.deps);
    const c = await client();
    await c.call("setPolicy", { build: BUILD });
    const before = (await c.call("status")).proxy as { bootId: string };
    expect(await c.call("restart")).toMatchObject({ ok: true, controlGeneration: GEN_A });
    const after = (await c.call("status")).proxy as { bootId: string };
    expect(after.bootId).not.toBe(before.bootId);
    const logs = await c.call("logs", { tail: 50 });
    expect((logs.lines as string[]).some((l) => l.includes("proxy VM boot 2 ready"))).toBe(true);
  });

  test("a daemon without the proxy VM refuses proxy ops with not-built", async () => {
    const h = harness({ proxy: false });
    await start(h.deps);
    const c = await client();
    expect(await c.call("setPolicy", { build: BUILD })).toMatchObject({ code: "not-built" });
    expect(await c.call("status")).toMatchObject({ proxy: { state: "down" } });
  });
});

describe("VM-PD-8 / SEC-16 with the real proxy hooks", () => {
  test("addSession boots the proxy first; slot exhaustion at zero live sessions restarts the proxy VM", async () => {
    const h = harness({ sessions: true });
    const deps: ProjectdDeps = {
      ...h.deps,
      sessions: (log, _net, proxy) =>
        new SessionTable({
          ...defaultSessionTableDeps({ proxy: proxy as never, launchAgentVm: async () => ({ openCtl: () => { throw new Error("no"); }, kill: async () => {}, exited: new Promise(() => {}) }) }, log, HASH),
          maxSlots: 1,
        }),
    };
    await start(deps);
    const c = await client();
    const body = {
      agent: "claude",
      projectId: HASH,
      sessionId: "rf-20261123-abcdef",
      selectedAgentImageId: `sha256:${"b".repeat(64)}`,
      sessionAgentGenerationDigest: `sha256:${"b".repeat(64)}`,
      controlPlaneGenerationDigest: `sha256:${"b".repeat(64)}`,
      admissionContractEpoch: 1,
      launchMode: "interactive",
      name: "s",
      command: "claude",
      startedAt: "2026-11-23T10:00:00.000Z",
      vm: { disk: "/nonexistent/agent.img", shares: [] },
    };
    const first = await c.call("addSession", body);
    expect(first).toMatchObject({ ok: true, slot: 1 });
    expect(h.fake.events.filter((e) => e.startsWith("launch"))).toEqual(["launch 1"]);
    expect(await c.call("addSession", body)).toMatchObject({ ok: false, code: "slots-exhausted" });
    await c.call("removeSession", { key: first.key });
    expect(await c.call("addSession", body)).toMatchObject({ ok: true, slot: 1 });
    expect(h.fake.events.filter((e) => e.startsWith("launch"))).toEqual(["launch 1", "launch 2"]);
  });
});

describe("F1: projectd pushes eligibility.json after every proxy VM boot and every session change", () => {
  test("addSession widens it before the session file; a restart re-pushes it before the file; the last removal deletes it", async () => {
    const h = harness({ sessions: true });
    await start(h.deps);
    const c = await client();
    const digest = `sha256:${"b".repeat(64)}`;
    const added = await c.call("addSession", {
      agent: "claude",
      projectId: HASH,
      sessionId: "rf-20261123-abcdef",
      selectedAgentImageId: digest,
      sessionAgentGenerationDigest: digest,
      controlPlaneGenerationDigest: digest,
      admissionContractEpoch: 1,
      launchMode: "interactive",
      name: "s",
      command: "claude",
      startedAt: "2026-11-23T10:00:00.000Z",
      vm: { disk: "/nonexistent/agent.img", shares: [] },
    });
    expect(added).toMatchObject({ ok: true, slot: 1 });
    const file = `put /run/runfree-sessions/sessions/${String(added.key)}.json`;
    const eligibility = `put ${SESSION_ELIGIBILITY_PATH}`;
    const order = (events: readonly string[]) => events.filter((e) => e === eligibility || e === file || e === "start" || e.startsWith("launch"));
    expect(order(h.fake.events)).toEqual(["launch 1", "start", eligibility, file]);
    const pushed = JSON.parse(h.fake.vms[0]?.files.get(SESSION_ELIGIBILITY_PATH) ?? "{}") as Record<string, unknown>;
    expect(pushed).toMatchObject({ projectId: HASH, controlPlaneGenerationDigest: digest, agentInternalNetworkId: added.networkId });

    // A fresh boot holds no eligibility: the boot re-pushes it before the session file, and before `start`.
    h.fake.events.length = 0;
    expect(await c.call("restart")).toMatchObject({ ok: true });
    expect(order(h.fake.events)).toEqual(["launch 2", eligibility, file, "start"]);
    expect(h.fake.vms[1]?.files.get(SESSION_ELIGIBILITY_PATH)).toBe(h.fake.vms[0]?.files.get(SESSION_ELIGIBILITY_PATH));

    h.fake.events.length = 0;
    await c.call("removeSession", { key: added.key });
    const removed = h.fake.events.filter((e) => e.includes("/run/runfree-sessions/"));
    expect(removed).toEqual([`delete /run/runfree-sessions/sessions/${String(added.key)}.json`, `delete ${SESSION_ELIGIBILITY_PATH}`]);
  });
});
