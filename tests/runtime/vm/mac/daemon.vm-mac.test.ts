// Project daemon lifecycle edges on macOS, live: daemon.vm.test.ts's
// assertions with the darwin pieces (plan phase M, M1):
//
//   VM-PD-7  CLI (ensureProjectd) ─▶ a daemon of another protocol under the
//              real lock, `rf-vz lock` (Lock.swift) in place of `rfconfine
//              lock`; the verified holder is the lsof answer (lock.ts:
//              an rf-vz child of the daemon with the lock file open)
//   VM-PD-8  slot exhaustion on the real proxy VM (rf-vz; MacLiveProject)
//   VM-PX-8  event log rotation, read across both files
//
// The CLI side runs this repo's source (node --import tsx src/cli.ts), a
// developer build, so `runtime projectd` passes the macOS VM backend gate
// with RUNFREE_VZ_SPIKE=1 (which projectdDaemonEnvironment passes on).
// No internet.

import childProcess, { type SpawnOptions } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

import { PROJECTD_PROTOCOL_VERSION } from "@runfree/runtime-contracts/projectd-api";
import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { verifyVmParts } from "../../../../packages/cli/src/vm/assets.ts";
import { ensureProjectd, type EnsureOptions, type StartDeps, stopProjectd } from "../../../../packages/cli/src/vm/projectd/client.ts";
import { PROXY_EVENT_LOG_FILE } from "../../../../packages/cli/src/vm/projectd/daemon.ts";
import { holdsProjectdLock, projectdLockHelperPart } from "../../../../packages/cli/src/vm/projectd/lock.ts";
import { processAlive, projectdPaths, readPidFile } from "../../../../packages/cli/src/vm/projectd/state.ts";
import { REPO_ROOT, waitFor, waitForAsync } from "../fixture.ts";
import { leftoverMacFixtureState, MacVmFixture, processesNaming } from "./mac-fixture.ts";
import { connectThrough, type LiveClient, liveClient, LIVE_BUILD, MacLiveProject, sessionBody, sessionServed } from "./mac-live-project.ts";

afterAll(() => {
  expect(leftoverMacFixtureState()).toEqual([]);
});

/**
 * Any process with the lock file open (`lsof -t`). On macOS the holder is
 * reparented to launchd when its daemon dies and exits a moment later, so
 * "the daemon's rf-vz child holds it" (holdsProjectdLock) turns false a
 * little before the lock is free; the next daemon would then exit 75.
 */
function lockFileOpen(file: string): boolean {
  const r = childProcess.spawnSync("/usr/sbin/lsof", ["-n", "-P", "-w", "-t", "--", file], { encoding: "utf8", env: { LC_ALL: "C" } });
  return r.stdout.trim() !== "";
}

describe("VM-PD-7: a running daemon of another protocol", () => {
  const HASH = "0123456789ab";
  const NEWER = PROJECTD_PROTOCOL_VERSION + 1;
  let root: string;
  let stateHome: string;
  let paths: ReturnType<typeof projectdPaths>;
  let env: NodeJS.ProcessEnv;
  const SELF = { command: process.execPath, args: ["--import", "tsx", path.join(REPO_ROOT, "src", "cli.ts")] };
  const HARNESS = path.join(REPO_ROOT, "tests/runtime/vm/projectd-protocol.harness.ts");
  let fixture: MacVmFixture;
  /** The verified lock helper part: rf-vz (`rf-vz lock`) on macOS. */
  let lockHelper: string;
  const started = new Set<number>();
  const deps: StartDeps = {
    spawn: (command: string, args: readonly string[], options: SpawnOptions) => {
      const child = childProcess.spawn(command, args, { ...options, env: { ...options.env, XDG_STATE_HOME: stateHome } });
      if (child.pid !== undefined) started.add(child.pid);
      return child;
    },
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  };
  const options = (): EnsureOptions => ({ paths, hash: HASH, build: "live-test", rfconfine: lockHelper, self: SELF });

  /** The other-protocol daemon, started under the real lock (`rf-vz lock`) like `runfree runtime projectd`. */
  async function startOther(protocol: number): Promise<number> {
    fs.mkdirSync(paths.vmDir, { recursive: true, mode: 0o700 });
    const child = childProcess.spawn(lockHelper, ["lock", paths.lock, "--", process.execPath, "--import", "tsx", HARNESS, String(protocol), HASH], { env, cwd: REPO_ROOT, stdio: "ignore", detached: true });
    started.add(child.pid as number);
    child.unref();
    const record = await waitFor("the other daemon's pid record and socket", () => {
      const r = readPidFile(paths.pidFile);
      return r !== undefined && fs.existsSync(paths.socket) ? r : undefined;
    }, 30_000);
    return record.pid;
  }

  /** A raw client speaking the other daemon's protocol (as that daemon's own CLI would). */
  async function rawClient(v: number): Promise<{ call(line: Record<string, unknown>): Promise<Record<string, unknown>>; close(): void }> {
    const socket = net.connect(paths.socket);
    socket.on("error", () => {});
    await new Promise<void>((resolve) => socket.once("connect", resolve));
    let buf = "";
    const waiters: ((r: Record<string, unknown>) => void)[] = [];
    socket.on("data", (d: Buffer) => {
      buf += d.toString();
      for (let nl = buf.indexOf("\n"); nl >= 0; nl = buf.indexOf("\n")) {
        waiters.shift()?.(JSON.parse(buf.slice(0, nl)) as Record<string, unknown>);
        buf = buf.slice(nl + 1);
      }
    });
    const call = (line: Record<string, unknown>) =>
      new Promise<Record<string, unknown>>((resolve) => {
        waiters.push(resolve);
        socket.write(`${JSON.stringify({ v, ...line })}\n`);
      });
    await call({ op: "hello", build: "other" });
    return { call, close: () => socket.destroy() };
  }

  beforeAll(() => {
    // One short root (macOS sun_path is 103 bytes) with the darwin parts; rf-vz is also the lock helper.
    fixture = MacVmFixture.create();
    root = fixture.root;
    stateHome = path.join(root, "x");
    paths = projectdPaths(HASH, { XDG_STATE_HOME: stateHome });
    env = { ...process.env, XDG_STATE_HOME: stateHome };
    [lockHelper] = verifyVmParts(fixture.parts(), [projectdLockHelperPart("darwin")]);
  });

  afterAll(async () => {
    const record = readPidFile(paths.pidFile);
    if (record !== undefined && processAlive(record.pid)) await stopProjectd(paths, { build: "live-test", force: true, helloTimeoutMs: 1000 }).catch(() => undefined);
    for (const pid of started) {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // Gone.
      }
    }
    await waitFor("every daemon to be gone", () => processesNaming(root).length === 0);
    fixture.dispose();
  });

  test("with a live session: the CLI refuses and names `runfree stop`; the daemon and its session are untouched; reclaim: the session ends, the next CLI replaces the daemon", async () => {
    const pid = await startOther(NEWER);
    const owner = await rawClient(NEWER);
    expect(await owner.call({ op: "addSession", ...sessionBody(HASH, 1) })).toMatchObject({ ok: true, slot: 1 });

    await expect(ensureProjectd(options(), deps)).rejects.toThrow(new RegExp(`protocol ${NEWER}.*1 session\\(s\\) still use it.*runfree stop`));
    expect(processAlive(pid)).toBe(true);
    const probe = await rawClient(NEWER);
    expect(await probe.call({ op: "status" })).toMatchObject({ ok: true, protocol: NEWER, sessions: 1 });
    probe.close();

    owner.close();
    await waitForAsync("the other daemon's session to end with its connection", async () => {
      const p = await rawClient(NEWER);
      const s = await p.call({ op: "status" });
      p.close();
      return s.sessions === 0;
    });
    const c = await ensureProjectd(options(), deps);
    expect(c.hello).toMatchObject({ protocol: PROJECTD_PROTOCOL_VERSION, sessions: 0 });
    expect(c.hello?.pid).not.toBe(pid);
    await waitFor("the old daemon to be gone and its lock free", () => !processAlive(pid) && !holdsProjectdLock(paths.lock, pid));
    c.close();
    expect(await stopProjectd(paths, { build: "live-test", force: false })).toEqual({ kind: "stopped" });
    await waitFor("the new daemon's socket to go and the lock to be free", () => !fs.existsSync(paths.socket) && !lockFileOpen(paths.lock));
  });

  test("VM-PD-1: two CLIs starting at once get one daemon", async () => {
    const [a, b] = await Promise.all([ensureProjectd(options(), deps), ensureProjectd(options(), deps)]);
    expect(a.hello?.pid).toBeDefined();
    expect(b.hello?.pid).toBe(a.hello?.pid);
    a.close();
    b.close();
    expect(await stopProjectd(paths, { build: "live-test", force: false })).toEqual({ kind: "stopped" });
    // The socket goes before the process exits and frees projectd.lock; the next
    // test's daemon would exit 75 on a lock still held.
    const pid = a.hello?.pid as number;
    await waitFor("the daemon to be gone and its lock free", () => !fs.existsSync(paths.socket) && !processAlive(pid) && !holdsProjectdLock(paths.lock, pid) && !lockFileOpen(paths.lock));
  });

  test("with no session: the CLI stops the old daemon and starts its own at once", async () => {
    const pid = await startOther(NEWER);
    const c = await ensureProjectd(options(), deps);
    expect(c.hello).toMatchObject({ protocol: PROJECTD_PROTOCOL_VERSION });
    expect(processAlive(pid)).toBe(false);
    c.close();
    expect(await stopProjectd(paths, { build: "live-test", force: false })).toEqual({ kind: "stopped" });
  });
});

describe("VM-PD-8 slot exhaustion and VM-PX-8 event log rotation on the real proxy VM", () => {
  const MAX_SLOTS = 2;
  const CAP = 16 * 1024;
  let project: MacLiveProject;
  let c: LiveClient;

  beforeAll(async () => {
    project = new MacLiveProject();
    const policy = { hosts: ["api.example.com"] };
    project.prepare(policy);
    await project.start({ policy, maxSlots: MAX_SLOTS, eventLogCap: CAP });
    c = await liveClient(project.paths);
    expect(await c.call("setPolicy", { build: LIVE_BUILD })).toMatchObject({ ok: true });
  });

  afterAll(async () => {
    c?.close();
    await project.stop();
    await waitFor("every helper to be gone", () => processesNaming(project.root).length === 0);
    project.dispose();
  });

  type Proxy = { state: string; bootId: string; boots: number };
  const proxy = async () => (await c.call("status")).proxy as Proxy;
  const sessionFiles = () => project.agents.size;

  test("used up with live sessions → slots-exhausted, nothing launched; still refused while one is live; reclaim at zero: fresh proxy VM, slot 1", async () => {
    const owners: LiveClient[] = [];
    for (let n = 1; n <= MAX_SLOTS; n += 1) {
      const owner = await liveClient(project.paths);
      owners.push(owner);
      expect(await owner.call("addSession", sessionBody(project.hash, n))).toMatchObject({ ok: true, slot: n });
    }
    const before = await proxy();
    const refused = await c.call("addSession", sessionBody(project.hash, 9));
    expect(refused).toMatchObject({ ok: false, code: "slots-exhausted" });
    expect(String(refused.message)).toContain(`${MAX_SLOTS} session(s) are still live`);
    expect(sessionFiles()).toBe(MAX_SLOTS);

    // One ends: its slot is not handed out again while another is live (SEC-16).
    (owners.shift() as LiveClient).close();
    await waitForAsync("the first session to end", async () => (await c.call("status")).sessions === 1);
    expect(await c.call("addSession", sessionBody(project.hash, 10))).toMatchObject({ ok: false, code: "slots-exhausted" });
    expect(await proxy()).toMatchObject({ bootId: before.bootId, boots: before.boots });

    (owners.shift() as LiveClient).close();
    await waitForAsync("no session to be live", async () => (await c.call("status")).sessions === 0);
    const owner = await liveClient(project.paths);
    expect(await owner.call("addSession", sessionBody(project.hash, 11))).toMatchObject({ ok: true, slot: 1 });
    const after = await proxy();
    expect(after).toMatchObject({ state: "ready", boots: before.boots + 1 });
    expect(after.bootId).not.toBe(before.bootId);
    expect(fs.readFileSync(project.paths.log, "utf8")).toContain("session slots exhausted with no live session: restarting the proxy VM (VM-PD-8)");
    // The fresh proxy VM serves the new slot 1: addSession pushed eligibility itself (F1).
    await waitForAsync("the fresh proxy VM to serve slot 1", () => sessionServed(project, 1));
    owner.close();
    await waitForAsync("the session to end", async () => (await c.call("status")).sessions === 0);
  });

  test("the event log rotates at its cap into two files and keeps the newest lines; logs reads across both, with since and tail", async () => {
    const owner = await liveClient(project.paths);
    const added = await owner.call("addSession", sessionBody(project.hash, 20));
    expect(added).toMatchObject({ ok: true });
    const slot = added.slot as number;
    await waitForAsync("the proxy to serve the session", () => sessionServed(project, slot));
    const file = path.join(project.paths.vmDir, PROXY_EVENT_LOG_FILE);
    // Each refused CONNECT is one `proxy-denial` line naming its host.
    const deny = async (i: number) => {
      const s = await project.egress(slot);
      const head = await connectThrough(s, `deny-${i}.rfvm.test:8443`);
      s.destroy();
      expect(head.status, head.head).toBe(403);
    };
    let i = 0;
    const next = () => {
      i += 1;
      return deny(i);
    };
    while (!fs.existsSync(`${file}.1`) || fs.statSync(`${file}.1`).size < CAP / 2) await next();
    for (let k = 0; k < 200; k += 1) await next();
    const last = `deny-${i}.rfvm.test`;
    await waitForAsync("the newest denial in the log", async () => ((await c.call("logs", { tail: 5 })).lines as string[]).some((l) => l.includes(`"host":"${last}"`)));
    for (const f of [file, `${file}.1`]) expect(fs.statSync(f).size, f).toBeLessThanOrEqual(CAP);
    expect(fs.existsSync(`${file}.2`)).toBe(false);
    const all = fs.readFileSync(`${file}.1`, "utf8") + fs.readFileSync(file, "utf8");
    // The oldest lines were dropped; every kept line is host-stamped.
    expect(all).not.toContain('"host":"deny-1.rfvm.test"');
    for (const line of all.trimEnd().split("\n")) expect(line).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z /);
    const tail = (await c.call("logs", { tail: 3 })).lines as string[];
    expect(tail).toHaveLength(3);
    expect((await c.call("logs", { since: new Date(Date.now() + 60_000).toISOString() })).lines).toEqual([]);
    const both = (await c.call("logs", { match: "proxy-denial:" })).lines as string[];
    expect(both).toEqual(all.trimEnd().split("\n").filter((l) => l.includes("proxy-denial:")));
    owner.close();
  });
});
