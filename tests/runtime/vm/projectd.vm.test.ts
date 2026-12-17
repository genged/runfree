// Project daemon core, live (VM runtime spec VM-PD-1..6, SEC-12; plan WP2.3,
// review S9): the real CLI in its hidden `runtime projectd` mode, started by
// the real client under the real `rfconfine lock` from the verified parts.
//
//   ensureProjectd ─spawn─▶ rfconfine lock vm/projectd.lock -- node … runtime projectd
//                               ├─ holder (fork; keeps the lock fd)
//                               └─ exec ─▶ daemon (same pid, lock fd closed on exec)
//
// No VM boots here; the helpers-die-with-the-daemon check uses a stand-in
// parent (projectd-children.harness.ts) running the real `ProjectdChildren`.

import childProcess, { type SpawnOptions } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterAll, afterEach, beforeAll, describe, expect, test } from "vitest";

import { locateVmParts, verifyVmParts, VM_PART_RFCONFINE } from "../../../packages/cli/src/vm/assets.ts";
import {
  connectProjectd,
  ensureProjectd,
  type EnsureOptions,
  ProjectdHungError,
  type StartDeps,
  stopProjectd,
} from "../../../packages/cli/src/vm/projectd/client.ts";
import { holdsProjectdLock, PROJECTD_LOCK_BUSY_EXIT, verifyProjectdHolder } from "../../../packages/cli/src/vm/projectd/lock.ts";
import { projectdPaths, procStartTime, readPidFile, writePidFile } from "../../../packages/cli/src/vm/projectd/state.ts";
import { childPids, cmdline, devPartsManifest, installParts, PROBE, processAlive, REPO_ROOT, VM_FIXTURE_PREFIX, waitFor } from "./fixture.ts";

const HASH = "0123456789ab";
const CLI_SOURCE = path.join(REPO_ROOT, "src", "cli.ts");
const SELF = { command: process.execPath, args: ["--import", "tsx", CLI_SOURCE] };
const HARNESS = path.join(REPO_ROOT, "tests/runtime/vm/projectd-children.harness.ts");

const root = fs.mkdtempSync(path.join(os.tmpdir(), VM_FIXTURE_PREFIX));
const stateHome = path.join(root, "state");
const paths = projectdPaths(HASH, { XDG_STATE_HOME: stateHome });
const env = { ...process.env, XDG_STATE_HOME: stateHome };
let rfconfine: string;
const started = new Set<number>();

const deps: StartDeps = {
  spawn: (command: string, args: readonly string[], options: SpawnOptions) => {
    // The client's allowlisted env (review R3), pointed at this test's state folder.
    const child = childProcess.spawn(command, args, { ...options, env: { ...options.env, XDG_STATE_HOME: stateHome } });
    if (child.pid !== undefined) started.add(child.pid);
    return child;
  },
  sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
};

function options(over: Partial<EnsureOptions> = {}): EnsureOptions {
  return { paths, hash: HASH, build: "live-test", rfconfine, self: SELF, ...over };
}

function daemonPid(): number {
  const record = readPidFile(paths.pidFile);
  if (record === undefined) throw new Error("no projectd.pid");
  return record.pid;
}

/** Waits until the daemon's pid is gone and the lock is free. */
async function waitGone(pid: number): Promise<void> {
  await waitFor(`daemon ${pid} to exit and drop the lock`, () => !processAlive(pid) && !holdsProjectdLock(paths.lock, pid));
}

beforeAll(() => {
  const prefix = path.join(root, "prefix");
  [rfconfine] = verifyVmParts(locateVmParts(devPartsManifest(), installParts(prefix)), [VM_PART_RFCONFINE]);
});

afterEach(async () => {
  const record = readPidFile(paths.pidFile);
  if (record !== undefined && processAlive(record.pid)) {
    process.kill(record.pid, "SIGCONT");
    await stopProjectd(paths, { build: "live-test", force: true, helloTimeoutMs: 1000 }).catch(() => undefined);
  }
});

afterAll(() => {
  for (const pid of started) {
    try {
      process.kill(pid, "SIGKILL");
    } catch {
      // Gone.
    }
  }
  fs.rmSync(root, { recursive: true, force: true });
});

describe("start, lock and S9 holder facts", () => {
  test("first CLI starts the daemon under the lock; pid record verified; the daemon holds no lock fd (O_CLOEXEC); no CLI token in its env", async () => {
    const savedToken = process.env.GH_TOKEN;
    process.env.GH_TOKEN = "rf-sentinel-token-r3";
    let c: Awaited<ReturnType<typeof ensureProjectd>>;
    try {
      c = await ensureProjectd(options(), deps);
    } finally {
      if (savedToken === undefined) delete process.env.GH_TOKEN;
      else process.env.GH_TOKEN = savedToken;
    }
    const pid = daemonPid();
    // Review R3: the long-lived daemon never holds the CLI's shell tokens.
    const environ = fs.readFileSync(`/proc/${pid}/environ`, "latin1");
    expect(environ).not.toContain("rf-sentinel-token-r3");
    expect(environ.split("\0")).toContain(`XDG_STATE_HOME=${stateHome}`);
    expect(c.hello).toMatchObject({ pid, build: expect.any(String), proxyBuild: null, sessions: 0 });
    expect(started.has(pid)).toBe(true);
    expect(verifyProjectdHolder(paths)).toMatchObject({ ok: true, record: { pid, startTime: procStartTime(pid) } });
    expect(fs.statSync(paths.vmDir).mode & 0o7777).toBe(0o700);
    expect(fs.lstatSync(paths.socket).mode & 0o077).toBe(0);
    const lockIno = fs.statSync(paths.lock).ino;
    const fdTargets = (p: number) => fs.readdirSync(`/proc/${p}/fd`).map((fd) => {
      try {
        return fs.statSync(`/proc/${p}/fd/${fd}`).ino;
      } catch {
        return -1;
      }
    });
    expect(fdTargets(pid)).not.toContain(lockIno);
    // The holder is the daemon's one child, and it alone keeps the lock fd.
    const [holder] = childPids(pid);
    expect(holder).toBeDefined();
    expect(fdTargets(holder as number)).toContain(lockIno);
    expect(cmdline(pid)?.slice(-4)).toEqual(["runtime", "projectd", "--project", HASH]);
    c.close();
  });

  test("a second instance exits 75 before touching anything", async () => {
    const c = await ensureProjectd(options(), deps);
    const socketIno = fs.lstatSync(paths.socket).ino;
    const pidText = fs.readFileSync(paths.pidFile, "utf8");
    const second = childProcess.spawnSync(rfconfine, ["lock", paths.lock, "--", process.execPath, "--import", "tsx", CLI_SOURCE, "runtime", "projectd", "--project", HASH], { env });
    expect(second.status).toBe(PROJECTD_LOCK_BUSY_EXIT);
    expect(fs.lstatSync(paths.socket).ino).toBe(socketIno);
    expect(fs.readFileSync(paths.pidFile, "utf8")).toBe(pidText);
    expect(await c.request({ op: "status" })).toMatchObject({ ok: true });
    c.close();
  });

  test("the daemon run by hand without the lock refuses before touching anything", () => {
    const before = fs.readdirSync(paths.vmDir).sort();
    const run = childProcess.spawnSync(process.execPath, ["--import", "tsx", CLI_SOURCE, "runtime", "projectd", "--project", HASH], { env, encoding: "utf8" });
    expect(run.status).not.toBe(0);
    expect(run.stderr).toMatch(/does not hold .*projectd.lock/);
    expect(fs.readdirSync(paths.vmDir).sort()).toEqual(before);
  });
});

describe("reclaim", () => {
  test("crashed daemon (SIGKILL): its lock holder dies, the lock frees, the next CLI starts a fresh daemon over the stale socket", async () => {
    const c = await ensureProjectd(options(), deps);
    const pid = daemonPid();
    const [holder] = childPids(pid);
    process.kill(pid, "SIGKILL");
    await waitGone(pid);
    await waitFor("the lock holder to die with the daemon", () => !processAlive(holder as number));
    expect(fs.lstatSync(paths.socket).isSocket()).toBe(true);
    expect(await connectProjectd(paths, "live-test")).toBeUndefined();
    c.close();
    const fresh = await ensureProjectd(options(), deps);
    expect(fresh.hello?.pid).not.toBe(pid);
    expect(fs.readFileSync(paths.log, "utf8")).toMatch(/removed a leftover projectd.sock/);
    fresh.close();
  });

  test("S9 hung daemon: hello times out → refusal naming stop --force; an unverified pid is never killed; stop --force kills the verified holder", async () => {
    (await ensureProjectd(options(), deps)).close();
    const pid = daemonPid();
    const record = readPidFile(paths.pidFile);
    process.kill(pid, "SIGSTOP");

    await expect(connectProjectd(paths, "live-test", 300)).rejects.toThrow(ProjectdHungError);
    await expect(ensureProjectd(options({ helloTimeoutMs: 300 }), deps)).rejects.toThrow(/runfree stop --force/);
    await expect(stopProjectd(paths, { build: "live-test", force: false, helloTimeoutMs: 300 })).rejects.toThrow(ProjectdHungError);

    // A reused pid: another live process, with its own true start time, does not hold the lock.
    const other = childProcess.spawn("/bin/sleep", ["600"], { stdio: "ignore" });
    const otherPid = other.pid as number;
    writePidFile(paths.pidFile, { pid: otherPid, startTime: procStartTime(otherPid) as string });
    await expect(stopProjectd(paths, { build: "live-test", force: true, helloTimeoutMs: 300 })).rejects.toThrow(/nothing was killed.*does not hold/);
    // The daemon's own pid with another start time: not the recorded daemon.
    writePidFile(paths.pidFile, { pid, startTime: "1" });
    await expect(stopProjectd(paths, { build: "live-test", force: true, helloTimeoutMs: 300 })).rejects.toThrow(/nothing was killed.*different time/);
    expect(processAlive(otherPid)).toBe(true);
    expect(processAlive(pid)).toBe(true);
    other.kill("SIGKILL");

    writePidFile(paths.pidFile, record as NonNullable<typeof record>);
    expect(await stopProjectd(paths, { build: "live-test", force: true, helloTimeoutMs: 300 })).toEqual({ kind: "killed", pid });
    await waitGone(pid);
    const fresh = await ensureProjectd(options(), deps);
    expect(fresh.hello?.pid).not.toBe(pid);
    fresh.close();
  });

  test("runfree stop path: a live daemon stops on request and removes its socket and pid file", async () => {
    (await ensureProjectd(options(), deps)).close();
    const pid = daemonPid();
    expect(await stopProjectd(paths, { build: "live-test", force: false })).toEqual({ kind: "stopped" });
    await waitGone(pid);
    expect(fs.existsSync(paths.socket)).toBe(false);
    expect(fs.existsSync(paths.pidFile)).toBe(false);
  });
});

describe("idle exit and children", () => {
  test("VM-PD-5: with no client and no session the daemon exits after its idle time", async () => {
    const c = await ensureProjectd(options({ idleSeconds: 1 }), deps);
    const pid = daemonPid();
    await new Promise((r) => setTimeout(r, 1500));
    expect(processAlive(pid)).toBe(true);
    c.close();
    await waitGone(pid);
    expect(fs.existsSync(paths.socket)).toBe(false);
    expect(fs.readFileSync(paths.log, "utf8")).toMatch(/stopping: idle/);
  });

  test("VM-PD-6: a helper spawned through ProjectdChildren dies when its daemon is SIGKILLed", async () => {
    const parent = childProcess.spawn(process.execPath, ["--import", "tsx", HARNESS, rfconfine, PROBE], { stdio: ["ignore", "pipe", "inherit"], cwd: REPO_ROOT });
    let out = "";
    parent.stdout?.on("data", (c: Buffer) => (out += c.toString()));
    const waiter = await waitFor("the harness to print the rfconfine pid", () => (out.includes("\n") ? Number(out.trim()) : undefined));
    const helper = await waitFor("rfconfine to fork the probe", () => {
      const [p] = childPids(waiter);
      return p !== undefined && (cmdline(p)?.[0] ?? "").endsWith("probe") ? p : undefined;
    });
    process.kill(parent.pid as number, "SIGKILL");
    await waitFor("rfconfine and its helper to die with the daemon", () => !processAlive(waiter) && !processAlive(helper));
  });
});
