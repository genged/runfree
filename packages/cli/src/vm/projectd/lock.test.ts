import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { describe, expect, test } from "vitest";

import {
  DEFAULT_LSOF_RUNNER,
  type ForceStopDeps,
  type LsofHolder,
  forceStopProjectd,
  holdsProjectdLock,
  parseLsofHolders,
  PROJECTD_LOCK_BUSY_EXIT,
  parseProcLocks,
  projectdLockArgv,
  projectdLockHelperPart,
  verifyProjectdHolder,
} from "./lock.ts";
import { formatPidRecord, type PidRecord, procStartTime } from "./state.ts";

const LOCK = "/s/vm/projectd.lock";
const PIDFILE = "/s/vm/projectd.pid";
const files = { lock: LOCK, pidFile: PIDFILE };

function stat(pid: number, start: string, state = "S"): string {
  const rest = Array.from({ length: 49 }, (_, i) => (i === 18 ? start : String(i + 4))).join(" ");
  return `${pid} (node) ${state} ${rest}`;
}

/** A fake /proc: `procs` maps pid → start time; `locks` is /proc/locks. */
function fakeProc(o: { procs: Map<number, string>; locks: string; record?: PidRecord; inode?: string }) {
  const killed: [number, string][] = [];
  const deps: ForceStopDeps = {
    readFile: (file) => {
      if (file === "/proc/locks") return o.locks;
      const pid = Number(/^\/proc\/(\d+)\/stat$/.exec(file)?.[1]);
      const start = o.procs.get(pid);
      if (start === undefined) throw new Error("ENOENT");
      return stat(pid, start);
    },
    lockInode: (file) => (file === LOCK ? (o.inode ?? "777") : undefined),
    readPidFile: () => o.record,
    kill: (pid, signal) => {
      killed.push([pid, signal]);
      o.procs.delete(pid);
      o.locks = "";
    },
    sleep: async () => {},
  };
  return { deps, killed };
}

const HELD = "1: FLOCK  ADVISORY  WRITE 4242 fd:01:777 0 EOF\n2: POSIX  ADVISORY  WRITE 99 fd:01:888 0 EOF\n";

describe("parseProcLocks", () => {
  test("reads held locks and skips waiters and junk", () => {
    const text = `${HELD}2: -> FLOCK  ADVISORY  WRITE 5000 fd:01:777 0 EOF\ngarbage\n`;
    expect(parseProcLocks(text)).toEqual([
      { kind: "FLOCK", pid: 4242, inode: "777" },
      { kind: "POSIX", pid: 99, inode: "888" },
    ]);
  });

  test("a FLOCK by the pid on the lock's inode is held; a POSIX lock, another pid or another inode is not", () => {
    const { deps } = fakeProc({ procs: new Map(), locks: HELD });
    expect(holdsProjectdLock(LOCK, 4242, deps)).toBe(true);
    expect(holdsProjectdLock(LOCK, 99, deps)).toBe(false);
    expect(holdsProjectdLock(LOCK, 4243, deps)).toBe(false);
    expect(holdsProjectdLock("/other", 4242, deps)).toBe(false);
  });

  test("macOS never reads /proc/locks; another platform has no verified holder at all", () => {
    const { deps } = fakeProc({ procs: new Map(), locks: HELD });
    expect(holdsProjectdLock(LOCK, 4242, { ...deps, platform: "darwin", lsof: () => ({ status: 1, stdout: "", stderr: "" }) })).toBe(false);
    expect(holdsProjectdLock(LOCK, 4242, { ...deps, platform: "freebsd" })).toBe(false);
    expect(holdsProjectdLock(LOCK, 4242, { ...deps, platform: "linux" })).toBe(true);
  });

  test("Linux: an unreadable /proc/locks is no holder", () => {
    const { deps } = fakeProc({ procs: new Map(), locks: HELD });
    const unreadable: ForceStopDeps = { ...deps, readFile: () => { throw new Error("EACCES"); } };
    expect(holdsProjectdLock(LOCK, 4242, unreadable)).toBe(false);
  });
});

describe("parseLsofHolders (macOS: who has the lock file open)", () => {
  test("p/c/R blocks with their fd lines; exit 1 with no output is nobody", () => {
    expect(parseLsofHolders({ status: 0, stdout: "p501\ncrf-vz\nR500\nf3\np777\ncvim\nR1\nf4\n", stderr: "" })).toEqual([
      { pid: 501, ppid: 500, command: "rf-vz" },
      { pid: 777, ppid: 1, command: "vim" },
    ]);
    expect(parseLsofHolders({ status: 1, stdout: "", stderr: "" })).toEqual([]);
  });

  test("anything unclear is no answer: an error, a failed or killed run, a broken block", () => {
    for (const r of [
      { status: 1, stdout: "", stderr: "lsof: status error on /s/vm/projectd.lock: No such file or directory\n" },
      { status: 0, stdout: "p501\ncrf-vz\nR500\n", stderr: "lsof: WARNING: something\n" },
      { status: null, stdout: "", stderr: "" },
      { status: 2, stdout: "", stderr: "" },
      { status: 0, stdout: "", stderr: "" },
      { status: 0, stdout: "crf-vz\np501\nR500\n", stderr: "" },
      { status: 0, stdout: "p501\ncrf-vz\n", stderr: "" },
      { status: 0, stdout: "p501\nR500\n", stderr: "" },
      { status: 0, stdout: "pabc\ncrf-vz\nR500\n", stderr: "" },
      { status: 0, stdout: "p501\ncrf-vz\nR-1\n", stderr: "" },
      { status: 1, stdout: "p501\ncrf-vz\nR500\n", stderr: "" },
    ]) {
      expect(parseLsofHolders(r)).toBeUndefined();
    }
  });
});

/** A fake macOS: `procs` maps pid → ps lstart; `open` is what lsof lists for the lock file. */
function fakeMac(o: { procs: Map<number, string>; open: string; record?: PidRecord; lsofFails?: boolean }) {
  const killed: [number, string][] = [];
  const lsofCalls: string[] = [];
  const deps: ForceStopDeps = {
    platform: "darwin",
    readFile: (file) => {
      throw new Error(`macOS has no ${file}`);
    },
    ps: (pid) => {
      const start = o.procs.get(pid);
      return start === undefined ? { status: 1, stdout: "", stderr: "" } : { status: 0, stdout: `S    ${start}\n`, stderr: "" };
    },
    existsProbe: (pid) => {
      if (!o.procs.has(pid)) throw Object.assign(new Error("ESRCH"), { code: "ESRCH" });
    },
    lsof: (file) => {
      lsofCalls.push(file);
      if (o.lsofFails) return { status: 1, stdout: "", stderr: "lsof: no permission\n" };
      return o.open === "" ? { status: 1, stdout: "", stderr: "" } : { status: 0, stdout: o.open, stderr: "" };
    },
    lockInode: (file) => (file === LOCK ? "777" : undefined),
    readPidFile: () => o.record,
    kill: (pid, signal) => {
      killed.push([pid, signal]);
      o.procs.delete(pid);
    },
    sleep: async () => {},
  };
  return { deps, killed, lsofCalls, state: o };
}

const START = "Sat Nov 28 11:33:48 2026";
const START_S = String(Date.UTC(2026, 10, 28, 11, 33, 48) / 1000);
const MAC_HELD = "p4243\ncrf-vz\nR4242\nf3\n";

describe("macOS holder check (M1: lsof lists the daemon's rf-vz lock holder with the lock open)", () => {
  test("held: an rf-vz child of the pid has the lock file open; lsof is asked about the lock file only", () => {
    const { deps, lsofCalls } = fakeMac({ procs: new Map(), open: MAC_HELD });
    expect(holdsProjectdLock(LOCK, 4242, deps)).toBe(true);
    expect(lsofCalls).toEqual([LOCK]);
  });

  test("not held: the holder's parent is another pid, the open file is not rf-vz's, the pid itself has it open, or nobody", () => {
    expect(holdsProjectdLock(LOCK, 4242, fakeMac({ procs: new Map(), open: "p4243\ncrf-vz\nR9999\nf3\n" }).deps)).toBe(false);
    expect(holdsProjectdLock(LOCK, 4242, fakeMac({ procs: new Map(), open: "p4243\ncsh\nR4242\nf3\n" }).deps)).toBe(false);
    expect(holdsProjectdLock(LOCK, 4242, fakeMac({ procs: new Map(), open: "p4242\ncrf-vz\nR1\nf3\n" }).deps)).toBe(false);
    expect(holdsProjectdLock(LOCK, 4242, fakeMac({ procs: new Map(), open: "" }).deps)).toBe(false);
  });

  test("a lock path that is not a regular file is never asked about", () => {
    const { deps, lsofCalls } = fakeMac({ procs: new Map(), open: MAC_HELD });
    expect(holdsProjectdLock("/s/vm/elsewhere.lock", 4242, deps)).toBe(false);
    expect(lsofCalls).toEqual([]);
  });

  test("verified: recorded pid, same start time, its rf-vz lock holder has the lock → SIGKILL; waits until the holder is gone", async () => {
    const mac = fakeMac({ procs: new Map([[4242, START]]), open: MAC_HELD, record: { pid: 4242, startTime: START_S } });
    expect(verifyProjectdHolder(files, mac.deps)).toEqual({ ok: true, record: { pid: 4242, startTime: START_S }, holders: [4243] });
    // After the kill the holder is reparented (launchd) and still has the lock open for a few polls.
    let polls = 0;
    const lsof = mac.deps.lsof;
    const deps: ForceStopDeps = {
      ...mac.deps,
      lsof: (file) => {
        if (mac.killed.length > 0) mac.state.open = ++polls < 3 ? "p4243\ncrf-vz\nR1\nf3\n" : "";
        return (lsof as NonNullable<typeof lsof>)(file);
      },
    };
    expect(await forceStopProjectd(files, deps)).toEqual({ killed: true, pid: 4242 });
    expect(mac.killed).toEqual([[4242, "SIGKILL"]]);
    expect(polls).toBe(3);
  });

  test("a reused pid, a pid that does not hold the lock, or an unclear lsof answer is never signalled", async () => {
    const reused = fakeMac({ procs: new Map([[4242, "Sat Nov 28 11:40:00 2026"]]), open: MAC_HELD, record: { pid: 4242, startTime: START_S } });
    expect(await forceStopProjectd(files, reused.deps)).toMatchObject({ killed: false, reason: expect.stringMatching(/another process/) });
    const notHolder = fakeMac({ procs: new Map([[4242, START]]), open: "p4243\ncrf-vz\nR77\nf3\n", record: { pid: 4242, startTime: START_S } });
    expect(await forceStopProjectd(files, notHolder.deps)).toMatchObject({ killed: false, reason: expect.stringMatching(/does not hold/) });
    const unclear = fakeMac({ procs: new Map([[4242, START]]), open: MAC_HELD, record: { pid: 4242, startTime: START_S }, lsofFails: true });
    expect(await forceStopProjectd(files, unclear.deps)).toMatchObject({ killed: false, reason: expect.stringMatching(/cannot tell/) });
    expect([...reused.killed, ...notHolder.killed, ...unclear.killed]).toEqual([]);
  });

  test("after the kill, an unclear lsof answer is not 'released': the wait runs out and says so", async () => {
    const mac = fakeMac({ procs: new Map([[4242, START]]), open: MAC_HELD, record: { pid: 4242, startTime: START_S } });
    const lsof = mac.deps.lsof as NonNullable<ForceStopDeps["lsof"]>;
    const deps: ForceStopDeps = { ...mac.deps, lsof: (file) => (mac.killed.length > 0 ? { status: null, stdout: "", stderr: "" } : lsof(file)) };
    await expect(forceStopProjectd(files, deps, 0)).rejects.toThrow(/was sent SIGKILL but did not exit/);
  });
});

// The real rf-vz (Lock.swift), built on the Mac: `RF_VZ_SPIKE=0 packages/vm-runtime/macos/rf-vz/build.sh <out>`.
const RF_VZ = process.env.RUNFREE_TEST_RF_VZ ?? "";

describe.skipIf(process.platform !== "darwin" || RF_VZ === "" || !fs.existsSync(RF_VZ))("this Mac: the real rf-vz lock, lsof and ps (RUNFREE_TEST_RF_VZ=<built rf-vz>)", () => {
  test("rf-vz lock -- sleep: the pid holds the lock, another pid does not; a second instance exits 75; stop --force kills it and waits until the lock is free", async () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rf-lock-")));
    try {
      const lock = path.join(dir, "projectd.lock");
      const pidFile = path.join(dir, "projectd.pid");
      fs.writeFileSync(lock, "", { mode: 0o600 });
      const child = spawn(RF_VZ, ["lock", lock, "--", "/bin/sleep", "60"], { stdio: "ignore" });
      const pid = child.pid as number;
      // The holder is forked before the exec; wait until lsof lists it.
      for (let i = 0; i < 100 && !holdsProjectdLock(lock, pid); i++) await new Promise((r) => setTimeout(r, 50));
      expect(holdsProjectdLock(lock, pid)).toBe(true);
      expect(holdsProjectdLock(lock, process.pid)).toBe(false);
      const busy = spawnSync(RF_VZ, ["lock", lock, "--", "/usr/bin/true"], { encoding: "utf8" });
      expect([busy.status, busy.stderr]).toEqual([PROJECTD_LOCK_BUSY_EXIT, `rf-vz: ${lock} is held by another process\n`]);
      const startTime = procStartTime(pid) as string;
      fs.writeFileSync(pidFile, formatPidRecord({ pid, startTime }));
      expect(await forceStopProjectd({ lock, pidFile })).toEqual({ killed: true, pid });
      expect(holdsProjectdLock(lock, pid)).toBe(false);
      expect(parseLsofHolders(DEFAULT_LSOF_RUNNER(lock))).toEqual([]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("another rf-vz child of the daemon (as rf-vz boot is) has no fd on the lock: lsof lists the one holder only", async () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rf-lock-")));
    let pid: number | undefined;
    let second: LsofHolder | undefined;
    try {
      const lock = path.join(dir, "projectd.lock");
      const other = path.join(dir, "other.lock");
      // The "daemon" (sh, exec'd by rf-vz lock) starts a second rf-vz as its child, then sleeps.
      const script = `${JSON.stringify(RF_VZ)} lock ${JSON.stringify(other)} -- /bin/sleep 60 & exec /bin/sleep 60`;
      const child = spawn(RF_VZ, ["lock", lock, "--", "/bin/sh", "-c", script], { stdio: "ignore" });
      pid = child.pid as number;
      for (let i = 0; i < 100 && parseLsofHolders(DEFAULT_LSOF_RUNNER(other))?.length !== 1; i++) await new Promise((r) => setTimeout(r, 50));
      second = (parseLsofHolders(DEFAULT_LSOF_RUNNER(other)) ?? [])[0];
      const onLock = parseLsofHolders(DEFAULT_LSOF_RUNNER(lock)) ?? [];
      expect(onLock.map((h) => [h.command, h.ppid])).toEqual([["rf-vz", pid]]);
      // The second rf-vz's own process (the daemon's child, now sleep) and its holder are not on the lock.
      expect(second?.command).toBe("rf-vz");
      expect(onLock.some((h) => h.pid === second?.pid || h.pid === second?.ppid)).toBe(false);
      expect(holdsProjectdLock(lock, pid)).toBe(true);
    } finally {
      for (const p of [pid, second?.ppid]) {
        try {
          if (p !== undefined) process.kill(p, "SIGKILL");
        } catch {
          // already gone
        }
      }
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("stop --force kills only the verified holder (S9)", () => {
  test("verified: recorded pid, same start time, holds the lock → SIGKILL, waits until gone", async () => {
    const { deps, killed } = fakeProc({ procs: new Map([[4242, "1000"]]), locks: HELD, record: { pid: 4242, startTime: "1000" } });
    expect(verifyProjectdHolder(files, deps)).toEqual({ ok: true, record: { pid: 4242, startTime: "1000" }, holders: [4242] });
    expect(await forceStopProjectd(files, deps)).toEqual({ killed: true, pid: 4242 });
    expect(killed).toEqual([[4242, "SIGKILL"]]);
  });

  test("a reused pid (start time differs) is never signalled", async () => {
    const { deps, killed } = fakeProc({ procs: new Map([[4242, "2000"]]), locks: HELD, record: { pid: 4242, startTime: "1000" } });
    expect(await forceStopProjectd(files, deps)).toMatchObject({ killed: false, reason: expect.stringMatching(/another process/) });
    expect(killed).toEqual([]);
  });

  test("a live pid that does not hold the lock is never signalled", async () => {
    const { deps, killed } = fakeProc({ procs: new Map([[4242, "1000"]]), locks: HELD.replace("FLOCK", "POSIX"), record: { pid: 4242, startTime: "1000" } });
    expect(await forceStopProjectd(files, deps)).toMatchObject({ killed: false, reason: expect.stringMatching(/does not hold/) });
    expect(killed).toEqual([]);
  });

  test("after the kill, an unreadable /proc/locks is not 'released': the wait runs out and says so", async () => {
    const { deps, killed } = fakeProc({ procs: new Map([[4242, "1000"]]), locks: HELD, record: { pid: 4242, startTime: "1000" } });
    const readFile = deps.readFile;
    const blind: ForceStopDeps = {
      ...deps,
      readFile: (file) => {
        if (file === "/proc/locks" && killed.length > 0) throw new Error("EACCES");
        return readFile(file);
      },
    };
    await expect(forceStopProjectd(files, blind, 0)).rejects.toThrow(/was sent SIGKILL but did not exit/);
  });

  test("no pid file, or a dead pid, kills nothing", async () => {
    const none = fakeProc({ procs: new Map([[4242, "1000"]]), locks: HELD });
    expect(await forceStopProjectd(files, none.deps)).toMatchObject({ killed: false });
    const dead = fakeProc({ procs: new Map(), locks: HELD, record: { pid: 4242, startTime: "1000" } });
    expect(await forceStopProjectd(files, dead.deps)).toMatchObject({ killed: false, reason: expect.stringMatching(/not running/) });
    expect([...none.killed, ...dead.killed]).toEqual([]);
  });
});

describe("projectdLockHelperPart (plan phase M seam: lock.ts hides flock)", () => {
  test("rfconfine on Linux, the rf-vz part on macOS, a refusal elsewhere", () => {
    expect(projectdLockHelperPart("linux")).toBe("rfconfine");
    expect(projectdLockHelperPart("darwin")).toBe("rf-vz");
    expect(() => projectdLockHelperPart("win32")).toThrow(/no lock helper for win32/);
  });
});

describe("projectdLockArgv", () => {
  test("rfconfine lock LOCKFILE -- CMD", () => {
    expect(projectdLockArgv({ rfconfine: "/p/rfconfine", lockFile: LOCK, command: ["/usr/bin/node", "x", "runtime", "projectd"] })).toEqual([
      "/p/rfconfine",
      "lock",
      LOCK,
      "--",
      "/usr/bin/node",
      "x",
      "runtime",
      "projectd",
    ]);
  });

  test.each([
    [{ rfconfine: "rfconfine", lockFile: LOCK, command: ["/n"] }],
    [{ rfconfine: "/p/rf", lockFile: "/s/../projectd.lock", command: ["/n"] }],
    [{ rfconfine: "/p/rf", lockFile: LOCK, command: ["node"] }],
    [{ rfconfine: "/p/rf", lockFile: LOCK, command: [] }],
    [{ rfconfine: "/p/rf", lockFile: LOCK, command: ["/n", "a\0b"] }],
  ])("refuses %j", (o) => {
    expect(() => projectdLockArgv(o)).toThrow(/refusing to start the project daemon/);
  });
});
