import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test } from "vitest";

import { mkShortTmp } from "../../../../../tests/support/short-tmp.ts";

import {
  assertVmFolder,
  darwinProcess,
  ensureDialerFolder,
  ensureVmFolder,
  parsePidRecord,
  parseProcStartTime,
  processAlive,
  procStartTime,
  type PsRunner,
  projectdPaths,
  readPidFile,
  writePidFile,
} from "./state.ts";

let root: string;
const hash = "0123456789ab";

beforeEach(() => {
  root = mkShortTmp("rf-pd-state-");
});
afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

function pathsUnder(stateHome: string) {
  return projectdPaths(hash, { XDG_STATE_HOME: stateHome });
}

describe("ensureVmFolder (VM-PD-1a, SEC-12)", () => {
  test("makes the state folder and a 0700 vm/ folder", () => {
    const paths = pathsUnder(root);
    ensureVmFolder(paths, "linux");
    expect(fs.statSync(paths.vmDir).mode & 0o7777).toBe(0o700);
    expect(paths.socket).toBe(path.join(root, "runfree/projects", hash, "vm/projectd.sock"));
  });

  test("a state root over the socket budget refuses before any folder exists; reclaim: a shorter XDG_STATE_HOME", () => {
    const deep = path.join(root, "x".repeat(60));
    const paths = pathsUnder(deep);
    expect(() => ensureVmFolder(paths, "linux")).toThrow(/XDG_STATE_HOME/);
    expect(fs.existsSync(deep)).toBe(false);
    ensureVmFolder(pathsUnder(root), "linux");
  });

  test("an existing folder with the wrong mode is refused and left unchanged; reclaim: chmod 700", () => {
    const paths = pathsUnder(root);
    fs.mkdirSync(paths.vmDir, { recursive: true, mode: 0o755 });
    fs.chmodSync(paths.vmDir, 0o755);
    expect(() => ensureVmFolder(paths, "linux")).toThrow(/mode 0755, not 0700.*chmod 700/);
    expect(fs.statSync(paths.vmDir).mode & 0o777).toBe(0o755);
    fs.chmodSync(paths.vmDir, 0o700);
    ensureVmFolder(paths, "linux");
  });

  test("a link or a file in the folder's place is refused and not followed or removed", () => {
    const paths = pathsUnder(root);
    const target = path.join(root, "elsewhere");
    fs.mkdirSync(target, { mode: 0o700 });
    fs.mkdirSync(paths.stateDir, { recursive: true });
    fs.symlinkSync(target, paths.vmDir);
    expect(() => ensureVmFolder(paths, "linux")).toThrow(/not a folder/);
    expect(fs.lstatSync(paths.vmDir).isSymbolicLink()).toBe(true);
    expect(fs.readdirSync(target)).toEqual([]);
    fs.unlinkSync(paths.vmDir);
    fs.writeFileSync(paths.vmDir, "x");
    expect(() => ensureVmFolder(paths, "linux")).toThrow(/not a folder/);
  });

  test("a folder owned by another uid is refused", () => {
    const paths = pathsUnder(root);
    ensureVmFolder(paths, "linux");
    expect(() => assertVmFolder(paths.vmDir, { uid: (process.getuid?.() ?? 0) + 1 })).toThrow(/owned by uid/);
  });

  test("a bad project hash is refused", () => {
    expect(() => projectdPaths("../../etc", {})).toThrow(/bad project hash/);
  });
});

describe("pid record and /proc start time", () => {
  test("start time is field 22, even with spaces and parentheses in the name", () => {
    const fields = Array.from({ length: 50 }, (_, i) => String(i + 3));
    expect(parseProcStartTime(`42 (a) b) c) ${fields.join(" ")}`)).toBe("22");
  });

  test("an exited (zombie or dead) process has no start time", () => {
    const rest = Array.from({ length: 49 }, (_, i) => String(i + 4)).join(" ");
    expect(parseProcStartTime(`42 (node) Z ${rest}`)).toBeUndefined();
    expect(parseProcStartTime(`42 (node) X ${rest}`)).toBeUndefined();
    expect(parseProcStartTime(`42 (node) S ${rest}`)).toBe("22");
  });

  test.skipIf(process.platform !== "linux")("this process's start time reads from /proc", () => {
    const stat = fs.readFileSync(`/proc/${process.pid}/stat`, "utf8");
    expect(parseProcStartTime(stat)).toMatch(/^\d+$/);
  });

  test("records round-trip; malformed ones are rejected", () => {
    const file = path.join(root, "projectd.pid");
    writePidFile(file, { pid: 123, startTime: "456" });
    expect(readPidFile(file)).toEqual({ pid: 123, startTime: "456" });
    for (const bad of ["", "123\n", "0 1\n", "-1 2\n", "1 2", "1 2\n3 4\n", "x y\n"]) expect(parsePidRecord(bad)).toBeUndefined();
  });

  test("a link in place of the pid file is not followed", () => {
    const real = path.join(root, "real");
    writePidFile(real, { pid: 1, startTime: "2" });
    const link = path.join(root, "projectd.pid");
    fs.symlinkSync(real, link);
    expect(readPidFile(link)).toBeUndefined();
  });
});

describe("macOS start time and liveness through ps (no /proc)", () => {
  const ps = (status: number | null, stdout: string): PsRunner & { calls: number[] } => {
    const calls: number[] = [];
    return Object.assign((pid: number) => {
      calls.push(pid);
      return { status, stdout };
    }, { calls });
  };
  const noProc = { readFile: (): string => { throw new Error("darwin must not read /proc"); } };

  test("a running process's lstart is whole UTC seconds; the same line gives the same value", () => {
    const run = ps(0, "Ss   Sat Nov 28 10:00:07 2026\n");
    expect(darwinProcess(42, run)).toEqual({ kind: "running", startTime: String(Date.UTC(2026, 10, 28, 10, 0, 7) / 1000) });
    expect(procStartTime(42, { ...noProc, platform: "darwin", ps: run })).toBe(String(Date.UTC(2026, 10, 28, 10, 0, 7) / 1000));
    expect(run.calls).toEqual([42, 42]);
    // A space-padded day.
    expect(darwinProcess(42, ps(0, "R+ Sun Nov  1 00:00:00 2026\n"))).toEqual({ kind: "running", startTime: String(Date.UTC(2026, 10, 1) / 1000) });
  });

  const esrch = (): void => {
    throw Object.assign(new Error("no such process"), { code: "ESRCH" });
  };

  test("a zombie or a missing pid has exited: no start time, not alive", () => {
    for (const run of [ps(0, "Z    Sat Nov 28 10:00:07 2026\n"), ps(1, "")]) {
      expect(darwinProcess(42, run, esrch)).toEqual({ kind: "exited" });
      expect(procStartTime(42, { ...noProc, platform: "darwin", ps: run, existsProbe: esrch })).toBeUndefined();
      expect(processAlive(42, { ...noProc, platform: "darwin", ps: run, existsProbe: esrch })).toBe(false);
    }
  });

  // Security review F1: ps exits 1 with no line both for a missing pid and
  // when it fails itself; a failing ps must not make a live owner look gone.
  test("ps exit 1 with no line is not 'exited' when ps wrote an error or kill finds the pid", () => {
    const failing: PsRunner = () => ({ status: 1, stdout: "", stderr: "ps: sysctl failed\n" });
    const present = (): void => {};
    expect(darwinProcess(42, failing, esrch)).toEqual({ kind: "unknown" });
    expect(darwinProcess(42, ps(1, ""), present)).toEqual({ kind: "unknown" });
    const eperm = (): void => {
      throw Object.assign(new Error("not permitted"), { code: "EPERM" });
    };
    expect(darwinProcess(42, ps(1, ""), eperm)).toEqual({ kind: "unknown" });
    expect(() => procStartTime(42, { ...noProc, platform: "darwin", ps: ps(1, ""), existsProbe: present })).toThrow(/no clear answer/);
    expect(() => procStartTime(42, { ...noProc, platform: "darwin", ps: failing, existsProbe: esrch })).toThrow(/no clear answer/);
    expect(processAlive(42, { ...noProc, platform: "darwin", ps: ps(1, ""), existsProbe: present })).toBe(true);
  });

  test("one unclear ps answer is retried once", () => {
    let n = 0;
    const flaky: PsRunner = () => (n++ === 0 ? { status: null, stdout: "" } : { status: 0, stdout: "S Sat Nov 28 10:00:07 2026\n" });
    expect(procStartTime(42, { ...noProc, platform: "darwin", ps: flaky })).toBe(String(Date.UTC(2026, 10, 28, 10, 0, 7) / 1000));
    expect(n).toBe(2);
  });

  test("a bad pid never runs ps", () => {
    const run = ps(0, "S Sat Nov 28 10:00:07 2026\n");
    for (const pid of [0, -1, 1.5, Number.NaN]) expect(darwinProcess(pid, run)).toEqual({ kind: "exited" });
    expect(run.calls).toEqual([]);
  });

  test("anything else is unknown: the start time read throws (fail closed), and liveness falls back to kill(pid, 0)", () => {
    const bad = [
      ps(null, ""),
      ps(2, "ps: illegal option\n"),
      ps(0, ""),
      ps(0, "S Sat Nov 28 10:00:07 2026\nS Sat Nov 28 10:00:08 2026\n"),
      ps(0, "S Sam Nov 28 10:00:07 2026\n"),
      ps(0, "S Sat Xyz 28 10:00:07 2026\n"),
      ps(0, "S 2026-11-28T10:00:07Z\n"),
    ];
    for (const run of bad) {
      expect(darwinProcess(42, run)).toEqual({ kind: "unknown" });
      // Never undefined: callers read that as "owner gone, reclaim".
      expect(() => procStartTime(42, { ...noProc, platform: "darwin", ps: run })).toThrow(/cannot read the start time of process 42/);
      const esrch = Object.assign(new Error("no such process"), { code: "ESRCH" });
      const eperm = Object.assign(new Error("not permitted"), { code: "EPERM" });
      expect(processAlive(42, { ...noProc, platform: "darwin", ps: run, existsProbe: () => {} })).toBe(true);
      expect(processAlive(42, { ...noProc, platform: "darwin", ps: run, existsProbe: () => { throw eperm; } })).toBe(true);
      expect(processAlive(42, { ...noProc, platform: "darwin", ps: run, existsProbe: () => { throw esrch; } })).toBe(false);
    }
  });

  test("Linux keeps reading /proc and never runs ps", () => {
    const run = ps(0, "S Sat Nov 28 10:00:07 2026\n");
    const rest = Array.from({ length: 49 }, (_, i) => String(i + 4)).join(" ");
    const proc = { readFile: () => `42 (node) S ${rest}`, platform: "linux" as const, ps: run };
    expect(procStartTime(42, proc)).toBe("22");
    expect(processAlive(42, proc)).toBe(true);
    expect(processAlive(42, { ...proc, readFile: () => `42 (node) Z ${rest}` })).toBe(false);
    const enoent = Object.assign(new Error("gone"), { code: "ENOENT" });
    expect(processAlive(42, { ...proc, readFile: () => { throw enoent; }, existsProbe: () => {} })).toBe(false);
    expect(run.calls).toEqual([]);
  });

  test.skipIf(process.platform !== "darwin" && process.platform !== "linux")("this host: this process is alive with a stable start time; a reaped child is not alive", async () => {
    const a = procStartTime(process.pid);
    expect(a).toMatch(/^\d+$/);
    expect(procStartTime(process.pid)).toBe(a);
    expect(processAlive(process.pid)).toBe(true);
    const child = spawn("true", { stdio: "ignore" });
    const pid = child.pid as number;
    await new Promise((r) => (child.exitCode === null ? child.once("exit", r) : r(undefined)));
    await new Promise((r) => setTimeout(r, 20));
    expect(processAlive(pid)).toBe(false);
    expect(procStartTime(pid)).toBeUndefined();
  });
});

describe("ensureDialerFolder (D28, VM-CF-2, SEC-12)", () => {
  const uid = process.getuid?.() ?? 0;

  test("makes vm/dialer/ 0700 once; the dialer socket lives inside it, outside the proxy VM folder", () => {
    const paths = pathsUnder(root);
    ensureVmFolder(paths, "linux");
    expect(ensureDialerFolder(paths, { uid })).toBe(path.join(paths.vmDir, "dialer"));
    expect(fs.statSync(paths.dialerDir).mode & 0o7777).toBe(0o700);
    expect(paths.dialerSocket).toBe(path.join(paths.vmDir, "dialer", "dialer.sock"));
    // A second call checks the folder that is there.
    expect(ensureDialerFolder(paths, { uid })).toBe(paths.dialerDir);
  });

  test("a link, a file or a folder open to others in its place is refused and kept; reclaim: remove it", () => {
    const paths = pathsUnder(root);
    ensureVmFolder(paths, "linux");
    const elsewhere = path.join(root, "elsewhere");
    fs.mkdirSync(elsewhere, { mode: 0o700 });
    fs.symlinkSync(elsewhere, paths.dialerDir);
    expect(() => ensureDialerFolder(paths, { uid })).toThrow(/is not a folder \(a link/);
    expect(fs.lstatSync(paths.dialerDir).isSymbolicLink()).toBe(true);
    fs.unlinkSync(paths.dialerDir);
    fs.mkdirSync(paths.dialerDir, { mode: 0o755 });
    fs.chmodSync(paths.dialerDir, 0o755);
    expect(() => ensureDialerFolder(paths, { uid })).toThrow(/has mode 0755, not 0700/);
    expect(fs.statSync(paths.dialerDir).mode & 0o7777).toBe(0o755);
    fs.rmdirSync(paths.dialerDir);
    expect(ensureDialerFolder(paths, { uid })).toBe(paths.dialerDir);
  });

  test("an unsafe vm/ folder is refused before the dialer folder is made", () => {
    const paths = pathsUnder(root);
    ensureVmFolder(paths, "linux");
    fs.chmodSync(paths.vmDir, 0o755);
    expect(() => ensureDialerFolder(paths, { uid })).toThrow(/not 0700/);
    expect(fs.existsSync(paths.dialerDir)).toBe(false);
  });
});
