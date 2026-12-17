// rf-vz's `probe` mode is a Mac spike hook (plan phase M, review S10): only a
// spike build (`RF_VZ_SPIKE=1 build.sh`) may carry it. swiftc does not run
// here, so this proves the two halves it rests on: build.sh passes
// `-D RF_VZ_SPIKE` to swiftc only for a spike build (run against fake
// macOS tools), and every bit of probe code in the Swift sources sits inside
// `#if RF_VZ_SPIKE`, so the release build compiles none of it.
// scripts/mac-spike.sh (M1-release) checks the real binaries on a Mac.

import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, test } from "vitest";

const repoRoot = path.resolve(import.meta.dirname, "..");
const rfVz = path.join(repoRoot, "packages/vm-runtime/macos/rf-vz");
const sources = path.join(rfVz, "Sources");

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

/** The Swift a build without `RF_VZ_SPIKE` compiles: spike blocks and comments removed. */
function releaseSwift(text: string): string {
  const kept: string[] = [];
  // One frame per open `#if`: is its current branch compiled in the release build?
  const stack: boolean[] = [];
  for (const line of text.split("\n")) {
    const directive = line.trim().match(/^#(if|elseif|else|endif)\b\s*(.*)$/);
    if (directive) {
      const [, kind, cond] = directive;
      if (kind === "if") {
        if (cond !== "RF_VZ_SPIKE") throw new Error(`unmodelled condition #if ${cond}`);
        stack.push(false);
      } else if (kind === "else") {
        if (stack.length === 0) throw new Error("#else without #if");
        stack[stack.length - 1] = true;
      } else if (kind === "endif") {
        if (stack.pop() === undefined) throw new Error("#endif without #if");
      } else {
        throw new Error(`unmodelled #${kind}`);
      }
      continue;
    }
    if (stack.every(Boolean)) kept.push(line.replace(/\/\/.*$/, ""));
  }
  if (stack.length !== 0) throw new Error("unterminated #if");
  return kept.join("\n");
}

describe("rf-vz release build has no probe mode (S10)", () => {
  const swiftFiles = fs.readdirSync(sources).filter((f) => f.endsWith(".swift"));

  test("the model drops spike blocks and keeps the rest", () => {
    const text = ['let a = 1 // probe in a comment', "#if RF_VZ_SPIKE", "probe()", "#else", "let b = 2", "#endif", "let c = 3"].join("\n");
    expect(releaseSwift(text).split("\n")).toEqual(["let a = 1 ", "let b = 2", "let c = 3"]);
    expect(() => releaseSwift("#if DEBUG\n#endif")).toThrow(/unmodelled/);
    expect(() => releaseSwift("#if RF_VZ_SPIKE\n")).toThrow(/unterminated/);
  });

  test("no probe code outside #if RF_VZ_SPIKE in any Swift source", () => {
    expect(swiftFiles).toContain("Probe.swift");
    for (const file of swiftFiles) {
      const release = releaseSwift(fs.readFileSync(path.join(sources, file), "utf8"));
      expect(release, file).not.toMatch(/\bprobe\b/);
      expect(release, file).not.toMatch(/\b(tcpConnect|tcpListen|unixBind|unixConnect)\b/);
    }
  });

  test("Probe.swift compiles to nothing in a release build", () => {
    expect(releaseSwift(fs.readFileSync(path.join(sources, "Probe.swift"), "utf8")).trim()).toBe("");
  });

  test("the spike build still has the probe mode", () => {
    const main = fs.readFileSync(path.join(sources, "main.swift"), "utf8");
    expect(main).toMatch(/#if RF_VZ_SPIKE\ncase "probe": probe\(/);
  });

  /** Runs build.sh with fake Darwin tools; returns swiftc's argv, one per line. */
  function swiftcArgv(env: Record<string, string>): { status: number | null; argv: string[]; stderr: string } {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "rf-vz-build-"));
    dirs.push(tmp);
    const bin = path.join(tmp, "bin");
    fs.mkdirSync(bin);
    const log = path.join(tmp, "swiftc.argv");
    const tool = (name: string, body: string) => fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
    tool("uname", 'case "$1" in -s) echo Darwin ;; -m) echo arm64 ;; *) echo Darwin ;; esac');
    tool("swiftc", `for a in "$@"; do printf '%s\\n' "$a"; done > '${log}'`);
    tool("codesign", "exit 0");
    tool("plutil", "exit 0");
    const r = childProcess.spawnSync("bash", [path.join(rfVz, "build.sh"), path.join(tmp, "out")], {
      env: { PATH: `${bin}:/usr/bin:/bin`, ...env },
      encoding: "utf8",
    });
    return { status: r.status, argv: fs.existsSync(log) ? fs.readFileSync(log, "utf8").trim().split("\n") : [], stderr: r.stderr };
  }

  test("build.sh: release build (RF_VZ_SPIKE unset or 0) passes no RF_VZ_SPIKE to swiftc", () => {
    const envs: Record<string, string>[] = [{}, { RF_VZ_SPIKE: "0" }, { RF_VZ_SPIKE: "" }];
    for (const env of envs) {
      const r = swiftcArgv(env);
      expect(r.status, r.stderr).toBe(0);
      expect(r.argv).toContain("-framework");
      expect(r.argv).not.toContain("RF_VZ_SPIKE");
      expect(r.argv).not.toContain("-D");
    }
  });

  test("build.sh: RF_VZ_SPIKE=1 passes -D RF_VZ_SPIKE; any other value is refused before swiftc", () => {
    const spike = swiftcArgv({ RF_VZ_SPIKE: "1" });
    expect(spike.status, spike.stderr).toBe(0);
    const i = spike.argv.indexOf("-D");
    expect(spike.argv[i + 1]).toBe("RF_VZ_SPIKE");
    const bad = swiftcArgv({ RF_VZ_SPIKE: "yes" });
    expect(bad.status).toBe(2);
    expect(bad.stderr).toMatch(/RF_VZ_SPIKE must be 1, 0 or unset/);
    expect(bad.argv).toEqual([]);
  });

  test("mac-spike.sh: spike variants build with RF_VZ_SPIKE=1; the M1-release check builds without it", () => {
    const script = fs.readFileSync(path.join(repoRoot, "scripts/mac-spike.sh"), "utf8");
    const builds = script.split("\n").filter((l) => l.includes("rf-vz/build.sh"));
    expect(builds).toHaveLength(2);
    expect(builds.filter((l) => l.includes("RF_VZ_SPIKE=1 "))).toHaveLength(1);
    const release = builds.find((l) => !l.includes("RF_VZ_SPIKE"));
    expect(release).toMatch(/bin\/release/);
  });
});

// `rf-vz lock` (Lock.swift) replaces the Rust rflock (user decision
// 2026-11-29). swiftc does not run here, so this pins the shape the contract
// rests on; scripts/mac-spike.sh (M1-lock) and the real-rf-vz tests in
// packages/cli/src/vm/projectd/lock.test.ts prove it on a Mac.
describe("rf-vz lock mode (Lock.swift): the project daemon's lock helper on macOS", () => {
  const lock = releaseSwift(fs.readFileSync(path.join(sources, "Lock.swift"), "utf8"));
  const main = fs.readFileSync(path.join(sources, "main.swift"), "utf8");

  test("in the release build, dispatched before rf-vz's umask and SIGPIPE changes, so the daemon starts with the caller's", () => {
    expect(lock).toMatch(/func lockMode\(/);
    const dispatch = main.indexOf('if argv.first == "lock" { lockMode(Array(argv.dropFirst())) }');
    expect(dispatch).toBeGreaterThan(-1);
    expect(dispatch).toBeLessThan(main.indexOf("umask(0o077)"));
    expect(dispatch).toBeLessThan(main.indexOf("signal(SIGPIPE, SIG_IGN)"));
  });

  test("the lock fd is close-on-exec and opened without following a link; the flock is exclusive and non-blocking; busy exits 75", () => {
    expect(lock).toMatch(/openat\(dir, name, O_RDWR \| O_CREAT \| O_NOFOLLOW \| O_CLOEXEC \| O_NONBLOCK, 0o600\)/);
    expect(lock).toMatch(/openat\(dir, d, O_RDONLY \| O_DIRECTORY \| O_NOFOLLOW \| O_CLOEXEC\)/);
    expect(lock).toMatch(/flock\(fd, LOCK_EX \| LOCK_NB\)/);
    expect(lock).toMatch(/exitBusy: Int32 = 75/);
    expect(lock).toMatch(/S_IFREG/);
  });

  test("lock, then spawn the holder, then exec the daemon in this pid; no fork (unavailable in Swift); the holder waits on a kqueue NOTE_EXIT of the daemon, or polls getppid", () => {
    const order = ["flock(fd, LOCK_EX | LOCK_NB)", "let me = getpid()", "spawnHolder(me, fd, file)", "execv(first, argv)"].map((s) => lock.indexOf(s));
    expect(order.every((i) => i > -1)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(lock).not.toMatch(/\bfork\(\)/);
    expect(lock).toMatch(/EVFILT_PROC/);
    expect(lock).toMatch(/NOTE_EXIT/);
    expect(lock).toMatch(/EV_ADD \| EV_ONESHOT/);
    expect(lock).toMatch(/while getppid\(\) == daemon \{ usleep\(200_000\) \}/);
    // The holder ends with _exit (no exit handlers) and prints nothing.
    const holder = lock.slice(lock.indexOf("private func holdLock("), lock.indexOf("func lockMode("));
    expect(holder).toMatch(/_exit\(0\)/);
    expect(holder).not.toMatch(/fail\(|FileHandle|print\(/);
  });

  test("the holder is this binary by its absolute path with the lock as its only fd (fd 3) and an empty environment", () => {
    expect(lock).toMatch(/CommandLine\.arguments\[0\]\.hasPrefix\("\/"\)/);
    const spawn = lock.slice(lock.indexOf("private func spawnHolder("), lock.indexOf("private let holderLockFd"));
    expect(spawn).toMatch(/POSIX_SPAWN_CLOEXEC_DEFAULT/);
    expect(spawn).toMatch(/posix_spawn_file_actions_adddup2\(&actions, lockFd, holderLockFd\)/);
    // dup2(3, 3) would keep close-on-exec: fd 3 already is marked inherited instead.
    expect(spawn).toMatch(/lockFd == holderLockFd\s*\? posix_spawn_file_actions_addinherit_np\(&actions, holderLockFd\)/);
    expect(spawn).toMatch(/var envp: \[UnsafeMutablePointer<CChar>\?\] = \[nil\]/);
    expect(spawn).toMatch(/strdup\("lock-holder"\)/);
    expect(lock).toMatch(/private let holderLockFd: Int32 = 3/);
    // lock-holder refuses unless fd 3 is a regular file and its parent is the named daemon.
    const holderMode = lock.slice(lock.indexOf("func lockHolderMode("));
    expect(holderMode).toMatch(/fstat\(holderLockFd, &st\) == 0, \(st\.st_mode & S_IFMT\) == S_IFREG, getppid\(\) == daemon/);
    // Dispatched with lock, before the umask and SIGPIPE changes.
    const dispatch = main.indexOf('if argv.first == "lock-holder" { lockHolderMode(Array(argv.dropFirst())) }');
    expect(dispatch).toBeGreaterThan(-1);
    expect(dispatch).toBeLessThan(main.indexOf("umask(0o077)"));
  });
});
