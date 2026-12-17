// projectd's single-instance lock and the verified-holder kill (VM runtime
// spec VM-PD-2, VM-PD-4a; plan WP2.3, D-2, review S9).
//
//   CLI ─spawn─▶ rfconfine lock vm/projectd.lock -- <runfree> runtime projectd …
//                  flock(LOCK_EX|LOCK_NB) on an O_CLOEXEC fd
//                  busy ─▶ exit 75, nothing touched
//                  held ─▶ fork a holder (keeps the fd, dies with the daemon)
//                          exec the daemon in this same pid
//
// The kernel drops the lock when the holder dies, which it does when the
// daemon dies (parent-death signal), so there is no stale-lock step. The lock
// fd is close-on-exec, so no helper the daemon spawns holds it (S9).
//
// `stop --force` against a daemon that holds the lock but never answers
// `hello` kills only a verified holder: the pid in `projectd.pid`, when that
// pid's start time still matches the record AND `/proc/locks` shows that pid
// holding a FLOCK on the lock file's inode. A pid reused by another process,
// or a process that does not hold the lock, is never signalled.
//
// `/proc/locks` lists the inode as MAJOR:MINOR:INODE of the superblock
// device; that device id differs from `stat`'s on btrfs subvolumes and some
// overlay setups, so only the inode is matched. The pid plus start time check
// keeps that safe.
//
// macOS (plan phase M seam: "lock.ts hides flock"): `rfconfine` is Linux
// only, so the darwin lock helper is the `rf-vz` part's lock mode
// (macos/rf-vz/Sources/Lock.swift; user decision 2026-11-29: no Rust on the
// Mac), with the same argv and the same contract (exit 75 when busy, a holder
// that dies with the daemon, a close-on-exec lock fd). macOS has no `/proc/locks`, and
// flock(2) records no owner pid, so the check there (M1) is who has the lock
// file open, from `lsof`:
//
//   daemon pid D (rf-vz lock exec'd it)  no fd on the lock (close-on-exec)
//     └─ holder H, command rf-vz         the fd that holds the flock
//
//   D holds the lock  <=>  lsof lists H with the lock file open, parent D,
//                          command rf-vz
//
// The daemon's helpers have no fd on the lock (close-on-exec), so no other
// child of D is listed: the VM helpers are rf-vz too (`rf-vz boot`, also
// children of D), but lsof is asked about the lock file only, and they never
// open it. Anything `lsof` does not answer cleanly is "unknown":
// not a holder for the check, and not "released" while `stop --force` waits.
// When D dies, H is reparented before it exits, so the wait watches H's pid,
// not H's parent. The darwin VM backend is not reachable yet anyway
// (host-support.ts refuses darwin).

import childProcess from "node:child_process";
import fs from "node:fs";

import { CliError } from "../../errors.ts";
import { isNormalizedAbsolute } from "../confine.ts";
import { DEFAULT_PROC_READER, type KillProbe, type PidRecord, type ProcReader, procStartTime, readPidFile } from "./state.ts";

/** rfconfine lock mode: the lock is held by another instance. */
export const PROJECTD_LOCK_BUSY_EXIT = 75;

/**
 * The VM part that takes the lock on each host: `rfconfine` on Linux,
 * `rf-vz` on macOS. Both run `<helper> lock LOCKFILE -- CMD...`.
 */
export function projectdLockHelperPart(platform: NodeJS.Platform): "rfconfine" | "rf-vz" {
  if (platform === "linux") return "rfconfine";
  if (platform === "darwin") return "rf-vz";
  throw new CliError(`refusing to start the project daemon: no lock helper for ${platform}`);
}

/** `<rfconfine|rf-vz> lock LOCKFILE -- /ABS/CMD [ARG]...`; `rfconfine` is the verified helper part for this host. */
export function projectdLockArgv(o: Readonly<{ rfconfine: string; lockFile: string; command: readonly string[] }>): string[] {
  for (const [label, p] of [["lock helper", o.rfconfine], ["lock file", o.lockFile], ["daemon command", o.command[0] ?? ""]] as const) {
    if (!isNormalizedAbsolute(p)) throw new CliError(`refusing to start the project daemon: ${label} must be an absolute, normalized path: ${JSON.stringify(p)}`);
  }
  if (o.command.some((a) => a.includes("\0"))) throw new CliError("refusing to start the project daemon: NUL in an argument");
  return [o.rfconfine, "lock", o.lockFile, "--", ...o.command];
}

export type ProcLock = Readonly<{ kind: string; pid: number; inode: string }>;

/**
 * Held locks from `/proc/locks`. Waiters (`->` lines) are skipped: they hold
 * nothing. Lines it cannot read are skipped too; a lock that is not listed
 * is never treated as held.
 */
export function parseProcLocks(text: string): ProcLock[] {
  const locks: ProcLock[] = [];
  for (const line of text.split("\n")) {
    const fields = line.trim().split(/\s+/);
    if (fields[1] === "->") continue;
    // N: KIND MODE ACCESS PID MAJ:MIN:INODE START END
    const [, kind, , , pid, id] = fields;
    const pidNumber = Number(pid);
    const inode = /^[0-9a-f]+:[0-9a-f]+:(\d+)$/.exec(id ?? "")?.[1];
    if (kind === undefined || inode === undefined || !Number.isSafeInteger(pidNumber) || pidNumber <= 0) continue;
    locks.push({ kind, pid: pidNumber, inode });
  }
  return locks;
}

/** `lsof` on one file: `/usr/sbin/lsof -n -P -w -F pcR -- FILE` (injectable for tests). */
export type LsofRunner = (file: string) => Readonly<{ status: number | null; stdout: string; stderr?: string }>;

export const DEFAULT_LSOF_RUNNER: LsofRunner = (file) => {
  // Absolute path, fixed argv, C locale. `-w` drops warnings about other
  // file systems, so stderr carries only real errors; `--` ends the options.
  const r = childProcess.spawnSync("/usr/sbin/lsof", ["-n", "-P", "-w", "-F", "pcR", "--", file], {
    encoding: "utf8",
    env: { LC_ALL: "C" },
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 10_000,
  });
  return {
    status: r.error || r.signal ? null : r.status,
    stdout: typeof r.stdout === "string" ? r.stdout : "",
    stderr: typeof r.stderr === "string" ? r.stderr : "",
  };
};

export type LsofHolder = Readonly<{ pid: number; ppid: number; command: string }>;

/**
 * The processes `lsof -F pcR` lists with the file open, or undefined when the
 * answer is not clean: a failed or killed run, any stderr, a process block
 * without a numeric pid, parent and command. Exit 1 with no output at all is
 * "nobody has it open" (lsof's answer for a file no process has open).
 */
export function parseLsofHolders(r: ReturnType<LsofRunner>): LsofHolder[] | undefined {
  const stderr = (r.stderr ?? "").trim();
  if (r.status === 1 && r.stdout.trim() === "" && stderr === "") return [];
  if (r.status !== 0 || stderr !== "") return undefined;
  const blocks: { pid: number; ppid?: number; command?: string }[] = [];
  const num = (v: string): number | undefined => (/^[1-9]\d{0,9}$/.test(v) ? Number(v) : undefined);
  for (const line of r.stdout.split("\n")) {
    if (line === "") continue;
    const field = line[0];
    const value = line.slice(1);
    if (field === "p") {
      const pid = num(value);
      if (pid === undefined) return undefined;
      blocks.push({ pid });
      continue;
    }
    const current = blocks.at(-1);
    if (current === undefined) return undefined;
    if (field === "R") {
      const ppid = num(value);
      if (ppid === undefined) return undefined;
      current.ppid = ppid;
    } else if (field === "c") {
      current.command = value;
    }
    // Other fields (the `f` fd lines lsof always adds) say nothing more here.
  }
  if (blocks.length === 0) return undefined;
  const holders: LsofHolder[] = [];
  for (const b of blocks) {
    if (b.ppid === undefined || b.command === undefined) return undefined;
    holders.push({ pid: b.pid, ppid: b.ppid, command: b.command });
  }
  return holders;
}

export type LockDeps = ProcReader &
  KillProbe &
  Readonly<{ lockInode(lockFile: string): string | undefined; platform?: NodeJS.Platform; lsof?: LsofRunner }>;

export const DEFAULT_LOCK_DEPS: LockDeps = Object.freeze({
  ...DEFAULT_PROC_READER,
  platform: process.platform,
  lsof: DEFAULT_LSOF_RUNNER,
  lockInode: (lockFile: string) => {
    try {
      const stat = fs.lstatSync(lockFile, { bigint: true });
      return stat.isFile() ? String(stat.ino) : undefined;
    } catch {
      return undefined;
    }
  },
});

/** The lock holder's command name on macOS: the forked child of `rf-vz lock` (no exec, so its name stays). */
const DARWIN_LOCK_HOLDER_COMMAND = "rf-vz";

/**
 * The pids that hold `lockFile` for `daemon`. Linux: `daemon` itself, when
 * `/proc/locks` lists its FLOCK on the file's inode. macOS: the `rf-vz`
 * children of `daemon` that lsof lists with the file open. [] when none do
 * or the lock file is gone (not a regular file); undefined when the host
 * cannot tell (an unreadable `/proc/locks`, an unclean lsof answer, another
 * platform).
 */
function lockHolderPids(lockFile: string, daemon: number, deps: LockDeps): number[] | undefined {
  const platform = deps.platform ?? "linux";
  if (platform !== "linux" && platform !== "darwin") return undefined;
  const inode = deps.lockInode(lockFile);
  if (inode === undefined) return [];
  if (platform === "darwin") {
    const holders = parseLsofHolders((deps.lsof ?? DEFAULT_LSOF_RUNNER)(lockFile));
    return holders?.filter((h) => h.ppid === daemon && h.command === DARWIN_LOCK_HOLDER_COMMAND).map((h) => h.pid);
  }
  let text: string;
  try {
    text = deps.readFile("/proc/locks");
  } catch {
    return undefined;
  }
  return parseProcLocks(text).some((l) => l.kind === "FLOCK" && l.pid === daemon && l.inode === inode) ? [daemon] : [];
}

/**
 * After the kill: none of `holders` holds `lockFile` any more, from a clean
 * answer only. macOS looks for the holder's pid whatever its parent: once the
 * daemon dies the holder is reparented before it exits.
 */
function lockReleased(lockFile: string, daemon: number, holders: readonly number[], deps: LockDeps): boolean {
  if ((deps.platform ?? "linux") === "darwin") {
    if (deps.lockInode(lockFile) === undefined) return true;
    const open = parseLsofHolders((deps.lsof ?? DEFAULT_LSOF_RUNNER)(lockFile));
    return open !== undefined && !open.some((h) => holders.includes(h.pid));
  }
  return lockHolderPids(lockFile, daemon, deps)?.length === 0;
}

/**
 * True when `pid` holds the projectd lock on `lockFile`: on Linux a FLOCK by
 * `pid` in `/proc/locks` on the file's inode; on macOS an `rf-vz` child of
 * `pid` that lsof lists with the file open (see the header). False on any
 * other host and whenever the host cannot tell (fail closed).
 */
export function holdsProjectdLock(lockFile: string, pid: number, deps: LockDeps = DEFAULT_LOCK_DEPS): boolean {
  return (lockHolderPids(lockFile, pid, deps)?.length ?? 0) > 0;
}

export type HolderCheck =
  /** `holders`: the pids that hold the lock for it (Linux: the daemon; macOS: its rf-vz lock holder). */
  | Readonly<{ ok: true; record: PidRecord; holders: readonly number[] }>
  | Readonly<{ ok: false; reason: string }>;

/** The S9 check: the recorded pid, its start time, and its hold on the lock. */
export function verifyProjectdHolder(
  files: Readonly<{ pidFile: string; lock: string }>,
  deps: LockDeps & Readonly<{ readPidFile(file: string): PidRecord | undefined }> = { ...DEFAULT_LOCK_DEPS, readPidFile },
): HolderCheck {
  const record = deps.readPidFile(files.pidFile);
  if (record === undefined) return { ok: false, reason: `${files.pidFile} is missing or unreadable` };
  const start = procStartTime(record.pid, deps);
  if (start === undefined) return { ok: false, reason: `process ${record.pid} from ${files.pidFile} is not running` };
  if (start !== record.startTime) {
    return { ok: false, reason: `process ${record.pid} started at a different time than the recorded daemon, so it is another process` };
  }
  const holders = lockHolderPids(files.lock, record.pid, deps);
  if (holders === undefined) {
    return { ok: false, reason: `cannot tell on this host whether process ${record.pid} holds ${files.lock}, so nothing is signalled` };
  }
  if (holders.length === 0) {
    return { ok: false, reason: `process ${record.pid} does not hold ${files.lock}, so it is not the project daemon` };
  }
  return { ok: true, record, holders };
}

export type ForceStopDeps = Parameters<typeof verifyProjectdHolder>[1] & Readonly<{
  kill(pid: number, signal: NodeJS.Signals): void;
  sleep(ms: number): Promise<void>;
}>;

export const DEFAULT_FORCE_STOP_DEPS: ForceStopDeps = Object.freeze({
  ...DEFAULT_LOCK_DEPS,
  readPidFile,
  kill: (pid: number, signal: NodeJS.Signals) => process.kill(pid, signal),
  sleep: (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
});

export type ForceStopResult = Readonly<{ killed: true; pid: number }> | Readonly<{ killed: false; reason: string }>;

/**
 * Kills the verified lock holder with SIGKILL and waits until it is gone and
 * the lock is free. Never signals an unverified process. Its helpers and the
 * lock holder die with it (VM-PD-6).
 */
export async function forceStopProjectd(
  files: Readonly<{ pidFile: string; lock: string }>,
  deps: ForceStopDeps = DEFAULT_FORCE_STOP_DEPS,
  deadlineMs = 10_000,
): Promise<ForceStopResult> {
  const check = verifyProjectdHolder(files, deps);
  if (!check.ok) return { killed: false, reason: check.reason };
  const { pid, startTime } = check.record;
  deps.kill(pid, "SIGKILL");
  const until = Date.now() + deadlineMs;
  for (;;) {
    const gone = procStartTime(pid, deps) !== startTime;
    if (gone && lockReleased(files.lock, pid, check.holders, deps)) return { killed: true, pid };
    if (Date.now() >= until) throw new CliError(`the project daemon (pid ${pid}) was sent SIGKILL but did not exit within ${deadlineMs / 1000} s`);
    await deps.sleep(20);
  }
}
