// projectd's files in the project's `vm/` folder (VM runtime spec VM-PD-1,
// VM-PD-1a, VM-PD-2, SEC-12; plan WP2.3).
//
//   <state root>/runfree/projects/<12 hex>/       stateDir
//     vm/                  0700, owned by the user (SEC-12)
//       projectd.lock      the kernel-held single-instance lock (rfconfine lock)
//       projectd.pid       "<pid> <start time>": the daemon, for `stop --force`
//       projectd.sock      the API (VM-PD-3)
//       projectd.log(.1)   the daemon's output, capped and rotated (VM-PD-9)
//       dialer/            0700: the dialer's own folder, its dialer.sock (D28, VM-CF-2)
//       proxy/ s-<slot>-<6 hex>/   one folder per VM (later work packages)
//
// The `vm/` folder is made by the CLI before it spawns the daemon under the
// lock (the lock file lives inside it), and both sides check it: a real
// folder, not a link, owned by this user, mode exactly 0700. Anything else is
// a refusal; nothing is changed or removed (SEC-12). The socket budget check
// (VM-PD-1a) runs first, before the folder is made.

import childProcess from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import { CliError } from "../../errors.ts";
import { runfreeStateRoot } from "../../paths.ts";
import type { VmFolders } from "../confine.ts";
import { assertVmSocketBudget, PROJECTD_SOCKET, PROXY_VM_FOLDER } from "../sockets.ts";

export const PROJECTD_LOCK = "projectd.lock";
export const PROJECTD_PID = "projectd.pid";
export const PROJECTD_LOG = "projectd.log";
export const VM_FOLDER = "vm";
/** The dialer's own folder in `vm/`, never the proxy VM's (VM-CF-2). */
export const DIALER_FOLDER = "dialer";
export const DIALER_SOCKET = "dialer.sock";

const PROJECT_HASH = /^[0-9a-f]{12}$/;

export type ProjectdPaths = Readonly<{
  stateDir: string;
  vmDir: string;
  socket: string;
  lock: string;
  pidFile: string;
  log: string;
  dialerDir: string;
  dialerSocket: string;
}>;

export function isProjectHash(value: unknown): value is string {
  return typeof value === "string" && PROJECT_HASH.test(value);
}

export function projectdPathsForVmDir(stateDir: string, vmDir: string): ProjectdPaths {
  return Object.freeze({
    stateDir,
    vmDir,
    socket: path.join(vmDir, PROJECTD_SOCKET),
    lock: path.join(vmDir, PROJECTD_LOCK),
    pidFile: path.join(vmDir, PROJECTD_PID),
    log: path.join(vmDir, PROJECTD_LOG),
    dialerDir: path.join(vmDir, DIALER_FOLDER),
    dialerSocket: path.join(vmDir, DIALER_FOLDER, DIALER_SOCKET),
  });
}

/** The folders the confinement profiles check against (confine.ts). */
export function projectdVmFolders(paths: ProjectdPaths): VmFolders {
  return Object.freeze({ stateDir: paths.stateDir, vmDir: paths.vmDir, proxyDir: path.join(paths.vmDir, PROXY_VM_FOLDER) });
}

/** The daemon's paths for a project hash (today's 12-hex `projectHash`). */
export function projectdPaths(hash: string, env: NodeJS.ProcessEnv = process.env): ProjectdPaths {
  if (!isProjectHash(hash)) throw new CliError(`refusing to use the project daemon: bad project hash ${JSON.stringify(hash)}`);
  const stateDir = path.join(runfreeStateRoot(env), "projects", hash);
  return projectdPathsForVmDir(stateDir, path.join(stateDir, VM_FOLDER));
}

export type FolderOwner = Readonly<{ uid: number }>;

function currentOwner(): FolderOwner {
  if (typeof process.getuid !== "function") throw new CliError("refusing to use the project daemon: this platform has no user id");
  return { uid: process.getuid() };
}

function describeMode(mode: number): string {
  return `0${(mode & 0o7777).toString(8)}`;
}

/**
 * SEC-12: the `vm/` folder is a real folder (not a link or anything else),
 * owned by this user, mode exactly 0700. Never changes anything.
 */
export function assertVmFolder(vmDir: string, owner: FolderOwner = currentOwner()): void {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(vmDir);
  } catch (error) {
    throw new CliError(`refusing to use the project daemon: cannot read its folder ${vmDir}: ${(error as Error).message}`);
  }
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new CliError(`refusing to use the project daemon: ${vmDir} is not a folder (a link or another file is in its place). Remove it and run \`runfree\` again.`);
  }
  if (stat.uid !== owner.uid) {
    throw new CliError(`refusing to use the project daemon: ${vmDir} is owned by uid ${stat.uid}, not by this user (uid ${owner.uid}). Remove it and run \`runfree\` again.`);
  }
  if ((stat.mode & 0o7777) !== 0o700) {
    throw new CliError(`refusing to use the project daemon: ${vmDir} has mode ${describeMode(stat.mode)}, not 0700. Run chmod 700 ${vmDir} and run \`runfree\` again.`);
  }
}

/**
 * The CLI side: socket budget first (pure, VM-PD-1a), then the state folder
 * and a fresh 0700 `vm/` folder (one `mkdir`, never through a link), then
 * the SEC-12 check. A folder that exists is checked, never repaired.
 */
export function ensureVmFolder(paths: ProjectdPaths, platform: NodeJS.Platform = process.platform, owner: FolderOwner = currentOwner()): void {
  assertVmSocketBudget(paths.vmDir, platform);
  if (path.dirname(paths.vmDir) !== paths.stateDir) throw new CliError(`refusing to use the project daemon: ${paths.vmDir} is not inside ${paths.stateDir}`);
  fs.mkdirSync(paths.stateDir, { recursive: true, mode: 0o700 });
  const state = fs.lstatSync(paths.stateDir);
  if (state.isSymbolicLink() || !state.isDirectory()) {
    throw new CliError(`refusing to use the project daemon: ${paths.stateDir} is not a folder (a link or another file is in its place)`);
  }
  try {
    fs.mkdirSync(paths.vmDir, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }
  assertVmFolder(paths.vmDir, owner);
}

/**
 * `vm/dialer/`: made with one `mkdir` (0700, never through a link) when
 * absent, then checked like `vm/` (SEC-12): a real folder of this user, mode
 * exactly 0700. A folder that exists is checked, never repaired.
 */
export function ensureDialerFolder(paths: ProjectdPaths, owner: FolderOwner = currentOwner()): string {
  assertVmFolder(paths.vmDir, owner);
  try {
    fs.mkdirSync(paths.dialerDir, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }
  assertVmFolder(paths.dialerDir, owner);
  return paths.dialerDir;
}

/**
 * `/proc/<pid>/stat` field 22: the start time in clock ticks since boot.
 * Undefined for a process that has exited (zombie `Z` or dead `X`): it runs
 * nothing and holds no lock.
 */
export function parseProcStartTime(stat: string): string | undefined {
  const close = stat.lastIndexOf(")");
  if (close < 0) return undefined;
  const fields = stat.slice(close + 2).trim().split(/\s+/);
  if (fields[0] === "Z" || fields[0] === "X") return undefined;
  const start = fields[19];
  return start !== undefined && /^\d+$/.test(start) ? start : undefined;
}

/**
 * One `/bin/ps -o stat= -o lstart= -p <pid>` run (macOS): its exit status
 * (null when it did not run or timed out) and its stdout.
 */
export type PsRunner = (pid: number) => Readonly<{ status: number | null; stdout: string; stderr?: string }>;

export const DEFAULT_PS_RUNNER: PsRunner = (pid) => {
  // Absolute path, fixed argv, C locale and UTC: the same process always
  // prints the same line, whatever the caller's PATH, locale or time zone.
  const r = childProcess.spawnSync("/bin/ps", ["-o", "stat=", "-o", "lstart=", "-p", String(pid)], {
    encoding: "utf8",
    env: { LC_ALL: "C", TZ: "UTC" },
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 5_000,
  });
  return {
    status: r.error || r.signal ? null : r.status,
    stdout: typeof r.stdout === "string" ? r.stdout : "",
    stderr: typeof r.stderr === "string" ? r.stderr : "",
  };
};

export type ProcReader = Readonly<{
  readFile(file: string): string;
  /** `darwin` reads the start time with `ps` (macOS has no /proc); anything else, or none, reads /proc. */
  platform?: NodeJS.Platform;
  ps?: PsRunner;
}>;
/** `kill(pid, 0)`; throws ESRCH once no process has the pid (injectable for tests). */
export type KillProbe = Readonly<{ existsProbe?(pid: number, signal: 0): void }>;
export const DEFAULT_PROC_READER: ProcReader = Object.freeze({
  readFile: (file: string) => fs.readFileSync(file, "utf8"),
  platform: process.platform,
  ps: DEFAULT_PS_RUNNER,
});

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/** `<stat> <lstart>`; lstart in the C locale: "Sat Nov 28 10:00:00 2026" (day space-padded). */
const PS_LINE = /^(\S+)\s+(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat) ([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\d{4})$/;

/** What `ps` says about one pid on macOS. `unknown`: ps failed or printed something else. */
const defaultKill = (pid: number, signal: 0): void => {
  process.kill(pid, signal);
};

/** "no such process" from `kill(pid, 0)`; anything else (alive, EPERM, other) is not. */
function killSaysGone(pid: number, kill: (pid: number, signal: 0) => void): boolean {
  try {
    kill(pid, 0);
    return false;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === "ESRCH";
  }
}

export type DarwinProcess = Readonly<{ kind: "running"; startTime: string }> | Readonly<{ kind: "exited" }> | Readonly<{ kind: "unknown" }>;

/**
 * macOS start time: `ps`'s lstart (the kernel's `p_starttime`, wall clock at
 * fork) as whole seconds since the epoch. Coarser than Linux's clock ticks:
 * a pid reused within the same second would match. macOS hands out pids in
 * order up to 99998 before it wraps, so that needs about 100,000 forks in one
 * second. ps exits 1 with no line when no process has the pid, but also when
 * it fails itself; so "exited" also needs an empty stderr and `kill(pid, 0)`
 * saying no such process (security review F1). A zombie (`Z`) has exited.
 */
export function darwinProcess(
  pid: number,
  ps: PsRunner = DEFAULT_PS_RUNNER,
  kill: (pid: number, signal: 0) => void = defaultKill,
): DarwinProcess {
  if (!Number.isSafeInteger(pid) || pid < 1) return { kind: "exited" };
  const r = ps(pid);
  const text = r.stdout.trim();
  if (r.status === 1 && text === "") {
    return (r.stderr ?? "").trim() === "" && killSaysGone(pid, kill) ? { kind: "exited" } : { kind: "unknown" };
  }
  if (r.status !== 0) return { kind: "unknown" };
  const lines = text.split("\n");
  const m = lines.length === 1 ? PS_LINE.exec(lines[0] as string) : null;
  if (!m) return { kind: "unknown" };
  const [, stat, mon, day, hh, mm, ss, year] = m as unknown as [string, string, string, string, string, string, string, string];
  if (stat.startsWith("Z")) return { kind: "exited" };
  const month = MONTHS.indexOf(mon);
  if (month < 0) return { kind: "unknown" };
  const ms = Date.UTC(Number(year), month, Number(day), Number(hh), Number(mm), Number(ss));
  if (!Number.isFinite(ms) || ms < 0) return { kind: "unknown" };
  return { kind: "running", startTime: String(ms / 1000) };
}

/**
 * The start time of a running `pid`, undefined once it has exited. On macOS
 * a `ps` that does not answer clearly (twice) throws instead: every caller
 * reads undefined as "that owner is gone, reclaim its files", so an unread
 * answer must not look like one. Linux keeps its /proc read as it was.
 */
export function procStartTime(pid: number, proc: ProcReader & KillProbe = DEFAULT_PROC_READER): string | undefined {
  if (proc.platform === "darwin") {
    const ps = proc.ps ?? DEFAULT_PS_RUNNER;
    const kill = proc.existsProbe ?? defaultKill;
    let p = darwinProcess(pid, ps, kill);
    if (p.kind === "unknown") p = darwinProcess(pid, ps, kill);
    if (p.kind === "unknown") throw new CliError(`cannot read the start time of process ${pid}: /bin/ps gave no clear answer`);
    return p.kind === "running" ? p.startTime : undefined;
  }
  try {
    return parseProcStartTime(proc.readFile(`/proc/${pid}/stat`));
  } catch {
    return undefined;
  }
}

/**
 * True while `pid` runs (a zombie has exited). Linux reads `/proc/<pid>/stat`;
 * macOS asks `ps`. When neither answers clearly, `kill(pid, 0)` decides, and
 * only "no such process" counts as gone: a live process is never taken for
 * dead because a read failed.
 */
export function processAlive(
  pid: number,
  proc: ProcReader & KillProbe = DEFAULT_PROC_READER,
): boolean {
  const kill = proc.existsProbe ?? defaultKill;
  const probe = (): boolean => !killSaysGone(pid, kill);
  if (proc.platform === "darwin") {
    const p = darwinProcess(pid, proc.ps ?? DEFAULT_PS_RUNNER, kill);
    return p.kind === "unknown" ? probe() : p.kind === "running";
  }
  try {
    // `/proc/<pid>/stat`: "pid (comm) S ..."; the state follows the last ")".
    const stat = proc.readFile(`/proc/${pid}/stat`);
    return stat.slice(stat.lastIndexOf(")") + 2, stat.lastIndexOf(")") + 3) !== "Z";
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
    return probe();
  }
}

export type PidRecord = Readonly<{ pid: number; startTime: string }>;

export function formatPidRecord(record: PidRecord): string {
  return `${record.pid} ${record.startTime}\n`;
}

export function parsePidRecord(text: string): PidRecord | undefined {
  const match = /^([1-9]\d{0,9}) (\d{1,20})\n$/.exec(text);
  if (!match) return undefined;
  const pid = Number(match[1]);
  return Number.isSafeInteger(pid) ? { pid, startTime: match[2] as string } : undefined;
}

/** Writes `projectd.pid` by a fresh temp file and a rename, so a reader never sees half a record. */
export function writePidFile(file: string, record: PidRecord): void {
  const tmp = `${file}.tmp-${record.pid}`;
  fs.rmSync(tmp, { force: true });
  const fd = fs.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try {
    fs.writeSync(fd, formatPidRecord(record));
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
}

/** `projectd.pid`, or undefined when it is missing, not a regular file, or malformed. */
export function readPidFile(file: string): PidRecord | undefined {
  let fd: number | undefined;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > 64) return undefined;
    return parsePidRecord(fs.readFileSync(fd, "utf8"));
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}
