import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import type { ProjectInfo } from "../config.ts";
import { CliError } from "../errors.ts";
import {
  compareHostBootId,
  compareHostProcessStart,
  hostBootId,
  hostProcessStart,
} from "../runtime/host-identity.ts";
import {
  PROJECT_LIFECYCLE_LOCK_RETRY_ATTEMPTS,
  PROJECT_LIFECYCLE_LOCK_RETRY_DELAY_MS,
  PROJECT_LIFECYCLE_LOCK_RETRY_WINDOW_MS,
  processAlive,
} from "../runtime/sessions.ts";
import { runfreeLog } from "../warnings.ts";

const PIDLESS_GRACE_MS = 5_000;

type ControlLockOwner = {
  createdAt: string;
  hostBootId?: string;
  hostProcessStart?: string;
  nonce: string;
  pid: number;
  schemaVersion: 1;
};

export type ControlLock = { release(): void };

export function controlLockPath(project: ProjectInfo): string {
  return path.join(project.paths.controlDir, "control.lock");
}

function ownerPath(lockPath: string): string {
  return path.join(lockPath, "owner.json");
}

function reclaimPath(lockPath: string): string {
  return `${lockPath}.reclaim`;
}

function readOwner(lockPath: string): ControlLockOwner | undefined {
  try {
    return JSON.parse(fs.readFileSync(ownerPath(lockPath), "utf8")) as ControlLockOwner;
  } catch {
    return undefined;
  }
}

function staleLock(lockPath: string, env: NodeJS.ProcessEnv): boolean {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(lockPath);
  } catch {
    return true;
  }
  if (!stat.isDirectory() || stat.isSymbolicLink()) return false;
  const owner = readOwner(lockPath);
  if (!owner) return Date.now() - stat.mtimeMs >= PIDLESS_GRACE_MS;
  if (owner.schemaVersion !== 1 || !Number.isSafeInteger(owner.pid) || owner.pid <= 0) return false;
  const boot = compareHostBootId(owner.hostBootId, env);
  if (boot === "mismatch") return true;
  if (!processAlive(owner.pid)) return true;
  if (boot === "match") {
    const start = compareHostProcessStart(owner.hostProcessStart, owner.pid, env);
    if (start === "mismatch") return true;
  }
  return false;
}

export function tryAcquireControlLock(
  project: ProjectInfo,
  env: NodeJS.ProcessEnv = process.env,
): ControlLock | undefined {
  const lockPath = controlLockPath(project);
  fs.mkdirSync(project.paths.controlDir, { recursive: true, mode: 0o700 });
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      fs.mkdirSync(lockPath, { mode: 0o700 });
    } catch (error) {
      if (!(error instanceof Error) || !("code" in error) || error.code !== "EEXIST") throw error;
      let existing: fs.Stats | undefined;
      try {
        existing = fs.lstatSync(lockPath);
      } catch {
        continue;
      }
      if (existing.isSymbolicLink() || !existing.isDirectory()) {
        throw new ControlLockUnsafeError(lockPath, existing.isSymbolicLink() ? "a symbolic link" : "a non-directory");
      }
      if (!staleLock(lockPath, env)) return undefined;
      const reclaim = reclaimPath(lockPath);
      try {
        fs.renameSync(lockPath, reclaim);
      } catch (reclaimError) {
        if (reclaimError instanceof Error && "code" in reclaimError) {
          if (reclaimError.code === "EEXIST") return undefined;
          if (reclaimError.code === "ENOENT") continue;
        }
        throw reclaimError;
      }
      fs.rmSync(reclaim, { recursive: true, force: true });
      continue;
    }
    fs.rmSync(reclaimPath(lockPath), { recursive: true, force: true });
    const boot = hostBootId(env);
    const start = hostProcessStart(process.pid, env);
    const nonce = randomUUID();
    const owner: ControlLockOwner = {
      schemaVersion: 1,
      pid: process.pid,
      nonce,
      createdAt: new Date().toISOString(),
      ...(boot ? { hostBootId: boot } : {}),
      ...(start ? { hostProcessStart: start } : {}),
    };
    try {
      fs.writeFileSync(ownerPath(lockPath), `${JSON.stringify(owner, null, 2)}\n`, { flag: "wx", mode: 0o600 });
    } catch {
      fs.rmSync(lockPath, { recursive: true, force: true });
      continue;
    }
    return {
      release() {
        if (readOwner(lockPath)?.nonce !== nonce) return;
        fs.rmSync(lockPath, { recursive: true, force: true });
      },
    };
  }
  return undefined;
}

/**
 * The control lock is held by another live operation. Distinct from every
 * other failure so that a caller that may wait (a launch's control
 * preparation) can tell contention from a real error.
 */
/**
 * Something that is not a lock directory sits at the lock path, so no
 * acquisition can ever succeed or reclaim it. Reported as itself, with the
 * path, instead of as "another control operation is in progress" forever.
 */
export class ControlLockUnsafeError extends CliError {
  readonly lockPath: string;

  constructor(lockPath: string, kind: string) {
    super(`the control lock path is ${kind}, not a lock directory: ${lockPath}; remove it, then retry the command`, 1);
    this.name = "ControlLockUnsafeError";
    this.lockPath = lockPath;
  }
}

export class ControlLockBusyError extends Error {
  readonly lockPath: string;

  constructor(lockPath: string) {
    super(`another control operation is in progress (${lockPath})`);
    this.name = "ControlLockBusyError";
    this.lockPath = lockPath;
  }
}

/**
 * How long `withControlLock` waits for a live holder before it refuses.
 *
 * Every live session's credential watcher takes the control lock for one
 * sync: a proxy observation and the credential source reads, normally well
 * under a second. A typed command that refused on that moment ("run the
 * command again") failed at random whenever sessions were live. The wait
 * retries only the acquisition, so nothing the caller does runs twice, and a
 * holder still running past the bound gets the same refusal as before. A lock
 * left by a dead owner is not waited on: `tryAcquireControlLock` reclaims it.
 */
export const CONTROL_LOCK_BUSY_WAIT_MS = 15_000;
const CONTROL_LOCK_BUSY_POLL_MS = 100;
const CONTROL_LOCK_BUSY_NOTICE_AFTER_MS = 2_000;

type ControlLockBusyWait = Readonly<{
  waitMs: number;
  now: () => number;
  sleep: (ms: number) => void;
  log: (line: string) => void;
}>;

const DEFAULT_BUSY_WAIT: ControlLockBusyWait = Object.freeze({
  waitMs: CONTROL_LOCK_BUSY_WAIT_MS,
  now: () => Date.now(),
  // Synchronous on purpose: every caller is a short-lived host command or a
  // startup step, and none runs a session heartbeat in the same process.
  sleep: (ms: number) => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); },
  log: (line: string) => runfreeLog(line),
});
let busyWait: ControlLockBusyWait = DEFAULT_BUSY_WAIT;

/** Test seam: replaces parts of the busy wait; `undefined` restores the default. */
export function setControlLockBusyWaitForTest(override: Partial<ControlLockBusyWait> | undefined): void {
  busyWait = override === undefined ? DEFAULT_BUSY_WAIT : Object.freeze({ ...DEFAULT_BUSY_WAIT, ...override });
}

function acquireControlLockWaiting(project: ProjectInfo, env: NodeJS.ProcessEnv): ControlLock | undefined {
  const first = tryAcquireControlLock(project, env);
  if (first || busyWait.waitMs <= 0) return first;
  const { now, sleep, log, waitMs } = busyWait;
  const started = now();
  let noticed = false;
  for (;;) {
    const waited = now() - started;
    if (waited >= waitMs) return undefined;
    if (!noticed && waited >= CONTROL_LOCK_BUSY_NOTICE_AFTER_MS) {
      noticed = true;
      log(`waiting for the project control lock (another control operation is in progress; lock: ${controlLockPath(project)})`);
    }
    sleep(Math.min(CONTROL_LOCK_BUSY_POLL_MS, waitMs - waited));
    const lock = tryAcquireControlLock(project, env);
    if (lock) return lock;
  }
}

export function withControlLock<T>(
  project: ProjectInfo,
  action: () => T,
  env: NodeJS.ProcessEnv = process.env,
): T {
  const lock = acquireControlLockWaiting(project, env);
  if (!lock) throw new ControlLockBusyError(controlLockPath(project));
  try {
    return action();
  } finally {
    lock.release();
  }
}

export type ControlLockWaitOptions = {
  attempts?: number;
  delayMs?: number;
  diagnosticIntervalMs?: number;
  log?: (message: string) => void;
  now?: () => number;
  windowMs?: number;
};

/**
 * Runs `attempt` again while it fails with `ControlLockBusyError`. Retrying
 * stops at whichever comes first: `windowMs` of wall-clock time since the
 * first busy failure (by default the window another command waits for the
 * project lifecycle lock), or `attempts` tries. The clock matters because
 * one attempt can itself take long (it may wait for the lifecycle lock or for
 * an interactive answer), so a count of tries alone does not bound the wait.
 * Any other error propagates at once, and the last busy error propagates
 * unchanged when the bound is reached.
 *
 * The caller must hold no lock across the wait: each attempt has to take and
 * release its own locks, so a busy error leaves nothing held while this sleeps.
 * A lock left by a dead or earlier-boot owner is not contention:
 * `tryAcquireControlLock` reclaims it on the next try.
 */
export async function waitWhileControlLockBusy<T>(
  project: ProjectInfo,
  attempt: () => T | Promise<T>,
  options: ControlLockWaitOptions = {},
): Promise<T> {
  const attempts = options.attempts ?? PROJECT_LIFECYCLE_LOCK_RETRY_ATTEMPTS;
  const delayMs = options.delayMs ?? PROJECT_LIFECYCLE_LOCK_RETRY_DELAY_MS;
  const windowMs = options.windowMs ?? PROJECT_LIFECYCLE_LOCK_RETRY_WINDOW_MS;
  const diagnosticIntervalMs = options.diagnosticIntervalMs ?? 5_000;
  const log = options.log ?? runfreeLog;
  const now = options.now ?? Date.now;
  if (!Number.isSafeInteger(attempts) || attempts < 1) {
    throw new Error("control lock wait attempts must be a positive integer");
  }
  if (!Number.isSafeInteger(delayMs) || delayMs < 1) {
    throw new Error("control lock wait delay must be a positive integer");
  }
  if (!Number.isSafeInteger(windowMs) || windowMs < 0) {
    throw new Error("control lock wait window must be a non-negative integer");
  }
  let firstBusyAt: number | undefined;
  let nextDiagnosticAt = 0;
  for (let tried = 1; ; tried += 1) {
    try {
      return await attempt();
    } catch (error) {
      if (!(error instanceof ControlLockBusyError)) throw error;
      const busyAt = now();
      if (firstBusyAt === undefined) {
        firstBusyAt = busyAt;
        nextDiagnosticAt = busyAt + diagnosticIntervalMs;
      }
      if (tried >= attempts || busyAt - firstBusyAt >= windowMs) throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, delayMs));
    const waitedAt = now();
    if (waitedAt >= nextDiagnosticAt) {
      const elapsedSeconds = Math.max(1, Math.round((waitedAt - firstBusyAt) / 1_000));
      log(`waiting for the project control lock (${elapsedSeconds}s; lock: ${controlLockPath(project)})`);
      nextDiagnosticAt = waitedAt + diagnosticIntervalMs;
    }
  }
}
