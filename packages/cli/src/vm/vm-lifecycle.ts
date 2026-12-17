// The VM backend's lifecycle and observation operations (VM runtime plan
// WP6.4; spec §14, VM-PD-3, VM-PD-4a, VM-PD-7, VM-AG-5b, VM-IC-3, VM-CLI-1,
// VM-CLI-3). Every operation reaches the runtime through the project daemon
// or this project's own state folder; none calls the Docker code (review S2).
//
//   up        lifecycle lock ─▶ ensure the daemon ─▶ setPolicy (boots the proxy
//             VM; OLD-2 fence in vm-backend.ts) ─▶ `audit on` (runUp, after)
//   stop      lifecycle lock ─▶ projectd `stop {force}`: it refuses with live
//             sessions unless forced; a hung daemon is killed only with --force
//             (the verified lock holder, S9). Every VM of the project ends with it
//   rebuild   lifecycle lock ─▶ refusal gate ─▶ live sessions need a yes ─▶ stop
//             ─▶ converted disks removed ─▶ up
//   destroy   lifecycle lock ─▶ refusal gate (below) ─▶ stop ─▶ converted disks,
//             OAuth disk, broken CA pair, session folders ─▶ no VM helper of
//             the project lives ─▶ overlays moved aside, then removed by
//             budgeted walk (VM-AG-5b), with `claude-json-refused/` (L1)
//   status, resources, recover   reports; never start a daemon
//   logs      follow: projectd `logs` polled; `--verbose` pushes a named marker
//             and removes it on the way out; tail (doctor): the sync one-shot
//   audit report, session-end summary: the same parsers over the event log
//
// Destroy's refusal gate runs before any teardown, `--force` included:
//
//   vm/ folder not a 0700 folder of this user (SEC-12)        ─▶ refuse
//   <state>/vm-images not a 0700 folder of this user (Phase 4) ─▶ refuse
//   <state>/vm-volumes a link or not this user's folder        ─▶ refuse
//   live sessions without --force                              ─▶ refuse
//   daemon does not answer without --force                    ─▶ refuse
//
// Each refusal names its reclaim (LIFE-1): `runfree destroy --force` for live
// sessions and a hung daemon; for a bad folder, removing it by hand, as the
// image cache refusal already says.
//
// Overlay removal is the one walk of agent-writable files that deletes. A
// live guest could swap a folder for a link while the walk runs (FILE-3), so
// the control is the proof that no process of this project's VMs lives
// (every helper's command line names a path in `vm/`): without that proof
// nothing is walked. The tree is then renamed out of its share path
// (`<state>/.vm-volumes-removing-<hex>`); that is not a control, it only keeps
// a later session's new share away from the tree being removed. A leftover
// of an interrupted run is removed by the next destroy.

import childProcess from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { parseForwards } from "@runfree/runtime-contracts/projectd-api";

import { type ControlActivationResult } from "../control/activation.ts";
import { CliError } from "../errors.ts";
import { remedy } from "../remedies.ts";
import { AUDIT_REPORT_LOG_TAIL, printAuditReport } from "../runtime/audit.ts";
import type { ProxyLogRead } from "../runtime/backend.ts";
import { sessionDenialSummaryLines } from "../runtime/denial-summary.ts";
import type { RebuildOptions } from "../runtime/sessions.ts";
import type { RuntimeContext, RuntimeIO } from "../runtime/types.ts";
import { deferSignalExit, SIGNAL_EXIT_CODES } from "../signal-exit.ts";
import { runfreeLog } from "../warnings.ts";
import { AGENT_VM_CPUS, AGENT_VM_MEMORY_MIB, VM_VOLUMES_FOLDER } from "./agent-vm.ts";
import type { VmCredentialDeps } from "./credential-runtime.ts";
import { CLAUDE_JSON_ASIDE_DIR } from "../claude-json.ts";
import { assertImageCacheFolder, imageDiskUsage, removeProjectImageDisks } from "./disk-cache.ts";
import { measureTree, removeTree, type TreeBudget, REMOVE_BUDGET, MEASURE_BUDGET } from "./overlay-walk.ts";
import { ProjectdHungError, type ProjectdReply, type StopResult } from "./projectd/client.ts";
import { OAUTH_DISK_BROKEN_SUFFIX, OAUTH_DISK_FILE } from "./projectd/oauth-disk.ts";
import { assertVmFolder, type ProjectdPaths, projectdVmFolders } from "./projectd/state.ts";
import { SESSION_FOLDER_PATTERN, SESSION_SCRATCH_FOLDER, sweepSessionFolders } from "./session-folder.ts";
import type { VmDaemon } from "./vm-backend.ts";

/** A `status`, `logs` or `stop` reply is short; a hung daemon is reported, not waited on. */
const REQUEST_TIMEOUT_MS = 5_000;
/** The session-end summary must never hold up the session's exit (denial-summary.ts). */
const SUMMARY_TIMEOUT_MS = 3_000;
/** `logs proxy` polls the event log this often. */
const FOLLOW_POLL_MS = 1_000;
/** How long destroy waits for the project's VM helpers to end after the daemon stopped. */
const HELPERS_GONE_MS = 15_000;
const HELPERS_POLL_MS = 100;
/** Moved-aside overlay trees: `<state>/.vm-volumes-removing-<16 hex>`. */
const OVERLAY_TRASH_PREFIX = ".vm-volumes-removing-";
const OVERLAY_TRASH = /^\.vm-volumes-removing-[0-9a-f]{16}$/;
const OAUTH_TEMP = new RegExp(`^${OAUTH_DISK_FILE.replace(/\./g, "\\.")}\\.tmp-[0-9a-f]{1,8}$`);

export type LifecycleLockHandle = Readonly<{ assertHeld(): void; release(): void }>;

export type SignalSource = Readonly<{
  once(signal: NodeJS.Signals, listener: () => void): unknown;
  off(signal: NodeJS.Signals, listener: () => void): unknown;
}>;

export type VmLifecycleDeps = Readonly<{
  /** This CLI's build label (`hello`, `stop`). */
  build: string;
  /** This user's uid: the overlay folder must be owned by it. */
  uid: number;
  paths(context: RuntimeContext): ProjectdPaths;
  /** The running daemon, or undefined when none runs; a hung one throws `ProjectdHungError`. Never starts one. */
  connect(context: RuntimeContext): Promise<VmDaemon | undefined>;
  /** Connects to the daemon, starting it when none runs (host checks and verified parts first). */
  start(context: RuntimeContext): Promise<VmDaemon>;
  /** projectd `stop {force}`; a hung daemon is killed only with force (client.ts `stopProjectd`). */
  stopDaemon(paths: ProjectdPaths, force: boolean): Promise<StopResult>;
  /** The project lifecycle lock, or undefined while another lifecycle change holds it. */
  lifecycleLock(context: RuntimeContext): Promise<LifecycleLockHandle | undefined>;
  /** What holds the lifecycle lock, for the refusal. */
  lockBlocker(context: RuntimeContext): string;
  /** Live processes of this project's VMs (their command lines name a socket in `vm/`); undefined when that cannot be read. */
  helperPids(vmDir: string): number[] | undefined;
  /** Resident memory of those processes, when readable. */
  residentBytes(pids: readonly number[]): number | undefined;
  /** Each live agent VM's root-disk writes, found from the daemon's own children (`agentRootDiskWrites`). */
  rootDiskWrites(vmDir: string, daemonPid: number): readonly RootDiskWrites[];
  /** Pushes (`on`) or removes the named verbose marker (vm-backend.ts `vmSetVerboseMarker`). */
  verbose(context: RuntimeContext, name: string, on: boolean): Promise<boolean>;
  /**
   * The sync one-shot transport. With no context it is the admin state's
   * project (doctor's tail runs inside an admin state); a caller outside an
   * admin state (a headless run's denial count) passes its own context.
   */
  credentials(context?: RuntimeContext): VmCredentialDeps;
  /** `runfree up`'s control review (control/workflow.ts `prepareEffectiveControlsForLaunch`), as Docker's up runs it. */
  prepareControls(context: RuntimeContext, io: RuntimeIO, options: Readonly<{ useApprovedPolicy?: boolean }>): Promise<Readonly<{ generation: Readonly<{ controlGeneration: string }>; mechanism: string }>>;
  sleep(ms: number): Promise<void>;
  randomHex(): string;
  signals: SignalSource;
}>;

/** One user-visible line of text from the daemon or the guest, safe for a terminal. */
function printable(value: unknown, max = 200): string {
  const text = String(value).replace(/[\u0000-\u001f\u007f-\u009f]/g, "?");
  return text.length > max ? `${text.slice(0, max)}…` : text;
}

function mib(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

/** A digest or id from the daemon, shortened and escaped for a terminal. */
function short(digest: unknown): string {
  return typeof digest === "string" ? printable(digest.replace(/\b([0-9a-f]{12})[0-9a-f]{20,}\b/g, "$1…"), 100) : "none";
}

async function withLifecycleLock<T>(context: RuntimeContext, deps: VmLifecycleDeps, what: string, retry: string, run: (lock: LifecycleLockHandle) => Promise<T>): Promise<T> {
  const lock = await deps.lifecycleLock(context);
  if (lock === undefined) {
    throw new CliError(`${what}: a Runfree runtime lifecycle change is in progress (${deps.lockBlocker(context)}); retry ${retry} when it finishes`);
  }
  try {
    return await run(lock);
  } finally {
    lock.release();
  }
}

// ── status reads ────────────────────────────────────────────────────────────

type LiveSession = Readonly<{ key: string; sessionId: string; agent: string; name: string }>;

export type DaemonStatusView = Readonly<{
  build: string;
  pid: number;
  sessions: number;
  proxy: Readonly<{ state: string; bootId: string | null; controlGeneration: string | null; lastFailure: string | null }>;
  liveSessions: readonly LiveSession[];
  audit: Readonly<{ active: boolean; expiresAt?: string }>;
  /** The open host forwards (D36), one line each. */
  forwards: readonly string[];
}>;

/** A `status` reply, checked field by field: anything malformed is an error, not a guess. */
export function parseDaemonStatus(reply: ProjectdReply): DaemonStatusView {
  if (!reply.ok) throw new CliError(`the project daemon refused status: ${printable(reply.message)}`);
  const { build, pid, sessions, proxy, liveSessions, audit } = reply as Record<string, unknown>;
  const p = proxy as Record<string, unknown> | null;
  const stringOrNull = (v: unknown): v is string | null => v === null || typeof v === "string";
  if (typeof build !== "string" || typeof pid !== "number" || typeof sessions !== "number" || typeof p !== "object" || p === null
    || typeof p.state !== "string" || !stringOrNull(p.bootId) || !stringOrNull(p.controlGeneration) || !stringOrNull(p.lastFailure ?? null)
    || !Array.isArray(liveSessions)) {
    throw new CliError("the project daemon sent a malformed status reply");
  }
  const live: LiveSession[] = [];
  for (const s of liveSessions as unknown[]) {
    const e = s as Record<string, unknown>;
    if (typeof e?.key === "string" && typeof e.sessionId === "string" && typeof e.agent === "string" && typeof e.name === "string") {
      live.push({ key: e.key, sessionId: e.sessionId, agent: e.agent, name: e.name });
    }
  }
  const a = audit as Record<string, unknown> | undefined;
  return {
    build,
    pid,
    sessions,
    proxy: { state: p.state, bootId: p.bootId as string | null, controlGeneration: p.controlGeneration as string | null, lastFailure: (p.lastFailure ?? null) as string | null },
    liveSessions: live,
    audit: typeof a?.active === "boolean" ? { active: a.active, ...(typeof a.expiresAt === "string" ? { expiresAt: a.expiresAt } : {}) } : { active: false },
    forwards: forwardLines(reply.forwards),
  };
}

/** `runfree status`'s forward lines (D36): the open forwards from the daemon's own `status`. */
function forwardLines(value: unknown): string[] {
  if (value === undefined) return [];
  const forwards = parseForwards({ ok: true, forwards: value });
  if (forwards === undefined) return ["forwards: unreadable (the project daemon sent a malformed list)"];
  return forwards.map((f) => `forward open (${f.purpose}): 127.0.0.1:${f.hostPort} -> agent:${f.guestPort} (session ${f.sessionId})`);
}

type Observed =
  | Readonly<{ kind: "not-running" }>
  | Readonly<{ kind: "hung"; message: string }>
  | Readonly<{ kind: "running"; status: DaemonStatusView }>;

async function observe(context: RuntimeContext, deps: VmLifecycleDeps): Promise<Observed> {
  let daemon: VmDaemon | undefined;
  try {
    daemon = await deps.connect(context);
  } catch (error) {
    if (error instanceof ProjectdHungError) return { kind: "hung", message: error.message };
    throw error;
  }
  if (daemon === undefined) return { kind: "not-running" };
  try {
    return { kind: "running", status: parseDaemonStatus(await daemon.request({ op: "status" }, REQUEST_TIMEOUT_MS)) };
  } catch (error) {
    return { kind: "hung", message: `the project daemon did not answer status: ${error instanceof Error ? error.message : String(error)}; stop it with: ${remedy.stop()} --force` };
  } finally {
    daemon.close();
  }
}

function proxyLine(status: DaemonStatusView): string {
  const p = status.proxy;
  if (p.state === "ready") return `proxy VM: ready (boot ${short(p.bootId)}, effective policy generation ${short(p.controlGeneration)})`;
  if (p.state === "failed") return `proxy VM: failed (${printable(p.lastFailure ?? "no reason recorded")})`;
  return `proxy VM: ${printable(p.state)}${p.lastFailure ? ` (last failure: ${printable(p.lastFailure)})` : ""}`;
}

/** VM-CLI-1: the Docker network settings this backend accepts and ignores. */
export function ignoredRuntimeSettingsLine(context: RuntimeContext): string | undefined {
  const runtime = context.project.config?.runtime;
  const set = (["subnet", "proxyIp", "agentIp"] as const).filter((key) => runtime?.[key] !== undefined).map((key) => `runtime.${key}`);
  if (set.length === 0) return undefined;
  return `note: ${set.join(", ")} ${set.length === 1 ? "is" : "are"} set in .runfree/runfree.json and ignored on the VM backend (it has no Docker network)`;
}

function diskLine(stateDir: string): string {
  try {
    const usage = imageDiskUsage(stateDir);
    return `converted image disks: ${usage.disks} cached (${mib(usage.bytes)})`;
  } catch (error) {
    return `converted image disks: unreadable (${printable(error instanceof Error ? error.message : String(error), 300)})`;
  }
}

/** `runfree status` (spec §14): daemon `status`, cached disks, the ignored settings note. Never starts anything. */
export async function vmStatus(context: RuntimeContext, deps: VmLifecycleDeps, extra: () => void = () => {}): Promise<number> {
  const paths = deps.paths(context);
  const observed = await observe(context, deps);
  let code = 0;
  if (observed.kind === "not-running") {
    console.log("project daemon: not running");
    console.log(`proxy VM: not running (start it with: ${remedy.up()})`);
  } else if (observed.kind === "hung") {
    console.log(`project daemon: not answering (${observed.message})`);
    code = 1;
  } else {
    const s = observed.status;
    console.log(`project daemon: running (pid ${s.pid}, build ${printable(s.build, 64)})`);
    console.log(proxyLine(s));
    console.log(`agent sessions: ${s.liveSessions.length} live`);
    for (const session of s.liveSessions) console.log(`  ${printable(session.name, 80)} (${printable(session.agent, 32)}, ${printable(session.sessionId, 64)})`);
    if (s.audit.active && s.audit.expiresAt !== undefined) console.log(`network audit: ACTIVE until ${printable(s.audit.expiresAt, 40)} (disable with: runfree audit off)`);
    for (const line of s.forwards) console.log(line);
  }
  extra();
  console.log(diskLine(paths.stateDir));
  const note = ignoredRuntimeSettingsLine(context);
  if (note !== undefined) console.log(note);
  return code;
}

/** Overlay folders and their sizes, by budgeted walk (VM-AG-5b). */
function overlayLines(stateDir: string, budget: TreeBudget = MEASURE_BUDGET): string[] {
  const root = path.join(stateDir, VM_VOLUMES_FOLDER);
  const st = fs.lstatSync(root, { throwIfNoEntry: false });
  if (st === undefined) return ["dependency overlays: none"];
  if (st.isSymbolicLink() || !st.isDirectory()) return [`dependency overlays: not measured (${root} is not a folder)`];
  const names = fs.readdirSync(root).sort();
  if (names.length === 0) return ["dependency overlays: none"];
  const lines = [`dependency overlays (${root}):`];
  for (const name of names.slice(0, 64)) {
    const m = measureTree(path.join(root, name), budget);
    lines.push(m.kind === "measured"
      ? `  ${printable(name, 80)}: ${mib(m.bytes)} in ${m.entries} entries`
      : `  ${printable(name, 80)}: not measured (${printable(m.reason, 300)}; ${mib(m.bytes)} in ${m.entries} entries seen)`);
  }
  if (names.length > 64) lines.push(`  … and ${names.length - 64} more`);
  return lines;
}

/** `runfree resources` (spec §14): daemon `status`, VM processes, disks, overlay folders. */
export async function vmResources(context: RuntimeContext, deps: VmLifecycleDeps): Promise<number> {
  const paths = deps.paths(context);
  const observed = await observe(context, deps);
  let code = 0;
  if (observed.kind === "running") {
    const s = observed.status;
    console.log(`project daemon: running (pid ${s.pid})`);
    console.log(proxyLine(s));
    console.log(`agent VMs: ${s.liveSessions.length} live, each fixed at ${AGENT_VM_MEMORY_MIB} MiB memory and ${AGENT_VM_CPUS} vCPUs`);
  } else if (observed.kind === "hung") {
    console.log(`project daemon: not answering (${observed.message})`);
    code = 1;
  } else {
    console.log("project daemon: not running");
  }
  const pids = fs.existsSync(paths.vmDir) ? deps.helperPids(paths.vmDir) : [];
  if (pids === undefined) console.log("VM processes: unknown (the process table could not be read)");
  else if (pids.length > 0) {
    const rss = deps.residentBytes(pids);
    console.log(`VM processes: ${pids.length}${rss === undefined ? "" : `, ${mib(rss)} resident`}`);
    const writes = observed.kind === "running" ? deps.rootDiskWrites(paths.vmDir, observed.status.pid) : [];
    if (writes.length > 0) {
      console.log("agent VM root-disk writes (snapshot layers in each session folder's scratch/, on host disk; freed when the VM ends):");
      for (const w of writes) console.log(`  ${w.session}: ${w.bytes === undefined ? "not measured (its QEMU's snapshot layer could not be read)" : mib(w.bytes)}`);
    }
  }
  console.log(diskLine(paths.stateDir));
  const oauth = fs.lstatSync(path.join(paths.stateDir, OAUTH_DISK_FILE), { throwIfNoEntry: false });
  console.log(`MCP OAuth disk: ${oauth?.isFile() ? mib(oauth.blocks * 512) : "none"}`);
  for (const line of overlayLines(paths.stateDir)) console.log(line);
  return code;
}

/** `runfree runtime recover [--retry]` (spec §14): reports state; this backend has no proxy replacement to resume. */
export async function vmRecover(context: RuntimeContext, deps: VmLifecycleDeps): Promise<number> {
  const observed = await observe(context, deps);
  console.log("nothing to recover: the VM backend has no proxy replacement to resume or rebind");
  if (observed.kind === "running") console.log(proxyLine(observed.status));
  else if (observed.kind === "hung") console.log(`project daemon: not answering (${observed.message})`);
  else console.log(`proxy VM: not running (start it with: ${remedy.up()})`);
  return observed.kind === "hung" ? 1 : 0;
}

// ── up, stop, rebuild, destroy ──────────────────────────────────────────────

export type SetPolicy = (context: RuntimeContext, io: RuntimeIO) => Promise<ControlActivationResult>;

/** Ensure the daemon, then setPolicy, which boots the proxy VM (spec §14 `up`). The caller holds the lifecycle lock. */
async function startUnderLock(context: RuntimeContext, io: RuntimeIO, deps: VmLifecycleDeps, setPolicy: SetPolicy): Promise<number> {
  (await deps.start(context)).close();
  const result = await setPolicy(context, io);
  switch (result.kind) {
    case "converged":
      console.log(`runtime ready: the project daemon and its proxy VM run (effective policy generation ${short(result.controlGeneration)})`);
      return 0;
    case "selected":
      runfreeLog(`the project daemon stopped before the proxy VM took the policy; run ${remedy.up()} again`);
      return 1;
    case "deferred":
      runfreeLog(`the proxy VM was not started: ${result.reason}`);
      return 1;
    case "waiting":
      runfreeLog(`the proxy VM was not started: ${result.reason}`);
      return 1;
  }
}

/**
 * `runfree up` (spec §14): today's control review first (as Docker's up: a
 * project whose desired controls are not approved refuses here, printing the
 * exact approval commands, before any daemon starts), then ensure the daemon
 * and the proxy VM. `--audit-network` runs after, in runUp.
 */
export async function vmUp(
  context: RuntimeContext,
  io: RuntimeIO,
  deps: VmLifecycleDeps,
  setPolicy: SetPolicy,
  options: Readonly<{ useApprovedPolicy?: boolean; verbose?: boolean }> = {},
): Promise<number> {
  if (options.verbose) runfreeLog("preparing approved effective controls");
  try {
    const prepared = await deps.prepareControls(context, io, { useApprovedPolicy: options.useApprovedPolicy });
    if (options.verbose) runfreeLog(`verbose: selected ${prepared.generation.controlGeneration} via ${prepared.mechanism}`);
  } catch (error) {
    runfreeLog(error instanceof Error ? error.message : String(error));
    return error && typeof error === "object" && "status" in error && typeof error.status === "number" ? error.status : 1;
  }
  return withLifecycleLock(context, deps, "the runtime did not start", remedy.up(), () => startUnderLock(context, io, deps, setPolicy));
}

function reportStopped(result: StopResult): void {
  if (result.kind === "not-running") console.log("no runtime to stop");
  else if (result.kind === "stopped") console.log("stopped the project daemon; its proxy VM and agent VMs ended");
  else console.log(`stopped the project daemon that did not answer (pid ${result.pid}); its proxy VM and agent VMs end with it`);
}

/** SEC-12 before any socket is touched; nothing exists yet → nothing runs. */
function vmFolderPresent(paths: ProjectdPaths): boolean {
  if (!fs.existsSync(paths.vmDir)) return false;
  assertVmFolder(paths.vmDir);
  return true;
}

/** `runfree stop [--force]` (spec §14, VM-PD-4a): the daemon's `stop`; every VM of the project ends with it. */
export async function vmStop(context: RuntimeContext, deps: VmLifecycleDeps, options: { force?: boolean }): Promise<number> {
  return withLifecycleLock(context, deps, "runtime stop could not acquire the lifecycle lock", remedy.stop(), async () => {
    const paths = deps.paths(context);
    if (!vmFolderPresent(paths)) {
      console.log("no runtime to stop");
      return 0;
    }
    reportStopped(await deps.stopDaemon(paths, options.force === true));
    return 0;
  });
}

/** `sessionIds`: the live sessions `status` lists (starting ones are counted in `sessions` only); undefined when status gave none. */
type Gate = Readonly<{ paths: ProjectdPaths; sessions: number; sessionIds?: readonly string[]; hung?: string }>;

/**
 * The refusal gate of `destroy` and `rebuild`: every check that refuses runs
 * before the first teardown step. A bad folder refuses even with --force.
 */
async function refusalGate(context: RuntimeContext, deps: VmLifecycleDeps, operation: "destroy" | "rebuild"): Promise<Gate> {
  const paths = deps.paths(context);
  const refuse = (why: string): never => {
    throw new CliError(`nothing was ${operation === "destroy" ? "destroyed" : "rebuilt"}: ${why}`);
  };
  try {
    vmFolderPresent(paths);
    assertImageCacheFolder(paths.stateDir);
  } catch (error) {
    refuse(error instanceof Error ? error.message : String(error));
  }
  const volumes = path.join(paths.stateDir, VM_VOLUMES_FOLDER);
  const st = fs.lstatSync(volumes, { throwIfNoEntry: false });
  if (st !== undefined && (st.isSymbolicLink() || !st.isDirectory() || st.uid !== deps.uid)) {
    refuse(`${volumes} is not a folder of this user (a link or another file is in its place). Remove it yourself, then run the command again.`);
  }
  let daemon: VmDaemon | undefined;
  try {
    daemon = await deps.connect(context);
  } catch (error) {
    if (error instanceof ProjectdHungError) return { paths, sessions: 0, hung: error.message };
    throw error;
  }
  if (daemon === undefined) return { paths, sessions: 0, sessionIds: [] };
  const sessions = daemon.hello.sessions;
  let sessionIds: string[] | undefined;
  if (sessions > 0) {
    try {
      sessionIds = parseDaemonStatus(await daemon.request({ op: "status" }, REQUEST_TIMEOUT_MS)).liveSessions.map((s) => s.sessionId);
    } catch {
      sessionIds = undefined;
    }
  }
  daemon.close();
  return { paths, sessions, sessionIds: sessions === 0 ? [] : sessionIds };
}

/**
 * Review L4: whether the sessions at the lock are the ones the rebuild's
 * question covered, by session id (a count can hide one session ending and
 * another starting). Sessions still starting have no id yet: more of them
 * than before is a change too.
 */
function sameSessions(before: Gate, now: Gate): boolean {
  if (now.sessions === 0) return true;
  if (before.sessionIds === undefined || now.sessionIds === undefined) return false;
  const asked = new Set(before.sessionIds);
  if (!now.sessionIds.every((id) => asked.has(id))) return false;
  return now.sessions - now.sessionIds.length <= before.sessions - before.sessionIds.length;
}

function removeOAuthDisk(stateDir: string): number {
  let removed = 0;
  if (!fs.existsSync(stateDir)) return 0;
  for (const name of fs.readdirSync(stateDir)) {
    if (name !== OAUTH_DISK_FILE && name !== `${OAUTH_DISK_FILE}${OAUTH_DISK_BROKEN_SUFFIX}` && !OAUTH_TEMP.test(name)) continue;
    const st = fs.lstatSync(path.join(stateDir, name), { throwIfNoEntry: false });
    // One unlink of the exact name: a link goes as itself, a folder is never removed.
    if (st === undefined || st.isDirectory()) continue;
    fs.unlinkSync(path.join(stateDir, name));
    removed += 1;
  }
  return removed;
}

function removeImageDisks(paths: ProjectdPaths): void {
  const disks = removeProjectImageDisks(projectdVmFolders(paths));
  if (disks.removed.length > 0) console.log(`removed ${disks.removed.length} converted image disk file(s)`);
  if (disks.kept.length > 0) runfreeLog(`kept ${disks.kept.length} entry(ies) of the converted image cache that are not files: ${disks.kept.map((n) => printable(n, 80)).join(", ")}`);
}

async function waitForHelpersGone(vmDir: string, deps: VmLifecycleDeps): Promise<number[] | undefined> {
  for (let waited = 0; ; waited += HELPERS_POLL_MS) {
    const pids = deps.helperPids(vmDir);
    if (pids === undefined || pids.length === 0 || waited >= HELPERS_GONE_MS) return pids;
    await deps.sleep(HELPERS_POLL_MS);
  }
}

/**
 * Overlay removal (VM-AG-5b): only with no VM helper alive, on trees moved
 * out of their share path. Returns false when something was kept.
 */
async function removeOverlays(paths: ProjectdPaths, deps: VmLifecycleDeps, budget: TreeBudget): Promise<boolean> {
  const volumes = path.join(paths.stateDir, VM_VOLUMES_FOLDER);
  if (!fs.existsSync(paths.stateDir)) return true;
  const trash = fs.readdirSync(paths.stateDir).filter((name) => OVERLAY_TRASH.test(name)).map((name) => path.join(paths.stateDir, name));
  // L1: what launches moved out of the claude-json share. A folder there may
  // hold guest-made trees, so it is walked only under the same proof; it is
  // not shared, so it is walked in place (a link goes as itself).
  const aside = path.join(paths.stateDir, CLAUDE_JSON_ASIDE_DIR);
  const hasAside = fs.lstatSync(aside, { throwIfNoEntry: false }) !== undefined;
  if (!fs.existsSync(volumes) && trash.length === 0 && !hasAside) return true;
  const alive = fs.existsSync(paths.vmDir) ? await waitForHelpersGone(paths.vmDir, deps) : [];
  if (alive === undefined || alive.length > 0) {
    runfreeLog(`kept the dependency overlay folders: ${alive === undefined ? "the process table could not be read, so" : `${alive.length} process(es) of this project's VMs still run, so`} no VM may be writing them is unproven; run ${remedy.destroy()} again`);
    return false;
  }
  if (fs.existsSync(volumes)) {
    const moved = path.join(paths.stateDir, `${OVERLAY_TRASH_PREFIX}${deps.randomHex()}`);
    fs.renameSync(volumes, moved);
    trash.push(moved);
  }
  if (hasAside) trash.push(aside);
  let entries = 0;
  for (const tree of trash) {
    const r = removeTree(tree, budget);
    entries += r.entries;
    if (r.kind === "partial") {
      runfreeLog(`removed ${entries} dependency overlay entries, then stopped (${printable(r.reason, 300)}); the rest is kept at ${tree}; run ${remedy.destroy()} again to go on`);
      return false;
    }
  }
  console.log(`removed the dependency overlay folders (${entries} entries)`);
  return true;
}

/** `runfree destroy [--force]` (spec §14): as stop, plus converted disks, OAuth disk, overlay folders, session folders. */
export async function vmDestroy(
  context: RuntimeContext,
  deps: VmLifecycleDeps,
  options: { force?: boolean; removeAgentImages?: () => Promise<number> },
  budget: TreeBudget = REMOVE_BUDGET,
): Promise<number> {
  const force = options.force === true;
  return withLifecycleLock(context, deps, "nothing was destroyed", remedy.destroy(), async () => {
    const gate = await refusalGate(context, deps, "destroy");
    if (!force && gate.sessions > 0) {
      throw new CliError(`nothing was destroyed: ${gate.sessions} session(s) of this project are live; end them, or end them now with: ${remedy.destroyForce()}`);
    }
    if (!force && gate.hung !== undefined) {
      throw new CliError(`nothing was destroyed: the project daemon holds its lock but does not answer; stop it and destroy with: ${remedy.destroyForce()} (live sessions of this project end)`);
    }
    const { paths } = gate;
    if (fs.existsSync(paths.vmDir)) reportStopped(await deps.stopDaemon(paths, force));
    removeImageDisks(paths);
    // The Docker images this project's agent disks were converted from
    // (D6): no VM reads them, and Docker never removes them on its own.
    let imagesKept = false;
    if (options.removeAgentImages !== undefined) {
      try {
        const removed = await options.removeAgentImages();
        if (removed > 0) console.log(`removed ${removed} project agent image(s)`);
      } catch (error) {
        imagesKept = true;
        runfreeLog(`kept this project's agent images: ${printable(error instanceof Error ? error.message : String(error), 300)}; make sure Docker is running, then run ${remedy.destroy()} again`);
      }
    }
    const oauth = removeOAuthDisk(paths.stateDir);
    if (oauth > 0) console.log("removed the MCP OAuth disk (MCP OAuth logins start over)");
    // L2: a broken or partial CA pair (the start refuses it, naming destroy); a valid pair stays.
    const ca = (await import("./project-ca.ts")).clearBrokenProjectCa(paths.stateDir, deps.uid);
    if (ca.kind === "cleared") console.log("cleared the broken project proxy CA (a new one is created on the next start)");
    if (ca.kind === "left") runfreeLog(`kept the project proxy CA: ${printable(ca.reason, 300)}, then run ${remedy.destroy()} again`);
    if (fs.existsSync(paths.vmDir)) sweepSessionFolders(paths.vmDir, () => deps.randomHex());
    const overlays = await removeOverlays(paths, deps, budget);
    if (!overlays || ca.kind === "left" || imagesKept) return 1;
    console.log("destroyed this project's VM runtime");
    return 0;
  });
}

/** `runfree rebuild`'s image steps (spec §14, D34): the forced Docker build before the lock, the conversion after it. */
export type RebuildImage = Readonly<{ build(): Promise<string>; convert(imageId: string): Promise<void> }>;

/**
 * `runfree rebuild` (spec §14): Docker rebuilds the agent image (forced, as
 * today's rebuild), then under the lock as stop plus the converted disks,
 * then up; the new image converts after the lock is released (plan Phase 4:
 * conversion stays outside the lock). Live sessions end only after a yes
 * (prompt or `--yes`), as on Docker.
 */
export async function vmRebuild(context: RuntimeContext, io: RuntimeIO, options: RebuildOptions, deps: VmLifecycleDeps, setPolicy: SetPolicy, image?: RebuildImage): Promise<number> {
  // The live-session question comes before any build (today's order): a no
  // leaves nothing built, stopped or removed.
  const asked = await refusalGate(context, deps, "rebuild");
  const before = asked.sessions;
  if (before > 0) {
    runfreeLog(`${before} agent session(s) of this project are live; a rebuild ends them`);
    if (options.assumeYes) runfreeLog("continuing because --yes was provided");
    else if (!io.confirm("Continue with rebuild? [y/N] ")) {
      runfreeLog("rebuild aborted; nothing was stopped");
      return 1;
    }
  }
  const imageId = image === undefined ? undefined : await image.build();
  const status = await withLifecycleLock(context, deps, "nothing was rebuilt", remedy.rebuild(), async () => {
    const gate = await refusalGate(context, deps, "rebuild");
    if (gate.hung !== undefined) throw new CliError(`nothing was rebuilt: ${gate.hung}`);
    // A session that started after the answer was not part of it (as today).
    if (!options.assumeYes && !sameSessions(asked, gate)) {
      runfreeLog(`a new agent session started during the rebuild's preparation; nothing was stopped; retry ${remedy.rebuild()} to review the current sessions`);
      return 1;
    }
    const { paths } = gate;
    if (fs.existsSync(paths.vmDir)) reportStopped(await deps.stopDaemon(paths, gate.sessions > 0));
    removeImageDisks(paths);
    return startUnderLock(context, io, deps, setPolicy);
  });
  if (status !== 0 || image === undefined || imageId === undefined) return status;
  await image.convert(imageId);
  console.log("converted the rebuilt agent image for the next session");
  return 0;
}

// ── logs ────────────────────────────────────────────────────────────────────

function logLines(reply: ProjectdReply): string[] {
  if (!reply.ok) throw new CliError(`the project daemon refused logs: ${printable(reply.message)}`);
  if (!Array.isArray(reply.lines) || reply.lines.some((line) => typeof line !== "string")) throw new CliError("the project daemon sent a malformed logs reply");
  return reply.lines as string[];
}

/** An event log line's stamp (`<ISO time> <event>`, log.ts). */
function stampOf(line: string): string | undefined {
  const stamp = line.slice(0, line.indexOf(" "));
  return Number.isFinite(Date.parse(stamp)) ? stamp : undefined;
}

/**
 * `runfree logs proxy [--verbose]`: the event log, then each new line as it
 * comes, until a signal (exit 129/130/143, as the CLI's own) or the daemon
 * stops (0). `--verbose` pushes a named marker first and removes it on the
 * way out.
 */
export async function vmFollowLogs(context: RuntimeContext, input: { verbose: boolean }, deps: VmLifecycleDeps, write: (line: string) => void = (line) => console.log(line)): Promise<number> {
  const daemon = await deps.connect(context);
  if (daemon === undefined) throw new CliError(`no project daemon runs for this repo; start it with: ${remedy.up()}`);
  // A SIGKILLed follow cannot remove its marker: verbose logging then stays on
  // until the daemon stops, and `runfree stop` clears it (a new proxy VM boots
  // with no marker).
  const marker = `${process.pid}-${Date.now().toString(36)}`;
  let markerSet = false;
  let interrupted: number | undefined;
  let wake: () => void = () => {};
  const handlers = (Object.keys(SIGNAL_EXIT_CODES) as (keyof typeof SIGNAL_EXIT_CODES)[]).map((signal) => {
    const handler = (): void => {
      interrupted ??= SIGNAL_EXIT_CODES[signal];
      wake();
    };
    deps.signals.once(signal, handler);
    return [signal, handler] as const;
  });
  const release = deferSignalExit();
  try {
    if (input.verbose) {
      markerSet = await deps.verbose(context, marker, true);
      if (!markerSet) throw new CliError(`the proxy VM did not take the verbose marker; is it running? Start it with: ${remedy.up()}`);
    }
    let last: string | undefined;
    let atLast = new Set<string>();
    while (interrupted === undefined) {
      let lines: string[];
      try {
        lines = logLines(await daemon.request({ op: "logs", ...(last === undefined ? {} : { since: last }) }, REQUEST_TIMEOUT_MS));
      } catch (error) {
        if (interrupted !== undefined) break;
        if (error instanceof CliError && /refused|malformed/.test(error.message)) throw error;
        runfreeLog("the project daemon stopped; no more proxy logs");
        return 0;
      }
      for (const line of lines) {
        const stamp = stampOf(line);
        if (stamp !== undefined && stamp === last && atLast.has(line)) continue;
        write(line);
        if (stamp === undefined) continue;
        if (stamp !== last) {
          last = stamp;
          atLast = new Set();
        }
        atLast.add(line);
      }
      if (interrupted !== undefined) break;
      await new Promise<void>((resolve) => {
        wake = resolve;
        void deps.sleep(FOLLOW_POLL_MS).then(resolve);
      });
    }
    return interrupted ?? 0;
  } finally {
    daemon.close();
    for (const [signal, handler] of handlers) deps.signals.off(signal, handler);
    if (markerSet) await deps.verbose(context, marker, false).catch(() => false);
    release();
  }
}

/** `runfree doctor`'s read of the last `tail` event log lines, inside the admin state (sync one-shot). */
export function vmReadRecentLogs(tail: number, deps: Pick<VmLifecycleDeps, "credentials">): ProxyLogRead {
  const transport = deps.credentials();
  if (!transport.daemonPresent()) return { ok: false, message: `no project daemon runs for this repo; start it with: ${remedy.up()}` };
  let reply: ProjectdReply;
  try {
    reply = transport.call({ op: "logs", tail });
  } catch (error) {
    return { ok: false, message: error instanceof Error ? error.message : String(error) };
  }
  try {
    return { ok: true, logs: logLines(reply).join("\n") };
  } catch (error) {
    return { ok: false, message: (error as Error).message };
  }
}

/** The event log text for one read (`since` or `tail`), or undefined when no daemon runs. */
async function readLogs(context: RuntimeContext, deps: VmLifecycleDeps, query: Readonly<{ since?: string; tail?: number }>, timeoutMs: number): Promise<string | undefined> {
  const daemon = await deps.connect(context);
  if (daemon === undefined) return undefined;
  try {
    return logLines(await daemon.request({ op: "logs", ...query }, timeoutMs)).join("\n");
  } finally {
    daemon.close();
  }
}

/** `runfree audit report [--json]` (spec §14): the same report, from the event log. */
export async function vmAuditReport(context: RuntimeContext, json: boolean, deps: VmLifecycleDeps): Promise<number> {
  const logs = await readLogs(context, deps, { tail: AUDIT_REPORT_LOG_TAIL }, REQUEST_TIMEOUT_MS);
  if (logs === undefined) {
    if (json) console.log(JSON.stringify({ hosts: [] }, null, 2));
    else console.log("no running project daemon; nothing to report");
    return 0;
  }
  return printAuditReport(logs, json, context);
}

/**
 * The session-end blocked-host summary (denial-summary.ts) from the event
 * log since the session started. Informational: bounded by a short timeout
 * and silent on any error, so it never delays or fails a session's exit.
 * The VM session path (WP6.5) calls it when a session ends.
 */
export async function vmPrintSessionDenialSummary(
  context: RuntimeContext,
  options: Readonly<{ sinceIso: string; quiet?: boolean }>,
  deps: VmLifecycleDeps,
): Promise<void> {
  if (options.quiet) return;
  try {
    let timer: NodeJS.Timeout | undefined;
    const cut = new Promise<undefined>((resolve) => {
      timer = setTimeout(() => resolve(undefined), SUMMARY_TIMEOUT_MS);
    });
    const logs = await Promise.race([readLogs(context, deps, { since: options.sinceIso }, SUMMARY_TIMEOUT_MS), cut]);
    clearTimeout(timer);
    if (logs === undefined) return;
    for (const line of sessionDenialSummaryLines(context, logs)) console.log(line);
  } catch {
    // Never delay or fail a session's exit because of the summary.
  }
}

// ── production helpers ──────────────────────────────────────────────────────

function cmdline(pid: string): string[] | undefined {
  try {
    return fs.readFileSync(`/proc/${pid}/cmdline`, "latin1").split("\0");
  } catch {
    return undefined;
  }
}

/**
 * Linux: every live process whose command line names a path in `vmDir`
 * (QEMU and virtiofsd sockets, rfconfine's lock): this project's VM helpers
 * and the daemon's lock holder. Undefined when `/proc` cannot be listed.
 */
export function projectVmHelperPids(vmDir: string): number[] | undefined {
  const prefix = `${vmDir}${path.sep}`;
  let entries: string[];
  try {
    entries = fs.readdirSync("/proc");
  } catch {
    return undefined;
  }
  const found: number[] = [];
  for (const entry of entries) {
    if (!/^[0-9]+$/.test(entry) || Number(entry) === process.pid) continue;
    const argv = cmdline(entry);
    if (argv?.some((arg) => arg.split(/[,=]/).some((token) => token.startsWith(prefix))) !== true) continue;
    try {
      const state = /^State:\s+(\S)/m.exec(fs.readFileSync(`/proc/${entry}/status`, "utf8"))?.[1];
      if (state !== "Z" && state !== "X") found.push(Number(entry));
    } catch {
      // Gone meanwhile.
    }
  }
  return found;
}

export type RootDiskWrites = Readonly<{ session: string; bytes: number | undefined }>;

export type RootDiskProc = Readonly<{
  /** `pid`'s child pids (every thread's `children`); empty when none or unreadable. */
  children(pid: number): number[];
  cmdline(pid: number): string[] | undefined;
  /** The fd numbers of `pid`; throws when they cannot be read. */
  fds(pid: number): string[];
  readlink(file: string): string;
  /** `stat(2)` of the magic link, so of the open file itself. */
  stat(file: string): Readonly<{ blocks: number; nlink: number; isFile: boolean; dev: number }>;
  /** The device of a real folder (`lstat`, never followed); undefined for anything else. */
  folderDev(dir: string): number | undefined;
}>;

export const DEFAULT_ROOT_DISK_PROC: RootDiskProc = Object.freeze({
  children: (pid: number) => {
    const out: number[] = [];
    try {
      for (const tid of fs.readdirSync(`/proc/${pid}/task`)) {
        try {
          for (const c of fs.readFileSync(`/proc/${pid}/task/${tid}/children`, "utf8").trim().split(/\s+/)) if (/^[1-9]\d*$/.test(c)) out.push(Number(c));
        } catch {
          // Thread gone.
        }
      }
    } catch {
      // Process gone.
    }
    return out;
  },
  cmdline: (pid: number) => cmdline(String(pid)),
  fds: (pid: number) => fs.readdirSync(`/proc/${pid}/fd`),
  readlink: (file: string) => fs.readlinkSync(file),
  stat: (file: string) => {
    const st = fs.statSync(file);
    return { blocks: st.blocks, nlink: st.nlink, isFile: st.isFile(), dev: st.dev };
  },
  folderDev: (dir: string) => {
    const st = fs.lstatSync(dir, { throwIfNoEntry: false });
    return st?.isDirectory() ? st.dev : undefined;
  },
});

/** QEMU's `snapshot=on` layer as QEMU's own root names it: made in TMPDIR (`/scratch`) and unlinked at once. */
const SNAPSHOT_LAYER = /^\/scratch\/vl\.[A-Za-z0-9]{1,16} \(deleted\)$/;
/** Most fds one measurement reads per QEMU; over it the VM is "not measured". */
const ROOT_DISK_FD_BUDGET = 1024;

/**
 * Linux (VM-AG-1, M1): each live agent VM's root-disk writes, the space its
 * QEMU's `snapshot=on` layer takes on host disk. QEMU makes the layer in its
 * scratch folder (`<session>/scratch`, rfconfine `--scratch`) and unlinks it
 * at once, so it has no name: it is QEMU's one open fd to an unlinked
 * regular file on that folder's device.
 *
 * Nothing QEMU controls picks the process or the session: the daemon's own
 * children are the rfconfine waiters (outside the sandbox), a waiter with
 * `--scratch <vm>/<session>/scratch` names the session, and its one child is
 * that session's QEMU. QEMU does choose its fds' names, so a name is only a
 * hint: the open file must be unlinked (`nlink` 0), regular, on the scratch
 * folder's device, and the only such fd; the walk reads at most
 * `ROOT_DISK_FD_BUDGET` fds. Anything else is "not measured" (`undefined`).
 * Only `readlink` and `stat` are used; nothing is opened. A report only.
 */
export function agentRootDiskWrites(vmDir: string, daemonPid: number, proc: RootDiskProc = DEFAULT_ROOT_DISK_PROC): RootDiskWrites[] {
  const out: RootDiskWrites[] = [];
  for (const waiter of proc.children(daemonPid)) {
    const argv = proc.cmdline(waiter) ?? [];
    const at = argv.indexOf("--scratch");
    const dir = at < 0 ? undefined : argv[at + 1];
    if (dir === undefined || path.dirname(path.dirname(dir)) !== vmDir || path.basename(dir) !== SESSION_SCRATCH_FOLDER) continue;
    const session = path.basename(path.dirname(dir));
    if (!SESSION_FOLDER_PATTERN.test(session)) continue;
    out.push({ session, bytes: measureLayer(proc, proc.children(waiter), dir) });
  }
  return out;
}

function measureLayer(proc: RootDiskProc, helpers: readonly number[], scratchDir: string): number | undefined {
  const [qemu] = helpers;
  if (helpers.length !== 1 || qemu === undefined) return undefined;
  const dev = proc.folderDev(scratchDir);
  if (dev === undefined) return undefined;
  let fds: string[];
  try {
    fds = proc.fds(qemu);
  } catch {
    return undefined;
  }
  if (fds.length > ROOT_DISK_FD_BUDGET) return undefined;
  let found: number | undefined;
  for (const fd of fds) {
    if (!/^\d+$/.test(fd)) continue;
    const link = `/proc/${qemu}/fd/${fd}`;
    try {
      if (!SNAPSHOT_LAYER.test(proc.readlink(link))) continue;
      const st = proc.stat(link);
      if (!st.isFile || st.nlink !== 0 || st.dev !== dev) return undefined;
      if (found !== undefined) return undefined;
      found = st.blocks * 512;
    } catch {
      // Closed meanwhile.
    }
  }
  return found;
}

/** Linux: the summed VmRSS of `pids`; undefined when none could be read. */
export function residentBytes(pids: readonly number[]): number | undefined {
  let total = 0;
  let read = 0;
  for (const pid of pids) {
    try {
      const kib = /^VmRSS:\s+(\d+) kB/m.exec(fs.readFileSync(`/proc/${pid}/status`, "utf8"))?.[1];
      if (kib === undefined) continue;
      total += Number(kib) * 1024;
      read += 1;
    } catch {
      // Gone meanwhile.
    }
  }
  return read === 0 ? undefined : total;
}

/** One fixed command (`/bin/ps` or `/usr/sbin/lsof`), C locale, bounded; injectable for tests. */
export type ProcessTableRunner = (command: "/bin/ps" | "/usr/sbin/lsof", args: readonly string[]) => Readonly<{ status: number | null; stdout: string; stderr?: string }>;

export const DEFAULT_PROCESS_TABLE_RUNNER: ProcessTableRunner = (command, args) => {
  const r = childProcess.spawnSync(command, [...args], {
    encoding: "utf8",
    env: { LC_ALL: "C" },
    stdio: ["ignore", "pipe", "pipe"],
    timeout: 10_000,
    // `lsof -p` prints every open file of a Virtualization.framework VM process, also another app's:
    // Docker Desktop's VM with a large project shared had 185,000 files open (34 MiB of output; Mac
    // run at a55563e), over the earlier 32 MiB, which made every scan fail closed. Past this limit
    // the scan still fails closed.
    maxBuffer: 256 * 1024 * 1024,
  });
  return {
    status: r.error || r.signal ? null : r.status,
    stdout: typeof r.stdout === "string" ? r.stdout : "",
    stderr: typeof r.stderr === "string" ? r.stderr : "",
  };
};

/** Virtualization.framework's per-VM process (an XPC service); it serves the VM's disks and virtiofs shares. */
const VZ_VM_PROCESS = "/com.apple.Virtualization.VirtualMachine.xpc/";

export type DarwinProcessTable = Readonly<{ run: ProcessTableRunner; self: number; uid: number }>;

const DEFAULT_DARWIN_PROCESS_TABLE: DarwinProcessTable = Object.freeze({
  run: DEFAULT_PROCESS_TABLE_RUNNER,
  self: process.pid,
  uid: typeof process.getuid === "function" ? process.getuid() : -1,
});

/**
 * macOS (plan phase M, M1): this project's VM helpers, the counterpart of
 * `projectVmHelperPids` without /proc. Two kinds of process count:
 *
 *   - every live process whose command line names a path in `vmDir`
 *     (rf-vz boot names its socket and disk paths there; the dialer its
 *     socket), as on Linux. `ps` joins argv with spaces, so this is a
 *     substring match: a false match only keeps more, never less;
 *   - every live Virtualization.framework VM process of this user that has a
 *     file of this project's state folder open (`lsof -p`). That process,
 *     not rf-vz, serves a VM's disks and virtiofs shares, and it can outlive
 *     a killed rf-vz for a moment; its command line names nothing of ours.
 *     Another app's VMs (Docker Desktop's) have none of our files open, so
 *     they never count.
 *
 * Fail closed: undefined ("the process table could not be read") when `ps`
 * or `lsof` fails, writes an error, or prints a line this cannot parse;
 * destroy then keeps the overlays and says to run it again (removeOverlays).
 */
export function darwinProjectVmHelperPids(vmDir: string, table: DarwinProcessTable = DEFAULT_DARWIN_PROCESS_TABLE): number[] | undefined {
  const prefix = `${vmDir}${path.sep}`;
  const stateDir = `${path.dirname(vmDir)}${path.sep}`;
  const ps = table.run("/bin/ps", ["-A", "-ww", "-o", "pid=,uid=,stat=,command="]);
  if (ps.status !== 0 || (ps.stderr ?? "").trim() !== "") return undefined;
  const found: number[] = [];
  const vmProcesses: number[] = [];
  let lines = 0;
  for (const line of ps.stdout.split("\n")) {
    if (line.trim() === "") continue;
    const m = /^\s*([1-9]\d{0,9})\s+(\d{1,10})\s+(\S+)\s(.*)$/.exec(line);
    if (m === null) return undefined;
    lines += 1;
    const pid = Number(m[1]);
    if (pid === table.self || (m[3] as string).startsWith("Z")) continue;
    const command = m[4] as string;
    if (command.includes(prefix)) found.push(pid);
    else if (Number(m[2]) === table.uid && command.includes(VZ_VM_PROCESS)) vmProcesses.push(pid);
  }
  // ps always lists at least itself.
  if (lines === 0) return undefined;
  for (const pid of vmProcesses) {
    const open = openFileNames(table, pid);
    if (open === undefined) return undefined;
    if (open.some((name) => name.startsWith(stateDir))) found.push(pid);
  }
  return found;
}

/** `lsof -p` names of `pid`'s open files: [] when it has none or is gone, undefined when the answer is unclear. */
function openFileNames(table: DarwinProcessTable, pid: number): string[] | undefined {
  const r = table.run("/usr/sbin/lsof", ["-n", "-P", "-w", "-F", "n", "-p", String(pid)]);
  const stderr = (r.stderr ?? "").trim();
  if (r.status === 1 && r.stdout.trim() === "" && stderr === "") return [];
  if (r.status !== 0 || stderr !== "") return undefined;
  const names: string[] = [];
  for (const line of r.stdout.split("\n")) {
    if (line === "") continue;
    if (line[0] === "n") names.push(line.slice(1));
    else if (line[0] !== "p" && line[0] !== "f") return undefined;
  }
  return names;
}

/** macOS: the summed resident size of `pids` (`ps -o rss=`, in KiB); undefined when none could be read. A report only. */
export function darwinResidentBytes(pids: readonly number[], run: ProcessTableRunner = DEFAULT_PROCESS_TABLE_RUNNER): number | undefined {
  if (pids.length === 0) return undefined;
  // ps exits 1 when some pid is gone; what it printed for the others still counts.
  const r = run("/bin/ps", ["-o", "rss=", "-p", pids.join(",")]);
  if ((r.status !== 0 && r.status !== 1) || (r.stderr ?? "").trim() !== "") return undefined;
  let total = 0;
  let read = 0;
  for (const line of r.stdout.split("\n")) {
    const kib = line.trim();
    if (kib === "") continue;
    if (!/^\d{1,12}$/.test(kib)) return undefined;
    total += Number(kib) * 1024;
    read += 1;
  }
  return read === 0 ? undefined : total;
}

export function randomTrashHex(): string {
  return crypto.randomBytes(8).toString("hex");
}
