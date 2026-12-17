// The VM implementation of `RuntimeBackend` (VM runtime plan phase 6, spec
// D20, §14). Every operation reaches the runtime through the project daemon
// (`projectd.sock`); none ever calls the Docker code (review S2). Every
// operation of the interface is built (S2, WP6.5). Docker builds the agent
// image only (D6, D34).
//
// Built here (WP6.3, the authority part):
//
//   setPolicy   host side as on Docker (prepare, publish), then projectd
//               `setPolicy`. OLD-2 (plan S4, spec VM-PD-7) runs first:
//
//     hello: daemon build, proxy build label, sessions
//       label == the proxy this CLI contains (and daemon build == ours) ─▶ apply
//       otherwise (a missing label counts as another build):
//         live sessions ─▶ "waiting": saved, not applied; names `runfree stop`
//         no sessions   ─▶ stop that daemon, start this build's, then apply
//
//   decide, clearDeny, pending   `runfree approve`, `approvals [--watch]
//               [--clear-deny]` over projectd `pending`/`decide`/`clearDeny`
//   audit       status, off, and on after `runfree up --audit-network`
//   restart     `runtime reload-policy` = setPolicy (spec §14); `--force`
//               restarts the proxy VM (projectd `restart`), which holds no
//               token afterwards, then runs a source-truth token sync
//   setToken, removeToken   token sync over projectd (`credential-runtime.ts`),
//               bound to the observed proxy boot and generation (CRED-3)
//
// Built in vm-lifecycle.ts (WP6.4, the lifecycle and observation part): up,
// stop, rebuild, destroy, status, resources, recover, logs (follow and
// doctor's tail), audit report and the session-end summary. `rebuild` runs
// the forced Docker build of the agent image before its lock and converts it
// after (WP6.5).
//
// Built in vm-session-backend.ts and vm-session.ts (WP6.5, the session
// part): startSession (interactive, shell, headless, resume),
// inspectActiveSessions, mcpCallback; in vm-ingress-backend.ts: forward,
// vnc (projectd holds the listeners, D36) and proxyStatusFile.
//
// An authority op never starts a daemon: with none running there is no live
// proxy, and the change is only saved (as on Docker with no proxy running).
// The one exception is the OLD-2 replacement above, which the spec names.

import {
  type HelloReply,
  isBuildLabel,
  PROJECTD_SUPPORTED_PROTOCOLS,
} from "@runfree/runtime-contracts/projectd-api";
import { parsePendingApprovalRecord, parseWriteApprovalsStatus, type PendingApprovalRecord } from "@runfree/runtime-contracts/write-approvals";
import fs from "node:fs";

import {
  type ControlActivationResult,
  deferredUntilApproved,
  publishApprovedGeneration,
  readPreviousActiveSelection,
  restorePreviousSelection,
} from "../control/activation.ts";
import { clearConvergedPolicyReceipt } from "../control/effective.ts";
import { activationReportLine } from "../control/activation-report.ts";
import { CliError } from "../errors.ts";
import { currentRunfreeSelfInvocation } from "../self-invocation.ts";
import { projectHash } from "../project-identity.ts";
import { remedy } from "../remedies.ts";
import { type ApprovalChannel, type ApprovalChannelOpener, approvalsClearDeny, approvalsRuntime, approveRuntime } from "../runtime/approvals.ts";
import { auditActivationBanner, formatAuditStatusLine } from "../runtime/audit.ts";
import {
  type AuditRequest,
  type FollowLogsRequest,
  type PolicyActivationOptions,
  type RuntimeBackend,
  type RuntimeBackendOperation,
  type TailLogsRequest,
} from "../runtime/backend.ts";
import type { RuntimeContext, RuntimeIO } from "../runtime/types.ts";
import type { VmLiveSessions } from "../runtime/live-sessions.ts";
import { runfreeLog } from "../warnings.ts";
import { adminVmCredentialDeps, syncTokensSettlingSignals } from "../admin/admin-core.ts";
import { describeLifecycleLockBlocker, tryAcquireProjectLifecycleLockWithRetry } from "../runtime/sessions.ts";
import { locateVmParts, verifyVmParts } from "./assets.ts";
import { pushVmToken, removeVmToken, type VmCredentialDeps } from "./credential-runtime.ts";
import { assertVmBackendHost } from "./host-support.ts";
import { VM_PARTS_MANIFEST } from "./parts-manifest.generated.ts";
import { connectProjectd, ensureProjectd, type ProjectdConnection, ProjectdHungError, type ProjectdReply, stopProjectd } from "./projectd/client.ts";
import {
  agentRootDiskWrites,
  darwinProjectVmHelperPids,
  darwinResidentBytes,
  projectVmHelperPids,
  randomTrashHex,
  residentBytes,
  vmAuditReport,
  vmDestroy,
  vmFollowLogs,
  type VmLifecycleDeps,
  vmReadRecentLogs,
  vmRebuild,
  vmRecover,
  vmResources,
  vmStatus,
  vmStop,
  vmUp,
} from "./vm-lifecycle.ts";
import { PROJECTD_BUILD } from "./projectd/command.ts";
import { projectdLockHelperPart } from "./projectd/lock.ts";
import { registeredHostServicePortRefusal } from "../host-service-registry.ts";
import { vmMcpCallback, vmSessions, type VmSessionBackendDeps, vmStartSession } from "./vm-session-backend.ts";
import { vmForward, type VmIngressDeps, vmProxyStatusFile, vmVnc } from "./vm-ingress-backend.ts";
import { assertVmFolder, ensureVmFolder, projectdPaths } from "./projectd/state.ts";

/** A `status` read is short; a hung daemon is reported, not waited on. */
const STATUS_TIMEOUT_MS = 5_000;

/** One connection to the project daemon, after `hello`. */
export type VmDaemon = Readonly<{
  hello: HelloReply;
  request(body: Readonly<Record<string, unknown>> & { op: string }, timeoutMs?: number): Promise<ProjectdReply>;
  close(): void;
  /** The raw connection, when this is a real one: a session launch adds its session on it (VM-PD-4a). */
  connection?: ProjectdConnection;
}>;

export type VmBackendDeps = Readonly<{
  /** This CLI's build label (`hello`, `setPolicy`). */
  build: string;
  /** The build label of the proxy this CLI contains (OLD-2); undefined when this build carries none. */
  expectedProxyBuild(): string | undefined;
  /** The running daemon, or undefined when none runs. Never starts one. */
  connect(context: RuntimeContext): Promise<VmDaemon | undefined>;
  /** VM-PD-7: stops `daemon` (it has no sessions) and starts this build's daemon. */
  replace(context: RuntimeContext, daemon: VmDaemon): Promise<VmDaemon>;
  warn(line: string): void;
  /** The token-sync transport, built inside the admin state (bounded one-shot calls). */
  credentials(): VmCredentialDeps;
  /** A quiet source-truth token sync of every proxy-managed token (after a proxy VM restart). */
  syncTokens(): Promise<Readonly<{ failed: readonly string[]; stale: readonly string[]; failedMessages: Readonly<Record<string, string>> }>>;
  /** The lifecycle and observation plumbing (vm-lifecycle.ts). */
  lifecycle: VmLifecycleDeps;
  /** The session part (vm-session-backend.ts); built lazily so the authority ops load none of it. */
  sessions(): Promise<VmSessionBackendDeps>;
  /** `runfree forward` / `vnc` (vm-ingress-backend.ts). */
  ingress: VmIngressDeps;
  /** `runfree rebuild`'s forced Docker build of the agent image (D34), before the lock; returns its image ID. */
  rebuildImage(context: RuntimeContext, io: RuntimeIO): Promise<string>;
  /** Converts that image once the rebuild's lock is released (plan Phase 4). */
  convertImage(context: RuntimeContext, imageId: string): Promise<void>;
  /** `runfree destroy`'s removal of this project's built agent images; returns how many went. */
  removeAgentImages(context: RuntimeContext, io: RuntimeIO): Promise<number>;
}>;

// ── Production deps ─────────────────────────────────────────────────────────

function daemonPaths(context: RuntimeContext): ReturnType<typeof projectdPaths> {
  const hash = projectHash(context.projectRoot);
  return projectdPaths(hash, context.env);
}

function asVmDaemon(connection: NonNullable<Awaited<ReturnType<typeof connectProjectd>>>): VmDaemon {
  const hello = connection.hello;
  if (hello === undefined) {
    connection.close();
    throw new CliError("the project daemon connection has no hello reply");
  }
  return { hello, request: (body, timeoutMs) => connection.request(body, timeoutMs), close: () => connection.close(), connection };
}

async function connectRunningDaemon(context: RuntimeContext): Promise<VmDaemon | undefined> {
  const paths = daemonPaths(context);
  // No folder, no daemon. A folder that exists must pass SEC-12 before this
  // CLI talks to a socket inside it; nothing is created here.
  if (!fs.existsSync(paths.vmDir)) return undefined;
  assertVmFolder(paths.vmDir);
  const connection = await connectProjectd(paths, PROJECTD_BUILD);
  return connection === undefined ? undefined : asVmDaemon(connection);
}

/** Connects to this project's daemon, starting it when none runs: host checks and verified parts before any spawn. */
async function startDaemon(context: RuntimeContext): Promise<VmDaemon> {
  assertVmBackendHost();
  const paths = daemonPaths(context);
  // The lock helper part: rfconfine on Linux, rf-vz (its lock mode) on macOS (lock.ts).
  const [lockHelper] = verifyVmParts(locateVmParts(VM_PARTS_MANIFEST, process.execPath), [projectdLockHelperPart(process.platform)]);
  const self = currentRunfreeSelfInvocation();
  // D37: the CLI creates the project proxy CA before the proxy VM's first
  // boot (every caller holds the lifecycle lock); a valid pair is kept.
  const { ensureProjectProxyCa } = await import("./project-ca.ts");
  ensureVmFolder(paths);
  await ensureProjectProxyCa(paths.stateDir);
  const connection = await ensureProjectd({ paths, hash: projectHash(context.projectRoot), build: PROJECTD_BUILD, rfconfine: lockHelper as string, self });
  return asVmDaemon(connection);
}

async function replaceDaemon(context: RuntimeContext, daemon: VmDaemon): Promise<VmDaemon> {
  daemon.close();
  assertVmBackendHost();
  // A daemon with sessions refuses to stop (no force): sessions that started
  // since `hello` keep it, and the change stays saved.
  await stopProjectd(daemonPaths(context), { build: PROJECTD_BUILD, force: false });
  return startDaemon(context);
}

const DEFAULT_LIFECYCLE_DEPS: VmLifecycleDeps = Object.freeze({
  build: PROJECTD_BUILD,
  uid: typeof process.getuid === "function" ? process.getuid() : -1,
  paths: daemonPaths,
  connect: connectRunningDaemon,
  start: startDaemon,
  stopDaemon: (paths, force) => stopProjectd(paths, { build: PROJECTD_BUILD, force }),
  lifecycleLock: (context) => tryAcquireProjectLifecycleLockWithRetry(context),
  lockBlocker: (context) => describeLifecycleLockBlocker(context),
  // Linux reads /proc, macOS ps and lsof (M1); any other host cannot prove the helpers gone.
  helperPids: (vmDir) => (process.platform === "linux" ? projectVmHelperPids(vmDir) : process.platform === "darwin" ? darwinProjectVmHelperPids(vmDir) : undefined),
  residentBytes: (pids) => (process.platform === "darwin" ? darwinResidentBytes(pids) : residentBytes(pids)),
  // macOS: an APFS clone's own (unshared) bytes are not readable through stat, so not reported (owed: ATTR_CMNEXT_PRIVATESIZE).
  rootDiskWrites: (vmDir, daemonPid) => (process.platform === "linux" ? agentRootDiskWrites(vmDir, daemonPid) : []),
  verbose: (context, name, on) => vmSetVerboseMarker(context, name, on),
  credentials: (context) => adminVmCredentialDeps(context),
  prepareControls: async (context, io, options) => (await import("../control/workflow.ts")).prepareEffectiveControlsForLaunch(context, io, options),
  sleep: (ms) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
  randomHex: randomTrashHex,
  signals: process,
});

async function connectRawDaemon(context: RuntimeContext): Promise<ProjectdConnection> {
  const connection = await connectProjectd(daemonPaths(context), PROJECTD_BUILD);
  if (connection === undefined) throw new CliError(`the project daemon stopped; run \`${remedy.up()}\` or start a session again`);
  return connection;
}

async function defaultSessionDeps(): Promise<VmSessionBackendDeps> {
  const [{ launchDepsFor }, prepare, runtime] = await Promise.all([
    import("./vm-session-wiring.ts"),
    import("./vm-session-prepare.ts"),
    import("../runtime.ts"),
  ]);
  return {
    launch: launchDepsFor({ lifecycle: DEFAULT_LIFECYCLE_DEPS, start: startDaemon, connect: connectRawDaemon, setPolicy: (context, io) => vmSetPolicy(context, io, { lifecycleLockHeld: true }, DEFAULT_VM_BACKEND_DEPS), readCa: prepare.readProjectProxyCaCert }),
    lifecycle: DEFAULT_LIFECYCLE_DEPS,
    prepare: (context, io, options) => prepare.prepareVmSession(context, io, options),
    connect: connectRunningDaemon,
    connectRaw: connectRawDaemon,
    runtime: async () => runtime,
    report: (line) => console.error(line),
    signals: process,
    terminal: () => ({ input: process.stdin, output: process.stdout }),
  };
}

export const DEFAULT_VM_BACKEND_DEPS: VmBackendDeps = Object.freeze({
  build: PROJECTD_BUILD,
  expectedProxyBuild: () => VM_PARTS_MANIFEST?.proxyBuild,
  connect: connectRunningDaemon,
  replace: replaceDaemon,
  warn: (line: string) => console.error(line),
  credentials: () => adminVmCredentialDeps(),
  syncTokens: () => syncTokensSettlingSignals({ quiet: true, exitOnFailure: false, mode: "source-truth" }),
  lifecycle: DEFAULT_LIFECYCLE_DEPS,
  sessions: defaultSessionDeps,
  ingress: Object.freeze({
    connect: connectRunningDaemon,
    connectRaw: connectRawDaemon,
    delay: (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
    print: (line: string) => console.log(line),
    hostPortRefusal: (context: RuntimeContext, port: number) => registeredHostServicePortRefusal(context.env ?? process.env, port, projectHash(context.projectRoot)),
  }),
  rebuildImage: async (context: RuntimeContext, io: RuntimeIO) => (await import("./vm-session-prepare.ts")).buildVmAgentImage(context, io, { force: true }),
  convertImage: async (context: RuntimeContext, imageId: string) => {
    await (await import("./vm-session-prepare.ts")).convertVmAgentImage(context, imageId);
  },
  removeAgentImages: async (context: RuntimeContext, io: RuntimeIO) =>
    (await import("../runtime/images.ts")).removeProjectAgentImagesOfContext(context, io),
});

// ── Live sessions for host-side consumers (plan WP6.5) ──────────────────────

/**
 * This project's VM sessions as the daemon's `hello` counts them (adding and
 * ending ones included). No daemon → none; a daemon that does not answer →
 * unknown, which callers treat as live (R-2). Never starts a daemon.
 */
export async function vmProjectLiveSessions(
  context: RuntimeContext,
  connect: (context: RuntimeContext) => Promise<VmDaemon | undefined> = connectRunningDaemon,
): Promise<VmLiveSessions> {
  let daemon: VmDaemon | undefined;
  try {
    daemon = await connect(context);
  } catch (error) {
    return { kind: "unknown", reason: error instanceof Error ? error.message : String(error), hung: error instanceof ProjectdHungError };
  }
  if (daemon === undefined) return { kind: "none" };
  const count = daemon.hello.sessions;
  daemon.close();
  return count > 0 ? { kind: "live", count } : { kind: "none" };
}

// ── OLD-2 on the VM path (plan S4, spec VM-PD-7) ────────────────────────────

/** Why the running daemon's proxy is not this CLI's build; undefined when it is. */
export function proxyBuildMismatch(hello: HelloReply, deps: Pick<VmBackendDeps, "build" | "expectedProxyBuild">): string | undefined {
  const expected = deps.expectedProxyBuild();
  if (!PROJECTD_SUPPORTED_PROTOCOLS.includes(hello.protocol)) {
    return `the running project daemon speaks protocol ${hello.protocol}, which this runfree does not support, so its proxy counts as another Runfree build`;
  }
  if (hello.build !== deps.build) {
    return `the running project daemon and its proxy are from another Runfree build (${hello.build}, this CLI is ${deps.build})`;
  }
  if (hello.proxyBuild === null) {
    return "the running project daemon reports no proxy build label, so its proxy counts as another Runfree build";
  }
  if (expected === undefined) {
    return `this Runfree build carries no proxy build label, so the running proxy (${hello.proxyBuild}) counts as another Runfree build`;
  }
  if (hello.proxyBuild !== expected) {
    return `the running proxy is from another Runfree build (proxy ${hello.proxyBuild}, this CLI ships ${expected})`;
  }
  return undefined;
}

type Fenced =
  | Readonly<{ kind: "apply"; daemon: VmDaemon; replaced: boolean }>
  | Readonly<{ kind: "waiting"; result: ControlActivationResult }>;

/**
 * The same-build fence, before publication: a proxy from another build may
 * misread the policy this CLI saves, so `setPolicy` must not reach it.
 */
async function fenceVmProxyFromAnotherBuild(
  context: RuntimeContext,
  daemon: VmDaemon,
  options: VmPolicyOptions,
  deps: VmBackendDeps,
): Promise<Fenced> {
  const mismatch = proxyBuildMismatch(daemon.hello, deps);
  if (mismatch === undefined) return { kind: "apply", daemon, replaced: false };
  // This build's daemon reports no running label when no proxy VM runs
  // (down, or its last boot failed): there is no proxy of another build to
  // fence, and the apply boots this daemon's own one, whose label is checked
  // after it (`runfree up` on a fresh daemon). "This build" is the version
  // and the parts: a same-version daemon of another install boots other
  // parts, so it must report this CLI's parts label (`partsProxyBuild`), or
  // it is replaced as before. A daemon that answers no status is fenced too.
  const expected = deps.expectedProxyBuild();
  if (daemon.hello.build === deps.build && PROJECTD_SUPPORTED_PROTOCOLS.includes(daemon.hello.protocol) && daemon.hello.proxyBuild === null
    && expected !== undefined && daemon.hello.partsProxyBuild === expected) {
    const state = (await readDaemonStatus(daemon).catch(() => undefined))?.proxyState;
    if (state === "down" || state === "failed") return { kind: "apply", daemon, replaced: false };
  }
  const sessions = daemon.hello.sessions;
  if (sessions > 0) {
    daemon.close();
    return {
      kind: "waiting",
      result: {
        kind: "waiting",
        reason: `${mismatch}; ${sessions} session(s) are live, so it cannot be replaced now; when they end, run ${remedy.stop()}, `
          + `then apply the change with: ${remedy.policyUseApproved()}`,
      },
    };
  }
  if (options?.proxyFromAnotherBuild === "wait") {
    daemon.close();
    return {
      kind: "waiting",
      result: { kind: "waiting", reason: `${mismatch}; replace it with: ${remedy.stop()}, then apply the change with: ${remedy.policyUseApproved()}` },
    };
  }
  // The replacement starts a daemon (and later its proxy VM): it runs under
  // the project lifecycle lock, so it never races a destroy that is removing
  // the disks such a start would use. `up` and `rebuild` already hold it.
  let lock: Readonly<{ release(): void }> | undefined;
  if (options?.lifecycleLockHeld !== true) {
    lock = await deps.lifecycle.lifecycleLock(context);
    if (lock === undefined) {
      daemon.close();
      throw new CliError(`${mismatch}; it is not replaced now: a Runfree runtime lifecycle change is in progress (${deps.lifecycle.lockBlocker(context)}); `
        + `the change is saved and was not applied; when it finishes, apply it with: ${remedy.policyUseApproved()}`);
    }
  }
  deps.warn(`warning: ${mismatch}; no session is live, so the project daemon is replaced before the change applies`);
  let fresh: VmDaemon;
  try {
    fresh = await deps.replace(context, daemon);
  } finally {
    lock?.release();
  }
  if (fresh.hello.build !== deps.build || !PROJECTD_SUPPORTED_PROTOCOLS.includes(fresh.hello.protocol)) {
    fresh.close();
    throw new CliError(`the project daemon replacement left another Runfree build running (${fresh.hello.build}); the change is saved and was not applied; run ${remedy.stop()}, then ${remedy.policyUseApproved()}`);
  }
  return { kind: "apply", daemon: fresh, replaced: true };
}

type DaemonStatus = Readonly<{ build: string; proxyBuild: string | null; sessions: number; proxyState: string; audit?: Readonly<{ active: boolean; expiresAt?: string }> }>;

async function readDaemonStatus(daemon: VmDaemon): Promise<DaemonStatus> {
  const reply = await daemon.request({ op: "status" }, STATUS_TIMEOUT_MS);
  if (!reply.ok) throw new CliError(`the project daemon refused status: ${String(reply.message)}`);
  const { build, proxyBuild, sessions, proxy, audit } = reply as Record<string, unknown>;
  if (!isBuildLabel(build) || (proxyBuild !== null && !isBuildLabel(proxyBuild)) || typeof sessions !== "number"
    || typeof proxy !== "object" || proxy === null || typeof (proxy as { state?: unknown }).state !== "string") {
    throw new CliError("the project daemon sent a malformed status reply");
  }
  const parsedAudit = typeof audit === "object" && audit !== null && typeof (audit as { active?: unknown }).active === "boolean"
    ? {
      active: (audit as { active: boolean }).active,
      ...(typeof (audit as { expiresAt?: unknown }).expiresAt === "string" ? { expiresAt: (audit as { expiresAt: string }).expiresAt } : {}),
    }
    : undefined;
  return { build, proxyBuild: proxyBuild as string | null, sessions, proxyState: (proxy as { state: string }).state, ...(parsedAudit ? { audit: parsedAudit } : {}) };
}

/** `setPolicy` on the VM backend: the Docker path's host steps, OLD-2, then projectd `setPolicy`. */
/** `lifecycleLockHeld`: the caller (`up`, `rebuild`) holds the project lifecycle lock already. */
export type VmPolicyOptions = PolicyActivationOptions & { lifecycleLockHeld?: boolean };

export async function vmSetPolicy(
  context: RuntimeContext,
  io: RuntimeIO,
  options: VmPolicyOptions = {},
  deps: VmBackendDeps = DEFAULT_VM_BACKEND_DEPS,
): Promise<ControlActivationResult> {
  const previous = readPreviousActiveSelection(context, options?.recoverInvalidActive);
  const deferred = deferredUntilApproved(context);
  if (deferred) return deferred;

  let daemon = await deps.connect(context);
  try {
    if (daemon !== undefined) {
      const fenced = await fenceVmProxyFromAnotherBuild(context, daemon, options, deps);
      if (fenced.kind === "waiting") {
        daemon = undefined;
        return fenced.result;
      }
      daemon = fenced.daemon;
    }

    const published = await publishApprovedGeneration(context, io);
    if ("kind" in published) return published;
    const generation = published;
    // The VM backend writes no Docker convergence receipt (it names a
    // firewall this backend does not have): a receipt for another generation
    // must not outlive the change.
    if (previous?.controlGeneration !== generation.controlGeneration) clearConvergedPolicyReceipt(context.project);
    if (daemon === undefined) return { kind: "selected", controlGeneration: generation.controlGeneration };

    // The fence held no lock: a daemon of another build cannot have taken the
    // socket (this connection still holds its daemon), but its proxy may have
    // been replaced meanwhile. A proxy with another label must not get it.
    const expected = deps.expectedProxyBuild();
    const before = await readDaemonStatus(daemon).catch((error: unknown) => {
      restorePreviousSelection(context, previous);
      throw error;
    });
    if (before.build !== deps.build || (before.proxyBuild !== null && before.proxyBuild !== expected)) {
      restorePreviousSelection(context, previous);
      throw new CliError(`the project daemon's proxy changed to another Runfree build (${before.proxyBuild ?? before.build}) during policy activation, so the previous effective policy generation is restored; the change is saved; retry the command`);
    }
    let reply: ProjectdReply;
    try {
      reply = await daemon.request({ op: "setPolicy", build: deps.build });
    } catch (error) {
      restorePreviousSelection(context, previous);
      throw new CliError(`the project daemon did not apply the policy (${error instanceof Error ? error.message : String(error)}); the previous effective policy generation is restored; the change is saved; apply it with: ${remedy.policyUseApproved()}`);
    }
    if (!reply.ok) {
      restorePreviousSelection(context, previous);
      throw new CliError(`the project daemon did not apply the policy: ${String(reply.message)}; the previous effective policy generation is restored; the change is saved`);
    }
    if (reply.controlGeneration !== generation.controlGeneration) {
      throw new CliError(`the project daemon applied effective policy generation ${String(reply.controlGeneration)}, not ${generation.controlGeneration}; run ${remedy.policyUseApproved()} again`);
    }
    // The daemon boots its own proxy when none ran (after a replacement): it
    // must be this CLI's build too.
    const after = await readDaemonStatus(daemon);
    if (expected === undefined || after.proxyBuild !== expected) {
      throw new CliError(`the proxy that took the change reports build ${after.proxyBuild ?? "none"}, not this CLI's ${expected ?? "(none)"}; run ${remedy.stop()}, then ${remedy.policyUseApproved()}`);
    }
    return { kind: "converged", controlGeneration: generation.controlGeneration };
  } finally {
    daemon?.close();
  }
}

// ── Approvals over projectd ─────────────────────────────────────────────────

/** Records from a `pending` reply, re-checked with the same strict parse the Docker path uses. */
function pendingRecords(reply: ProjectdReply): PendingApprovalRecord[] | undefined {
  if (!reply.ok || !Array.isArray(reply.records)) return undefined;
  const records: PendingApprovalRecord[] = [];
  for (const entry of reply.records) {
    const record = parsePendingApprovalRecord(JSON.stringify(entry));
    if (record) records.push(record);
  }
  return records.sort((left, right) => Date.parse(left.expiresAt) - Date.parse(right.expiresAt));
}

export function vmApprovalChannel(deps: VmBackendDeps = DEFAULT_VM_BACKEND_DEPS): ApprovalChannelOpener {
  return {
    noProxyMessage: `no running proxy VM — start one with: ${remedy.up()}`,
    open: async (context: RuntimeContext, io: RuntimeIO): Promise<ApprovalChannel | undefined> => {
      const daemon = await deps.connect(context);
      if (daemon === undefined) return undefined;
      const status = await readDaemonStatus(daemon).catch(() => undefined);
      if (status?.proxyState !== "ready") {
        daemon.close();
        return undefined;
      }
      const call = (body: Readonly<Record<string, unknown>> & { op: string }): Promise<ProjectdReply | undefined> =>
        daemon.request(body).catch(() => undefined);
      return {
        pending: async () => {
          const reply = await call({ op: "pending" });
          return reply === undefined ? undefined : pendingRecords(reply);
        },
        heartbeat: async () => {
          const reply = await call({ op: "pending", heartbeat: true });
          return reply?.ok === true && typeof reply.processEpoch === "string";
        },
        status: async () => {
          const reply = await call({ op: "pending" });
          return reply?.ok === true && typeof reply.writeApprovals === "string" ? parseWriteApprovalsStatus(reply.writeApprovals) : undefined;
        },
        clearDeny: async (denyId) => {
          const reply = await call({ op: "clearDeny", denyId });
          if (reply?.ok === true) return { ok: true, message: "ok" };
          return { ok: false, message: reply === undefined ? "the project daemon connection closed" : String(reply.message) };
        },
        decide: async (decision) => {
          const reply = await call({ op: "decide", record: decision });
          if (reply?.ok === true) return { ok: true, alreadyDecided: false, message: "ok" };
          return {
            ok: false,
            alreadyDecided: reply?.code === "already-decided",
            message: reply === undefined ? "the project daemon connection closed" : String(reply.message),
          };
        },
        activatePolicy: () => vmSetPolicy(context, io, {}, deps),
        close: () => daemon.close(),
      };
    },
  };
}

// ── Audit over projectd (NET-8) ─────────────────────────────────────────────

export async function vmAudit(request: AuditRequest, context: RuntimeContext, deps: VmBackendDeps = DEFAULT_VM_BACKEND_DEPS): Promise<number> {
  if (request.kind === "report") return vmAuditReport(context, request.json, deps.lifecycle);
  if (request.kind === "enable" && request.options.auditClamped) runfreeLog("--audit-network duration clamped to the 8h maximum");
  const daemon = await deps.connect(context);
  if (daemon === undefined) {
    if (request.kind === "status") console.log(formatAuditStatusLine(undefined));
    else if (request.kind === "off") console.log("network audit: inactive (proxy not running)");
    else runfreeLog("no running proxy VM; audit mode was not enabled");
    return request.kind === "enable" ? 1 : 0;
  }
  try {
    if (request.kind === "status") {
      const status = await readDaemonStatus(daemon).catch(() => undefined);
      const audit = status?.proxyState === "ready" ? status.audit : undefined;
      const expiresMs = audit?.active && audit.expiresAt !== undefined ? Date.parse(audit.expiresAt) - Date.now() : undefined;
      const line = formatAuditStatusLine(audit === undefined
        ? undefined
        : expiresMs !== undefined && expiresMs > 0
          ? { active: true, expiresInSeconds: Math.max(1, Math.round(expiresMs / 1000)) }
          : { active: false });
      console.log(line);
      if (expiresMs !== undefined && expiresMs > 0) {
        console.log("review observed hosts: runfree audit report");
        console.log("disable immediately:   runfree audit off");
      }
      return 0;
    }
    if (request.kind === "off") {
      const reply = await daemon.request({ op: "audit", on: false });
      if (!reply.ok) {
        runfreeLog(`disabling audit mode failed: ${String(reply.message)}`);
        return 1;
      }
      console.log("network audit: disabled; enforcement resumes within seconds");
      return 0;
    }
    const durationMs = request.options.auditDurationMs;
    if (durationMs === undefined) throw new CliError("audit mode needs a duration");
    const reply = await daemon.request({ op: "audit", on: true, durationMs });
    if (!reply.ok) {
      runfreeLog(`enabling audit mode failed: ${String(reply.message)}`);
      return 1;
    }
    for (const line of auditActivationBanner(durationMs, typeof reply.expiresAt === "string" ? reply.expiresAt : "<unknown>")) console.log(line);
    return 0;
  } finally {
    daemon.close();
  }
}

// ── Verbose marker (for `logs proxy --verbose`, WP6.4) ──────────────────────

/** Pushes (`on`) or removes the named verbose marker; false when no daemon runs or it refused. */
export async function vmSetVerboseMarker(context: RuntimeContext, name: string, on: boolean, deps: VmBackendDeps = DEFAULT_VM_BACKEND_DEPS): Promise<boolean> {
  const daemon = await deps.connect(context);
  if (daemon === undefined) return false;
  try {
    const reply = await daemon.request({ op: "verbose", on, name });
    return reply.ok === true;
  } finally {
    daemon.close();
  }
}

// ── reload-policy --force (spec §14: `restart`) ─────────────────────────────

/**
 * Restarts the proxy VM (projectd re-pushes policy, CA, session files and
 * decisions; every relay is cut), then runs a source-truth token sync: the
 * daemon keeps no token, so the CLI reads every source and pushes again.
 */
export async function vmRestartProxy(context: RuntimeContext, deps: VmBackendDeps = DEFAULT_VM_BACKEND_DEPS): Promise<void> {
  const daemon = await deps.connect(context);
  if (daemon === undefined) {
    console.log(`proxy VM not running; policy and tokens apply at the next ${remedy.up()}`);
    return;
  }
  try {
    const reply = await daemon.request({ op: "restart" });
    if (!reply.ok) throw new CliError(`the project daemon did not restart the proxy VM: ${String(reply.message)}`);
  } finally {
    daemon.close();
  }
  console.log("proxy restart: pending requests interrupted; approval grants and remembered denials reset; audit observations may be lost");
  const sync = await deps.syncTokens();
  for (const name of [...sync.failed, ...sync.stale]) {
    const message = sync.failedMessages[name];
    if (message) console.error(`${name}: ${message}`);
  }
  if (sync.failed.length > 0) {
    console.error(`runfree: credential sync failed for: ${sync.failed.join(", ")}; the restarted proxy VM holds no value for them`);
    process.exitCode = 1;
    return;
  }
  console.log("proxy reload: done");
}

// ── The backend ─────────────────────────────────────────────────────────────

/** The operations this backend runs (S2): since WP6.5 every one of the interface (backend.test.ts checks it). */
export const VM_BACKEND_BUILT_OPERATIONS = Object.freeze([
  "startSession",
  "inspectActiveSessions",
  "setPolicy",
  "setToken",
  "removeToken",
  "decide",
  "clearDeny",
  "audit",
  "restart",
  "status",
  "pending",
  "proxyStatusFile",
  "logs",
  "up",
  "stop",
  "rebuild",
  "destroy",
  "resources",
  "recover",
  "forward",
  "vnc",
  "mcpCallback",
] as const satisfies readonly RuntimeBackendOperation[]);

export function createVmRuntimeBackend(deps: VmBackendDeps = DEFAULT_VM_BACKEND_DEPS): RuntimeBackend {
  const approvals = vmApprovalChannel(deps);
  // up and rebuild call it under the lifecycle lock they hold.
  const setPolicy = (context: RuntimeContext, io: RuntimeIO): Promise<ControlActivationResult> => vmSetPolicy(context, io, { lifecycleLockHeld: true }, deps);
  const built: RuntimeBackend = {
    setPolicy: (context, io, options) => vmSetPolicy(context, io, options, deps),
    decide: (input, context, io) => approveRuntime(input, context, io, approvals),
    clearDeny: (context, io) => approvalsClearDeny(context, io, {}, approvals),
    pending: (input, context, io) => approvalsRuntime(input, context, io, approvals),
    audit: (request, context) => vmAudit(request, context, deps),
    setToken: (runtime, name, value) => pushVmToken(deps.credentials(), runtime, name, value),
    removeToken: (_runtime, name) => removeVmToken(deps.credentials(), name),
    restart: async (options, runtimeContext) => {
      if (options.force) {
        await vmRestartProxy(runtimeContext(), deps);
        return;
      }
      const { nodeRuntimeIO } = await import("../runtime.ts");
      console.log(activationReportLine(await vmSetPolicy(runtimeContext(), nodeRuntimeIO, {}, deps)));
    },
    status: async (context) => {
      // The host-side posture line, as on Docker; it reads the selected policy only.
      const { printWriteApprovalStatusLine } = await import("../runtime.ts");
      return vmStatus(context, deps.lifecycle, () => printWriteApprovalStatusLine(context));
    },
    resources: (context) => vmResources(context, deps.lifecycle),
    recover: (context) => vmRecover(context, deps.lifecycle),
    up: (context, io, options) => vmUp(context, io, deps.lifecycle, setPolicy, options),
    stop: (context, _io, options) => vmStop(context, deps.lifecycle, options),
    rebuild: (context, io, options) => vmRebuild(context, io, options, deps.lifecycle, setPolicy, {
      build: () => deps.rebuildImage(context, io),
      convert: (imageId) => deps.convertImage(context, imageId),
    }),
    startSession: async (request) => vmStartSession(request, await deps.sessions()),
    inspectActiveSessions: async (context, io) => vmSessions(context, io, await deps.sessions()),
    mcpCallback: async (input, context, io) => vmMcpCallback(input, context, io, await deps.sessions()),
    forward: (options, context) => vmForward(options, context, deps.ingress),
    vnc: (options, context) => vmVnc(options, context, deps.ingress),
    proxyStatusFile: (context) => vmProxyStatusFile(context),
    destroy: (context, io, options) => vmDestroy(context, deps.lifecycle, {
      ...options,
      removeAgentImages: () => deps.removeAgentImages(context, io),
    }),
    logs: ((request: FollowLogsRequest | TailLogsRequest) => request.kind === "tail"
      ? vmReadRecentLogs(request.tail, deps.lifecycle)
      : vmFollowLogs(request.context, { verbose: request.input.verbose }, deps.lifecycle)) as RuntimeBackend["logs"],
  };
  return Object.freeze(built);
}
