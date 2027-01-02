// A session launch on the VM backend, CLI side (VM runtime plan WP6.5; spec
// §14 session rows, D30, D34, VM-PD-4a, VM-IC-1, VM-IC-3, MCP-6, CRED-3).
//
//   prepare (no lock; may prompt):
//     control preparation (approval review, or join the selected generation
//       when a session is live) ─▶ git layout, agent state, sandbox git
//       config, dependency overlays, host-service registry ─▶ runtime plan
//     ─▶ Docker builds the agent image (D34; `rebuild` forces it)
//     ─▶ convertImage (cached by image ID; outside the lock like the Docker
//        build, plan Phase 4) ─▶ session template ─▶ shares
//   lock #1: daemon started or reached; with no live session `setPolicy`
//     (boots the proxy VM; OLD-2 fence); the proxy boot id is read
//   no lock: source-truth token sync (each push bound to that boot, CRED-3;
//     no credential source is read under the lock, as SESS-10 keeps today)
//   lock #2: the proxy boot id must be unchanged (a destroy or restart in
//     between refuses: run `runfree` again); `addSession` on the owning
//     connection; the lock is released once its reply is in
//   no lock: shares, CA, MCP callback, entry (session-run.ts)
//
// The lock is the project lifecycle lock `destroy` holds: a destroy either
// runs before lock #1 (and the launch starts a fresh daemon after it), or
// between the locks (the boot id check refuses), or after lock #2 (it sees a
// live session: refused without --force, ended with it). So no VM helper of
// this launch starts while destroy proves that none lives.

import type { SessionCredentials, SessionMcpServers } from "@runfree/runtime-contracts/session-registry";
import { builtinAgent } from "../agents.ts";
import { resolveAgentCommand } from "../config.ts";
import type { ControlActivationResult } from "../control/activation.ts";
import { CliError } from "../errors.ts";
import { readHostServicePortRegistry } from "../host-service-registry.ts";
import { remedy } from "../remedies.ts";
import { sessionCallbackPortCandidates, sessionMcpCallbackRequired } from "../runtime/session-callback-ports.ts";
import {
  createBuiltinSessionHeadlessLaunchTarget,
  createBuiltinSessionLaunchTarget,
  createBuiltinSessionResumeLaunchTarget,
  createBuiltinSessionShellLaunchTarget,
  createMcpLoginSessionLaunchTarget,
} from "../runtime/session-builtin-launch.ts";
import type { SessionLaunchTarget } from "../runtime/session-launch.ts";
import type { RuntimeContext, RuntimeIO } from "../runtime/types.ts";
import { type AgentVmShare } from "./agent-vm-spec.ts";
import type { ExecSink, ExecTerminal } from "./exec-client.ts";
import type { ProjectdConnection } from "./projectd/client.ts";
import { type VmImageConfig } from "./session-env.ts";
import {
  projectdSessionDaemon,
  type VmSessionResult,
  type VmSessionRunInput,
  type VmSessionSignalSource,
  vmSessionEntry,
} from "./session-run.ts";
import type { LifecycleLockHandle } from "./vm-lifecycle.ts";
import type { VmDaemon } from "./vm-backend.ts";

/** What one VM session needs from the work done before any lock. */
export type VmPreparedSession = Readonly<{
  /** The context of the runtime plan (overlays and git layout included). */
  context: RuntimeContext;
  projectId: string;
  image: Readonly<{ id: string }>;
  disk: string;
  imageConfig: VmImageConfig;
  template: Readonly<{ environment: Readonly<Record<string, string>>; workingDirectory: string }>;
  shares: readonly AgentVmShare[];
  /** The session file's admission identity (proved again by projectd against the session file reader). */
  identity: Readonly<{ sessionAgentGenerationDigest: string; controlPlaneGenerationDigest: string; admissionContractEpoch: number }>;
}>;

export type VmSessionTarget =
  | Readonly<{ kind: "agent"; agent: string; launchConversationId?: string }>
  | Readonly<{ kind: "headless"; agent: string; launchConversationId?: string; mcpArgs: readonly string[]; promptPath: string }>
  | Readonly<{ kind: "resume"; agent: string; conversationId?: string }>
  | Readonly<{ kind: "mcp-login"; agent: string; server: string }>
  | Readonly<{ kind: "shell" }>;

export type VmSessionLaunchDeps = Readonly<{
  /** The project lifecycle lock, or undefined while another lifecycle change holds it. */
  lifecycleLock(context: RuntimeContext): Promise<LifecycleLockHandle | undefined>;
  lockBlocker(context: RuntimeContext): string;
  /** Connects to the daemon, starting it when none runs. The returned connection may own a session. */
  start(context: RuntimeContext): Promise<VmDaemon>;
  /** A further connection to the running daemon (exec, ingress streams). */
  connect(context: RuntimeContext): Promise<ProjectdConnection>;
  /** setPolicy, under the lock this launch holds (vm-backend.ts, OLD-2 fence). */
  setPolicy(context: RuntimeContext, io: RuntimeIO): Promise<ControlActivationResult>;
  /** The effective policy generation this project selects (the one its session template reads); undefined when none is. */
  selectedGeneration(context: RuntimeContext): string | undefined;
  /** A source-truth token sync of every proxy-managed token; its exit status. */
  syncTokens(context: RuntimeContext, io: RuntimeIO, verbose: boolean): Promise<number>;
  /** Ports any project approved as a host service: never an MCP callback port (HS7). */
  registeredHostPorts(env: NodeJS.ProcessEnv): ReadonlySet<number>;
  /** The project proxy CA certificate (never its key), read once the proxy VM serves. */
  readCa(context: RuntimeContext): string;
  run(input: VmSessionRunInput): Promise<VmSessionResult>;
  now(): Date;
  randomSuffix(): string;
}>;

export type VmSessionLaunchInput = Readonly<{
  prepared: VmPreparedSession;
  io: RuntimeIO;
  target: VmSessionTarget;
  launchMode: "interactive" | "headless";
  /** A headless session's credential selection; absent for an interactive session. */
  credentials?: SessionCredentials;
  /** A headless session's MCP server selection; absent for an interactive session. */
  mcpServers?: SessionMcpServers;
  stdio: Readonly<{ kind: "terminal"; terminal: ExecTerminal }> | Readonly<{ kind: "pipes"; stdout: ExecSink; stderr: ExecSink }>;
  signals: VmSessionSignalSource;
  cancellation?: VmSessionRunInput["cancellation"];
  verbose?: boolean;
  report(line: string): void;
  /** Told the session id before addSession (a headless run records it). */
  onSessionId?(sessionId: string): void;
}>;

export type VmSessionLaunchResult = Readonly<{ result: VmSessionResult; sessionId: string; startedAt: string }>;

export function vmSessionId(now: Date, suffix: string): string {
  if (!/^[a-z0-9]{6,32}$/.test(suffix)) throw new Error("bad session id suffix");
  return `rf-${now.toISOString().slice(0, 10).replaceAll("-", "")}-${suffix}`;
}

/** The typed launch argv (session-builtin-launch.ts), as the Docker launch mints it. */
export function vmLaunchTarget(context: RuntimeContext, target: VmSessionTarget): SessionLaunchTarget {
  if (target.kind === "shell") return createBuiltinSessionShellLaunchTarget();
  if (target.kind === "mcp-login") return createMcpLoginSessionLaunchTarget({ agentId: target.agent, server: target.server });
  const configuredCommand = resolveAgentCommand(context.project.config, target.agent) ?? builtinAgent(target.agent)?.defaultCommand ?? "";
  if (target.kind === "resume") {
    return createBuiltinSessionResumeLaunchTarget({ agentId: target.agent, configuredCommand, ...(target.conversationId ? { conversationId: target.conversationId } : {}) });
  }
  if (target.kind === "headless") {
    return createBuiltinSessionHeadlessLaunchTarget({
      agentId: target.agent,
      configuredCommand,
      promptPath: target.promptPath,
      mcpArgs: target.mcpArgs,
      ...(target.launchConversationId ? { launchConversationId: target.launchConversationId } : {}),
    });
  }
  return createBuiltinSessionLaunchTarget({ agentId: target.agent, configuredCommand, ...(target.launchConversationId ? { launchConversationId: target.launchConversationId } : {}) });
}

type BootRead = Readonly<{ bootId: string | null; sessions: number; controlGeneration: string | null }>;

async function readBoot(daemon: VmDaemon): Promise<BootRead> {
  const reply = await daemon.request({ op: "status" }, 5_000);
  const proxy = reply.proxy as { state?: unknown; bootId?: unknown; controlGeneration?: unknown } | undefined;
  if (!reply.ok || typeof proxy !== "object" || proxy === null || typeof reply.sessions !== "number") {
    throw new CliError(`the project daemon did not answer status (${String(reply.message ?? "malformed reply")}); the session did not start. Run \`runfree\` again.`);
  }
  const ready = proxy.state === "ready";
  return {
    bootId: ready && typeof proxy.bootId === "string" ? proxy.bootId : null,
    sessions: reply.sessions,
    controlGeneration: ready && typeof proxy.controlGeneration === "string" ? proxy.controlGeneration : null,
  };
}

/** One releasable hold of the lifecycle lock: released once, on whichever path comes first. */
function onceReleased(lock: LifecycleLockHandle): () => void {
  let released = false;
  return () => {
    if (released) return;
    released = true;
    lock.release();
  };
}

/** Lock, start the daemon, apply the policy when no session is live, read the proxy boot; returns the owning connection. */
async function admitRuntime(input: VmSessionLaunchInput, deps: VmSessionLaunchDeps): Promise<Readonly<{ owner: VmDaemon; bootId: string }>> {
  const { context } = input.prepared;
  const lock = await deps.lifecycleLock(context);
  if (lock === undefined) {
    throw new CliError(`the session did not start: a Runfree runtime lifecycle change is in progress (${deps.lockBlocker(context)}); run \`runfree\` again when it finishes`);
  }
  const release = onceReleased(lock);
  try {
    const first = await deps.start(context);
    const live = first.hello.sessions;
    first.close();
    // With live sessions the launch joins the selected generation, as Docker
    // does (control preparation did not capture desired policy beside them).
    if (live === 0) {
      const applied = await deps.setPolicy(context, input.io);
      if (applied.kind !== "converged") {
        const why = applied.kind === "selected" ? "the project daemon stopped before the proxy VM took the policy" : applied.reason;
        throw new CliError(`the session did not start: ${why}`);
      }
    }
    const owner = await deps.start(context);
    try {
      const { bootId } = await readBoot(owner);
      // The boot check at admission needs a boot to compare: a proxy VM that
      // is not ready (live sessions joined, its boot failed) refuses here.
      if (bootId === null) throw new CliError("the session did not start: the proxy VM is not ready; run `runfree` again, or `runfree doctor` if it keeps failing");
      return { owner, bootId };
    } catch (error) {
      owner.close();
      throw error;
    }
  } finally {
    release();
  }
}

/**
 * Runs one prepared session to its end. The owning connection is closed on
 * every path out (VM-PD-4a), and every lock this call took is released.
 */
export async function launchVmSession(input: VmSessionLaunchInput, deps: VmSessionLaunchDeps): Promise<VmSessionLaunchResult> {
  const { prepared } = input;
  const { context } = prepared;
  const startedAt = deps.now();
  const sessionId = vmSessionId(startedAt, deps.randomSuffix());
  const target = vmLaunchTarget(context, input.target);
  const entry = vmSessionEntry(target, prepared.template, prepared.imageConfig);
  const agent = input.target.kind === "shell" ? "shell" : input.target.agent;
  const command = input.target.kind === "shell" ? "shell" : input.target.agent;
  const body = {
    agent,
    projectId: prepared.projectId,
    sessionId,
    selectedAgentImageId: prepared.image.id,
    ...prepared.identity,
    launchMode: input.launchMode,
    ...(input.credentials !== undefined ? { credentials: input.credentials } : {}),
    ...(input.mcpServers !== undefined ? { mcpServers: input.mcpServers } : {}),
    name: `${command} ${startedAt.toISOString().slice(11, 16)}`,
    command,
    startedAt: startedAt.toISOString(),
    vm: { disk: prepared.disk, shares: prepared.shares },
  };

  const { owner, bootId } = await admitRuntime(input, deps);
  let release: (() => void) | undefined;
  try {
    const tokens = await deps.syncTokens(context, input.io, input.verbose === true);
    if (tokens !== 0) throw new CliError(`the session did not start: the proxy-managed token sync failed (exit ${tokens}); see the lines above, then run \`runfree\` again`);
    const lock = await deps.lifecycleLock(context);
    if (lock === undefined) {
      throw new CliError(`the session did not start: a Runfree runtime lifecycle change is in progress (${deps.lockBlocker(context)}); run \`runfree\` again when it finishes`);
    }
    release = onceReleased(lock);
    // A destroy, stop or proxy restart since lock #1 changed the boot: the
    // tokens synced above went to a proxy that is gone.
    const now = await readBoot(owner).catch((error: unknown) => {
      throw new CliError(`the session did not start: the project daemon stopped while the launch synced its tokens (${error instanceof Error ? error.message : String(error)}); run \`runfree\` again`);
    });
    if (now.bootId !== bootId) {
      throw new CliError(`the session did not start: the proxy VM restarted while the launch synced its tokens (a \`${remedy.stop()}\`, \`${remedy.destroyForce()}\` or policy restart ran meanwhile); run \`runfree\` again`);
    }
    // Review M1: a generation selected since lock #1 (another launch or a
    // policy command beside live sessions) must reach the proxy before this
    // session is admitted on it: the session's environment comes from the
    // selected generation (POL-6), so the proxy must enforce that one.
    const selected = deps.selectedGeneration(context);
    if (selected !== undefined && now.controlGeneration !== selected) {
      const applied = await deps.setPolicy(context, input.io);
      if (applied.kind !== "converged" || applied.controlGeneration !== selected) {
        const why = applied.kind === "converged" ? `the proxy took ${applied.controlGeneration}` : applied.kind === "selected" ? "the project daemon stopped" : applied.reason;
        throw new CliError(`the session did not start: the proxy VM does not run the selected effective policy generation (${why}); apply it with \`${remedy.runtimeReloadPolicy()}\`, then run \`runfree\` again`);
      }
    }
    input.onSessionId?.(sessionId);
    const callback = sessionMcpCallbackRequired(context)
      ? { candidates: sessionCallbackPortCandidates(context.projectRoot, sessionId), registeredHostPorts: deps.registeredHostPorts(context.env ?? process.env) }
      : undefined;
    const ownerConnection = owner.connection;
    if (ownerConnection === undefined) throw new Error("the owning daemon connection has no socket");
    const result = await deps.run({
      daemon: projectdSessionDaemon(ownerConnection, () => deps.connect(context)),
      body,
      caPem: deps.readCa(context),
      entry,
      io: input.stdio.kind === "terminal"
        ? { kind: "terminal", terminal: input.stdio.terminal }
        : { kind: "pipes", stdin: null, stdout: input.stdio.stdout, stderr: input.stdio.stderr },
      signals: input.signals,
      ...(input.cancellation ? { cancellation: input.cancellation } : {}),
      report: input.report,
      onAdmitted: () => release?.(),
      ...(callback ? { callback } : {}),
    });
    return Object.freeze({ result, sessionId, startedAt: startedAt.toISOString() });
  } finally {
    release?.();
    owner.close();
  }
}

export function registeredHostServicePorts(env: NodeJS.ProcessEnv): ReadonlySet<number> {
  const read = readHostServicePortRegistry(env);
  // Unreadable: the callback block (47100-48099) is a port no project can
  // register, so an empty set does not weaken it (as session-mcp-callback.ts).
  return read.ok ? new Set(read.owners.keys()) : new Set();
}

