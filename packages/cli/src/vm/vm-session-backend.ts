// The VM backend's session operations (VM runtime plan WP6.5; spec §14
// session rows): `runfree`, `claude|codex|pi`, `shell`, `run`, `resume`,
// `sessions`, `mcp auth` / `mcp enable --login`. Each one runs today's
// host-side reviews, then the VM launch (vm-session.ts) inside today's
// session frame: the approvals heartbeat when a person may approve writes
// (`withWriteApprovalSession`), the token auto-refresh watcher, and the
// session-end blocked-host summary for agent sessions.
//
// Liveness on this backend is projectd's (VM-PD-4a): a VM ends with the CLI
// connection that added it, so no session outlives its CLI. That settles two
// of today's Docker proofs:
//   - `resume`: with no live VM session in the project, no agent process of
//     it exists anywhere, so evidence is classified with no live input; with
//     live sessions, resume refuses (a picker or exact resume could open a
//     conversation a live VM still writes), naming the reclaim: end them.
//   - `run`: the run lock records no session (headless-run.ts), so a dead
//     holder is reclaimed without a Docker call.

import crypto from "node:crypto";

import { APPROVAL_HEADLESS_DENIED_EVENT_PREFIX } from "@runfree/runtime-contracts/write-approvals";
import { parseLiveSessions, type ProjectdLiveSession } from "@runfree/runtime-contracts/projectd-api";

import { builtinAgent } from "../agents.ts";
import { CliError, die } from "../errors.ts";
import type { HeadlessRuntimeHooks, HeadlessRuntimeResult } from "../runtime.ts";
import type { SessionStartRequest } from "../runtime/backend.ts";
import { countHeadlessDenialEvents, type HeadlessRunOverrides } from "../runtime/headless-run.ts";
import { acquireHeadlessRunLock } from "../runtime/headless-run-lock.ts";
import type { HeadlessForegroundCapture, HeadlessForegroundSinks } from "../runtime/session-output-capture.ts";
import type { McpAuthInput } from "../runtime/mcp-auth.ts";
import type { ActiveAgentSession, RuntimeContext, RuntimeIO } from "../runtime/types.ts";
import { flushWarnings } from "../warnings.ts";
import { captureExec } from "./exec-client.ts";
import { GUEST_BUSYBOX } from "./session-env.ts";
import { inspectActiveSessions, inspectActiveSessionsRequest } from "./session-run.ts";
import type { VmLifecycleDeps } from "./vm-lifecycle.ts";
import { vmPrintSessionDenialSummary } from "./vm-lifecycle.ts";
import { launchVmSession, type VmSessionLaunchDeps, type VmSessionLaunchResult, type VmSessionTarget } from "./vm-session.ts";
import { VmSessionPrepareHookRefusal, type VmSessionPrepareOptions } from "./vm-session-prepare.ts";
import type { VmPreparedSession } from "./vm-session.ts";
import type { ProjectdConnection } from "./projectd/client.ts";
import type { VmDaemon } from "./vm-backend.ts";

/** The event log query bound (event-log.ts): a reply this long may be cut, so a count from it proves nothing. */
const EVENT_LOG_QUERY_MAX_LINES = 5_000;

export type VmSessionBackendDeps = Readonly<{
  launch: VmSessionLaunchDeps;
  lifecycle: VmLifecycleDeps;
  prepare(context: RuntimeContext, io: RuntimeIO, options: VmSessionPrepareOptions): Promise<VmPreparedSession>;
  /** A connection to the running daemon, or undefined when none runs. Never starts one. */
  connect(context: RuntimeContext): Promise<VmDaemon | undefined>;
  /** A fresh raw connection for one stream. */
  connectRaw(context: RuntimeContext): Promise<ProjectdConnection>;
  /** runtime.ts, loaded lazily (it reaches Docker code the VM path never calls). */
  runtime(): Promise<typeof import("../runtime.ts")>;
  report(line: string): void;
  signals: Parameters<typeof launchVmSession>[0]["signals"];
  terminal(): Readonly<{ input: NodeJS.ReadStream; output: NodeJS.WriteStream }>;
}>;

type Frame = Readonly<{ quiet?: boolean; verbose?: boolean; useApprovedPolicy?: boolean; summary: boolean }>;

/** One interactive VM session (agent, shell or resume target) in today's frame; its exit code. */
async function interactiveSession(
  context: RuntimeContext,
  io: RuntimeIO,
  target: VmSessionTarget,
  frame: Frame,
  deps: VmSessionBackendDeps,
): Promise<number> {
  const runtime = await deps.runtime();
  const prepared = await deps.prepare(context, io, {
    ...(frame.verbose === undefined ? {} : { verbose: frame.verbose }),
    ...(frame.useApprovedPolicy === undefined ? {} : { useApprovedPolicy: frame.useApprovedPolicy }),
  });
  flushWarnings();
  const active = prepared.context;
  let launched: VmSessionLaunchResult | undefined;
  const status = await runtime.withWriteApprovalSession(active, () => runtime.withTokenAutoRefresh(active, io, {}, async () => {
    launched = await launchVmSession({
      prepared,
      io,
      target,
      launchMode: "interactive",
      stdio: { kind: "terminal", terminal: deps.terminal() },
      signals: deps.signals,
      ...(frame.verbose === undefined ? {} : { verbose: frame.verbose }),
      report: deps.report,
    }, deps.launch);
    return launched.result.exitCode;
  }));
  if (frame.summary && launched !== undefined) {
    await vmPrintSessionDenialSummary(active, { sinceIso: launched.startedAt, ...(frame.quiet === undefined ? {} : { quiet: frame.quiet }) }, deps.lifecycle);
  }
  return status;
}

/** `runfree [agent]`, `claude|codex|pi`: today's reviews (runtime.ts), then the VM launch. */
function agentSession(request: Extract<SessionStartRequest, { mode: "interactive" }>, deps: VmSessionBackendDeps): Promise<number> {
  return deps.runtime().then((runtime) => runtime.runAgentCommand(request.context, request.io, request.agent, request.options, async (context, io, agentName, options) => {
    const descriptor = builtinAgent(agentName);
    const launchConversationId = descriptor?.launchConversationIdFlag ? crypto.randomUUID() : undefined;
    return interactiveSession(context, io, { kind: "agent", agent: agentName, ...(launchConversationId ? { launchConversationId } : {}) }, { ...options, summary: true }, deps);
  }));
}

// ── run <agent> ─────────────────────────────────────────────────────────────

type HeadlessState = { prepared?: VmPreparedSession; sinks?: HeadlessForegroundSinks; drained?: Promise<boolean>; resolveDrained?: (clean: boolean) => void };

/** The headless run's VM parts (headless-run.ts deps): reviews, VM launch with pipes, denial count from the event log. */
export function vmHeadlessRunDeps(deps: VmSessionBackendDeps, verbose: boolean): HeadlessRunOverrides {
  const state: HeadlessState = {};
  return {
    recordSessionInLock: false,
    // Review L2: a dead holder's lock is reclaimed with no Docker call (VM-PD-4a).
    // Accepted (review L6): if the holder's daemon hung, its VM may still
    // run when the next run reclaims the lock, so two headless agents can
    // share the workspace until `runfree stop --force` ends the hung daemon;
    // the hung one's proxy session lapses within its five-minute lease (SESS-3).
    acquireLock: (input) => acquireHeadlessRunLock({ ...input, sessionProof: "vm" }),
    runtime: async <T>(context: RuntimeContext, io: RuntimeIO, agentName: string, options: Readonly<{ verbose?: boolean }>, hooks: HeadlessRuntimeHooks<T>): Promise<HeadlessRuntimeResult<T>> => {
      const runtime = await deps.runtime();
      const refused = await runtime.reviewHeadlessAgentLaunch(context, io, agentName, options);
      if (refused !== undefined) return { kind: "refused", status: refused };
      let prepared: VmPreparedSession;
      try {
        prepared = await deps.prepare(context, io, {
          ...(options.verbose === undefined ? {} : { verbose: options.verbose }),
          // The headless run's second credential preflight and its prompt
          // copy, against the generation this start selected.
          afterControlSelection: hooks.afterControlSelection,
        });
      } catch (error) {
        if (error instanceof VmSessionPrepareHookRefusal) return { kind: "refused", status: error.status };
        if (error instanceof CliError) {
          console.error(error.message);
          return { kind: "refused", status: error.status ?? 1 };
        }
        throw error;
      }
      state.prepared = prepared;
      flushWarnings();
      const refusal = hooks.beforeLaunch(prepared.context);
      if (refusal !== undefined) return { kind: "refused", status: refusal };
      let value: T | undefined;
      await runtime.withTokenAutoRefresh(prepared.context, io, {}, async () => {
        // The VM launch needs none of the Docker prepared runtime: the hook's
        // launch reads `state.prepared` instead.
        value = await hooks.launch({ preparedRuntime: undefined as never, activeContext: prepared.context, proxyId: "vm", reprepare: async () => undefined as never });
        return 0;
      });
      return { kind: "launched", value: value as T };
    },
    createSpawner: (sinks: HeadlessForegroundSinks): HeadlessForegroundCapture => {
      state.sinks = sinks;
      state.drained = new Promise((resolve) => (state.resolveDrained = resolve));
      return {
        spawn: () => {
          throw new Error("the VM backend runs no Docker client for a headless session");
        },
        drain: async (boundMs: number) => {
          const cut = new Promise<boolean>((resolve) => setTimeout(() => resolve(false), boundMs).unref());
          const drained = await Promise.race([state.drained ?? Promise.resolve(false), cut]);
          return { drained };
        },
        reattached: () => false,
      } as unknown as HeadlessForegroundCapture;
    },
    launch: async (input) => {
      const prepared = state.prepared;
      const sinks = state.sinks;
      if (prepared === undefined || sinks === undefined) throw new Error("the VM headless launch ran before its preparation");
      const promptPath = input.headless.promptContainerPath;
      const agent = input.agentName;
      const descriptor = builtinAgent(agent);
      const launchConversationId = descriptor?.launchConversationIdFlag ? crypto.randomUUID() : undefined;
      let ended = false;
      // The streams count as drained only after an exit status (VM-EX-4: the
      // guest drains output before it sends X); a lost VM or a refusal is not.
      const end = (clean: boolean): void => {
        if (ended) return;
        ended = true;
        sinks.stdoutEnded?.();
        state.resolveDrained?.(clean);
      };
      try {
        const launched = await launchVmSession({
          prepared,
          io: input.io,
          target: { kind: "headless", agent, promptPath, mcpArgs: input.headless.mcpArgs, ...(launchConversationId ? { launchConversationId } : {}) },
          launchMode: "headless",
          credentials: input.headless.credentials,
          mcpServers: input.headless.mcpServers,
          stdio: {
            kind: "pipes",
            stdout: { write: (chunk: Buffer) => { sinks.stdout(chunk); return true; } },
            stderr: { write: (chunk: Buffer) => { sinks.stderr(chunk); return true; } },
          },
          signals: { on: () => undefined, off: () => undefined },
          cancellation: input.cancellation,
          verbose,
          report: deps.report,
          onSessionId: (sessionId) => input.headless.observer?.allocated({ sessionId, containerName: "" }),
        }, deps.launch);
        const outcome = launched.result.outcome;
        end(outcome.kind === "exited");
        if (outcome.kind === "cancelled") return { status: null, cancelled: true };
        return { status: outcome.kind === "exited" ? outcome.status : null, cancelled: false };
      } finally {
        end(false);
      }
    },
    countDenials: (input) => vmCountHeadlessDenials(deps, input.context, input.sinceIso, input.sessionId),
  } as HeadlessRunOverrides;
}

/** This session's headless denials since the run started, from the event log; null when it cannot be read whole. */
export function vmCountHeadlessDenials(deps: Pick<VmSessionBackendDeps, "lifecycle">, context: RuntimeContext, sinceIso: string, sessionId: string): number | null {
  // The run's own project: the count runs after the session, outside any admin state.
  const transport = deps.lifecycle.credentials(context);
  if (!transport.daemonPresent()) return null;
  try {
    const reply = transport.call({ op: "logs", since: sinceIso, match: APPROVAL_HEADLESS_DENIED_EVENT_PREFIX });
    if (!reply.ok || !Array.isArray(reply.lines) || reply.lines.some((l) => typeof l !== "string")) return null;
    // A reply at the query bound, or one the daemon does not call complete
    // (the log rotated past the run's start), may lack lines: no count.
    if (reply.lines.length >= EVENT_LOG_QUERY_MAX_LINES || reply.complete !== true) return null;
    // Event log lines are `<ISO time> <proxy line>` (log.ts); the stamp goes first.
    const text = (reply.lines as string[]).map((line) => line.slice(line.indexOf(" ") + 1)).join("\n");
    return countHeadlessDenialEvents(text, sessionId);
  } catch {
    return null;
  }
}

// ── sessions, resume ────────────────────────────────────────────────────────

/** This project's live VM sessions, by projectd; undefined when no daemon runs. A malformed list throws. */
async function liveVmSessions(context: RuntimeContext, deps: Pick<VmSessionBackendDeps, "connect">): Promise<readonly ProjectdLiveSession[] | undefined> {
  const daemon = await deps.connect(context);
  if (daemon === undefined) return undefined;
  try {
    const sessions = parseLiveSessions(await daemon.request({ op: "status" }, 5_000));
    if (sessions === undefined) throw new CliError("the project daemon sent a malformed session list");
    return sessions;
  } finally {
    daemon.close();
  }
}

/** The process table of one VM as pid → start time (`/proc/<pid>/stat` field 22), read with Runfree's busybox. */
export const VM_PROCESS_TABLE_SCRIPT = `
for p in /proc/[0-9]*; do
  s=$(${GUEST_BUSYBOX} cat "$p/stat" 2>/dev/null) || continue
  s=\${s##*) }
  set -- $s
  echo "\${p#/proc/} \${20}"
done
`;

export function parseVmProcessTable(stdout: string): Map<number, string> {
  const out = new Map<number, string>();
  for (const line of stdout.split("\n")) {
    const m = /^([1-9]\d{0,9}) ([0-9]{1,20})$/.exec(line.trim());
    if (m) out.set(Number(m[1]), m[2] as string);
  }
  return out;
}

/** What the live VMs of the project run: one inspector row per session, each VM's process table, and the VMs that could not be read. */
export type VmLiveView = Readonly<{
  rows: ActiveAgentSession[];
  processes: ReadonlyMap<number, string>[];
  failures: readonly Readonly<{ sessionId: string; reason: string }>[];
}>;

/** The inspector (VM-EX-6) and the process table, over exec, in each live session's VM. */
export async function vmLiveView(context: RuntimeContext, sessions: readonly ProjectdLiveSession[], deps: Pick<VmSessionBackendDeps, "connectRaw">): Promise<VmLiveView> {
  const { activeAgentSessionInspectorSource, parseActiveAgentSessionsOutput } = await import("../runtime/sessions.ts");
  const inspector = activeAgentSessionInspectorSource(context);
  const rows: ActiveAgentSession[] = [];
  const processes: Map<number, string>[] = [];
  const failures: { sessionId: string; reason: string }[] = [];
  const exec = async (key: string, request: Parameters<typeof captureExec>[1], label: string, stdin?: string) => {
    const connection = await deps.connectRaw(context);
    const stream = await connection.openStream({ key, service: "exec" });
    return captureExec(stream, request, { label, timeoutMs: 30_000, ...(stdin === undefined ? {} : { stdin: Buffer.from(stdin, "utf8") }) });
  };
  for (const live of sessions) {
    let parsed: ActiveAgentSession[] = [];
    try {
      if (inspector.source === undefined) throw new Error(`the session inspector could not be loaded: ${inspector.error ?? "unknown"}`);
      const connection = await deps.connectRaw(context);
      const stream = await connection.openStream({ key: live.key, service: "exec" });
      parsed = parseActiveAgentSessionsOutput(await inspectActiveSessions(stream, inspector.source), context);
      const table = await exec(live.key, inspectActiveSessionsRequest(), "the VM process table", VM_PROCESS_TABLE_SCRIPT);
      if (table.status !== 0) throw new Error(`the process table read exited ${table.status}`);
      processes.push(parseVmProcessTable(table.stdout.toString("utf8")));
    } catch (error) {
      failures.push({ sessionId: live.sessionId, reason: error instanceof Error ? error.message : String(error) });
    }
    const best = parsed[0];
    const failed = failures.find((f) => f.sessionId === live.sessionId);
    rows.push({
      command: failed !== undefined ? `${live.agent} (processes not inspected: ${failed.reason.slice(0, 120)})` : best?.command ?? (builtinAgent(live.agent)?.label ?? live.agent),
      containerTty: best?.containerTty ?? "<vm>",
      name: live.name,
      sessionId: live.sessionId,
      processCount: parsed.reduce((n, row) => n + row.processCount, 0) || 1,
    });
  }
  return { rows, processes, failures };
}

/** `runfree sessions` (spec §14): projectd's live sessions, the inspector in each VM, then the recovery inventory. */
export async function vmSessions(context: RuntimeContext, io: RuntimeIO, deps: VmSessionBackendDeps): Promise<number> {
  const live = (await liveVmSessions(context, deps)) ?? [];
  const view = await vmLiveView(context, live, deps);
  const { printSessions } = await import("../runtime/sessions.ts");
  printSessions(view.rows);
  const { classifyRecoveryItemLive, formatRecoveryInventory, scanRecoveryInventory, sessionContainerRecoveryLiveInputs } = await import("../runtime/recovery.ts");
  const inventory = scanRecoveryInventory({ env: context.env, projectRoot: context.projectRoot });
  const classified = inventory.items
    .map((item) => view.failures.length > 0
      ? { ...item, state: "unverified" as const, reason: `the processes of agent VM session ${view.failures.map((f) => f.sessionId).join(", ")} could not be inspected` }
      : classifyRecoveryItemLive(item, context, io, { activeSessions: view.rows, sessionContainers: sessionContainerRecoveryLiveInputs(context), vmProcesses: view.processes }))
    .filter((item) => item.state !== "active");
  if (classified.length > 0) {
    console.log("\nINTERRUPTED / RECOVERY EVIDENCE");
    console.log(formatRecoveryInventory({ ...inventory, items: classified }));
    console.log("resume with: runfree resume");
  }
  return 0;
}

/**
 * The resume target, classified against what the live VMs run (D3): each VM's
 * inspector rows and process table. A VM that could not be read refuses,
 * naming it, as today's unknown session row does. A Claude picker still
 * refuses beside any live Claude session (`liveClaudeSessionBlocksPicker`).
 */
export async function vmResumeTarget(
  context: RuntimeContext,
  io: RuntimeIO,
  item: Parameters<typeof import("../runtime/recovery.ts").classifyRecoveryItemLive>[0],
  liveView: () => Promise<VmLiveView>,
): Promise<Readonly<{ classified: typeof item; target: VmSessionTarget }>> {
  const recovery = await import("../runtime/recovery.ts");
  const view = await liveView();
  if (view.failures.length > 0) {
    throw new CliError(`runfree resume did not start: the processes of agent VM session ${view.failures.map((f) => `${f.sessionId} (${f.reason.slice(0, 120)})`).join(", ")} could not be inspected, so the conversation may be live there; end that session or retry`);
  }
  // Host records a Docker launch of this project wrote are read as today (SESS-10: never assumed empty).
  const live = { activeSessions: view.rows, sessionContainers: recovery.sessionContainerRecoveryLiveInputs(context), vmProcesses: view.processes };
  const classified = recovery.classifyRecoveryItemLive(item, context, io, live);
  if (classified.state === "active") throw new CliError(`recovery item ${classified.id} is still active`);
  if (classified.state === "claimed") throw new CliError(`recovery item ${classified.id} is already claimed`);
  if (classified.state !== "interrupted") throw new CliError(`recovery item ${classified.id} is ${classified.state}; liveness must be proved before resume`);
  const plan = recovery.buildResumeLaunchPlan(context, classified);
  if (!plan) throw new CliError(`resume is not supported for ${classified.agent} with this project's configured command`);
  if (plan.shellCommand !== undefined) throw new CliError(`per-session resume supports only the built-in ${classified.agent} resume argv, not a custom resume command`);
  if (classified.agent === "claude" && plan.precision === "picker" && recovery.liveClaudeSessionBlocksPicker(context, live)) {
    throw new CliError("cannot open the Claude resume picker while another Claude session may be active in this project");
  }
  return {
    classified,
    target: {
      kind: "resume",
      agent: classified.agent,
      ...(plan.precision === "exact" && classified.conversationId !== undefined ? { conversationId: classified.conversationId } : {}),
    },
  };
}

/** `runfree resume`: classified against the live VMs, then the recovery claim, then the typed resume argv in a new VM. */
export async function vmResume(request: Extract<SessionStartRequest, { mode: "resume" }>, deps: VmSessionBackendDeps): Promise<number> {
  const { context, io, item, options } = request;
  const recovery = await import("../runtime/recovery.ts");
  try {
    recovery.assertRecoveryClaimOwnerIdentity(context);
  } catch (error) {
    if (!(error instanceof recovery.RecoveryClaimOwnerIdentityError)) throw error;
    return die("runfree resume cannot claim this session: the host boot id or this process's start time could not be read, "
      + "so another terminal's claim could not be excluded. No session was started.");
  }
  const runtime = await deps.runtime();
  // Resume is a public launch entry: the approval gate first, as today.
  await runtime.requireLaunchApprovalSelection(context, io);
  const { classified, target } = await vmResumeTarget(context, io, item, async () => vmLiveView(context, (await liveVmSessions(context, deps)) ?? [], deps));
  const serviceEnsure = await runtime.reviewAgentServicesForLaunch(context, io, classified.agent, options.quiet === true);
  if (serviceEnsure !== 0) return serviceEnsure;
  const result = await recovery.runWithRecoveryClaim(context, classified, () =>
    interactiveSession(context, io, target, { ...options, summary: true }, deps));
  if (!result) return die(`recovery item ${classified.id} changed or is already claimed`);
  return result.status;
}

// ── mcp auth ────────────────────────────────────────────────────────────────

/** `runfree mcp auth` / `mcp enable --login`: the agent's own login in a session with its own callback (MCP-6). */
export async function vmMcpCallback(input: McpAuthInput, context: RuntimeContext, io: RuntimeIO, deps: VmSessionBackendDeps): Promise<number> {
  const { resolveMcpAuthEntry } = await import("../runtime/mcp-auth.ts");
  const { runMcpLogin } = await import("../runtime/mcp-login.ts");
  const entry = resolveMcpAuthEntry(input, context);
  const runtime = await deps.runtime();
  const prepared = await deps.prepare(context, io, { ...(input.verbose === undefined ? {} : { verbose: input.verbose }) });
  flushWarnings();
  return runMcpLogin(entry, async ({ onOutput, deadline }) => {
    const sink = { write: (chunk: Buffer) => { onOutput(chunk); return true; } };
    let interrupted = false;
    const status = await runtime.withTokenAutoRefresh(prepared.context, io, {}, async () => {
      const { result } = await launchVmSession({
        prepared,
        io,
        target: { kind: "mcp-login", agent: entry.agent, server: entry.name },
        launchMode: "headless",
        credentials: "all",
        mcpServers: "all",
        stdio: { kind: "pipes", stdout: sink, stderr: sink },
        signals: deps.signals,
        cancellation: { signal: deadline, escalate: new AbortController().signal },
        ...(input.verbose === undefined ? {} : { verbose: input.verbose }),
        report: deps.report,
      }, deps.launch);
      interrupted = result.outcome.kind === "signal";
      return result.exitCode;
    });
    return { status, interrupted };
  });
}

export async function vmStartSession(request: SessionStartRequest, deps: VmSessionBackendDeps): Promise<number> {
  switch (request.mode) {
    case "interactive":
      return agentSession(request, deps);
    case "shell":
      return interactiveSession(request.context, request.io, { kind: "shell" }, { verbose: request.options.verbose, summary: false }, deps);
    case "headless": {
      const { runHeadlessAgent } = await import("../runtime/headless-run.ts");
      return runHeadlessAgent(request.context, request.io, request.agent, request.options, vmHeadlessRunDeps(deps, request.options.verbose === true));
    }
    case "resume":
      return vmResume(request, deps);
  }
}

