// The public foreground launch, expressed as a per-session admission.
//
// This is the composition `runfree claude|codex|pi` selects post-cutover: it
// replaced the legacy `docker exec zsh -c "$RUNFREE_AGENT_COMMAND"` into the
// shared Compose agent, which the D23 cutover removed, and it is now the launch
// path for every public command (alongside `launchBuiltin` and the resume
// orchestrator). It was internal until the cutover — exposing it earlier would
// have activated sessions while the proxy still keyed approvals to the whole
// runtime, giving several containers one approval subject — which per-session
// source-IP identity now resolves.
//
// The composition is deliberately thin. Everything security-relevant lives in
// the driver: preflight threads the project's *real* configured command, so a
// customized command is refused with exact guidance before any Docker effect
// (cutover decision D-3), and recorded legacy defaults launch normally because
// the config layer normalizes them (D-1). What this module owns is only the
// public-facing frame: builtin-name validation, the lifecycle lock with a
// bounded retry, and the outcome-to-exit-status mapping.

import crypto from "node:crypto";

import { builtinAgent } from "../agents.ts";
import { CliError } from "../errors.ts";
import { deferSignalExit, SIGNAL_EXIT_CODES } from "../signal-exit.ts";
import { warn } from "../warnings.ts";
import { LIFECYCLE_LOCK_WAITER_YIELD_MS, launchHandoffSpanFits } from "./launch-lock-hold.ts";
import {
  createInternalSessionAdmissionDriver,
  type SessionAdmissionLaunchOptions,
  type SessionLaunchCancellation,
} from "./session-admission-driver.ts";
import {
  disposeLaunchHandoff,
  preparedRuntimeContext,
  StalePreparedRuntimeError,
  takeLaunchHandoff,
  takeLaunchHandoffDeclined,
  type PreparedRuntime,
} from "./prepared-runtime.ts";
import {
  BUILTIN_SESSION_ADMISSION_PROBE_AGENTS,
  SessionLaunchCancelledError,
  type SessionAdmissionLaunchOutcome,
  type SessionAdmissionProbeAgent,
} from "./session-admission-probe.ts";
import { createHeadlessForegroundSpawner } from "./session-output-capture.ts";
import type { SessionContainerForegroundSpawner } from "./session-container-start.ts";
import {
  createSessionLockManager,
  projectLifecycleLockPath,
  tryAcquireProjectLifecycleLockWithRetry,
} from "./sessions.ts";
import type { RuntimeIO } from "./types.ts";

/** Where an interactive launch listens for the host's signals; `process` outside tests. */
export type SessionLaunchSignalSource = Pick<NodeJS.Process, "on" | "off">;

type InteractiveLaunchSignal = keyof typeof SIGNAL_EXIT_CODES;
const INTERACTIVE_LAUNCH_SIGNALS = Object.keys(SIGNAL_EXIT_CODES) as InteractiveLaunchSignal[];

export type SessionPublicLaunchInput = Readonly<{
  preparedRuntime: PreparedRuntime;
  io: RuntimeIO;
  /** The agent name the command line resolved; must be a built-in. */
  agentName: string;
  foregroundSpawner?: SessionContainerForegroundSpawner;
  signals?: SessionLaunchSignalSource;
  /** Trusted startup finalizer retry used only for valid concurrent drift. */
  reprepare?: () => Promise<PreparedRuntime>;
  /**
   * A headless run (headless-run spec §3.3): the driver's headless launch
   * kind, passed through unchanged. The frame's one retry follows a
   * stale-prepared-runtime refusal, which the driver raises before allocation,
   * so the observer sees at most one allocated session.
   */
  headless?: SessionAdmissionLaunchOptions["headless"];
}>;

/**
 * Refuses an agent name that is not a launchable built-in.
 *
 * Exported so the public launch path can refuse *before* it starts a runtime.
 * The name is fully resolved from project config, and this is a membership test
 * against a frozen three-element list — it depends on nothing Docker produces.
 * Until 2026-09-21 the only call was the one below, inside the launch, which
 * runs after `startRuntime`: `runfree <custom-agent>` stood up the entire
 * runtime and only then reported that custom agents are unsupported. The live
 * suite measured that refusal at 5.5 s idle and 18.1 s under load.
 *
 * The call below stays. This is a gate moved earlier, not moved: the launch
 * entry must still refuse on its own, so no future caller can reach
 * `launchBuiltin` with an unchecked name.
 */
export function assertBuiltinLaunchAgent(agentName: string): SessionAdmissionProbeAgent {
  const match = BUILTIN_SESSION_ADMISSION_PROBE_AGENTS.find((candidate) => candidate === agentName);
  if (!match) {
    // Cutover decision D-3 (2026-08-17): custom agents end as managed
    // launches; there is no fallback container to run them in. The refusal
    // names the way out rather than only the rule.
    throw new CliError(
      `per-session launch supports only the built-in agents `
      + `(${BUILTIN_SESSION_ADMISSION_PROBE_AGENTS.join(", ")}), not ${agentName || "<empty>"}. `
      + `\`runfree shell\` remains available for custom tools.`,
    );
  }
  return match;
}

/**
 * Launches one built-in agent as a new validated lifecycle session and holds
 * it in the foreground until the agent process ends.
 *
 * The driver owns the whole admission sequence — stopped create, proof,
 * paired provisioning, direct launch, running proof, activation, lease
 * renewal, and revocation on every exit path — plus the outcome-aware host
 * session evidence that makes a killed client recoverable. A non-numeric exit
 * (signal death) maps to 1, matching the resume orchestrator.
 */
export async function launchConfiguredAgentThroughAdmission(
  input: SessionPublicLaunchInput,
): Promise<number> {
  const agent = assertBuiltinLaunchAgent(input.agentName);
  const launchConversationId = mintLaunchConversationId(agent);
  return await withOutcomeLine(
    `${input.agentName} did not start`,
    async () => withSignalCancellation(input.signals ?? process, (cancellation) => withSessionLaunchFrame(
      input,
      (driver) => driver.launchBuiltin(agent, {
        ...(launchConversationId !== undefined ? { launchConversationId } : {}),
        ...(input.headless ? { headless: input.headless } : {}),
        cancellation,
      }),
    )),
  );
}

/**
 * Runs an interactive launch with the host's signals as its cancellation.
 *
 * SIGINT, SIGTERM, or SIGHUP to the CLI used to end the process at once
 * (the CLI's one-shot exit handlers), leaving the attached Docker child
 * running in raw mode, the session file to lapse within its lease, and the
 * next reconcile to end the agent mid-work. The exit is deferred for the
 * launch; the first signal cancels the launch through the same ports a
 * headless run uses, so the driver stops the container with its normal
 * grace and tears the session down; a second signal shortens that grace to
 * none. The process then exits 128+signal, as a signal-terminated run does.
 */
export async function withSignalCancellation(
  signals: SessionLaunchSignalSource,
  launch: (cancellation: SessionLaunchCancellation) => Promise<Readonly<{ status: number | null }>>,
): Promise<number> {
  const releaseSignalExit = deferSignalExit();
  const cancel = new AbortController();
  const escalate = new AbortController();
  let received: InteractiveLaunchSignal | undefined;
  const handlers = INTERACTIVE_LAUNCH_SIGNALS.map((signal) => [signal, (): void => {
    if (received === undefined) {
      received = signal;
      cancel.abort(signal);
    } else {
      escalate.abort(signal);
    }
  }] as const);
  for (const [signal, handler] of handlers) signals.on(signal, handler);
  try {
    const outcome = await launch({ signal: cancel.signal, escalate: escalate.signal });
    return received !== undefined ? SIGNAL_EXIT_CODES[received] : exitStatus(outcome);
  } catch (error) {
    // Cancelled before it attached, with its cleanup complete: a signal exit,
    // not a launch failure.
    if (error instanceof SessionLaunchCancelledError && received !== undefined) return SIGNAL_EXIT_CODES[received];
    throw error;
  } finally {
    for (const [signal, handler] of handlers) signals.off(signal, handler);
    releaseSignalExit();
  }
}

/**
 * Minted once per public launch, outside `withSessionLaunchFrame`'s retry
 * loop, so an admission retry with a re-prepared runtime keeps the same
 * conversation instead of starting a second one (spec §2, plan decision P1).
 * Only an agent that declares the flag gets one; Codex has none.
 */
function mintLaunchConversationId(agent: SessionAdmissionProbeAgent): string | undefined {
  return builtinAgent(agent)?.launchConversationIdFlag ? crypto.randomUUID() : undefined;
}

/** A non-numeric exit (signal death, lost stream) maps to 1. */
function exitStatus(outcome: Readonly<{ status: number | null }>): number {
  return typeof outcome.status === "number" ? outcome.status : 1;
}

export type SessionHeadlessLaunchInput = Omit<SessionPublicLaunchInput, "headless"> & Readonly<{
  headless: NonNullable<SessionAdmissionLaunchOptions["headless"]>;
  /**
   * The run's abort pair (headless-run spec §3.5): `signal` starts the stop
   * routine inside the driver, `escalate` shortens its stop grace to none.
   */
  cancellation: SessionLaunchCancellation;
}>;

export type SessionHeadlessLaunchResult = Readonly<{
  /**
   * The agent's exit status, or null when it has none: a signal death, a
   * stream that ended without one, or a launch cancelled before it attached.
   * Never mapped, so the caller's outcome rule can tell "lost" from "1".
   */
  status: number | null;
  /** Whether the launch's cancellation ended it. */
  cancelled: boolean;
}>;

/**
 * Launches one built-in agent as a headless run (headless-run spec §3.3).
 *
 * The same frame, lock, and driver as an interactive launch, plus the run's
 * cancellation. A launch cancelled before it attached (`SessionLaunchCancelledError`
 * from a ladder step, whose cleanup completed) is reported as cancelled; a
 * cancelled launch whose cleanup also failed propagates its aggregate, so the
 * caller never reads an unconfirmed teardown as a clean cancel.
 */
export async function launchHeadlessAgentThroughAdmission(
  input: SessionHeadlessLaunchInput,
): Promise<SessionHeadlessLaunchResult> {
  const agent = assertBuiltinLaunchAgent(input.agentName);
  const launchConversationId = mintLaunchConversationId(agent);
  try {
    const outcome = await withOutcomeLine(
      `${input.agentName} did not start`,
      () => withSessionLaunchFrame<SessionAdmissionLaunchOutcome>(
        input,
        (driver) => driver.launchBuiltin(agent, {
          ...(launchConversationId !== undefined ? { launchConversationId } : {}),
          headless: input.headless,
          cancellation: input.cancellation,
        }),
      ),
    );
    return Object.freeze({ status: outcome.status, cancelled: outcome.cancelled === true });
  } catch (error) {
    if (error instanceof SessionLaunchCancelledError) return Object.freeze({ status: null, cancelled: true });
    throw error;
  }
}

/** How long the captured streams get to reach their end after the login exits. */
const MCP_LOGIN_DRAIN_BOUND_MS = 10_000;

export type SessionMcpLoginLaunchInput = Omit<SessionPublicLaunchInput, "headless" | "signals" | "foregroundSpawner"> & Readonly<{
  /** The configured server's name, as the agent's own `mcp login` takes it. */
  server: string;
  /** Every stdout and stderr byte of the login; untrusted. */
  onOutput(chunk: Buffer): void;
  cancellation: SessionLaunchCancellation;
}>;

/**
 * Runs one agent's own `mcp login <server>` as a session (`runfree mcp auth`).
 *
 * The same frame, lock, driver, callback path and teardown as any session;
 * only the first process differs, and its output goes to `onOutput`, never to
 * the terminal. Returns or throws only after the last output byte.
 */
export async function launchMcpLoginThroughAdmission(
  input: SessionMcpLoginLaunchInput,
): Promise<SessionHeadlessLaunchResult> {
  const agent = assertBuiltinLaunchAgent(input.agentName);
  const capture = createHeadlessForegroundSpawner({ stdout: input.onOutput, stderr: input.onOutput });
  try {
    const outcome = await withOutcomeLine(
      "the login did not start",
      () => withSessionLaunchFrame<SessionAdmissionLaunchOutcome>(
        { ...input, foregroundSpawner: capture.spawn },
        (driver) => driver.launchBuiltin(agent, { mcpLogin: { server: input.server }, cancellation: input.cancellation }),
      ),
    );
    return Object.freeze({ status: outcome.status, cancelled: outcome.cancelled === true });
  } catch (error) {
    if (error instanceof SessionLaunchCancelledError) return Object.freeze({ status: null, cancelled: true });
    throw error;
  } finally {
    // The last output can follow the exit; a wedged client is killed here.
    await capture.drain(MCP_LOGIN_DRAIN_BOUND_MS);
  }
}

// Outcome-first failure text (contract D5): a refusal anywhere in the launch
// ladder ends with what did not happen in the user's nouns. Only refusals are
// annotated; unexpected errors keep their own rendering.
async function withOutcomeLine<T>(outcome: string, launch: () => Promise<T>): Promise<T> {
  try {
    return await launch();
  } catch (error) {
    if (error instanceof CliError && !error.message.endsWith(outcome)) {
      throw Object.assign(new CliError(`${error.message}\n${outcome}`, error.status), { cause: error });
    }
    throw error;
  }
}

export type SessionPublicShellInput = Readonly<{
  preparedRuntime: PreparedRuntime;
  io: RuntimeIO;
  foregroundSpawner?: SessionContainerForegroundSpawner;
  reprepare?: () => Promise<PreparedRuntime>;
  signals?: SessionLaunchSignalSource;
}>;

/**
 * Launches the agent image's interactive login shell as a session.
 *
 * The composition `runfree shell` selects at the cutover: same frame as an
 * agent launch, with the driver's shell kind as the first process. No agent
 * name and no configured command are involved — the shell is the escape hatch
 * the custom-command refusal points at, so nothing project-configurable may
 * gate it.
 */
export async function launchShellThroughAdmission(input: SessionPublicShellInput): Promise<number> {
  return await withOutcomeLine(
    "the shell session did not start",
    async () => withSignalCancellation(input.signals ?? process, (cancellation) => withSessionLaunchFrame(
      input,
      (driver) => driver.launchShell({ cancellation }),
    )),
  );
}

type SessionLaunchDriver = ReturnType<typeof createInternalSessionAdmissionDriver>;

async function withSessionLaunchFrame<T>(
  input: SessionPublicShellInput,
  launch: (driver: SessionLaunchDriver) => Promise<T>,
): Promise<T> {
  let preparedRuntime = input.preparedRuntime;
  try {
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const context = preparedRuntimeContext(preparedRuntime);
      // Sub-second launch plan Task 3: when startup still holds the lifecycle
      // lock for this launch, admission runs under that exact lock instead of
      // releasing and re-taking it. The handoff is taken once; from here the
      // session lock manager owns the lock and closes it on every path.
      let handoff = takeLaunchHandoff(preparedRuntime);
      // Startup that held the lock too long released it instead of handing it
      // off; a waiting command should get it before this launch does.
      let yieldToWaiters = takeLaunchHandoffDeclined(preparedRuntime);
      // A handoff whose startup span has since outgrown what admission may
      // add to it is released here, and admission takes its own lock below:
      // the non-handoff path, whose full preflight re-proves everything the
      // handoff would have let it skip. The launch's one continuous hold then
      // starts again, inside the budget (launch-lock-hold.ts).
      if (handoff && !launchHandoffSpanFits(handoff.lockAcquiredAtMonotonicMs, performance.now())) {
        const expired = handoff;
        handoff = undefined;
        yieldToWaiters = true;
        try {
          expired.lifecycleLock.release();
        } catch (error) {
          // A lock this process no longer owns is not this frame's to
          // release; the acquisition below waits for whoever holds it.
          warn(`could not release the handed-off lifecycle lock: ${error instanceof Error ? error.message : String(error)}`);
        }
      }
      if (!handoff && yieldToWaiters) {
        await new Promise((resolve) => setTimeout(resolve, LIFECYCLE_LOCK_WAITER_YIELD_MS));
      }
      // Bounded lock acquisition avoids random refusal behind another process's
      // short critical section. A lock held for the complete window is a real
      // lifecycle operation, so this launch defers.
      const initialLifecycleLock = handoff?.lifecycleLock ?? await tryAcquireProjectLifecycleLockWithRetry(context);
      if (!initialLifecycleLock) {
        throw new CliError(
          `per-session launch deferred because a runtime lifecycle change is in progress (lock: ${projectLifecycleLockPath(context)})`,
        );
      }
      const lockHeldSinceMonotonicMs = handoff?.lockAcquiredAtMonotonicMs ?? performance.now();
      let sessionLockManager: ReturnType<typeof createSessionLockManager>;
      try {
        sessionLockManager = createSessionLockManager(context, initialLifecycleLock);
      } catch (error) {
        if (handoff) {
          try {
            initialLifecycleLock.release();
          } catch {
            // A lock this process no longer owns is not this frame's to release.
          }
        }
        throw error;
      }
      try {
        const driver = createInternalSessionAdmissionDriver({
          preparedRuntime,
          sessionLockManager,
          io: input.io,
          ...(input.foregroundSpawner ? { foregroundSpawner: input.foregroundSpawner } : {}),
          ...(handoff ? { handoff } : {}),
          lockHeldSinceMonotonicMs,
        });
        return await launch(driver);
      } catch (error) {
        if (!(error instanceof StalePreparedRuntimeError)) throw error;
        if (attempt !== 0 || !input.reprepare) {
          throw new CliError(
            "per-session launch could not converge because runtime lifecycle state changed repeatedly; retry the command",
          );
        }
      } finally {
        try {
          sessionLockManager.close();
        } catch (error) {
          // A lock this frame lost or a manager still mid-reacquisition is a
          // fact worth printing, not a reason to hide the launch's own error.
          warn(error instanceof Error ? error.message : String(error));
        }
      }
      preparedRuntime = await input.reprepare();
    }
    throw new Error("per-session launch preparation retry bound was exceeded");
  } finally {
    // A re-prepared runtime whose handoff this frame never took (its own
    // attempt threw first) must not keep the lock past the launch.
    if (preparedRuntime !== input.preparedRuntime) disposeLaunchHandoff(preparedRuntime);
  }
}
