import { CliError } from "../errors.ts";
import { projectHash } from "../project-identity.ts";
import { composeProjectName } from "../runtime/env.ts";
import { readSessionHostStatus } from "../runtime/session-host-status.ts";
import { classifySessionRecordLiveness } from "../runtime/session-record-liveness.ts";
import { peekSessionContainerRecordsV2 } from "../runtime/session-containers.ts";
import {
  sessionWarningLine,
  tryAcquireProjectLifecycleLockWithRetry,
} from "../runtime/sessions.ts";
import type { RuntimeContext, RuntimeIO } from "../runtime/types.ts";
import { migrateControlApprovalRecord } from "./approval-migration.ts";
import { remedy } from "../remedies.ts";
import { vmLiveSessions } from "../runtime/live-sessions.ts";

// A quiesce refusal names a domain condition (another lifecycle or control
// change is in progress, live sessions are running) with the operator's next
// step, so it is a CliError: rendered as a refusal, never as a stack trace.
export class ProjectQuiesceError extends CliError {
  constructor(message: string, options?: ErrorOptions) {
    super(message);
    if (options?.cause !== undefined) this.cause = options.cause;
    this.name = "ProjectQuiesceError";
  }
}

/** Another launch, teardown or control change holds the project lifecycle lock. */
export class ProjectLockBusyError extends ProjectQuiesceError {
  readonly code = "busy" as const;

  constructor() {
    super("another Runfree runtime lifecycle or control change is in progress");
    this.name = "ProjectLockBusyError";
  }
}

/**
 * The one quiesce refusal that names live per-session agents and nothing
 * else. A launch's control preparation tells it apart from every other
 * refusal: a peer launch's session that went live while this launch waited
 * means this launch joins the running generation instead of capturing.
 */
export class LivePerSessionAgentsError extends ProjectQuiesceError {
  constructor(message: string) {
    super(message);
    this.name = "LivePerSessionAgentsError";
  }
}

async function refuseLivePerSessionAgents(context: RuntimeContext, allowLiveSessions: boolean): Promise<void> {
  const projectId = projectHash(context.projectRoot);
  const peek = peekSessionContainerRecordsV2(context.project.paths.stateDir, {
    projectId,
    composeProject: composeProjectName(context.projectRoot),
  });
  // Unreadable lifecycle state is refused before any trusted project read even
  // for the live-capable mutations: an opt-in widens which sessions may run
  // beside the transaction, not what corrupt state the transaction tolerates.
  if (peek.unreadable > 0) {
    throw new ProjectQuiesceError("control change deferred because session-container lifecycle state is unreadable");
  }
  if (allowLiveSessions) return;
  const live = peek.records.filter((record) => record.state !== "revoking"
    && classifySessionRecordLiveness(record, {
      nowEpochMs: Date.now(),
      env: context.env,
      stamp: readSessionHostStatus(context.project.paths.stateDir, record.sessionId),
    }).kind === "live");
  if (live.length > 0) {
    const details = live.map((record) => `${sessionWarningLine({
      command: record.command,
      containerTty: "<session-container>",
      name: record.displayName,
      processCount: 1,
      sessionId: record.sessionId,
    })}, host pid ${record.hostPid}`);
    throw new LivePerSessionAgentsError(
      `control change deferred because ${live.length} active per-session agent${live.length === 1 ? " is" : "s are"} running:\n${
        details.map((detail) => `  ${detail}`).join("\n")
      }\nstop the named session${live.length === 1 ? "" : "s"}, then retry the control change`,
    );
  }
  // VM sessions live in the project daemon only (spec VM-PD-4a); one that
  // does not answer may still run sessions, so it refuses too (R-2).
  const vm = await vmLiveSessions(context);
  if (vm.kind === "live") {
    throw new LivePerSessionAgentsError(
      `control change deferred because ${vm.count} agent VM session${vm.count === 1 ? " is" : "s are"} running; `
        + "end the session" + (vm.count === 1 ? "" : "s") + ", then retry the control change",
    );
  }
  if (vm.kind === "unknown") {
    // Review L3: only a hung daemon is reclaimed by `stop --force`; an unsafe
    // `vm/` folder fails that command's own check too, and its message names
    // the fix (chmod, or remove it).
    throw new ProjectQuiesceError(vm.hung
      ? `control change deferred because the project daemon does not answer (${vm.reason}); stop it with \`${remedy.stop()} --force\`, then retry the control change`
      : `control change deferred because the project daemon's sessions could not be read: ${vm.reason}`);
  }

}

/**
 * Serializes a control transaction against runtime lifecycle work under the
 * project lifecycle lock. Session containers are never paused, inspected for
 * pause state, or resumed (A2 decision, 2026-09-01): the typed desired-policy
 * mutations carry their own agent-drift guarantee through the capture →
 * approved-base → atomic-write → re-read → content-addressed-approve chain,
 * so they may opt in to running beside live sessions. Every other caller —
 * lifecycle rebuild/destroy and the startup capture — keeps the default
 * refusal of live per-session agents.
 */
export async function withQuiescedProject<T>(
  context: RuntimeContext,
  _io: RuntimeIO,
  action: () => T | Promise<T>,
  options: {
    allowLiveSessions?: boolean;
    lifecycleLockRetry?: { attempts?: number; delayMs?: number };
  } = {},
): Promise<T> {
  const lock = await tryAcquireProjectLifecycleLockWithRetry(context, options.lifecycleLockRetry);
  if (!lock) throw new ProjectLockBusyError();
  try {
    await refuseLivePerSessionAgents(context, options.allowLiveSessions === true);
    // The one funnel every approvals writer crosses. Migration needs the
    // lifecycle lock and must not be a side effect of reading, so this prelude
    // is where it belongs: reaching any writer beyond this point implies the
    // record is already on the current schema.
    migrateControlApprovalRecord(context.projectRoot, context.project);
    return await action();
  } finally {
    lock.release();
  }
}
