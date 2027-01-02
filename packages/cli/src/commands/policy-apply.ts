// `runfree policy apply --from-file <file>`: one host file states the whole
// project layer; see control/project-policy-apply.ts for the transaction.

import { createAdminState } from "../admin/context.ts";
import { runAdminAction, setAgentEnvValues } from "../admin/admin-core.ts";
import { appliedServiceNeedsCredential, planAppliedService, serviceHostState } from "../admin/service-policy.ts";
import { activationReportLine } from "../control/activation-report.ts";
import type { ControlActivationResult } from "../control/activation.ts";
import {
  applyProjectPolicy,
  approvedServiceIds,
  type ProjectPolicyApplyResult,
} from "../control/project-policy-apply.ts";
import { readProjectPolicyInput } from "../control/project-policy-input.ts";
import {
  JsonCommandError,
  plainMessage,
  printJsonResult,
  withChildStdoutOnStderr,
  withJsonFailure,
  withStdoutOnStderr,
} from "../json-output.ts";
import { runtimeBackend } from "../runtime/backend.ts";
import { nodeRuntimeIO } from "../runtime.ts";
import type { RuntimeContext, RuntimeIO } from "../runtime/types.ts";
import type { RunfreeCommandContext } from "./context.ts";

/** Saved and approved, but the running proxy does not use it. */
export const POLICY_NOT_APPLIED_STATUS = 2;

export type PolicyApplyOutcome = Readonly<{
  activation: ControlActivationResult;
  result: ProjectPolicyApplyResult;
}>;

const CONTROL_CODES: Readonly<Record<string, string>> = {
  "approval-missing": "approval-missing",
  busy: "busy",
  "control-approval-unusable": "approval-unusable",
  "policy-drift": "policy-drift",
  "policy-unreadable": "policy-unreadable",
};

/** Names a refusal for programs. Nothing was written, unless a rollback failed. */
export function policyApplyRefusal(error: unknown): JsonCommandError {
  const message = error instanceof Error ? error.message : String(error);
  if (error instanceof AggregateError) {
    const details = error.errors.map((item) => item instanceof Error ? item.message : String(item));
    return new JsonCommandError("rollback-failed", [message, ...details].join("\n"), { cause: error, fields: { outcome: "failed" } });
  }
  const raw = typeof error === "object" && error !== null ? (error as { code?: unknown }).code : undefined;
  const code = error instanceof JsonCommandError
    ? error.code
    : typeof raw === "string" && Object.hasOwn(CONTROL_CODES, raw) ? CONTROL_CODES[raw] : "refused";
  return new JsonCommandError(code, message, { cause: error, fields: { outcome: "refused" } });
}

function resultFields(result: ProjectPolicyApplyResult): Record<string, unknown> {
  return {
    changed: result.changed,
    projectDigest: result.projectDigest,
    services: result.services,
    hosts: result.hosts,
    kept: result.kept,
    notices: result.notices.map(plainMessage),
    warnings: result.warnings.map(plainMessage),
  };
}

function notApplied(result: ProjectPolicyApplyResult, reason: string, cause?: unknown): JsonCommandError {
  return new JsonCommandError("not-applied", `the policy is saved, but the running proxy does not use it: ${reason}; run the same command again`, {
    cause,
    fields: { outcome: "not-applied", ...resultFields(result) },
    status: POLICY_NOT_APPLIED_STATUS,
  });
}

/**
 * Applies the file, then activates, also when nothing changed: the proxy may
 * still be behind an earlier apply. Runs inside an admin state.
 */
export async function runPolicyApply(
  runtime: RuntimeContext,
  io: RuntimeIO,
  filePath: string,
  cwd: string,
  setPolicy: (context: RuntimeContext, io: RuntimeIO) => Promise<ControlActivationResult> =
    (context, activationIo) => runtimeBackend().setPolicy(context, activationIo),
): Promise<PolicyApplyOutcome> {
  let result: ProjectPolicyApplyResult;
  try {
    const input = readProjectPolicyInput(runtime, filePath, cwd);
    const enabled = approvedServiceIds(runtime);
    const plans = [...input.services].map(([id, selection]) =>
      planAppliedService({ id, skippedHosts: selection.skippedHosts, writeMode: selection.writeMode }, enabled.has(id)));
    const parameterValues = Object.assign({}, ...plans.map((plan) => plan.parameterValues)) as Record<string, string>;
    const hostState = serviceHostState(undefined, () => {
      if (Object.keys(parameterValues).length > 0) setAgentEnvValues(parameterValues);
    });
    result = await applyProjectPolicy(runtime, io, input, new Map(plans.map((plan) => [plan.id, plan.entry])), {
      // Again under the lock: a concurrent disable takes the credential away.
      assertServicesUsable: (current) => {
        for (const { entry, id } of plans) {
          if (entry.resolved.oauth && !current.has(id)) throw appliedServiceNeedsCredential(id);
        }
      },
      beforeWrite: hostState.beforeWrite,
      withWriteLock: hostState.withWriteLock,
    });
  } catch (error) {
    throw policyApplyRefusal(error);
  }
  let activation: ControlActivationResult;
  try {
    activation = await setPolicy(runtime, io);
  } catch (error) {
    throw notApplied(result, error instanceof Error ? error.message : String(error), error);
  }
  if (activation.kind === "waiting") throw notApplied(result, activation.reason);
  return { activation, result };
}

export function policyApplyJson({ activation, result }: PolicyApplyOutcome): Record<string, unknown> {
  return {
    outcome: activation.kind === "converged" ? "live" : "saved",
    generation: "controlGeneration" in activation ? activation.controlGeneration : null,
    ...("reason" in activation ? { reason: plainMessage(activation.reason) } : {}),
    ...resultFields(result),
  };
}

function printApplied({ activation, result }: PolicyApplyOutcome): void {
  console.log(`project desired policy: ${result.changed ? "updated" : "unchanged"}`);
  for (const [noun, changes] of [["service", result.services], ["host", result.hosts]] as const) {
    for (const kind of ["added", "updated", "removed"] as const) {
      for (const name of changes[kind]) console.log(`  ${kind} ${noun} ${name}`);
    }
  }
  const kept = [...result.kept.tokens.map((name) => `credential ${name}`), ...result.kept.hostServices.map((name) => `host service ${name}`)];
  if (kept.length > 0) console.log(`kept, a policy file cannot state them: ${kept.join(", ")}`);
  for (const notice of result.notices) console.log(plainMessage(notice));
  for (const warning of result.warnings) console.error(`warning: ${plainMessage(warning)}`);
  console.log(`project digest: ${result.projectDigest}`);
  console.log(activationReportLine(activation));
}

export async function policyApplyCommand(context: RunfreeCommandContext, input: { file: string; json: boolean }): Promise<void> {
  await withJsonFailure(input.json, async () => {
    const io = input.json ? withChildStdoutOnStderr(nodeRuntimeIO) : nodeRuntimeIO;
    const apply = async (): Promise<PolicyApplyOutcome> => {
      let outcome: PolicyApplyOutcome | undefined;
      let state: ReturnType<typeof createAdminState>;
      try {
        state = createAdminState(context.adminContext());
      } catch (error) {
        throw policyApplyRefusal(error);
      }
      // `runPolicyApply` turns every refusal into a JsonCommandError, which
      // passes through the admin action instead of becoming an exit status.
      await runAdminAction(state, async () => {
        let runtime: RuntimeContext;
        try {
          runtime = context.runtimeContext();
        } catch (error) {
          throw policyApplyRefusal(error);
        }
        outcome = await runPolicyApply(runtime, io, input.file, context.invocationCwd);
      });
      if (!outcome) throw new Error("policy apply ended without a result");
      return outcome;
    };
    const outcome = input.json ? await withStdoutOnStderr(apply) : await apply();
    if (input.json) printJsonResult(policyApplyJson(outcome));
    else printApplied(outcome);
  });
}
