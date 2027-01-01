// `policy apply`: replaces the whole project layer with what a host file says,
// in one desired-policy transaction.
//
//   file ─▶ plan (next project layer, every refusal) ─▶ one write ─▶ one
//   approval ─▶ the caller activates once
//
// What the file cannot name (direct tokens, host services, the project write
// default, and a direct rule's classification fields) is kept and reported, so
// a whole-layer replace never drops something the caller could not have listed.

import {
  canonicalDesiredNetworkPolicy,
  serviceHostRuleGitPushFits,
  serviceHostRuleNarrowingIssues,
  validateDesiredNetworkPolicy,
  withRequiredDesiredNetworkPolicyVersion,
  type DesiredNetworkPolicyJson,
  type DesiredServiceEntry,
} from "@runfree/runtime-contracts/desired-network-policy";
import type { RequestPolicyJson } from "@runfree/runtime-contracts/network-policy";
import { JsonCommandError } from "../json-output.ts";
import { remedy } from "../remedies.ts";
import type { RuntimeContext, RuntimeIO } from "../runtime/types.ts";
import { readApprovedNetworkPolicy } from "./approvals.ts";
import type { DesiredPolicyCandidate } from "./candidates.ts";
import { compileDesiredPolicies, sameControlValue } from "./compiler.ts";
import { withDesiredPolicyTransaction, type DesiredPolicyPlan } from "./desired-policy-transaction.ts";
import { hostRuleProviders, ownValue, serviceRuleFor, serviceSettingFor } from "./host-rule-owner.ts";
import type { ProjectPolicyInput } from "./project-policy-input.ts";
import {
  assertNoOtherLayerTokenConflict,
  otherLayerDirectRuleWarnings,
  transferDirectTokens,
  weakerHostWriteSettingWarnings,
} from "./service-mutation.ts";

type ListedChanges = { added: string[]; removed: string[]; updated: string[] };

export type ProjectPolicyPlan = DesiredPolicyPlan & {
  hosts: ListedChanges;
  /** Parts of the layer the file cannot name, left as they were. */
  kept: {
    hostServices: string[];
    /** Hosts whose direct rule keeps fields that only classify requests. */
    requestClassification: string[];
    tokens: string[];
    writeApproval?: string;
  };
  notices: string[];
  services: ListedChanges;
  warnings: string[];
};

export type ProjectPolicyApplyResult = Omit<ProjectPolicyPlan, "policy"> & { projectDigest: string };

const EMPTY_POLICY: DesiredNetworkPolicyJson = { version: 2, hosts: [] };

function invalid(message: string): JsonCommandError {
  return new JsonCommandError("invalid-input", message);
}

function listedChanges<T>(before: ReadonlyMap<string, T>, after: ReadonlyMap<string, T>): ListedChanges {
  const names = (map: ReadonlyMap<string, T>) => [...map.keys()].sort();
  return {
    added: names(after).filter((name) => !before.has(name)),
    removed: names(before).filter((name) => !after.has(name)),
    updated: names(after).filter((name) => before.has(name) && !sameControlValue(before.get(name), after.get(name))),
  };
}

function hostEntries(policy: DesiredNetworkPolicyJson): Map<string, RequestPolicyJson | null> {
  return new Map(policy.hosts.map((host) => [host, ownValue(policy.requests, host) ?? null]));
}

/** The fields of a direct rule that the file cannot state: they say how to classify a request. */
function classificationFields(rule: RequestPolicyJson | undefined): RequestPolicyJson {
  return {
    ...(rule?.gitPush === "write" ? { gitPush: rule.gitPush } : {}),
    ...(rule?.graphql ? { graphql: rule.graphql } : {}),
    ...(rule?.readPathPrefixes ? { readPathPrefixes: rule.readPathPrefixes } : {}),
    ...(rule?.writePathPrefixes ? { writePathPrefixes: rule.writePathPrefixes } : {}),
  };
}

function entryWithHostRules(id: string, planned: DesiredServiceEntry, input: ProjectPolicyInput): DesiredServiceEntry {
  const entry = structuredClone(planned);
  const hostRules = input.services.get(id)?.hostRules ?? {};
  for (const [host, hostRule] of Object.entries(hostRules)) {
    const field = `services.${id}.hostRules.${host}`;
    if (!entry.resolved.hosts.includes(host)) throw invalid(`${field}: service ${id} does not allow this host`);
    const serviceRule = ownValue(entry.resolved.requests, host);
    if (!serviceHostRuleGitPushFits(serviceRule, hostRule)) {
      throw invalid(`${field}.gitPush: service ${id} has no git handling for this host; use methods or writeAction`);
    }
    const narrowing = serviceHostRuleNarrowingIssues(serviceRule, hostRule);
    if (narrowing.length > 0) throw invalid(`${field} can only narrow the service's own rule: ${narrowing.join("; ")}`);
  }
  if (Object.keys(hostRules).length > 0) entry.selection = { ...entry.selection, hostRules: structuredClone(hostRules) };
  return entry;
}

/**
 * Pure: the next project layer. `local` is the approved checkout-local layer,
 * which this command never edits but the proxy enforces beside it.
 */
export function planProjectPolicy(
  current: DesiredNetworkPolicyJson,
  local: DesiredNetworkPolicyJson,
  input: ProjectPolicyInput,
  entries: ReadonlyMap<string, DesiredServiceEntry>,
): ProjectPolicyPlan {
  const before = validateDesiredNetworkPolicy(current);
  const warnings: string[] = [];
  const notices: string[] = [];
  const services: Record<string, DesiredServiceEntry> = {};
  for (const id of [...input.services.keys()].sort()) {
    const planned = entries.get(id);
    if (!planned) throw new Error(`service ${id} was not resolved before the policy plan`);
    services[id] = entryWithHostRules(id, planned, input);
  }
  const { requests: _requests, services: _services, ...rest } = structuredClone(before);
  const policy: DesiredNetworkPolicyJson = {
    ...rest,
    hosts: [...input.hosts.keys()].sort(),
    ...(Object.keys(services).length > 0 ? { services } : {}),
  };

  const requests: Record<string, RequestPolicyJson> = {};
  const requestClassification: string[] = [];
  for (const host of policy.hosts) {
    const rule = input.hosts.get(host);
    const owner = hostRuleProviders({ local, project: policy }, host)
      .find((provider) => serviceRuleFor(provider, host) !== undefined || serviceSettingFor(provider, host) !== undefined);
    // A direct rule would replace the whole service rule, the service's
    // request classification included.
    if (owner) {
      if (rule) {
        throw invalid(owner.layer === "project"
          ? `hosts.${host}.rules: service ${owner.id} sets the rule for this host; use services.${owner.id}.hostRules.${host}`
          : `hosts.${host}.rules: service ${owner.id} in the checkout-local policy sets the rule for this host; change it with: ${
            remedy.hostRules(host)} --local`);
      }
      continue;
    }
    const classification = classificationFields(ownValue(before.requests, host));
    if (Object.keys(classification).length > 0) requestClassification.push(host);
    const next = { ...classification, ...rule };
    if (Object.keys(next).length > 0) requests[host] = next;
  }
  if (Object.keys(requests).length > 0) policy.requests = requests;

  for (const [id, entry] of Object.entries(services)) {
    notices.push(...transferDirectTokens(policy, { entry, id, layer: "project" }));
    assertNoOtherLayerTokenConflict({ entry, id }, [local], "local");
  }
  // The file cannot list a token, so it must not strand one either.
  const allowed = new Set([...policy.hosts, ...local.hosts,
    ...[...Object.values(services), ...Object.values(local.services ?? {})].flatMap((entry) => entry.resolved.hosts)]);
  for (const [name, token] of Object.entries(policy.tokens ?? {})) {
    for (const { host } of token.credentials) {
      if (allowed.has(host)) continue;
      throw invalid(`credential ${name} is sent to ${host}, which the file does not allow; list the host, or remove the link first with: ${
        remedy.credentialUnlink(name, host)}`);
    }
  }

  let validated: DesiredNetworkPolicyJson;
  let compiled: ReturnType<typeof compileDesiredPolicies>;
  try {
    validated = validateDesiredNetworkPolicy(withRequiredDesiredNetworkPolicyVersion(policy));
    compiled = compileDesiredPolicies({ project: validated, local });
  } catch (error) {
    throw invalid(`the file does not give a usable policy: ${error instanceof Error ? error.message : String(error)}`);
  }

  const serviceChanges = listedChanges(new Map(Object.entries(before.services ?? {})), new Map(Object.entries(validated.services ?? {})));
  const hostChanges = listedChanges(hostEntries(before), hostEntries(validated));
  for (const [id, entry] of Object.entries(validated.services ?? {})) {
    warnings.push(...weakerHostWriteSettingWarnings(id, entry.selection?.hostRules ?? {}, entry));
    if (ownValue(local.services, id)) {
      warnings.push(`service ${id} in the checkout-local policy replaces the project entry; remove it with: ${remedy.serviceDisable(id, { local: true })}`);
      continue;
    }
    warnings.push(...otherLayerDirectRuleWarnings(id, local, "local", entry));
  }
  for (const id of serviceChanges.removed) {
    if (ownValue(local.services, id)) {
      warnings.push(`service ${id} is still enabled in the checkout-local policy; disable it with: ${remedy.serviceDisable(id, { local: true })}`);
    }
  }
  for (const host of hostChanges.removed) {
    const origins = ownValue(compiled.provenance.hosts, host) ?? [];
    if (!compiled.policy.hosts.includes(host)) continue;
    const owners = origins.filter((origin) => origin.startsWith("service:")).map((origin) => origin.slice("service:".length));
    warnings.push(owners.length > 0
      ? `${host} is still allowed by service ${owners.sort().join(", ")}`
      : `${host} is still allowed by the checkout-local policy`);
  }
  for (const [host, rule] of Object.entries(validated.requests ?? {})) {
    if (!sameControlValue(ownValue(compiled.policy.requests, host), rule)) {
      warnings.push(`the checkout-local policy replaces the rule for ${host}; clear it with: ${remedy.hostRulesClear(host, { local: true })}`);
    }
  }

  return {
    changed: canonicalDesiredNetworkPolicy(validated) !== canonicalDesiredNetworkPolicy(before),
    hosts: hostChanges,
    kept: {
      hostServices: Object.keys(validated.hostServices ?? {}).sort(),
      requestClassification,
      tokens: Object.keys(validated.tokens ?? {}).sort(),
      ...(validated.writeApproval === undefined ? {} : { writeApproval: validated.writeApproval }),
    },
    notices,
    policy: validated,
    services: serviceChanges,
    warnings,
  };
}

export type ProjectPolicyApplyHostState = {
  /** Runs under the lock with the layer about to be replaced. */
  assertServicesUsable: (enabled: ReadonlySet<string>) => void;
  beforeWrite: (
    before: Pick<DesiredPolicyCandidate, "local" | "project">,
    next: Pick<DesiredPolicyCandidate, "local" | "project">,
  ) => undefined | (() => void);
  withWriteLock: <T>(action: () => T) => T;
};

/** The services either approved layer enables. */
export function approvedServiceIds(context: RuntimeContext): Set<string> {
  return new Set((["network-project", "network-local"] as const).flatMap((subject) =>
    Object.keys(readApprovedNetworkPolicy(context.projectRoot, context.project, subject)?.services ?? {})));
}

/** One desired write and one approval, or neither. */
export async function applyProjectPolicy(
  context: RuntimeContext,
  io: RuntimeIO,
  input: ProjectPolicyInput,
  entries: ReadonlyMap<string, DesiredServiceEntry>,
  hostState: ProjectPolicyApplyHostState,
): Promise<ProjectPolicyApplyResult> {
  // Only approved content counts for the other layer: its file may hold an
  // agent edit, which the proxy does not enforce either.
  const approvedLocal = () => readApprovedNetworkPolicy(context.projectRoot, context.project, "network-local") ?? EMPTY_POLICY;
  return withDesiredPolicyTransaction<ProjectPolicyPlan, ProjectPolicyApplyResult>(context, io, {
    approvalSubject: { driftSubject: "project desired policy", layer: "project", missingBaseSubject: "project policy" },
    beforeWrite: (before, planned) => {
      const local = approvedLocal();
      return hostState.beforeWrite({ local, project: before.project }, { local, project: planned.policy });
    },
    plan: (before) => {
      hostState.assertServicesUsable(approvedServiceIds(context));
      return planProjectPolicy(before.project, approvedLocal(), input, entries);
    },
    result: ({ candidate, plan: { policy: _policy, ...plan } }) => ({ ...plan, projectDigest: candidate.projectSubject.digest }),
    reuseSelectionWhenUnchanged: { missingSelectionMessage: "the project policy approval disappeared during an unchanged apply" },
    transactionNoun: "policy",
    withWriteLock: hostState.withWriteLock,
    writeSubject: "project policy write",
  });
}
