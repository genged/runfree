// The `policy apply` input file: what it may say, and where it may come from.
//
// The file states the full project layer, so applying it is an approval. It
// must therefore come from the host user: a file the agent can write would let
// the agent approve its own network access. The agent can write the project
// directory, its state under the Runfree state root, and, for a linked
// worktree, the repository's common Git directory.

import fs from "node:fs";
import path from "node:path";

import type { DesiredServiceHostRule } from "@runfree/runtime-contracts/desired-network-policy";
import { isReservedRunfreeHostname } from "@runfree/runtime-contracts/host-services";
import {
  HTTP_METHODS,
  isHttpMethod,
  isWriteAction,
  normalizeHostname,
  normalizePathPrefix,
  WRITE_ACTIONS,
} from "@runfree/runtime-contracts/network-policy";
import { JsonCommandError } from "../json-output.ts";
import { runfreeStateRoot } from "../paths.ts";
import { classifyGitRepository, readPersistedGitLayoutPlan } from "../runtime/git-layout.ts";
import type { RuntimeContext } from "../runtime/types.ts";
import { isPathInsideByRealpath } from "../safe-fs.ts";
import { assertAllowedKeys, readBoundedRegularFile } from "../strict-primitives.ts";
import { parseStrictJson } from "./strict-json.ts";

export const PROJECT_POLICY_INPUT_VERSION = 1;
const MAX_INPUT_BYTES = 1024 * 1024;

export type ProjectPolicyServiceInput = {
  hostRules: Record<string, DesiredServiceHostRule>;
  skippedHosts: string[];
  writeMode?: "allow-write" | "read-only";
};

/** The whole project layer, as the host user wants it. */
export type ProjectPolicyInput = {
  /** Every directly allowed host, with its rule when it has one. */
  hosts: Map<string, DesiredServiceHostRule | undefined>;
  services: Map<string, ProjectPolicyServiceInput>;
};

function invalid(message: string): JsonCommandError {
  return new JsonCommandError("invalid-input", message);
}

function record(value: unknown, label: string, allowed?: readonly string[]): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw invalid(`${label} must be an object`);
  const fields = value as Record<string, unknown>;
  if (allowed) {
    try {
      assertAllowedKeys(fields, allowed, label);
    } catch (error) {
      throw invalid(error instanceof Error ? error.message : String(error));
    }
  }
  return fields;
}

function strings(value: unknown, label: string): string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) throw invalid(`${label} must be a list of strings`);
  return value as string[];
}

function hostname(value: string, label: string): string {
  let host: string;
  try {
    host = normalizeHostname(value);
  } catch (error) {
    throw invalid(`${label}: ${JSON.stringify(value)}: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (isReservedRunfreeHostname(host)) throw invalid(`${label}: ${host} uses the reserved runfree.internal suffix`);
  return host;
}

function rule(value: unknown, label: string): DesiredServiceHostRule {
  const fields = record(value, label, ["gitPush", "methods", "pathPrefixes", "writeAction"]);
  const result: DesiredServiceHostRule = {};
  if (fields.methods !== undefined) {
    const methods = strings(fields.methods, `${label}.methods`).map((method) => method.toUpperCase());
    if (methods.length === 0 || !methods.every(isHttpMethod)) {
      throw invalid(`${label}.methods must name at least one of: ${HTTP_METHODS.join(", ")}`);
    }
    result.methods = HTTP_METHODS.filter((method) => methods.includes(method));
  }
  if (fields.pathPrefixes !== undefined) {
    const prefixes = strings(fields.pathPrefixes, `${label}.pathPrefixes`).map((prefix) => {
      try {
        return normalizePathPrefix(prefix);
      } catch (error) {
        throw invalid(`${label}.pathPrefixes: ${JSON.stringify(prefix)}: ${error instanceof Error ? error.message : String(error)}`);
      }
    });
    if (prefixes.length === 0) throw invalid(`${label}.pathPrefixes must name at least one path`);
    result.pathPrefixes = Array.from(new Set(prefixes)).sort();
  }
  if (fields.writeAction !== undefined) {
    if (typeof fields.writeAction !== "string" || !isWriteAction(fields.writeAction)) {
      throw invalid(`${label}.writeAction must be one of: ${WRITE_ACTIONS.join(", ")}`);
    }
    result.writeAction = fields.writeAction;
  }
  if (fields.gitPush !== undefined) {
    if (fields.gitPush !== "deny") throw invalid(`${label}.gitPush must be "deny"`);
    result.gitPush = "deny";
  }
  // An empty rule restricts nothing; the user may think that it does.
  if (Object.keys(result).length === 0) throw invalid(`${label} sets no rule; leave it out to set none`);
  return result;
}

function setOnce<T>(map: Map<string, T>, key: string, value: T, label: string): void {
  if (map.has(key)) throw invalid(`${label} lists ${key} more than once`);
  map.set(key, value);
}

function serviceInput(value: unknown, label: string): ProjectPolicyServiceInput {
  const fields = record(value, label, ["hostRules", "skippedHosts", "writeMode"]);
  const { writeMode } = fields;
  if (writeMode !== undefined && writeMode !== "read-only" && writeMode !== "allow-write") {
    throw invalid(`${label}.writeMode must be "read-only" or "allow-write"`);
  }
  const hostRules = new Map<string, DesiredServiceHostRule>();
  for (const [name, hostRule] of Object.entries(record(fields.hostRules ?? {}, `${label}.hostRules`))) {
    const host = hostname(name, `${label}.hostRules`);
    setOnce(hostRules, host, rule(hostRule, `${label}.hostRules.${host}`), `${label}.hostRules`);
  }
  const skippedHosts = strings(fields.skippedHosts ?? [], `${label}.skippedHosts`)
    .map((host) => hostname(host, `${label}.skippedHosts`));
  return {
    hostRules: Object.fromEntries(hostRules),
    skippedHosts: Array.from(new Set(skippedHosts)).sort(),
    ...(writeMode === undefined ? {} : { writeMode }),
  };
}

export function parseProjectPolicyInput(source: string): ProjectPolicyInput {
  let parsed: unknown;
  try {
    parsed = parseStrictJson(source);
  } catch (error) {
    throw invalid(error instanceof Error ? error.message : String(error));
  }
  const fields = record(parsed, "the policy file", ["hosts", "services", "version"]);
  if (fields.version !== PROJECT_POLICY_INPUT_VERSION) throw invalid(`version must be ${PROJECT_POLICY_INPUT_VERSION}`);
  // Both are required: leaving one out would remove everything it covers.
  for (const key of ["hosts", "services"]) {
    if (fields[key] === undefined) throw invalid(`${key} is required; use {} to remove every entry`);
  }
  const services: ProjectPolicyInput["services"] = new Map();
  for (const [name, value] of Object.entries(record(fields.services, "services"))) {
    const id = name.toLowerCase();
    if (!/^[a-z][a-z0-9-]{0,63}$/.test(id)) throw invalid(`services: ${JSON.stringify(name)} is not a service id`);
    setOnce(services, id, serviceInput(value, `services.${id}`), "services");
  }
  const hosts: ProjectPolicyInput["hosts"] = new Map();
  for (const [name, value] of Object.entries(record(fields.hosts, "hosts"))) {
    const host = hostname(name, "hosts");
    const entry = record(value, `hosts.${host}`, ["rules"]);
    setOnce(hosts, host, entry.rules === undefined ? undefined : rule(entry.rules, `hosts.${host}.rules`), "hosts");
  }
  return { hosts, services };
}

/** Directories that the agent of this project can write, and where that comes from. */
function agentWritableRoots(context: RuntimeContext): Array<{ directory: string; what: string }> {
  const roots = [
    { directory: context.projectRoot, what: "the project directory" },
    { directory: runfreeStateRoot(context.env), what: "Runfree's state directory" },
  ];
  const shape = classifyGitRepository(context.projectRoot);
  const plan = readPersistedGitLayoutPlan(context);
  const git = [
    ...(shape.kind === "relative-linked" ? [shape.details.gitCommonDir] : []),
    ...(plan?.kind === "relative-linked" ? [plan.hostGitCommonDir] : []),
  ];
  return [...roots, ...git.map((directory) => ({ directory, what: "the repository's shared Git directory" }))];
}

/** Reads the file named on the command line, refusing one the agent can write. */
export function readProjectPolicyInput(context: RuntimeContext, filePath: string, cwd: string): ProjectPolicyInput {
  const named = path.resolve(cwd, filePath);
  let real: string;
  try {
    real = path.join(fs.realpathSync(path.dirname(named)), path.basename(named));
  } catch {
    throw invalid(`${filePath}: no such file`);
  }
  for (const { directory, what } of agentWritableRoots(context)) {
    if (isPathInsideByRealpath(directory, named) || isPathInsideByRealpath(directory, real)) {
      throw new JsonCommandError(
        "input-location",
        `${filePath} is inside ${what}, which the agent can write; keep the policy file outside it`,
      );
    }
  }
  let read: ReturnType<typeof readBoundedRegularFile>;
  try {
    read = readBoundedRegularFile(real, {
      maxBytes: MAX_INPUT_BYTES,
      sizeRecheck: "exact",
      notFileMessage: () => `${filePath} must be a regular file with one link, not a symlink, and at most ${MAX_INPUT_BYTES} bytes`,
      changedMessage: () => `${filePath} changed while it was read; run the command again`,
    });
  } catch (error) {
    throw invalid(error instanceof Error ? error.message : String(error));
  }
  if (!read) throw invalid(`${filePath}: no such file`);
  return parseProjectPolicyInput(read.source);
}
