// The one seam between the CLI and a runtime backend (VM runtime plan, phase 6,
// decision D20). Commands reach the runtime only through `RuntimeBackend`,
// organized by operation, not by container or Compose call:
//
//   session    startSession, inspectActiveSessions
//   authority  setPolicy, setToken, removeToken, decide, clearDeny, audit, restart
//   observe    status, pending, proxyStatusFile, logs
//   lifecycle  up, stop, rebuild, destroy, resources, recover
//   ingress    forward, vnc, mcpCallback
//
// The Docker implementation (`backend-docker.ts`) wraps today's functions with
// no change in behaviour. The VM implementation (`../vm/vm-backend.ts`) runs
// every operation over the project daemon and the VM code; it never falls
// back to the Docker code (review S2).
//
// The backend comes from the host environment only (`RUNFREE_BACKEND`, spec
// VM-SEL-1), never from a `.runfree/` file: project files are repo-controlled,
// and a repo must not pick or downgrade the user's sandbox. An unknown value
// refuses before any side effect, naming the accepted values (VM-SEL-2). It is
// a developer switch: a release build refuses the variable whenever it is set
// (VM-SEL-1, `dev-switches.ts`); unsetting it is the reclaim.

import type { ParsedGenerationStatus } from "@runfree/runtime-contracts/proxy-status";

import type { ControlActivationResult, activateApprovedControlsAfterMutation } from "../control/activation.ts";
import { DEV_SWITCHES_ENABLED } from "../dev-switches.ts";
import { CliError } from "../errors.ts";
import type { LogsInput } from "../runtime.ts";
import type { ApprovalsInput, ApproveInput } from "./approvals.ts";
import type { AuditInput, UpOptions } from "./audit.ts";
import { createVmRuntimeBackend } from "../vm/vm-backend.ts";
import { dockerRuntimeBackend } from "./backend-docker.ts";
import type { ForwardOptions } from "./forward.ts";
import type { HeadlessRunOptions } from "./headless-run.ts";
import type { McpAuthInput } from "./mcp-auth.ts";
import type { RecoveryItem } from "./recovery.ts";
import type { RebuildOptions } from "./sessions.ts";
import type { RuntimeContext, RuntimeIO } from "./types.ts";
import type { VncOptions } from "./vnc.ts";

export type SessionStartRequest =
  | Readonly<{
      mode: "interactive";
      context: RuntimeContext;
      io: RuntimeIO;
      /** Undefined, empty or `default` runs the configured default agent. */
      agent: string | undefined;
      options: { quiet: boolean; useApprovedPolicy?: boolean; verbose: boolean };
    }>
  | Readonly<{ mode: "headless"; context: RuntimeContext; io: RuntimeIO; agent: string; options: HeadlessRunOptions }>
  | Readonly<{ mode: "shell"; context: RuntimeContext; io: RuntimeIO; options: { verbose: boolean } }>
  /** `runfree resume`: relaunch one interrupted interactive session. */
  | Readonly<{
      mode: "resume";
      context: RuntimeContext;
      io: RuntimeIO;
      item: RecoveryItem;
      options: { quiet?: boolean; verbose?: boolean };
    }>;

/** `runfree logs proxy [--verbose]`: follow until interrupted. */
export type FollowLogsRequest = Readonly<{ kind: "follow"; context: RuntimeContext; io: RuntimeIO; input: LogsInput }>;
/** `runfree doctor`: the last `tail` proxy log lines. Runs inside an admin state. */
export type TailLogsRequest = Readonly<{ kind: "tail"; tail: number }>;
export type ProxyLogRead = { ok: true; logs: string } | { ok: false; message: string };

export type AuditRequest = AuditInput | Readonly<{ kind: "enable"; options: UpOptions }>;
export type PendingInput = Exclude<ApprovalsInput, { kind: "clear-deny" }>;
export type PolicyActivationOptions = Parameters<typeof activateApprovedControlsAfterMutation>[2];

/** The observed proxy a token write targets: the container id (Docker) or the proxy VM boot id with its confirmed generation (VM). */
export type CredentialRuntimeTarget = Readonly<{ id: string; controlGeneration?: string }>;

export type RuntimeBackend = {
  // session
  startSession(request: SessionStartRequest): Promise<number>;
  /** `runfree sessions`. */
  inspectActiveSessions(context: RuntimeContext, io: RuntimeIO): number | Promise<number>;

  // authority
  /** Apply the approved controls to the live proxy, if any. */
  setPolicy(context: RuntimeContext, io: RuntimeIO, options?: PolicyActivationOptions): Promise<ControlActivationResult>;
  /**
   * Write one proxy-managed token into the live proxy the sync observed
   * (CRED-3: the VM backend binds the write to that boot and generation).
   * Runs inside an admin state.
   */
  setToken(runtime: CredentialRuntimeTarget, name: string, value: string): void;
  /** Remove one proxy-managed token from the live proxy; never refused for its binding (CRED-4). Runs inside an admin state. */
  removeToken(runtime: CredentialRuntimeTarget, name: string): void;
  /** `runfree approve <id>`. */
  decide(input: ApproveInput, context: RuntimeContext, io: RuntimeIO): Promise<number>;
  /** `runfree approvals --clear-deny`. */
  clearDeny(context: RuntimeContext, io: RuntimeIO): Promise<number>;
  /** `runfree audit status|off|report`, and audit on after `runfree up --audit-network`. */
  audit(request: AuditRequest, context: RuntimeContext, io: RuntimeIO): number | Promise<number>;
  /**
   * `runfree runtime reload-policy [--force]`. Runs inside an admin state.
   * `runtimeContext` is read only by a backend that needs it (the Docker one
   * works from the admin state).
   */
  restart(options: { force: boolean }, runtimeContext: () => RuntimeContext): Promise<void>;

  // observe
  status(context: RuntimeContext, io: RuntimeIO, options: { verbose?: boolean }): number | Promise<number>;
  /** `runfree approvals [--watch]` and the hidden approver heartbeat. */
  pending(input: PendingInput, context: RuntimeContext, io: RuntimeIO): Promise<number>;
  /** The live proxy's request-proxy status file, or undefined when none is readable. May throw. */
  proxyStatusFile(context: RuntimeContext, io: RuntimeIO, file: "request-proxy"): ParsedGenerationStatus | undefined;
  logs(request: FollowLogsRequest): number | Promise<number>;
  logs(request: TailLogsRequest): ProxyLogRead;

  // lifecycle
  up(context: RuntimeContext, io: RuntimeIO, options: RebuildOptions): Promise<number>;
  stop(context: RuntimeContext, io: RuntimeIO, options: { force?: boolean }): Promise<number>;
  rebuild(context: RuntimeContext, io: RuntimeIO, options: RebuildOptions): Promise<number>;
  destroy(context: RuntimeContext, io: RuntimeIO, options: { force?: boolean }): Promise<number>;
  resources(context: RuntimeContext, io: RuntimeIO): number | Promise<number>;
  /** `runfree runtime recover [--retry]`. */
  recover(context: RuntimeContext, io: RuntimeIO, options: { retry: boolean }): Promise<number>;

  // ingress
  forward(options: ForwardOptions, context: RuntimeContext, io: RuntimeIO): number | Promise<number>;
  vnc(options: VncOptions, context: RuntimeContext, io: RuntimeIO): Promise<number>;
  /** `runfree mcp auth` and `runfree mcp enable --login`: the agent's own login in a session whose MCP OAuth callback reaches the host. */
  mcpCallback(input: McpAuthInput, context: RuntimeContext, io: RuntimeIO): Promise<number>;
};

export type RuntimeBackendOperation = keyof RuntimeBackend;

/** Every operation, once. The VM stub and its tests are built from this list. */
export const RUNTIME_BACKEND_OPERATIONS = [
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
] as const satisfies readonly RuntimeBackendOperation[];

// Compile-time proof that the list above names every operation.
type MissingOperation = Exclude<RuntimeBackendOperation, (typeof RUNTIME_BACKEND_OPERATIONS)[number]>;
const everyOperationListed: [MissingOperation] extends [never] ? true : MissingOperation = true;
void everyOperationListed;

export type RuntimeBackendName = "docker" | "vm";
export const RUNTIME_BACKEND_NAMES: readonly RuntimeBackendName[] = ["docker", "vm"];

/** VM-SEL-1: what a release build says when the developer switch is set. */
export const RELEASE_BUILD_BACKEND_REFUSAL = "RUNFREE_BACKEND is set, but it is a developer switch and this release build of runfree does not read it. "
  + "Unset RUNFREE_BACKEND, then run the command again.";

/**
 * The backend the host environment names. Unset or empty means `docker`.
 * Anything else refuses, naming the accepted values; the value is quoted with
 * its control characters escaped. A release build (`devSwitches` false)
 * refuses the variable whenever it is set, even to an empty value.
 */
export function parseRuntimeBackendName(env: NodeJS.ProcessEnv, devSwitches: boolean = DEV_SWITCHES_ENABLED): RuntimeBackendName {
  const value = env.RUNFREE_BACKEND;
  if (!devSwitches) {
    if (value === undefined) return "docker";
    throw new CliError(RELEASE_BUILD_BACKEND_REFUSAL);
  }
  if (value === undefined || value === "") return "docker";
  if (value === "docker" || value === "vm") return value;
  const shown = JSON.stringify(value.length > 64 ? `${value.slice(0, 64)}…` : value);
  throw new CliError(`RUNFREE_BACKEND must be ${RUNTIME_BACKEND_NAMES.join(" or ")}, not ${shown}; unset it to use the Docker backend`);
}

export function vmBackendNotBuiltMessage(operation: RuntimeBackendOperation | "deps"): string {
  return `the VM backend is not built yet: it cannot run ${operation}. `
    + "Unset RUNFREE_BACKEND or set RUNFREE_BACKEND=docker to use the Docker backend.";
}

export { createVmRuntimeBackend } from "../vm/vm-backend.ts";

export function createRuntimeBackend(name: RuntimeBackendName): RuntimeBackend {
  return name === "vm" ? createVmRuntimeBackend() : dockerRuntimeBackend;
}

let selectedBackend: RuntimeBackend | undefined;
let selectedBackendName: RuntimeBackendName | undefined;

/**
 * Picks the backend for this process from the host environment. The CLI entry
 * calls it before any command runs, so an unknown value refuses before any
 * side effect.
 */
export function selectRuntimeBackend(env: NodeJS.ProcessEnv): RuntimeBackend {
  const name = parseRuntimeBackendName(env);
  selectedBackend = createRuntimeBackend(name);
  selectedBackendName = name;
  return selectedBackend;
}

/** The name of the backend `runtimeBackend()` returns (`runfree doctor` prints the VM host checks for `vm`). */
export function runtimeBackendName(): RuntimeBackendName {
  if (selectedBackendName === undefined) runtimeBackend();
  return selectedBackendName as RuntimeBackendName;
}

/**
 * The backend every runtime operation goes through. Selected from the host
 * environment on first use when the CLI entry has not selected it.
 */
export function runtimeBackend(): RuntimeBackend {
  return selectedBackend ?? selectRuntimeBackend(process.env);
}
