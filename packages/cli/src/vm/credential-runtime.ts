// Token sync on the VM backend, CLI side (VM runtime plan WP6.3 decisions,
// spec VM-PD-3 `status`/`setToken`, CRED-3, CRED-4, SEC-17, review S11).
//
//   observe   projectd `status` ─▶ proxy state, boot id, the control generation
//             the request proxy confirmed, and the token names projectd pushed
//             into this proxy boot (the held-token evidence: the secrets
//             folder is not readable over the control channel, SEC-4)
//   push      projectd `setToken {name, data, bootId, controlGeneration}`: the
//             runtime the sync observed; projectd and the proxy VM refuse it
//             before the write when either changed (CRED-3)
//   remove    projectd `setToken {name, data: null}`: never refused for its
//             binding, a revoke must not be (CRED-4)
//
// Admin code is synchronous, so each call runs this CLI's hidden one-shot
// `runtime projectd-call` with the request on its stdin, never in argv or
// env (plan D-3, S11). It never starts a daemon.

import fs from "node:fs";

import { isTokenName } from "@runfree/runtime-contracts/network-policy";
import { BOOT_ID_PATTERN, CONTROL_GENERATION_PATTERN } from "@runfree/runtime-contracts/vm-control";

import { CliError } from "../errors.ts";
import { projectHash } from "../project-identity.ts";
import { currentRunfreeSelfInvocation } from "../self-invocation.ts";
import { type ProjectdReply, projectdRequestSync, type SyncSpawn } from "./projectd/client.ts";
import { projectdPaths } from "./projectd/state.ts";

export type VmCredentialDeps = Readonly<{
  /** False when no daemon socket exists (no daemon runs; nothing is spawned). */
  daemonPresent(): boolean;
  /** One request to the running daemon; throws when the call itself failed. */
  call(request: Readonly<Record<string, unknown>> & { op: string }): ProjectdReply;
}>;

export type VmProxyObservation =
  | Readonly<{ kind: "not-running" }>
  /** `timedOut`: the call was cut at its time bound, so it proves nothing. */
  | Readonly<{ kind: "unreachable"; reason: string; timedOut?: true }>
  | Readonly<{ kind: "ready"; bootId: string; controlGeneration: string; tokens: ReadonlySet<string> }>;

/** The observed runtime a token write is bound to (CRED-3). */
export type VmTokenTarget = Readonly<{ id: string; controlGeneration?: string }>;

class ProjectdCallTimedOut extends CliError {}

/**
 * Deps for one project. `spawnSync` is the caller's bounded spawn (admin code
 * cuts every call at its time budget); `env` is the environment the one-shot
 * runs with (it finds the daemon's folder from `XDG_STATE_HOME`).
 */
export function vmCredentialDeps(input: Readonly<{ projectRoot: string; env: NodeJS.ProcessEnv; spawnSync: SyncSpawn }>): VmCredentialDeps {
  const hash = projectHash(input.projectRoot);
  const paths = projectdPaths(hash, input.env);
  return {
    daemonPresent: () => fs.existsSync(paths.socket),
    call: (request) => {
      let timedOut = false;
      const spawn: SyncSpawn = (command, args, options) => {
        const result = input.spawnSync(command, args, { ...options, env: input.env });
        if ((result.error as NodeJS.ErrnoException | undefined)?.code === "ETIMEDOUT") timedOut = true;
        return result;
      };
      try {
        return projectdRequestSync({ hash, self: currentRunfreeSelfInvocation(), request }, spawn);
      } catch (error) {
        if (timedOut) throw new ProjectdCallTimedOut(`the project daemon call was cut at its time bound: ${(error as Error).message}`);
        throw error;
      }
    },
  };
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The proxy VM as a token sync sees it. Throws only what is not a daemon transport failure (review L3). */
export function observeVmProxy(deps: VmCredentialDeps): VmProxyObservation {
  if (!deps.daemonPresent()) return { kind: "not-running" };
  let reply: ProjectdReply;
  try {
    reply = deps.call({ op: "status" });
  } catch (error) {
    // Transport failures are CliErrors. Anything else (a spent sync budget's
    // TokenSyncDeferredError, a signalled child) is the caller's to handle.
    if (!(error instanceof CliError)) throw error;
    return { kind: "unreachable", reason: error instanceof Error ? error.message : String(error), ...(error instanceof ProjectdCallTimedOut ? { timedOut: true as const } : {}) };
  }
  if (!reply.ok) return { kind: "unreachable", reason: `the project daemon refused status: ${String(reply.message)}` };
  const { proxy, tokens } = reply as Record<string, unknown>;
  if (!isObject(proxy) || typeof proxy.state !== "string") return { kind: "unreachable", reason: "the project daemon sent a malformed status reply" };
  if (proxy.state !== "ready") return { kind: "not-running" };
  const { bootId, controlGeneration } = proxy;
  if (typeof bootId !== "string" || !BOOT_ID_PATTERN.test(bootId)
    || typeof controlGeneration !== "string" || !CONTROL_GENERATION_PATTERN.test(controlGeneration)
    || !Array.isArray(tokens) || !tokens.every((name) => typeof name === "string" && isTokenName(name))) {
    return { kind: "unreachable", reason: "the project daemon sent a malformed status reply" };
  }
  return { kind: "ready", bootId, controlGeneration, tokens: new Set(tokens as string[]) };
}

/** Pushes one token into the observed proxy boot; refused before the write when the binding is incomplete. */
export function pushVmToken(deps: VmCredentialDeps, target: VmTokenTarget, name: string, value: string): void {
  if (!isTokenName(name)) throw new CliError(`refusing to push a token with a bad name ${JSON.stringify(name.slice(0, 64))}`);
  if (!BOOT_ID_PATTERN.test(target.id) || target.controlGeneration === undefined || !CONTROL_GENERATION_PATTERN.test(target.controlGeneration)) {
    throw new CliError("refusing to push a token without the proxy boot id and control plane generation it was checked against (CRED-3)");
  }
  const reply = deps.call({ op: "setToken", name, data: value, bootId: target.id, controlGeneration: target.controlGeneration });
  // The message never carries the value: projectd's messages never echo request data.
  if (!reply.ok) throw new CliError(`the proxy VM refused the ${name} token write (${String(reply.code)}): ${String(reply.message)}`);
}

/** Removes one token from the running proxy VM; unbound (a revoke is never refused for its binding). */
export function removeVmToken(deps: VmCredentialDeps, name: string): void {
  if (!isTokenName(name)) throw new CliError(`refusing to remove a token with a bad name ${JSON.stringify(name.slice(0, 64))}`);
  const reply = deps.call({ op: "setToken", name, data: null });
  if (!reply.ok) throw new CliError(`the proxy VM refused to remove the ${name} token (${String(reply.code)}): ${String(reply.message)}`);
}
