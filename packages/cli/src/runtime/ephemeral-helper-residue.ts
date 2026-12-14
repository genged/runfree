// Ephemeral-helper residue: a label sweep at every lifecycle-lock acquisition.
//
// An ephemeral helper runs the project's untrusted agent image under the
// lifecycle lock. A helper whose `docker run` client timed out, was killed, or
// whose CLI crashed can outlive the call: `--rm` never fires for a container
// that was created but never started. A lingering helper holds a reserved
// address and blocks later probes. This module removes such helpers.
//
// Why a label sweep is enough: helpers run only while the project lifecycle
// lock is held. So when a holder observes this project's helpers, none of them
// belongs to a live run — each one is residue, or this holder's own failed run.
// The sweep selects by the project-id and helper-role labels together. Every
// container Runfree creates sets both explicitly (session agents, forwarders,
// the proxy, helpers), and an explicit `--label` overrides an inherited image
// LABEL, so an untrusted project image cannot make a session look like a
// helper. Only a Docker-socket holder can mint these labels on another
// container; the Docker daemon is trusted and the agent has no socket.
//
// Docker decides, not a host file. Every lock span that can run a helper
// sweeps at acquisition, whatever earlier runs recorded, and a run that did not
// exit cleanly sweeps again before it returns. Earlier releases gated the
// acquisition sweep on a host marker with a late-create window; a helper
// created after that window was never reclaimed and wedged session admission.
// Such markers are deleted on sight.
//
// Late create: a client killed with its create request in flight can leave the
// daemon to create the helper after this run's sweep found none. With its
// client dead and no socket in the agent, nothing can start it: it stays an
// inert `created` container, which session admission ignores, until the next
// lock holder's acquisition sweep removes it. If only the CLI process died,
// its orphaned `docker run` client has no timeout and can still start the
// helper between sweeps; that helper is an unadmitted source the firewall
// drops, and a later deny probe that needs its address fails closed.
//
// Accepted residuals: a Docker-socket holder can mint the helper labels on a
// container the sweep then removes; two Runfree state roots (a development
// setup, or two users on one Docker daemon) driving the same project path do
// not share the lock, so one can sweep the other's running helper, which then
// fails that run closed.

import fs from "node:fs";
import path from "node:path";

import { CliError } from "../errors.ts";
import { remedy } from "../remedies.ts";
import { projectEphemeralHelperFilters } from "./container-inventory.ts";
import { createDockerClient, type DockerClient } from "./docker-client.ts";
import { filterValues } from "./docker.ts";
import { RuntimeObservationError, type RuntimeFailureKind } from "./observation-failure.ts";
import type { ProjectLifecycleLock } from "./sessions.ts";
import type { RuntimeIO } from "./types.ts";

/** The acquisition marker of earlier releases; removed on sight, never trusted. */
export const LEGACY_HELPER_MARKER_FILE = "helpers-pending.json";
/** Per-run records from earlier releases; removed on sight, never trusted. */
export const LEGACY_HELPER_RUNS_DIRECTORY = "helper-runs";
const CONTAINER_ID_PATTERN = /^[a-f0-9]{64}$/u;

// Fixed per-call bounds. They are never budgeted: removal must be able to run
// after the lifecycle budget is spent.
const LIST_TIMEOUT_MS = 2_000;
const REMOVE_TIMEOUT_MS = 10_000;
const DEFAULT_POLL_DEADLINE_MS = 3_000;
const POLL_INTERVAL_MS = 200;
const MAX_BUFFER = 1024 * 1024;

/**
 * What a helper run needs from its caller: the held lifecycle lock, the
 * unbudgeted IO used for removal, and the host-owned project state dir.
 */
export type EphemeralHelperFence = Readonly<{
  lifecycleLock: Pick<ProjectLifecycleLock, "assertHeld">;
  containmentIO: Pick<RuntimeIO, "capture">;
  stateDir: string;
  /** Docker client environment for the sweep calls. */
  dockerEnv?: NodeJS.ProcessEnv;
}>;

export type HelperSweepOptions = Readonly<{
  /** How long the post-rm absence re-check may poll. */
  pollDeadlineMs?: number;
  sleep?: (milliseconds: number) => void;
  now?: () => number;
}>;

/** Removal of a helper could not be proven; the next lock holder sweeps again. */
export class EphemeralHelperUnconfirmedError extends CliError {
  /** The failure kind of the helper run's own error, when it was an observation failure. */
  readonly failureKind?: RuntimeFailureKind;

  constructor(message: string, options: { cause?: unknown } = {}) {
    super(message);
    this.name = "EphemeralHelperUnconfirmedError";
    if (options.cause !== undefined) (this as { cause?: unknown }).cause = options.cause;
    if (options.cause instanceof RuntimeObservationError) this.failureKind = options.cause.evidence.kind;
  }

  /**
   * The same refusal, caused by the helper run's own failure (for example a
   * spent lifecycle budget) rather than by the sweep, so the original error
   * and its failure kind reach the caller.
   */
  withRunFailure(runFailure: unknown): EphemeralHelperUnconfirmedError {
    const detail = runFailure instanceof Error ? runFailure.message : String(runFailure);
    return new EphemeralHelperUnconfirmedError(`${this.message}; the helper run itself failed: ${detail}`, { cause: runFailure });
  }
}

function unconfirmed(reason: string, cause?: unknown): EphemeralHelperUnconfirmedError {
  return new EphemeralHelperUnconfirmedError(
    `ephemeral helpers could not be confirmed removed (${reason}); `
      + `run \`${remedy.up()}\` to retry, or \`${remedy.destroyForce()}\` to reset the project`,
    { cause },
  );
}

export function legacyHelperMarkerPath(stateDir: string): string {
  return path.join(stateDir, LEGACY_HELPER_MARKER_FILE);
}

export function legacyHelperRunsRoot(stateDir: string): string {
  return path.join(stateDir, LEGACY_HELPER_RUNS_DIRECTORY);
}

/** Deletes the host records of earlier releases. `rmSync` unlinks a symlink rather than following it. */
function removeLegacyHelperRecords(stateDir: string): void {
  fs.rmSync(legacyHelperMarkerPath(stateDir), { recursive: true, force: true });
  fs.rmSync(legacyHelperRunsRoot(stateDir), { recursive: true, force: true });
}

/** One fenced Docker client call: asserted held, run, asserted held again. */
type FencedDockerCall = <T>(call: (client: DockerClient) => T) => T;

function fencedDockerCall(fence: EphemeralHelperFence): FencedDockerCall {
  const client = createDockerClient(fence.containmentIO, { env: fence.dockerEnv, killSignal: "SIGKILL", maxBuffer: MAX_BUFFER });
  return (call) => {
    fence.lifecycleLock.assertHeld();
    const result = call(client);
    fence.lifecycleLock.assertHeld();
    return result;
  };
}

class ListingUnavailable extends Error {}

function listProjectHelpers(call: FencedDockerCall, projectId: string, timeout = LIST_TIMEOUT_MS): string[] {
  const listing = call((client) => client.listContainers({
    all: true,
    quiet: true,
    noTrunc: true,
    filters: filterValues(projectEphemeralHelperFilters(projectId)),
  }, { timeout }));
  // A failed, timed-out, or killed listing is not an answer: an empty stdout
  // from it never proves absence (the spawn maps each to a non-zero status).
  // Stderr alone does not refuse: a Docker CLI that always prints a warning
  // would otherwise wedge every sweep. The stdout is validated id by id.
  if (listing.status !== 0) throw new ListingUnavailable("the helper listing is unavailable");
  const ids = [...new Set(listing.stdout.split(/\s+/u).filter(Boolean))];
  if (ids.some((id) => !CONTAINER_ID_PATTERN.test(id))) throw new Error("the helper listing returned a non-id line");
  return ids;
}

function sleepSync(milliseconds: number): void {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, milliseconds);
}

/**
 * Removes every container carrying this project's id and the helper role, and
 * returns how many it found. Only an observed empty listing is success; the
 * absence is polled (bounded) because Docker's own `--rm` can race the removal.
 */
export function sweepProjectHelpers(
  fence: EphemeralHelperFence,
  projectId: string,
  options: HelperSweepOptions = {},
): number {
  const call = fencedDockerCall(fence);
  try {
    const found = listProjectHelpers(call, projectId);
    if (found.length === 0) return 0;
    call((client) => client.removeContainers(found, { force: true }, { timeout: REMOVE_TIMEOUT_MS }));
    const now = options.now ?? (() => performance.now());
    const sleep = options.sleep ?? sleepSync;
    const deadline = now() + (options.pollDeadlineMs ?? DEFAULT_POLL_DEADLINE_MS);
    for (;;) {
      const remaining = deadline - now();
      let left: string[] | undefined;
      try {
        left = listProjectHelpers(call, projectId, Math.min(LIST_TIMEOUT_MS, Math.max(250, remaining)));
      } catch (error) {
        if (!(error instanceof ListingUnavailable)) throw error;
      }
      if (left?.length === 0) return found.length;
      if (now() >= deadline) {
        throw new Error(left === undefined ? "the helper listing is unavailable" : `${left.length} helper(s) still present after rm`);
      }
      sleep(Math.min(POLL_INTERVAL_MS, Math.max(1, deadline - now())));
    }
  } catch (error) {
    if (error instanceof EphemeralHelperUnconfirmedError) throw error;
    throw unconfirmed(error instanceof Error ? error.message : String(error), error);
  }
}

/**
 * Settles one run in the process that spawned it. A clean exit means `--rm`
 * already removed the container, so no Docker call is made. Anything else is
 * swept and confirmed; a sweep that cannot be confirmed throws.
 */
export function settleHelperRun(
  fence: EphemeralHelperFence,
  projectId: string,
  outcome: Readonly<{ clean: boolean }>,
  options: HelperSweepOptions = {},
): void {
  if (!outcome.clean) sweepProjectHelpers(fence, projectId, options);
  fence.lifecycleLock.assertHeld();
}

/**
 * Run by every lock holder at acquisition, before its first helper or
 * admission: one filtered listing when nothing is left, a confirmed removal
 * otherwise. It is never skipped on host state, because no host record can
 * prove that an orphaned client created nothing since it was written.
 */
export function reclaimHelperResidue(
  fence: EphemeralHelperFence,
  projectId: string,
  options: HelperSweepOptions = {},
): { swept: number } {
  fence.lifecycleLock.assertHeld();
  removeLegacyHelperRecords(fence.stateDir);
  return { swept: sweepProjectHelpers(fence, projectId, options) };
}

/** Destroy's reset: every project container is already gone. */
export function removeHelperState(stateDir: string): void {
  removeLegacyHelperRecords(stateDir);
}
