// Shared live support for warm launches beside live peer sessions.
//
// A warm launch beside peers is judged by `warm-peer-proof.ts` under the held
// lifecycle lock. The tranches that prove it live need the same three pieces:
// peers that stay up beside the launch under test, requests sampled from
// those peers for the whole time the launch runs (their service must never
// drop), and a Docker shim that changes the world at an exact point inside
// the launch (after its peer judgement, before the effect the case is about).
// Kept here once so the copies in four tranches cannot drift apart.

import { DOCKER_LINK_ENV } from "../../../packages/cli/src/runtime/docker-link.ts";
import childProcess from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import { servedSessionFiles, startRunfree, type AsyncCliRun } from "./attached-support.ts";
import { composeProjectName, composeServiceContainerId, containerAddressOnNetwork, docker, internalNetworkId } from "./docker.ts";
import { describeOutput, MANAGED_HELD_RELATIVE_PATH, MANAGED_HOLD_RELATIVE_PATH, type LiveFixture } from "./fixture.ts";
import { milliseconds, sessionContainers, timing } from "./launch-timing-support.ts";
import { answeredByUpstream, curlProbeCommand, parseProbeAnswer } from "./proxy-answer.ts";

/** How long a held peer may take to reach a running session container. */
export const HELD_PEER_START_TIMEOUT_MS = 180_000;

export type HeldPeer = Readonly<{ container: string; run: AsyncCliRun }>;

async function waitFor<T>(probe: () => T | undefined, timeoutMs: number, label: string): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = probe();
    if (value !== undefined) return value;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error(`timed out waiting for ${label}`);
}

/** The project's lifecycle lock directory (`sessions.ts` `projectLifecycleLockPath`). */
export function lifecycleLockPath(fixture: LiveFixture): string {
  const result = fixture.runfree(["project-id"]);
  const projectId = result.stdout.trim();
  if (result.status !== 0 || !/^[a-f0-9]{12}$/u.test(projectId)) throw new Error(`could not read the project id: ${describeOutput(result.output)}`);
  return path.join(fixture.env.XDG_STATE_HOME as string, "runfree", "projects", projectId, "runtime-lifecycle.lock");
}

function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

function processGroupOf(pid: number): number | undefined {
  const result = childProcess.spawnSync("ps", ["-o", "pgid=", "-p", String(pid)], { encoding: "utf8" });
  const group = Number(result.stdout.trim());
  return result.status === 0 && Number.isSafeInteger(group) && group > 0 ? group : undefined;
}

/**
 * Whether a live process holds the lifecycle lock; with `group`, only a
 * holder in that process group counts. A lock directory whose PID is dead (a
 * killed owner's) is not held: the next launch reclaims it. A directory
 * being created or removed reads as held until its PID file says otherwise.
 */
export function lifecycleLockHeld(lockPath: string, group?: number): boolean {
  if (!fs.existsSync(lockPath)) return false;
  let pid: number;
  try {
    pid = Number.parseInt(fs.readFileSync(path.join(lockPath, "pid"), "utf8").trim(), 10);
  } catch {
    return fs.existsSync(lockPath);
  }
  if (!Number.isSafeInteger(pid) || pid < 1) return true;
  if (!processAlive(pid)) return false;
  if (group === undefined) return true;
  const holderGroup = processGroupOf(pid);
  return holderGroup === undefined ? processAlive(pid) : holderGroup === group;
}

/** Waits until no live process (in `group`, when given) holds the lifecycle lock. */
export async function waitForLifecycleLockFree(fixture: LiveFixture, label: string, group?: number, timeoutMs = 60_000): Promise<void> {
  const lockPath = lifecycleLockPath(fixture);
  await waitFor(() => (lifecycleLockHeld(lockPath, group) ? undefined : true), timeoutMs, label);
}

/**
 * Stops a peer owner's whole process group at a moment it holds no lifecycle
 * lock. Stopped first, then checked: a stopped group cannot take the lock, so
 * the observation cannot go stale. Held: let it run and try again.
 */
export async function stopGroupOutsideLifecycleLock(fixture: LiveFixture, group: number, timeoutMs = 60_000): Promise<void> {
  const lockPath = lifecycleLockPath(fixture);
  await waitFor(() => {
    process.kill(-group, "SIGSTOP");
    if (!lifecycleLockHeld(lockPath, group)) return true;
    process.kill(-group, "SIGCONT");
    return undefined;
  }, timeoutMs, "the peer owner to stop while it holds no lifecycle lock");
}

/**
 * Whether the proxy serves a current (wall-clock active) session file for
 * `container`. Resolved on every call: a launch may recreate the proxy.
 */
function sessionFileCurrent(fixture: LiveFixture, container: string): boolean {
  const project = composeProjectName(fixture);
  const address = containerAddressOnNetwork(container, internalNetworkId(project));
  return servedSessionFiles(composeServiceContainerId(project, "proxy")).some((file) => file.sourceIp === address && file.wallActive === true);
}

/**
 * Starts `count` `claude` sessions on a fixture whose Claude stand-in honors
 * the managed hold marker, one at a time, each held up by that marker. The
 * marker is left in place; a caller that then launches a one-shot session
 * removes it first. That is safe only once every peer's stand-in has read the
 * marker: it reads it once, at its own start, which comes after the session
 * entry and so after the container is already running. Each peer therefore
 * counts as started only when its stand-in has acknowledged the hold, and
 * as settled (returned) only when its owner holds no lifecycle lock and the
 * proxy serves its current session file: the next step (a launch judging it,
 * a SIGKILL or SIGSTOP of its owner) then meets a peer in one known state, not
 * one still finishing its own start. `settle: false` returns at the
 * acknowledgement, for a case that kills the owner wherever its start is.
 *
 * All or nothing: when one peer cannot start, the peers this call already
 * started, and the failed launch itself, are ended before the error is
 * raised. A caller only learns about peers this function returns, so a peer
 * left running here would outlive the test and surface as unexplained session
 * residue in its cleanup check instead of as this failure. The error carries
 * the failed launch's own output, which is the only record of why it ended.
 */
export async function startHeldPeers(
  fixture: LiveFixture,
  count: number,
  extraEnv: NodeJS.ProcessEnv = {},
  options: Readonly<{ settle?: boolean }> = {},
): Promise<HeldPeer[]> {
  const settle = options.settle ?? true;
  const holdMarker = path.join(fixture.projectRoot, MANAGED_HOLD_RELATIVE_PATH);
  fs.mkdirSync(path.dirname(holdMarker), { recursive: true });
  fs.writeFileSync(holdMarker, "");
  const peers: HeldPeer[] = [];
  const lockPath = settle ? lifecycleLockPath(fixture) : "";
  for (let index = 0; index < count; index += 1) {
    const before = new Set(sessionContainers(fixture));
    const run = startRunfree(fixture, ["claude"], extraEnv);
    let ended: string | undefined;
    void run.completion.then(
      (result) => {
        // Timeline lines (`RUNFREE_TIMINGS=1`) fill the kept tail; the cause of an
        // early exit is in the other lines.
        const reasons = result.output.split("\n").filter((line) => !line.includes(" timing: timeline ")).join("\n");
        ended = `status ${String(result.status)}: ${describeOutput(reasons, 4000)}`;
      },
      (error: unknown) => { ended = `spawn error: ${String(error)}`; },
    );
    let container: string | undefined;
    try {
      container = await waitFor(() => {
        if (ended !== undefined) throw new Error(`held peer ${index} ended before its session started (${ended})`);
        const id = sessionContainers(fixture).find((candidate) => !before.has(candidate));
        if (!id) return undefined;
        const state = docker(["inspect", "-f", "{{.State.Running}}", id]);
        return state.status === 0 && state.stdout.trim() === "true" ? id : undefined;
      }, HELD_PEER_START_TIMEOUT_MS, `held peer ${index}`);
      const started = container;
      await waitFor(() => {
        if (ended !== undefined) throw new Error(`held peer ${index} ended before its stand-in acknowledged the hold (${ended})`);
        return heldAcknowledged(fixture, started) ? true : undefined;
      }, HELD_PEER_START_TIMEOUT_MS, `held peer ${index}'s hold acknowledgement`);
      if (settle) {
        await waitFor(() => {
          if (ended !== undefined) throw new Error(`held peer ${index} ended before it settled (${ended})`);
          if (run.pid !== undefined && lifecycleLockHeld(lockPath, run.pid)) return undefined;
          return sessionFileCurrent(fixture, started) ? true : undefined;
        }, HELD_PEER_START_TIMEOUT_MS, `held peer ${index} to settle (its owner off the lifecycle lock, its session file current)`);
      }
    } catch (error) {
      if (container === undefined && ended === undefined) run.cancel();
      await endHeldPeers(container === undefined ? peers : [...peers, Object.freeze({ container, run })]);
      if (container === undefined) await run.completion.catch(() => undefined);
      throw error;
    }
    peers.push(Object.freeze({ container, run }));
  }
  return peers;
}

export type HeldLaunches = Readonly<{ runs: readonly AsyncCliRun[]; containers: readonly string[] }>;

/**
 * Starts `count` held `claude` launches at the same moment, so they contend
 * for the lifecycle lock, and waits until each has a running session whose
 * stand-in acknowledged the hold. Held rather than one-shot: a one-shot
 * session can end while a concurrent launch is still starting beside it, and
 * that launch's restore step then meets a stopped peer container (a separate,
 * known gap). Which container belongs to which launch is not tracked; end
 * them together with `endHeldLaunches`.
 */
export async function startConcurrentHeldLaunches(
  fixture: LiveFixture,
  count: number,
  extraEnv: NodeJS.ProcessEnv = {},
): Promise<HeldLaunches> {
  const holdMarker = path.join(fixture.projectRoot, MANAGED_HOLD_RELATIVE_PATH);
  fs.mkdirSync(path.dirname(holdMarker), { recursive: true });
  fs.writeFileSync(holdMarker, "");
  const before = new Set(sessionContainers(fixture));
  const runs = Array.from({ length: count }, () => startRunfree(fixture, ["claude"], extraEnv));
  const exited: Array<string | undefined> = runs.map(() => undefined);
  runs.forEach((run, index) => {
    void run.completion.then(
      (result) => { exited[index] = `status ${String(result.status)}: ${describeOutput(result.output, 4000)}`; },
      (error: unknown) => { exited[index] = `spawn error: ${String(error)}`; },
    );
  });
  const containers = await waitFor(() => {
    const ended = exited.findIndex((detail) => detail !== undefined);
    if (ended !== -1) throw new Error(`concurrent held launch ${ended} ended before its session was held (${exited[ended] ?? ""})`);
    const held = sessionContainers(fixture).filter((id) => !before.has(id) && heldAcknowledged(fixture, id));
    return held.length >= count ? held : undefined;
  }, HELD_PEER_START_TIMEOUT_MS, `${count} concurrent held launches`);
  return Object.freeze({ runs: Object.freeze(runs), containers: Object.freeze(containers) });
}

/** Ends concurrent held launches the ordinary way and returns each launch's result, in start order. */
export async function endHeldLaunches(
  launches: HeldLaunches,
): Promise<ReadonlyArray<Readonly<{ status: number | null; output: string }>>> {
  for (const container of launches.containers) docker(["kill", container]);
  return Promise.all(launches.runs.map((run) => run.completion));
}

/** Whether the stand-in in `container` saw the hold marker and is staying up. */
function heldAcknowledged(fixture: LiveFixture, container: string): boolean {
  let acknowledged: string;
  try {
    acknowledged = fs.readFileSync(path.join(fixture.projectRoot, MANAGED_HELD_RELATIVE_PATH), "utf8");
  } catch {
    return false;
  }
  // A container's default hostname is its short (12-character) id.
  const hostname = container.slice(0, 12);
  return acknowledged.split("\n").some((line) => line.trim() === hostname);
}

/** Ends held peers the ordinary way (their agent dies) and waits for their owners to exit. */
export async function endHeldPeers(peers: readonly HeldPeer[]): Promise<void> {
  for (const peer of peers) docker(["kill", peer.container]);
  await Promise.allSettled(peers.map((peer) => peer.run.completion));
}

/** Removes the managed hold marker so the next `claude` launch is one-shot. */
export function releaseHoldMarker(fixture: LiveFixture): void {
  fs.rmSync(path.join(fixture.projectRoot, MANAGED_HOLD_RELATIVE_PATH), { force: true });
}

export type PeerRequestSample = Readonly<{ container: string; answered: boolean; detail: string }>;

export type PeerRequestSampler = Readonly<{
  /** Stops sampling after the round in flight and returns every sample. */
  stop: () => Promise<readonly PeerRequestSample[]>;
}>;

function dockerAsync(args: readonly string[], timeoutMs: number): Promise<Readonly<{ status: number; output: string }>> {
  return new Promise((resolve) => {
    childProcess.execFile("docker", [...args], { encoding: "utf8", timeout: timeoutMs, maxBuffer: 1024 * 1024 }, (error, stdout, stderr) => {
      const status = error ? (typeof error.code === "number" ? error.code : 1) : 0;
      resolve(Object.freeze({ status, output: `${stdout}${stderr}` }));
    });
  });
}

/**
 * Sends one request from every peer, round after round, until stopped,
 * without blocking the event loop the launch under test reports through. A
 * sample is answered only when the upstream answered it through the proxy:
 * a proxy denial, a dropped connection, or a timeout is a lost request.
 */
export function samplePeerRequests(containers: readonly string[], url: string, intervalMs = 500): PeerRequestSampler {
  let stopped = false;
  const samples: PeerRequestSample[] = [];
  const loop = (async () => {
    while (!stopped) {
      const round = await Promise.all(containers.map(async (container) => {
        const result = await dockerAsync(["exec", container, "zsh", "-lc", curlProbeCommand(url, { maxTimeSeconds: 15 })], 30_000);
        const answer = parseProbeAnswer(result.output);
        return Object.freeze({ container, answered: answeredByUpstream(answer), detail: describeOutput(result.output, 400) });
      }));
      samples.push(...round);
      await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
  })();
  return Object.freeze({
    stop: async () => {
      stopped = true;
      await loop;
      return samples;
    },
  });
}

/**
 * A `docker` on PATH that, once armed, runs one shell side effect the first
 * time it sees a matching argument, then forwards the command unchanged.
 *
 * `armOn` and `fireOn` are `case` patterns over single arguments. Arming is
 * what orders the side effect inside a launch: the warm proof's root batch
 * (whose script argument names `RUNFREE_FIREWALL_SECTION`) runs before the
 * peer judgement, so a side effect armed on it and fired on a later argument
 * lands after the stable observation it is meant to postdate. Nothing is
 * faked: every command, the fired one included, reaches the daemon. The side
 * effect runs in the shim's shell, where `$real_docker` names the real client.
 */
export function createDockerSideEffectShim(
  fixture: LiveFixture,
  options: Readonly<{ armOn: string; fireOn: string; sideEffect: string }>,
): Readonly<{ env: NodeJS.ProcessEnv; fired: () => boolean; dispose: () => void }> {
  for (const pattern of [options.armOn, options.fireOn]) {
    if (!/^[A-Za-z0-9_.*{}-]+$/u.test(pattern)) throw new Error(`unsafe Docker shim pattern: ${pattern}`);
  }
  const realDocker = childProcess
    .execFileSync("sh", ["-c", "command -v docker"], { env: fixture.env, encoding: "utf8" })
    .trim();
  if (!path.isAbsolute(realDocker)) throw new Error("the Docker side-effect shim requires an absolute Docker executable");
  const bin = fs.mkdtempSync(path.join(fixture.ownerRoot, "docker-side-effect."));
  const quote = (value: string): string => `'${value.replaceAll("'", "'\\''")}'`;
  const armedPath = path.join(bin, "armed");
  const firedPath = path.join(bin, "fired");
  fs.writeFileSync(
    path.join(bin, "docker"),
    `#!/bin/sh
# Live-fixture Docker shim. Not a production artifact: it runs one side effect
# at an ordered point inside a real launch and forwards every command.
armed=${quote(armedPath)}
fired=${quote(firedPath)}
real_docker=${quote(realDocker)}
if [ ! -f "$fired" ]; then
  for runfree_argument in "$@"; do
    case "$runfree_argument" in
      ${options.armOn}) : > "$armed" ;;
    esac
  done
  if [ -f "$armed" ]; then
    for runfree_argument in "$@"; do
      case "$runfree_argument" in
        ${options.fireOn})
          : > "$fired"
          ${options.sideEffect}
          break
          ;;
      esac
    done
  fi
fi
exec "$real_docker" "$@"
`,
    { mode: 0o755 },
  );
  return Object.freeze({
    // The shim watches for one exact argv, so this run starts a client per call.
    env: { PATH: `${bin}${path.delimiter}${fixture.env.PATH ?? ""}`, [DOCKER_LINK_ENV]: "0" },
    fired: () => fs.existsSync(firedPath),
    dispose: () => fs.rmSync(bin, { recursive: true, force: true }),
  });
}

/**
 * One launch's startup phases, separated the way the peer-scaling report
 * records them: validation, reconcile and restore, the lifecycle lock's hold,
 * the handoff and admission preflight, the wait for the agent to be useful,
 * and the exit path.
 */
export function warmPeerLaunchPhases(output: string): Readonly<Record<string, number | string | undefined>> {
  const lockHold = timing(output, "session-admission")
    .map((detail) => /^lifecycle-lock-hold-ms=(\d+)$/u.exec(detail)?.[1])
    .find((value) => value !== undefined);
  return Object.freeze({
    warmProof: timing(output, "validation:warm-proof").at(-1),
    warmPeer: timing(output, "validation:warm-peer").at(-1),
    warmProofCheckMs: milliseconds(output, "validation:warm-proof-check"),
    warmPeerCheckMs: milliseconds(output, "validation:warm-peer-check"),
    fullValidationMs: milliseconds(output, "runtime-validation"),
    reconcileMs: milliseconds(output, "startup:reconcile-sessions"),
    restore: timing(output, "startup:restore-sessions").at(-1),
    lockHoldMs: lockHold === undefined ? undefined : Number(lockHold),
    handoff: timing(output, "launch-handoff").at(-1),
    preflightMs: milliseconds(output, "admission:preflight"),
    awaitHandoffMs: milliseconds(output, "admission:await-handoff"),
    startupTotalMs: milliseconds(output, "startup-total"),
    teardownPath: timing(output, "teardown-path").at(-1),
  });
}
