// Live proof for the sub-second launch plan, Phase B: launches beside live
// peers. The cases with no live peer are in `launch-latency.live.test.ts`;
// this is a separate file so the two halves run at the same time.
//
// Each judged launch runs the recording Claude stand-in one-shot with
// `RUNFREE_TIMINGS=1`, and the case reads the timing lines the CLI prints. The
// assertions are about which path a launch took, never about a time budget:
//
//   - a warm launch beside a held live peer takes the warm peer path (no full
//     validation, no restore) while the peer's requests keep being answered;
//     a peer whose session file lapsed while its owner was stopped (a host
//     sleep) is a miss that validates fully, and the warm path comes back once
//     the owner wakes (a peer whose owner died is the same miss, proved
//     against a really killed owner in `runtime.test.ts`);
//   - one session's exit while its credential watcher is mid-read stops that
//     read without touching the shared proxy credential: a peer session's
//     value, status, watcher, and requests to the credential's host carry on
//     (credential watcher cancellation).
//
// The peer-scaling case (extended) launches beside a few held peers and a
// churning stress step; `make test-runtime-stress` runs it at 10 peers and a
// larger stress count (`LAUNCH_PEER_COUNTS`), and writes each launch's
// validation, reconcile/restore, lock hold, handoff/preflight, readiness and
// exit phases to `LAUNCH_PEER_SCALING_REPORT` when set.

import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { CONSUMER_CONVERGENCE_TIMEOUT_MS, enforcedSessionSetIps, PEER_LOCK_LEASE_ENV, servedSessionFiles, servedSourceIps, startRunfree } from "./attached-support.ts";
import {
  composeProjectName,
  composeServiceContainerId,
  containerAddressOnNetwork,
  docker,
  dockerOrThrow,
  internalNetworkId,
} from "./docker.ts";
import {
  describeOutput,
  destroyLiveFixture,
  type LiveFixture,
  requireLiveRuntimeBackend,
  type LiveRuntimeBackend,
  forceCleanSessions,
  MANAGED_HOLD_RELATIVE_PATH,
  provisionSandboxFixture,
} from "./fixture.ts";
import {
  launchClaudeTimed,
  milliseconds,
  sessionContainers,
  timing,
} from "./launch-timing-support.ts";
import { answeredByUpstream, curlProbeCommand, parseProbeAnswer } from "./proxy-answer.ts";
import { liveTierSelected } from "./tiers.ts";
import {
  endHeldLaunches,
  endHeldPeers,
  releaseHoldMarker,
  samplePeerRequests,
  startConcurrentHeldLaunches,
  startHeldPeers,
  warmPeerLaunchPhases,
  type HeldLaunches,
  type HeldPeer,
} from "./warm-peer-support.ts";
import { LAUNCH_PEER_FULL_SCALE_ENV, LAUNCH_PEER_STRESS_ENV, launchPeerStress, readDockerMemoryBytes } from "./workers.ts";

// The fast paths are part of the trust boundary's proof (a warm launch must
// never skip what a changed runtime needs), so those cases are core; the
// peer-scaling case is a measurement and is extended.
const coreTest = liveTierSelected("core") ? test : test.skip;
const extendedTest = liveTierSelected("extended") ? test : test.skip;

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const PROVISION_TIMEOUT_MS = 30 * 60_000;
const TEST_TIMEOUT_MS = 15 * 60_000;

function requiredBackend(): LiveRuntimeBackend {
  return requireLiveRuntimeBackend("the launch latency peers tranche");
}

// The sandbox fixture's seeded credential and its host environment source.
const SHARED_CREDENTIAL = "sandbox-strip-probe";
const SHARED_CREDENTIAL_ENV = "RUNFREE_SANDBOX_STRIP_TOKEN";
const SHARED_CREDENTIAL_HOST = "raw.githubusercontent.com";
const PEER_PROBE_SOURCE = "live-peer-probe";
const PEER_PROBE_WAIT_MS = 120_000;
// The watcher's provider bound (TERM, 2 s grace, KILL, 1 s join), with margin.
const CANCELLATION_BOUND_MS = 8_000;

async function waitUntil<T>(probe: () => T | undefined, timeoutMs: number, label: string): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const value = probe();
    if (value !== undefined) return value;
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error(`timed out waiting for ${label}`);
}

// Waits for a launch's session container to run, failing at once with the
// launch's output if it exits first, and with its output so far on the timeout.
// Running, not only created: the credential watcher starts before the
// container, so a watcher's read does not show that the container runs.
async function waitForLaunchContainer(run: ReturnType<typeof startRunfree>, probe: () => string | undefined, label: string): Promise<string> {
  let ended: Readonly<{ status: number | null; output: string }> | undefined;
  void run.completion.then((result) => { ended = result; }, () => undefined);
  try {
    return await waitUntil(() => {
      const found = probe();
      if (found !== undefined && docker(["inspect", "-f", "{{.State.Running}}", found]).stdout.trim() === "true") return found;
      if (ended) throw new Error(`${label} exited ${ended.status} before its container ran: ${describeOutput(ended.output, 4000)}`);
      return undefined;
    }, PEER_PROBE_WAIT_MS, label);
  } catch (error) {
    if (ended) throw error;
    run.cancel();
    const { output } = await run.completion;
    throw new Error(`${error instanceof Error ? error.message : String(error)}: ${describeOutput(output, 4000)}`);
  }
}

function processGone(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return false;
  } catch {
    return true;
  }
}

// A host command source that answers with a fixed placeholder, except that a
// read by a credential watcher hangs while the hang file exists, unless that
// watcher is the one named in the skip file (the peer's). It records every
// watcher read as `<event> <watcher pid> <provider pid>`.
function writePeerProbeProvider(dir: string): string {
  const script = path.join(dir, "provider.sh");
  fs.writeFileSync(script, [
    "#!/bin/sh",
    `dir='${dir}'`,
    "case \"$(ps -o args= -p \"$PPID\" 2>/dev/null)\" in",
    "  *'credential sync --watch'*)",
    "    echo \"watch-start $PPID $$\" >> \"$dir/reads\"",
    "    if [ -f \"$dir/hang\" ] && [ \"$PPID\" != \"$(cat \"$dir/skip\" 2>/dev/null)\" ]; then",
    "      echo \"watch-hang $PPID $$\" >> \"$dir/reads\"",
    "      while :; do sleep 1; done",
    "    fi",
    "    echo \"watch-done $PPID $$\" >> \"$dir/reads\" ;;",
    "esac",
    "printf '%s\\n' 'live-peer-placeholder-not-a-token'",
    "",
  ].join("\n"), { mode: 0o755 });
  return script;
}

// What a missing watcher read leaves to go on: the provider's reads, the live
// watcher processes, and the end of each project's watcher log.
function watcherEvidence(fixture: LiveFixture, providerDir: string, peerWatcher: number): string {
  const readsFile = path.join(providerDir, "reads");
  const reads = fs.existsSync(readsFile) ? fs.readFileSync(readsFile, "utf8").trim() : "<none>";
  const ps = childProcess.spawnSync("ps", ["-axo", "pid=,ppid=,args="], { encoding: "utf8" });
  const watchers = (ps.stdout ?? "").split("\n").filter((line) => line.includes("credential sync --watch")).map((line) => line.trim());
  const projects = path.join(fixture.env.XDG_STATE_HOME ?? "", "runfree", "projects");
  const logs = (fs.existsSync(projects) ? fs.readdirSync(projects) : []).flatMap((id) => {
    const log = path.join(projects, id, "token-auto-refresh.log");
    return fs.existsSync(log) ? [`${id}: ${fs.readFileSync(log, "utf8").slice(-4000)}`] : [];
  });
  return describeOutput(
    `peer watcher ${peerWatcher}; reads: ${reads}; watcher processes: ${watchers.join(" | ") || "<none>"}; watcher logs: ${logs.join(" || ") || "<none>"}`,
    8000,
  );
}

function peerProbeReads(dir: string): Array<Readonly<{ event: string; watcher: number; provider: number }>> {
  const file = path.join(dir, "reads");
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, "utf8").split("\n").filter(Boolean).map((line) => {
    const [event, watcher, provider] = line.split(" ");
    return { event: event as string, watcher: Number(watcher), provider: Number(provider) };
  });
}

describe("launch latency beside live peers: sub-second launch plan Phase B", () => {
  let fixture: LiveFixture;

  beforeAll(() => {
    requiredBackend();
    fixture = provisionSandboxFixture(REPO_ROOT);
    fs.rmSync(path.join(fixture.projectRoot, MANAGED_HOLD_RELATIVE_PATH), { force: true });
    // Two launches: the first may still build or select, the second leaves a
    // full validation's warm proof and a completed cleanup stamp behind.
    launchClaudeTimed(fixture);
    launchClaudeTimed(fixture);
  }, PROVISION_TIMEOUT_MS);

  afterAll(() => {
    if (fixture) destroyLiveFixture(fixture, { keepHostState: process.env.TEST_RUNTIME_KEEP_PROJECT === "1" });
  }, PROVISION_TIMEOUT_MS);

  // Each case starts from a warm record (a launch with no session in the
  // registry; the setup's two launches leave the first one), holds
  // its peers with the managed hold marker, and releases the marker before the
  // judged launch so that launch is one-shot.
  coreTest("a warm launch beside a held live peer takes the warm peer path while the peer keeps being answered", async () => {
    let peers: HeldPeer[] = [];
    try {
      peers = await startHeldPeers(fixture, 1);
      releaseHoldMarker(fixture);
      // The peer's new lifecycle record changed the image-cleanup inputs, so
      // the first launch beside it runs that pass under the lock. Its cost
      // grows with the host's whole image store, not with anything the warm
      // peer path does, and it can spend the startup handoff allowance on its
      // own. This launch takes it; the judged launch below must skip it.
      launchClaudeTimed(fixture);
      const sampler = samplePeerRequests(peers.map((peer) => peer.container), `https://${SHARED_CREDENTIAL_HOST}/`);
      let launched: Readonly<{ status: number | null; output: string }>;
      try {
        launched = await startRunfree(fixture, ["claude"], { RUNFREE_TIMINGS: "1" }).completion;
      } finally {
        const samples = await sampler.stop();
        expect(samples.length, "no peer request was sampled during the launch").toBeGreaterThan(0);
        expect(samples.filter((sample) => !sample.answered), "a peer request was lost during the warm peer launch").toEqual([]);
      }
      expect(launched.status, describeOutput(launched.output, 4000)).toBe(0);
      expect(timing(launched.output, "validation:warm-peer"), describeOutput(launched.output)).toContain("match");
      // Neither the full validation nor the restore ran; the reconcile did.
      expect(milliseconds(launched.output, "runtime-validation")).toBeUndefined();
      expect(timing(launched.output, "startup:restore-sessions")).toContain("skipped warm-peer");
      expect(milliseconds(launched.output, "startup:reconcile-sessions")).toBeGreaterThanOrEqual(0);
      expect(timing(launched.output, "image-cleanup"), describeOutput(launched.output)).toContain("skipped inputs-unchanged");
      expect(timing(launched.output, "launch-handoff"), describeOutput(launched.output)).toContain("minted");
      for (const peer of peers) {
        expect(dockerOrThrow("peer state", ["inspect", "-f", "{{.State.Running}}", peer.container])).toBe("true");
      }
      // Both consumers serve exactly the peer again: the launch neither widened
      // the served set nor took the peer's address out of it.
      const project = composeProjectName(fixture);
      const proxyId = composeServiceContainerId(project, "proxy");
      const network = internalNetworkId(project);
      const expected = peers.map((peer) => containerAddressOnNetwork(peer.container, network)).sort();
      await waitUntil(() => (servedSourceIps(proxyId).join() === expected.join()
        && [...enforcedSessionSetIps(proxyId)].sort().join() === expected.join() ? true : undefined),
      CONSUMER_CONVERGENCE_TIMEOUT_MS, `both consumers to serve exactly ${expected.join(", ")}`);
    } finally {
      releaseHoldMarker(fixture);
      await endHeldPeers(peers);
      await forceCleanSessions(fixture);
    }
  }, TEST_TIMEOUT_MS);

  // Both launches are held, not one-shot: a one-shot session can end while the
  // other launch is still starting beside it, and that launch's full-path
  // restore then fails on the stopped peer container. That is a known gap of
  // its own, outside what this case proves.
  coreTest("concurrent launches beside a held live peer each succeed under the lock while the peer keeps being answered", async () => {
    let peers: HeldPeer[] = [];
    let launches: HeldLaunches | undefined;
    try {
      peers = await startHeldPeers(fixture, 1);
      const sampler = samplePeerRequests(peers.map((peer) => peer.container), `https://${SHARED_CREDENTIAL_HOST}/`);
      try {
        // Each launch counts as succeeded once its own session is running and held.
        launches = await startConcurrentHeldLaunches(fixture, 2, { RUNFREE_TIMINGS: "1" });
      } finally {
        const samples = await sampler.stop();
        expect(samples.filter((sample) => !sample.answered), "a peer request was lost during the concurrent launches").toEqual([]);
      }
      expect(launches.containers).toHaveLength(2);
      expect(dockerOrThrow("peer state", ["inspect", "-f", "{{.State.Running}}", (peers[0] as HeldPeer).container])).toBe("true");
      const launched = await endHeldLaunches(launches);
      launches = undefined;
      for (const run of launched) {
        // Each judged under its own hold: a match, or a miss that validated
        // fully.
        const verdict = timing(run.output, "validation:warm-peer").at(-1) ?? "";
        expect(verdict.startsWith("match") || verdict.startsWith("miss:"), describeOutput(run.output)).toBe(true);
        if (verdict.startsWith("miss:")) expect(milliseconds(run.output, "runtime-validation")).toBeGreaterThan(0);
      }
      expect(launched.some((run) => timing(run.output, "validation:warm-peer").at(-1) === "match"),
        "neither concurrent launch took the warm peer path").toBe(true);
    } finally {
      if (launches) await endHeldLaunches(launches);
      releaseHoldMarker(fixture);
      await endHeldPeers(peers);
      await forceCleanSessions(fixture);
    }
  }, TEST_TIMEOUT_MS);

  coreTest("a peer whose session file lapsed while its owner slept is a miss, and after it wakes the launch beside it is warm", async () => {
    const proxyId = composeServiceContainerId(composeProjectName(fixture), "proxy");
    let peers: HeldPeer[] = [];
    let stoppedOwner: number | undefined;
    try {
      // A short internal lease so the file lapses in seconds, and a fast heartbeat so it comes back promptly.
      peers = await startHeldPeers(fixture, 1, { ...PEER_LOCK_LEASE_ENV, RUNFREE_SESSION_HEARTBEAT_CADENCE_MS: "2000" });
      releaseHoldMarker(fixture);
      const [sleeper] = peers as [HeldPeer];
      const address = containerAddressOnNetwork(sleeper.container, internalNetworkId(composeProjectName(fixture)));
      const fileActive = (): boolean | undefined => servedSessionFiles(proxyId).find((file) => file.sourceIp === address)?.wallActive;
      if (sleeper.run.pid === undefined) throw new Error("the peer's owner has no pid");
      // The owner sleeps: it stops beating, and the proxy's own clock lapses its file.
      // Only the owner is stopped. An interactive session's credential watcher
      // shares its process group, and a watcher frozen while it holds the
      // control lock would refuse the launch below for a reason this test does
      // not prove.
      stoppedOwner = sleeper.run.pid;
      process.kill(stoppedOwner, "SIGSTOP");
      await waitUntil(() => (fileActive() !== true ? true : undefined), 120_000, "the sleeping peer's session file to lapse");
      const asleep = launchClaudeTimed(fixture);
      const verdict = timing(asleep.output, "validation:warm-peer").at(-1) ?? "";
      expect(["miss:peer-file-expired", "miss:peer-file-missing"], describeOutput(asleep.output)).toContain(verdict);
      expect(milliseconds(asleep.output, "runtime-validation")).toBeGreaterThan(0);
      // The owner wakes: it beats again and its file is current.
      process.kill(stoppedOwner, "SIGCONT");
      stoppedOwner = undefined;
      await waitUntil(() => (fileActive() === true ? true : undefined), 120_000, "the woken peer's session file to be current");
      // The asleep launch's reconcile may have found the lapsed file's peer
      // still owned, so it may or may not have recorded; one more full launch
      // at most, then the launch beside the woken peer is warm.
      const next = launchClaudeTimed(fixture);
      const awake = timing(next.output, "validation:warm-peer").at(-1) === "match" ? next : launchClaudeTimed(fixture);
      expect(timing(awake.output, "validation:warm-peer"), describeOutput(awake.output)).toContain("match");
      expect(dockerOrThrow("peer state", ["inspect", "-f", "{{.State.Running}}", sleeper.container])).toBe("true");
    } finally {
      if (stoppedOwner !== undefined) process.kill(stoppedOwner, "SIGCONT");
      releaseHoldMarker(fixture);
      await endHeldPeers(peers);
      await forceCleanSessions(fixture);
    }
  }, TEST_TIMEOUT_MS);

  // Todo 194. The owner is alive but cannot take the lock yet (here: suspended,
  // the same window as an agent that exits while another launch holds the
  // lock), and its container has stopped. Its record still says `attached`.
  // The launch beside it must be admitted, leave that container and record for
  // their owner, and the owner, once it runs again, must clean both up.
  coreTest("a live owner's stopped session container does not block the next launch, and its owner still cleans it up", async () => {
    let peers: HeldPeer[] = [];
    let stoppedOwner: number | undefined;
    try {
      peers = await startHeldPeers(fixture, 1);
      releaseHoldMarker(fixture);
      const [owner] = peers as [HeldPeer];
      if (owner.run.pid === undefined) throw new Error("the peer's owner has no pid");
      // Only the owner is stopped, as in the sleeping-owner case above.
      stoppedOwner = owner.run.pid;
      process.kill(stoppedOwner, "SIGSTOP");
      dockerOrThrow("stop the suspended owner's session container", ["kill", owner.container]);
      await waitUntil(() => (
        dockerOrThrow("owner container state", ["inspect", "-f", "{{.State.Running}}", owner.container]) === "false" ? true : undefined
      ), 60_000, "the owner's session container to stop");

      const beside = launchClaudeTimed(fixture);
      expect(describeOutput(beside.output)).not.toContain("reconciliation refused");
      // Left for its owner: admission neither removed the container nor took
      // over its teardown.
      expect(docker(["inspect", "-f", "{{.State.Running}}", owner.container]).stdout.trim()).toBe("false");

      process.kill(stoppedOwner, "SIGCONT");
      stoppedOwner = undefined;
      await owner.run.completion;
      expect(docker(["inspect", owner.container]).status, "the woken owner removes its stopped container").not.toBe(0);
      // Nothing is left behind for the next launch to refuse over.
      launchClaudeTimed(fixture);
    } finally {
      if (stoppedOwner !== undefined) process.kill(stoppedOwner, "SIGCONT");
      releaseHoldMarker(fixture);
      await endHeldPeers(peers);
      await forceCleanSessions(fixture);
    }
  }, TEST_TIMEOUT_MS);

  // The default steps are 10 peers and the stress count. Beside no peer and
  // beside one are the warm cases of `launch-latency.live.test.ts` and the
  // first case here; `LAUNCH_PEER_COUNTS=0,1,10` measures them for a report.
  // Not in the gate: that a launch beside peers takes the warm path is the
  // first two cases here, and the per-peer rules are `warm-peer-proof.test.ts`.
  // What this adds is how the cost grows with peers, which is a measurement.
  extendedTest("peer scaling: warm launches beside held peers, and a stress count with churn", async (context) => {
    const fullScale = process.env[LAUNCH_PEER_FULL_SCALE_ENV] === "1";
    if (!fullScale && process.env[LAUNCH_PEER_STRESS_ENV] === undefined) context.skip();
    const { stress, note } = launchPeerStress({
      configured: process.env[LAUNCH_PEER_STRESS_ENV],
      fullScale,
      dockerMemoryBytes: readDockerMemoryBytes,
    });
    // Written directly, like the suite's timing lines: console output from a live case is not shown.
    if (note) process.stderr.write(`${note}\n`);
    // A step larger than the stress count would hold more peers than memory allows.
    // The gate holds 3 steady peers and a churning step of 4, two launches
    // each: every launch is still judged beside live peers, and churn still
    // swaps a peer between launches. The scale run measures 10 and 24.
    const counts = (process.env.LAUNCH_PEER_COUNTS ?? (fullScale ? "10" : "3")).split(",").map(Number)
      .filter((count) => count <= stress).sort((left, right) => left - right);
    const runsPerCount = Number(process.env.LAUNCH_PEER_RUNS ?? (fullScale ? "3" : "2"));
    for (const value of [...counts, stress, runsPerCount]) expect(Number.isSafeInteger(value) && value >= 0).toBe(true);
    const samples: Array<Record<string, number | string | boolean | undefined>> = [];
    let peers: HeldPeer[] = [];
    let failure: unknown;
    try {
      for (const count of [...counts, Math.max(stress, ...counts)]) {
        const churn = count === stress && count > 0;
        if (peers.length < count) peers = [...peers, ...await startHeldPeers(fixture, count - peers.length)];
        releaseHoldMarker(fixture);
        for (let run = 0; run < runsPerCount; run += 1) {
          if (churn) {
            // One peer ends and another starts between launches.
            const [ended, ...rest] = peers as [HeldPeer, ...HeldPeer[]];
            await endHeldPeers([ended]);
            peers = [...rest, ...await startHeldPeers(fixture, 1)];
            releaseHoldMarker(fixture);
          }
          const startedAt = performance.now();
          const launched = launchClaudeTimed(fixture);
          samples.push({ peers: count, churn, run, wallMs: performance.now() - startedAt, ...warmPeerLaunchPhases(launched.output) });
        }
      }
    } catch (error) {
      failure = error;
    }
    // Cleanup runs on every path, as a `finally` would, but its residue check
    // never replaces the failure that caused the residue: that error, not a
    // residue report, says why the run stopped.
    const report = process.env.LAUNCH_PEER_SCALING_REPORT;
    if (report) fs.writeFileSync(report, `${JSON.stringify({ samples }, null, 2)}\n`);
    releaseHoldMarker(fixture);
    await endHeldPeers(peers);
    try {
      await forceCleanSessions(fixture);
    } catch (cleanupError) {
      if (failure === undefined) throw cleanupError;
      failure = new AggregateError([failure, cleanupError], `${failure instanceof Error ? failure.message : String(failure)}; cleanup also failed`);
    }
    if (failure !== undefined) throw failure;
    // Path assertions only; the timings are the report's. Beside steady peers
    // every launch is warm; with none, the warm-empty path is taken.
    for (const sample of samples.filter((candidate) => !candidate.churn)) {
      if (sample.peers === 0) expect(sample.warmProof, JSON.stringify(sample)).toBe("match");
      else expect(sample.warmPeer, JSON.stringify(sample)).toBe("match");
    }
  }, 4 * TEST_TIMEOUT_MS);

  // Last: it rebinds the shared credential's source for its duration, which
  // would turn the warm launches above into source re-reads.
  // No live fixture echoes a credentialed request's headers (the sandbox's
  // credential points at raw.githubusercontent.com, which does not), so the
  // peer's injected header itself is not observed: the case proves the value
  // the proxy injects is unchanged and that the peer's requests to that
  // destination are still admitted and answered upstream.
  coreTest("one session exits mid-read while a peer's held credential and its requests to the credential's host carry on", async () => {
    const providerDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-live-peer-probe.")));
    const provider = writePeerProbeProvider(providerDir);
    const holdMarker = path.join(fixture.projectRoot, MANAGED_HOLD_RELATIVE_PATH);
    const proxyId = composeServiceContainerId(composeProjectName(fixture), "proxy");
    const heldValueDigest = (): string => dockerOrThrow("digest the shared proxy credential",
      ["exec", "--user", "0:0", proxyId, "sha256sum", `/run/runfree-proxy-secrets/${SHARED_CREDENTIAL}`]);
    const runs: Array<ReturnType<typeof startRunfree>> = [];
    try {
      for (const args of [
        ["credential", "source", "add", PEER_PROBE_SOURCE, "--", provider],
        ["credential", "set-source", SHARED_CREDENTIAL, "--from-source", PEER_PROBE_SOURCE, "--refresh-every", "10s", "--replace-source"],
      ]) {
        const result = fixture.runfree(args);
        expect(result.status, describeOutput(result.output)).toBe(0);
      }
      fs.mkdirSync(path.dirname(holdMarker), { recursive: true });
      fs.writeFileSync(holdMarker, "");

      // The peer: attached, and its watcher has completed a read.
      const idle = new Set(sessionContainers(fixture));
      const peer = startRunfree(fixture, ["claude"]);
      runs.push(peer);
      const peerContainer = await waitForLaunchContainer(peer, () => sessionContainers(fixture).find((id) => !idle.has(id)), "the peer session");
      const peerWatcher = (await waitUntil(() => peerProbeReads(providerDir).find((read) => read.event === "watch-done"), PEER_PROBE_WAIT_MS, "the peer watcher's first read")).watcher;
      fs.writeFileSync(path.join(providerDir, "skip"), String(peerWatcher));
      fs.writeFileSync(path.join(providerDir, "hang"), "");
      const digestBefore = heldValueDigest();

      // The exiting session: its watcher's read hangs until the session ends.
      const exiting = startRunfree(fixture, ["claude"]);
      runs.push(exiting);
      const exitingContainer = await waitForLaunchContainer(exiting, () => sessionContainers(fixture).find((id) => !idle.has(id) && id !== peerContainer), "the exiting session");
      const hung = await waitUntil(() => peerProbeReads(providerDir).find((read) => read.event === "watch-hang" && read.watcher !== peerWatcher), PEER_PROBE_WAIT_MS, "the exiting watcher's read")
        .catch((error: unknown) => {
          throw new Error(`${error instanceof Error ? error.message : String(error)}: ${watcherEvidence(fixture, providerDir, peerWatcher)}`);
        });
      // The launch starts its watcher before its container, so the read can hang
      // while the container is only created, and Docker refuses to kill that.
      // A container that never runs is reported by the kill below.
      await waitUntil(() => docker(["inspect", "-f", "{{.State.Running}}", exitingContainer]).stdout.trim() === "true" ? true : undefined,
        PEER_PROBE_WAIT_MS, "the exiting session's container to run").catch(() => undefined);
      const peerReadsBefore = peerProbeReads(providerDir).filter((read) => read.event === "watch-done" && read.watcher === peerWatcher).length;
      const killed = docker(["kill", exitingContainer]);
      if (killed.status !== 0) {
        // The session ended before the kill: its launch's own output says why.
        const state = docker(["inspect", "-f", "{{json .State}}", exitingContainer]).output.trim();
        const ended = await Promise.race([
          exiting.completion,
          new Promise<undefined>((resolve) => setTimeout(() => resolve(undefined), CANCELLATION_BOUND_MS)),
        ]);
        throw new Error(`the exiting session was not running when killed: ${describeOutput(killed.output)}; `
          + `container state: ${state}; launch ${ended ? `exited ${ended.status}` : "still running"}: `
          + describeOutput(ended?.output ?? "", 4000));
      }
      await exiting.completion;
      const stopped = Date.now();
      await waitUntil(() => processGone(hung.provider) && processGone(hung.watcher) ? true : undefined, CANCELLATION_BOUND_MS, "the exiting watcher and its read to end");
      expect(Date.now() - stopped).toBeLessThan(CANCELLATION_BOUND_MS);

      // The shared value is the one the peer's requests carry: unchanged, and
      // the peer's watcher reads it again on schedule.
      expect(heldValueDigest()).toBe(digestBefore);
      expect(dockerOrThrow("peer state", ["inspect", "-f", "{{.State.Running}}", peerContainer])).toBe("true");
      const request = docker(["exec", peerContainer, "zsh", "-lc",
        curlProbeCommand(`https://${SHARED_CREDENTIAL_HOST}/`, { maxTimeSeconds: 15, retries: 3 })]);
      expect(answeredByUpstream(parseProbeAnswer(request.stdout)), `the peer's request after the exit: ${describeOutput(request.output)}`).toBe(true);
      await waitUntil(() => peerProbeReads(providerDir).filter((read) => read.event === "watch-done" && read.watcher === peerWatcher).length > peerReadsBefore ? true : undefined,
        PEER_PROBE_WAIT_MS, "the peer watcher's next read");
      expect(heldValueDigest()).toBe(digestBefore);
      // Checked only after the peer's next read. The exiting watcher is stopped
      // once its session's teardown finishes, and on a loaded host that can
      // outlast the 10 s command-source timeout: the hung read then ends as a
      // genuine timeout, and the shared status is honestly `stale` (the value
      // kept, as the digest shows) until a later read succeeds. What must never
      // happen is a revocation, which the digest and this status rule out.
      // Polled: the provider logs `watch-done` before the watcher records the sync.
      let status = "";
      await waitUntil(() => {
        status = fixture.runfree(["credential", "status", SHARED_CREDENTIAL]).output;
        return status.includes("last sync: ok") ? true : undefined;
      }, PEER_PROBE_WAIT_MS, "the shared credential's status to return to ok").catch((error: unknown) => {
        throw new Error(`${error instanceof Error ? error.message : String(error)}; last status: ${describeOutput(status)}`);
      });
    } finally {
      fs.rmSync(path.join(providerDir, "hang"), { force: true });
      fs.rmSync(holdMarker, { force: true });
      for (const id of sessionContainers(fixture)) docker(["kill", id]);
      await Promise.allSettled(runs.map((run) => run.completion));
      fixture.runfree(["credential", "set-source", SHARED_CREDENTIAL, "--from-env", SHARED_CREDENTIAL_ENV, "--replace-source"]);
      fixture.runfree(["credential", "source", "remove", PEER_PROBE_SOURCE]);
      fs.rmSync(providerDir, { recursive: true, force: true });
      await forceCleanSessions(fixture);
    }
  }, TEST_TIMEOUT_MS);
});
