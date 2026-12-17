// Live proof for the sub-second launch plan, Phase B (Tasks 2–6, 8): a launch
// with no live peer. The cases beside live peers are in
// `launch-latency-peers.live.test.ts`; they are a separate file so the two
// halves run at the same time.
//
// Each case launches the recording Claude stand-in one-shot (its hold marker
// absent, so it records its argv and exits 0) with `RUNFREE_TIMINGS=1`, and
// reads the timing lines the CLI prints. The assertions are about which path a
// launch took, never about a time budget, except the optional latency gate:
//
//   - a warm launch after a full validation matches its warm proof, skips the
//     full runtime validation, the image cleanup inventory, and the separate
//     IP-assignment read, and is admitted under the lock startup handed off;
//   - an in-place `docker restart` of the proxy is a warm-proof mismatch, and
//     the launch still succeeds on the full path;
//   - a firewall changed inside the running proxy (same container, same
//     start time) is a warm-proof mismatch, full validation refuses it and
//     contains the proxy, and the next launch reclaims the warm path;
//   - a normal numeric exit takes the short teardown (spec open decision 3:
//     the exited container's inspection proves it stopped before removal),
//     and the session container is gone afterwards.
//
// Proved without Docker instead (`runtime.test.ts`): the warm-empty skip of
// the startup reconcile, `runfree up` always validating fully, and the cold
// launch's lock handoff. A real cold launch's handoff stays live in the
// crash tranche's killed-cold-owner case.
//
// The two measurement cases run only when asked for. The cold measurement
// runs with `LAUNCH_COLD_REPORT` set and writes `LAUNCH_COLD_RUNS` (default 3)
// cold launches there. The latency gate runs with `LAUNCH_LATENCY_REPORT` or
// `LAUNCH_LATENCY_P95_MS` set: `LAUNCH_LATENCY_RUNS` (default 5) warm launches,
// their timings written to `LAUNCH_LATENCY_REPORT` when set. With
// `LAUNCH_LATENCY_P95_MS` set it also asserts the nearest-rank p95 of the
// in-CLI `startup-total` plus admission phases; the plan's gates (Gate B:
// p50 about 1.8–2.0 s through the dev wrapper; Gate E/F: p95 <= 1.0 s) are
// recorded by the benchmark script, not hard-coded here.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import {
  composeProjectName,
  composeServiceContainerId,
  dockerOrThrow,
} from "./docker.ts";
import {
  describeOutput,
  destroyLiveFixture,
  type LiveFixture,
  requireLiveRuntimeBackend,
  type LiveRuntimeBackend,
  MANAGED_HOLD_RELATIVE_PATH,
  provisionSandboxFixture,
} from "./fixture.ts";
import {
  launchClaudeTimed,
  milliseconds,
  runfreeTimed,
  sessionContainers,
  timing,
} from "./launch-timing-support.ts";
import { liveTierSelected } from "./tiers.ts";

// The fast paths are part of the trust boundary's proof (a warm launch must
// never skip what a changed runtime needs), so those cases are core; the
// latency gate is a measurement and is extended.
const coreTest = liveTierSelected("core") ? test : test.skip;
const extendedTest = liveTierSelected("extended") ? test : test.skip;
// A measurement case runs when something reads its numbers: a report path or
// a bound. Without one its only assertions repeat a path case in this file,
// so it skips.
const measurementRequested = (...envNames: string[]): boolean =>
  envNames.some((name) => (process.env[name] ?? "") !== "");

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const PROVISION_TIMEOUT_MS = 30 * 60_000;
const TEST_TIMEOUT_MS = 15 * 60_000;

function requiredBackend(): LiveRuntimeBackend {
  return requireLiveRuntimeBackend("the launch latency tranche");
}

function nearestRankP95(values: readonly number[]): number {
  const sorted = [...values].sort((left, right) => left - right);
  return sorted[Math.max(0, Math.ceil(0.95 * sorted.length) - 1)] as number;
}

describe("launch latency: sub-second launch plan Phase B", () => {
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

  coreTest("a warm launch takes the warm proof, the held-lock handoff, and the short exit", () => {
    const warm = launchClaudeTimed(fixture);
    const output = warm.output;
    expect(timing(output, "validation:warm-proof"), describeOutput(output)).toContain("match");
    // The full validation's phases did not run.
    expect(milliseconds(output, "runtime-validation")).toBeUndefined();
    expect(milliseconds(output, "validation:topology")).toBeUndefined();
    expect(timing(output, "image-cleanup")).toContain("skipped inputs-unchanged");
    expect(timing(output, "launch-handoff")).toContain("minted");
    // Admission's Docker work before the agent is fully categorized.
    const before = timing(output, "session-admission")
      .map((detail) => /^docker-operations-before-agent=(\d+)$/.exec(detail)?.[1])
      .find((value) => value !== undefined);
    const categorized = timing(output, "admission-ops")
      .reduce((sum, detail) => sum + Number(/ count=(\d+) /.exec(detail)?.[1] ?? Number.NaN), 0);
    expect(Number(before)).toBe(categorized);
    // Spec open decision 3: the exited container's inspection proved it
    // stopped, so the teardown skipped the disconnect and the stop.
    expect(timing(output, "teardown-path")).toContain("exited");
    expect(sessionContainers(fixture)).toEqual([]);
  }, TEST_TIMEOUT_MS);

  coreTest("an in-place proxy restart is a warm-proof mismatch, and the launch validates fully", () => {
    const project = composeProjectName(fixture);
    const proxyId = composeServiceContainerId(project, "proxy");
    dockerOrThrow("restart the proxy in place", ["restart", proxyId]);
    const restarted = launchClaudeTimed(fixture);
    const verdicts = timing(restarted.output, "validation:warm-proof");
    // The verdicts themselves in the failure: the launch output is long enough
    // that a shortened description drops the line that names them.
    expect(verdicts, describeOutput(restarted.output)).toContainEqual(expect.stringMatching(/^mismatch:/u));
    expect(milliseconds(restarted.output, "validation:topology")).toBeGreaterThan(0);
    // And the one after it is warm on the new incarnation.
    const warm = launchClaudeTimed(fixture);
    expect(timing(warm.output, "validation:warm-proof"), describeOutput(warm.output)).toContain("match");
  }, TEST_TIMEOUT_MS);

  coreTest("a firewall changed inside the running proxy is never a warm launch, and containment reclaims the warm path", () => {
    const project = composeProjectName(fixture);
    const proxyId = composeServiceContainerId(project, "proxy");
    // Same proxy container and start time: only the in-proxy ruleset moved.
    dockerOrThrow("add a chain to the proxy's table",
      ["exec", "--privileged", "--user", "0:0", proxyId, "nft", "add", "chain", "inet", "runfree_proxy", "runfree_warm_drift"]);
    const drifted = runfreeTimed(fixture, ["claude"]);
    const verdicts = timing(drifted.output, "validation:warm-proof");
    expect(verdicts, describeOutput(drifted.output)).not.toContain("match");
    expect(verdicts.some((verdict) => verdict.startsWith("mismatch:")), describeOutput(drifted.output)).toBe(true);
    // Full validation refuses the drifted ruleset and contains the proxy; the
    // drifted chain goes with the stopped proxy's network namespace.
    expect(drifted.status, describeOutput(drifted.output)).not.toBe(0);
    expect(dockerOrThrow("contained proxy state", ["inspect", "-f", "{{.State.Running}}", proxyId])).toBe("false");
    // Reclaim: the next launch recovers the stopped proxy through the
    // compatible rebind, which records no warm proof; the launch after it
    // validates fully and records one; the one after that is warm.
    launchClaudeTimed(fixture);
    const recorded = launchClaudeTimed(fixture);
    expect(timing(recorded.output, "validation:warm-proof"), describeOutput(recorded.output)).toContain("recorded");
    const warm = launchClaudeTimed(fixture);
    expect(timing(warm.output, "validation:warm-proof"), describeOutput(warm.output)).toContain("match");
  }, TEST_TIMEOUT_MS);

  // Measurement only: how many cold launches fit the startup allowance and
  // take the handoff, and what each path costs. An ineligible cold launch
  // saving nothing is a valid result; the allowance is not raised for it.
  extendedTest("cold launches: eligible and ineligible handoffs, measured in the CLI", (context) => {
    if (!measurementRequested("LAUNCH_COLD_REPORT")) context.skip();
    const runs = Number(process.env.LAUNCH_COLD_RUNS ?? "3");
    expect(Number.isSafeInteger(runs) && runs > 0).toBe(true);
    const samples: Array<Record<string, number | string | undefined>> = [];
    for (let index = 0; index < runs; index += 1) {
      const stopped = runfreeTimed(fixture, ["stop"]);
      expect(stopped.status, describeOutput(stopped.output)).toBe(0);
      const startedAt = performance.now();
      const launched = launchClaudeTimed(fixture);
      const wallMs = performance.now() - startedAt;
      const admission = ["admission:preflight", "admission:allocate", "admission:create-started", "admission:prove-running", "admission:activate", "admission:await-handoff"]
        .reduce((sum, phase) => sum + (milliseconds(launched.output, phase) ?? 0), 0);
      samples.push({
        wallMs,
        startupTotalMs: milliseconds(launched.output, "startup-total"),
        tokenSyncMs: milliseconds(launched.output, "token-sync"),
        tokenSync: timing(launched.output, "token-sync").filter((detail) => !/^[\d.]+ms$/.test(detail)).at(-1),
        admissionMs: admission,
        handoff: timing(launched.output, "launch-handoff").at(-1),
        preflightPath: timing(launched.output, "admission:preflight-path").at(-1),
      });
    }
    const report = process.env.LAUNCH_COLD_REPORT;
    if (report) fs.writeFileSync(report, `${JSON.stringify({ runs, samples }, null, 2)}\n`);
    for (const sample of samples) expect(sample.handoff).toBeDefined();
  }, TEST_TIMEOUT_MS);

  extendedTest("latency gate: warm launches, measured in the CLI", (context) => {
    if (!measurementRequested("LAUNCH_LATENCY_REPORT", "LAUNCH_LATENCY_P95_MS")) context.skip();
    const runs = Number(process.env.LAUNCH_LATENCY_RUNS ?? "5");
    expect(Number.isSafeInteger(runs) && runs > 0).toBe(true);
    const samples: Array<Record<string, number | string | undefined>> = [];
    for (let index = 0; index < runs; index += 1) {
      const startedAt = performance.now();
      const launched = launchClaudeTimed(fixture);
      const wallMs = performance.now() - startedAt;
      const admission = ["admission:preflight", "admission:allocate", "admission:create-started", "admission:prove-running", "admission:activate", "admission:await-handoff"]
        .reduce((sum, phase) => sum + (milliseconds(launched.output, phase) ?? 0), 0);
      samples.push({
        wallMs,
        startupTotalMs: milliseconds(launched.output, "startup-total"),
        admissionMs: admission,
        warmProof: timing(launched.output, "validation:warm-proof").at(-1),
        handoff: timing(launched.output, "launch-handoff").at(-1),
        teardownPath: timing(launched.output, "teardown-path").at(-1),
        imageCleanup: timing(launched.output, "image-cleanup").at(-1),
        tokenSync: timing(launched.output, "token-sync").at(-1),
      });
    }
    const report = process.env.LAUNCH_LATENCY_REPORT;
    if (report) fs.writeFileSync(report, `${JSON.stringify({ runs, samples }, null, 2)}\n`);
    for (const sample of samples) {
      expect(sample.warmProof, JSON.stringify(sample)).toBe("match");
      expect(sample.handoff, JSON.stringify(sample)).toBe("minted");
    }
    const bound = process.env.LAUNCH_LATENCY_P95_MS;
    if (bound !== undefined) {
      const overhead = samples.map((sample) => Number(sample.startupTotalMs ?? Number.NaN) + Number(sample.admissionMs));
      expect(nearestRankP95(overhead)).toBeLessThanOrEqual(Number(bound));
    }
  }, TEST_TIMEOUT_MS);
});
