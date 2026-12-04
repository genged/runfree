// Live proof that a start retires a control-plane selection whose Docker
// networks are gone (`packages/cli/src/runtime/dead-topology-reclaim.ts`).
//
// What the unit tests cannot show, because it is the daemon's and Compose's
// behavior: a stopped proxy that still points at deleted network ids cannot be
// started again, the compatible proxy replacement can only refuse against
// that state, and after the reclaim an ordinary Compose start builds a new
// topology that passes the full runtime validation.
//
// Two shapes of the same wedge (seen 2026-12-03 after a Docker Desktop death):
//
//   1. the networks vanish before any start noticed the dead proxy: the start
//      must take the fresh path without ever parking a journal;
//   2. a start already parked a proxy replacement journal at `prepared`, and
//      the networks vanish under it: while a network still exists the start
//      keeps refusing and keeps the journal; once Docker proves both networks
//      absent it discards the journal and starts fresh.
//
// The journal in (2) is parked the way a real refusal parks it: a container
// that holds the proxy's address on the retained internal network makes the
// creation inventory refuse after the journal is durable.

import path from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, afterEach, beforeAll, describe, expect, test } from "vitest";

import {
  composeProjectName,
  composeServiceContainerId,
  containerAddressOnNetwork,
  docker,
  dockerOrThrow,
  forceRemoveContainer,
  internalNetworkId,
  projectAgentImageId,
  startLiveTestContainer,
} from "./docker.ts";
import {
  describeOutput,
  destroyLiveFixture,
  provisionLiveFixture,
  requireLiveRuntimeBackend,
  type LiveFixture,
} from "./fixture.ts";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const PROVISION_TIMEOUT_MS = 30 * 60_000;
const TEST_TIMEOUT_MS = 15 * 60_000;

function projectNetworkIds(project: string): readonly string[] {
  return dockerOrThrow("project network lookup", [
    "network", "ls", "--no-trunc", "--filter", `label=com.docker.compose.project=${project}`, "--format", "{{.ID}}",
  ]).split("\n").map((line) => line.trim()).filter(Boolean).sort();
}

function rebindPhase(fixture: LiveFixture): string {
  const status = fixture.runfree(["status", "--verbose"]);
  const phase = /control-plane rebind: (\S+)/u.exec(status.output)?.[1];
  if (!phase) throw new Error(`status --verbose printed no rebind phase: ${describeOutput(status.output)}`);
  return phase;
}

describe("a start reclaims a selection whose Docker networks are gone", () => {
  requireLiveRuntimeBackend("the dead-topology reclaim tranche");
  let fixture: LiveFixture;
  let project: string;
  const decoys: string[] = [];

  beforeAll(() => {
    fixture = provisionLiveFixture({ repoRoot: REPO_ROOT });
    project = composeProjectName(fixture);
  }, PROVISION_TIMEOUT_MS);

  afterEach(() => {
    for (const name of decoys.splice(0)) forceRemoveContainer(name);
  });

  afterAll(() => {
    if (!fixture) return;
    destroyLiveFixture(fixture, { keepHostState: process.env.TEST_RUNTIME_KEEP_PROJECT === "1" });
  });

  /** Kills the proxy the way a daemon death leaves it: stopped, not removed. */
  function killProxy(): string {
    const proxyId = composeServiceContainerId(project, "proxy");
    dockerOrThrow("kill the proxy", ["kill", proxyId]);
    return proxyId;
  }

  function removeNetworks(ids: readonly string[]): void {
    dockerOrThrow("remove the project networks", ["network", "rm", ...ids]);
    expect(projectNetworkIds(project)).toEqual([]);
  }

  /** The start succeeded on a new proxy and new networks, with no journal left. */
  function expectFreshRuntime(before: Readonly<{ proxyId: string; networks: readonly string[] }>): void {
    const proxyId = composeServiceContainerId(project, "proxy");
    expect(proxyId).not.toBe(before.proxyId);
    expect(docker(["container", "inspect", before.proxyId]).status, "the stopped predecessor proxy survived").not.toBe(0);
    const networks = projectNetworkIds(project);
    expect(networks).toHaveLength(2);
    for (const id of networks) expect(before.networks).not.toContain(id);
    expect(rebindPhase(fixture)).toBe("none");
    // The reclaimed runtime is an ordinary one: the next start is a no-op.
    const again = fixture.runfree(["up"]);
    expect(again.status, describeOutput(again.output)).toBe(0);
    expect(composeServiceContainerId(project, "proxy")).toBe(proxyId);
  }

  test("networks deleted under a dead proxy: the start takes the fresh path and parks no journal", () => {
    const networks = projectNetworkIds(project);
    expect(networks).toHaveLength(2);
    const proxyId = killProxy();
    removeNetworks(networks);

    const up = fixture.runfree(["up"]);
    expect(up.status, describeOutput(up.output)).toBe(0);
    expect(up.output).toContain("the Docker networks of the stopped runtime no longer exist; starting fresh");
    expect(up.output).not.toContain("proxy creation inventory is unavailable");
    expectFreshRuntime({ proxyId, networks });
  }, TEST_TIMEOUT_MS);

  test("networks deleted under a parked `prepared` journal: refused while a network exists, reclaimed once both are gone", () => {
    const networks = projectNetworkIds(project);
    const internal = internalNetworkId(project);
    const proxyAddress = containerAddressOnNetwork(composeServiceContainerId(project, "proxy"), internal);
    const proxyId = killProxy();

    // Park the journal: another container owns the proxy's address, so the
    // replacement refuses after it recorded `prepared`.
    const decoy = `runfree-livetest-dead-topology-${process.pid}`;
    decoys.push(decoy);
    startLiveTestContainer({
      name: decoy, image: projectAgentImageId(project), networkId: internal,
      runArgs: ["--ip", proxyAddress, "--entrypoint", "sleep"], command: ["600"],
    });
    const refused = fixture.runfree(["up"]);
    expect(refused.status, describeOutput(refused.output)).not.toBe(0);
    expect(refused.output).toContain("another container owns the proxy endpoint");
    expect(rebindPhase(fixture)).toBe("prepared");

    // One network gone, one left: still live topology. Nothing is reclaimed.
    forceRemoveContainer(decoy);
    const egress = networks.filter((id) => id !== internal);
    dockerOrThrow("remove the egress network", ["network", "rm", ...egress]);
    const stillRefused = fixture.runfree(["up"]);
    expect(stillRefused.status, describeOutput(stillRefused.output)).not.toBe(0);
    // The refusal now names the failed query and carries Docker's own answer.
    expect(stillRefused.output).toMatch(/proxy creation inventory is unavailable: retained network inspect exited 1: .*(not found|No such network)/iu);
    expect(rebindPhase(fixture)).toBe("prepared");
    expect(docker(["container", "inspect", proxyId]).status, "a refused start removed the predecessor proxy").toBe(0);
    expect(projectNetworkIds(project)).toEqual([internal]);

    removeNetworks([internal]);
    const up = fixture.runfree(["up"]);
    expect(up.status, describeOutput(up.output)).toBe(0);
    expect(up.output).toContain("discarded its pending proxy replacement and starting fresh");
    expectFreshRuntime({ proxyId, networks });
  }, TEST_TIMEOUT_MS);
});
