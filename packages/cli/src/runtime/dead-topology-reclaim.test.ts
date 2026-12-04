import { describe, expect, test } from "vitest";

import type { ControlPlaneEffectiveSelectionV2 } from "./component-state-v2.ts";
import type { ControlPlaneRebindTransaction } from "./control-plane-rebind.ts";
import { reclaimDeadControlPlaneTopology, type DeadTopologyReclaimDeps } from "./dead-topology-reclaim.ts";
import type { DockerListQuery, DockerObjectType } from "./docker-client.ts";
import type { CaptureResult } from "./types.ts";

const PROJECT = { projectId: "abcdef123456", composeProject: "runfree-abcdef123456" };
const PROXY_ID = "a".repeat(64);
const INTERNAL_ID = "b".repeat(64);
const EGRESS_ID = "c".repeat(64);

const SELECTION = {
  ...PROJECT,
  proxyContainerId: PROXY_ID,
  networkIds: { agentInternal: INTERNAL_ID, proxyEgress: EGRESS_ID },
} as unknown as ControlPlaneEffectiveSelectionV2;

// The capshelf shape: parked at `prepared`, no candidate recorded, naming the
// selection's own proxy and networks.
const PARKED = {
  ...PROJECT,
  phase: "prepared",
  oldControlPlane: SELECTION,
} as unknown as ControlPlaneRebindTransaction;

const clean: CaptureResult = { status: 0, stdout: "", stderr: "" };

/** `events` is every Docker read and every effect, in the order it happened. */
function harness(overrides: Partial<DeadTopologyReclaimDeps> = {}, answers: Record<number, CaptureResult> = {}) {
  const events: unknown[][] = [];
  let reads = 0;
  const answer = (): CaptureResult => answers[reads++] ?? clean;
  const deps = {
    readSelection: () => SELECTION,
    peekRecords: () => ({ records: [], unreadable: 0 }),
    listQuarantined: () => [],
    readRebind: () => PARKED,
    discardRebind: (stateDir: string, journal: unknown) => { events.push(["discardRebind", stateDir, journal]); },
    clearSelection: (stateDir: string) => { events.push(["clearSelection", stateDir]); },
    docker: {
      listContainers: (query: DockerListQuery): CaptureResult => { events.push(["listContainers", query]); return answer(); },
      listObjects: (type: DockerObjectType, query: DockerListQuery): CaptureResult => { events.push(["listObjects", type, query]); return answer(); },
    },
    teardown: () => { events.push(["teardown"]); return 0; },
    assertAuthority: () => {},
    ...overrides,
  } as unknown as DeadTopologyReclaimDeps;
  const effects = (): unknown[] => events.map(([name]) => name).filter((name) => name === "teardown" || name === "discardRebind" || name === "clearSelection");
  return { deps, events, effects };
}

describe("reclaimDeadControlPlaneTopology", () => {
  test("retires a parked `prepared` journal and its selection once Docker proves the topology gone, reads before effects", () => {
    const { deps, events } = harness();
    expect(reclaimDeadControlPlaneTopology("/state", PROJECT, deps)).toEqual({ kind: "reclaimed", discardedJournal: true });
    expect(events).toEqual([
      // Running containers only: a stopped predecessor does not block.
      ["listContainers", { quiet: true, noTrunc: true, filters: [
        `label=io.runfree.project-id=${PROJECT.projectId}`,
        `label=com.docker.compose.project=${PROJECT.composeProject}`,
        "label=com.docker.compose.service=proxy",
      ] }],
      ["listObjects", "network", { quiet: true, noTrunc: true, filters: [`id=${INTERNAL_ID}`] }],
      ["listObjects", "network", { quiet: true, noTrunc: true, filters: [`id=${EGRESS_ID}`] }],
      ["teardown"],
      ["discardRebind", "/state", PARKED],
      ["clearSelection", "/state"],
    ]);
  });

  test("retires a dead selection that has no journal yet, so the start never parks one", () => {
    const { deps, effects } = harness({ readRebind: () => undefined });
    expect(reclaimDeadControlPlaneTopology("/state", PROJECT, deps)).toEqual({ kind: "reclaimed", discardedJournal: false });
    expect(effects()).toEqual(["teardown", "clearSelection"]);
  });

  test("does nothing when there is no selection", () => {
    const { deps, events } = harness({ readSelection: () => undefined });
    expect(reclaimDeadControlPlaneTopology("/state", PROJECT, deps)).toEqual({ kind: "none" });
    expect(events).toEqual([]);
  });

  test.each([
    ["a lifecycle record", { peekRecords: () => ({ records: [{}], unreadable: 0 }) }],
    ["an unreadable lifecycle record", { peekRecords: () => ({ records: [], unreadable: 1 }) }],
    ["a quarantined lifecycle record", { listQuarantined: () => ["session.json"] }],
    ["a selection for another project", { readSelection: () => ({ ...SELECTION, projectId: "ffffffffffff" }) }],
    ["a journal past `prepared`", { readRebind: () => ({ ...PARKED, phase: "proxy-started-deny-all" }) }],
    ["a journal that records a candidate", { readRebind: () => ({ ...PARKED, candidateControlPlane: SELECTION }) }],
    ["a journal that names another proxy", { readRebind: () => ({ ...PARKED, oldControlPlane: { ...SELECTION, proxyContainerId: "d".repeat(64) } }) }],
    ["a journal that names another network", { readRebind: () => ({ ...PARKED,
      oldControlPlane: { ...SELECTION, networkIds: { agentInternal: INTERNAL_ID, proxyEgress: "d".repeat(64) } } }) }],
  ])("keeps everything, before any Docker call, on %s", (_label, override) => {
    const { deps, events } = harness(override as unknown as Partial<DeadTopologyReclaimDeps>);
    expect(reclaimDeadControlPlaneTopology("/state", PROJECT, deps).kind).toBe("kept");
    expect(events).toEqual([]);
  });

  test.each([
    ["a proxy is running", 0, { ...clean, stdout: `${PROXY_ID}\n` }, "a running proxy still exists"],
    ["the internal network exists", 1, { ...clean, stdout: `${INTERNAL_ID}\n` }, "the selected internal network still exists"],
    ["the egress network exists", 2, { ...clean, stdout: `${EGRESS_ID}\n` }, "the selected egress network still exists"],
    ["a listing fails", 1, { ...clean, status: 1 }, "Docker did not answer cleanly for the selected internal network"],
    ["a listing times out with empty output", 2, { ...clean, status: 124 }, "Docker did not answer cleanly for the selected egress network"],
    ["a listing writes to stderr", 0, { ...clean, stderr: "WARNING: daemon is busy" }, "Docker did not answer cleanly for a running proxy"],
  ])("keeps everything, with no effect, when %s", (_label, index, answer, reason) => {
    const { deps, effects } = harness({}, { [index]: answer });
    expect(reclaimDeadControlPlaneTopology("/state", PROJECT, deps)).toEqual({ kind: "kept", reason });
    expect(effects()).toEqual([]);
  });

  test("a failed teardown keeps the journal and the selection", () => {
    const { deps, effects } = harness({ teardown: () => 1 });
    expect(reclaimDeadControlPlaneTopology("/state", PROJECT, deps)).toEqual({ kind: "teardown-failed", status: 1 });
    expect(effects()).toEqual([]);
  });

  test("a journal that changed before its removal throws after the teardown and keeps the selection", () => {
    const { deps, effects } = harness({ discardRebind: () => { throw new Error("control-plane rebind transaction changed before cleanup"); } });
    expect(() => reclaimDeadControlPlaneTopology("/state", PROJECT, deps)).toThrow("changed before cleanup");
    expect(effects()).toEqual(["teardown"]);
  });

  test.each([1, 2, 3, 4, 5, 6])("a lifecycle lock lost at check %i stops before the next effect", (failAt) => {
    let checks = 0;
    const { deps, effects } = harness({
      assertAuthority: () => {
        checks += 1;
        if (checks === failAt) throw new Error("lifecycle lock lost");
      },
    });
    expect(() => reclaimDeadControlPlaneTopology("/state", PROJECT, deps)).toThrow("lifecycle lock lost");
    // Checks 1-5 precede the teardown; check 6 follows it and precedes both state removals.
    expect(effects()).toEqual(failAt <= 5 ? [] : ["teardown"]);
  });
});
