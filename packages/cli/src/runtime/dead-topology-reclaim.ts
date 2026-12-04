import { clearEffectiveControlPlaneV2, readEffectiveControlPlaneSelectionV2 } from "./component-state-v2.ts";
import { corroboratedComposeServiceContainerFilters } from "./container-inventory.ts";
import { discardControlPlaneRebindTransaction, readControlPlaneRebindTransaction } from "./control-plane-rebind.ts";
import { filterValues } from "./docker.ts";
import type { DockerClient } from "./docker-client.ts";
import { listQuarantinedSessionContainerRecordNamesV2, peekSessionContainerRecordsV2, type SessionContainerProjectIdentity } from "./session-containers.ts";
import type { CaptureResult } from "./types.ts";

/** What every caller supplies: the Docker reads, the teardown, and the lock. */
export type DeadTopologyReclaimHost = Readonly<{
  /** One bounded Docker client; any failure or stderr is doubt. */
  docker: Pick<DockerClient, "listContainers" | "listObjects">;
  /** `compose down` for this project; returns its exit status. */
  teardown: () => number;
  assertAuthority: () => void;
}>;

/** The durable state readers and removers; tests replace them. */
export type DeadTopologyReclaimState = Readonly<{
  readSelection: typeof readEffectiveControlPlaneSelectionV2;
  peekRecords: typeof peekSessionContainerRecordsV2;
  listQuarantined: typeof listQuarantinedSessionContainerRecordNamesV2;
  readRebind: typeof readControlPlaneRebindTransaction;
  discardRebind: typeof discardControlPlaneRebindTransaction;
  clearSelection: typeof clearEffectiveControlPlaneV2;
}>;

export type DeadTopologyReclaimDeps = DeadTopologyReclaimHost & DeadTopologyReclaimState;

/**
 * `kept`: nothing was changed, and `reason` says which part of the proof did
 * not hold. The start then continues exactly as it would have without this
 * step, so every existing refusal still applies.
 */
export type DeadTopologyReclaimOutcome =
  | Readonly<{ kind: "none" }>
  | Readonly<{ kind: "kept"; reason: string }>
  | Readonly<{ kind: "teardown-failed"; status: number }>
  | Readonly<{ kind: "reclaimed"; discardedJournal: boolean }>;

const DEFAULT_DEPS: DeadTopologyReclaimState = {
  readSelection: readEffectiveControlPlaneSelectionV2,
  peekRecords: peekSessionContainerRecordsV2,
  listQuarantined: listQuarantinedSessionContainerRecordNamesV2,
  readRebind: readControlPlaneRebindTransaction,
  discardRebind: discardControlPlaneRebindTransaction,
  clearSelection: clearEffectiveControlPlaneV2,
};

/**
 * At a start, under the lifecycle lock and before the plan: retires a
 * control-plane selection whose Docker topology is provably gone.
 *
 * The selection names the proxy container and both network ids. A start that
 * finds a selection but no live proxy takes the compatible rebind, which keeps
 * those networks for the sessions still on them and parks a journal at
 * `prepared`. When the networks were deleted (a Docker Desktop reset, a prune),
 * that rebind can only refuse, on this start and on every later one, and
 * `runfree stop` keeps the selection because the journal is pending.
 *
 * The proof, all of it before any effect:
 *
 * - no lifecycle record exists, readable or quarantined, so no session can
 *   hold authority;
 * - the journal is absent, or is still at `prepared`, records no candidate,
 *   and names exactly the selection's proxy and networks;
 * - Docker lists no running proxy for this project;
 * - Docker lists neither network id.
 *
 * Only a clean, empty listing proves absence. A failed, timed-out, or noisy
 * call is doubt, and a listed network is live topology: both keep everything.
 *
 * The effects leave the state `runfree stop` leaves. `compose down` removes
 * the stopped containers that still point at the deleted networks (Compose
 * cannot start them again). Then the journal goes, then the selection. A crash
 * between any two steps leaves a state this same proof accepts again.
 */
export function reclaimDeadControlPlaneTopology(
  stateDir: string,
  expectedProject: SessionContainerProjectIdentity,
  deps: DeadTopologyReclaimHost & Partial<DeadTopologyReclaimState>,
): DeadTopologyReclaimOutcome {
  const { readSelection, peekRecords, listQuarantined, readRebind, discardRebind, clearSelection, docker, teardown, assertAuthority } = { ...DEFAULT_DEPS, ...deps };
  const kept = (reason: string): DeadTopologyReclaimOutcome => ({ kind: "kept", reason });
  assertAuthority();
  const selection = readSelection(stateDir);
  if (!selection) return { kind: "none" };
  if (selection.projectId !== expectedProject.projectId || selection.composeProject !== expectedProject.composeProject) {
    return kept("the selection belongs to another project");
  }
  const records = peekRecords(stateDir, expectedProject);
  if (records.unreadable > 0) return kept("a lifecycle record is unreadable");
  if (records.records.length > 0) return kept("a lifecycle record exists");
  if (listQuarantined(stateDir).length > 0) return kept("a quarantined lifecycle record exists");
  const journal = readRebind(stateDir, expectedProject);
  if (journal !== undefined) {
    if (journal.phase !== "prepared" || journal.candidateControlPlane !== undefined) return kept("the pending proxy replacement is past `prepared`");
    if (journal.oldControlPlane.proxyContainerId !== selection.proxyContainerId
      || journal.oldControlPlane.networkIds.agentInternal !== selection.networkIds.agentInternal
      || journal.oldControlPlane.networkIds.proxyEgress !== selection.networkIds.proxyEgress) {
      return kept("the pending proxy replacement names another control plane");
    }
  }
  const listed = (subject: string, result: CaptureResult): string | undefined => {
    if (result.status !== 0 || result.stderr.trim() !== "") return `Docker did not answer cleanly for ${subject}`;
    return result.stdout.trim() === "" ? undefined : `${subject} still exists`;
  };
  for (const [subject, check] of [
    ["a running proxy", () => docker.listContainers({ quiet: true, noTrunc: true,
      filters: filterValues(corroboratedComposeServiceContainerFilters(expectedProject.projectId, expectedProject.composeProject, "proxy")) })],
    ["the selected internal network", () => docker.listObjects("network", { quiet: true, noTrunc: true, filters: [`id=${selection.networkIds.agentInternal}`] })],
    ["the selected egress network", () => docker.listObjects("network", { quiet: true, noTrunc: true, filters: [`id=${selection.networkIds.proxyEgress}`] })],
  ] as const) {
    assertAuthority();
    const reason = listed(subject, check());
    if (reason !== undefined) return kept(reason);
  }
  assertAuthority();
  const status = teardown();
  assertAuthority();
  if (status !== 0) return { kind: "teardown-failed", status };
  if (journal !== undefined) discardRebind(stateDir, journal);
  assertAuthority();
  clearSelection(stateDir);
  assertAuthority();
  return { kind: "reclaimed", discardedJournal: journal !== undefined };
}
