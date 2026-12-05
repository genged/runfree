import { expect, test, vi } from "vitest";
import { REBIND_ATTEMPT_LABEL, REBIND_TRANSACTION_LABEL } from "./container-inventory.ts";
import { inspectRebindCreation, rebindParticipantIsAbsent } from "./control-plane-rebind-docker.ts";
import type { ControlPlaneRebindTransaction } from "./control-plane-rebind.ts";
import type { ActiveRuntimePlan } from "./plan.ts";
import type { RuntimeIO } from "./types.ts";

function fixture() {
  const projectId = "a".repeat(12);
  const composeProject = `runfree-${projectId}`;
  const proxyId = "b".repeat(64);
  const transactionId = "c".repeat(64);
  const proxy = { Id: proxyId, Image: "sha256:approved", State: { Running: true }, Config: { Labels: {
    "io.runfree.project-id": projectId, "io.runfree.container-role": "proxy",
    "com.docker.compose.project": composeProject, "com.docker.compose.service": "proxy",
    [REBIND_TRANSACTION_LABEL]: transactionId, [REBIND_ATTEMPT_LABEL]: "0",
  } } };
  const networks = ["agent_internal", "proxy_egress"].map((logical, index) => ({
    Id: String(index + 1).repeat(64), Name: `${composeProject}_${logical}`,
    Labels: { "com.docker.compose.project": composeProject }, Internal: index === 0, EnableIPv6: false,
    Containers: { [proxyId]: { IPv4Address: "172.30.0.2/24" } },
  }));
  let unavailable = false;
  const capture = vi.fn((_command: string, args: string[]) => {
    if (unavailable) return { status: 124, stdout: "", stderr: "deadline" };
    if (args[0] === "ps") return { status: 0, stdout: proxyId, stderr: "" };
    if (args[0] === "container" && args[1] === "inspect") return { status: 0, stdout: JSON.stringify([proxy]), stderr: "" };
    if (args[0] === "network" && args[1] === "inspect") return { status: 0, stdout: JSON.stringify(networks), stderr: "" };
    throw new Error(`unexpected Docker effect: ${args.join(" ")}`);
  });
  const input = {
    plan: { projectId, composeProjectName: composeProject, execution: { dockerClientEnv: {} }, network: { proxyIp: "172.30.0.2" } } as ActiveRuntimePlan,
    transaction: { transactionId, phase: "prepared", recovery: { candidateAttempt: 0 },
      oldControlPlane: { proxyContainerId: "d".repeat(64), proxyImageId: "sha256:old",
        networkIds: { agentInternal: networks[0].Id, proxyEgress: networks[1].Id } },
      candidateMaterialization: { proxyImageId: "sha256:approved" } } as ControlPlaneRebindTransaction,
    io: { capture } as unknown as RuntimeIO, assertAuthority: vi.fn(() => {}),
  };
  return { input, proxy, networks, capture, setUnavailable: (value: boolean) => { unavailable = value; } };
}

test.each(["image", "network", "marker", "endpoint", "unavailable", "fence"] as const)(
  "an interrupted creation with %s failure refuses before any mutation and accepts repaired evidence", (failure) => {
    const state = fixture();
    const original = structuredClone(state.proxy);
    if (failure === "image") state.proxy.Image = "sha256:foreign";
    if (failure === "network") state.networks[0].Id = "e".repeat(64);
    if (failure === "marker") state.proxy.Config.Labels[REBIND_TRANSACTION_LABEL] = "f".repeat(64);
    if (failure === "endpoint") state.networks[0].Containers["e".repeat(64)] = { IPv4Address: "172.30.0.2/24" };
    if (failure === "unavailable") state.setUnavailable(true);
    if (failure === "fence") state.input.assertAuthority.mockImplementation(() => { throw new Error("fence lost"); });
    expect(() => inspectRebindCreation(state.input)).toThrow();
    expect(state.proxy.State.Running).toBe(true);
    expect(state.capture.mock.calls.every(([, args]) => args[0] === "ps" || args[1] === "inspect")).toBe(true);
    if (failure === "fence") expect(state.capture).not.toHaveBeenCalled();
    Object.assign(state.proxy, original);
    state.networks[0].Id = "1".repeat(64);
    delete state.networks[0].Containers["e".repeat(64)];
    state.setUnavailable(false);
    state.input.assertAuthority.mockImplementation(() => {});
    expect(inspectRebindCreation(state.input)).toBe("recover");
    state.proxy.State.Running = false;
    expect(inspectRebindCreation(state.input)).toEqual({ stoppedProxyId: state.proxy.Id });
  },
);

test("a lost fence right before the retained network inspect is read as malformed inspection, not a raw propagation", () => {
  const state = fixture();
  // The 6th assertAuthority() call is the one `inspectRebindCreation` makes
  // right before its retained-network `client.inspect(...)` call, once the
  // creation-inventory ps and the nested `observeExactProxy` (its own ps,
  // then its container inspect) have all already answered cleanly. That
  // assertion sits inside the same `try` as the network inspect itself, so a
  // plain Error there must be caught and reported as a malformed inspection —
  // exactly like a malformed JSON body would be — never propagated raw.
  let calls = 0;
  state.input.assertAuthority.mockImplementation(() => {
    calls += 1;
    if (calls === 6) throw new Error("fence lost");
  });
  expect(() => inspectRebindCreation(state.input)).toThrow("retained network inspection is malformed");
  expect(state.capture.mock.calls.some(([, args]) => args[0] === "network")).toBe(false);
});

// What capture returns for a Docker call that timed out (or was killed) even
// when the client itself exited 0: a non-zero status with empty output.
const timedOut = { status: 124, stdout: "", stderr: "", timedOut: true };

test("a timed-out creation inventory with empty output is not an absent candidate; a retry recovers", () => {
  const state = fixture();
  const answer = state.capture.getMockImplementation() as NonNullable<ReturnType<typeof state.capture.getMockImplementation>>;
  state.capture.mockImplementation((command, args) => args[0] === "ps" ? timedOut : answer(command, args));
  expect(() => inspectRebindCreation(state.input)).toThrow("proxy creation inventory is unavailable");
  expect(state.capture.mock.calls.every(([, args]) => args[0] === "ps")).toBe(true);
  state.capture.mockImplementation(answer);
  expect(inspectRebindCreation(state.input)).toBe("recover");
});

test("a timed-out departure inventory never judges a participant absent; a retry answers from Docker", () => {
  const containerId = "e".repeat(64);
  let reply: { status: number; stdout: string; stderr: string; timedOut?: boolean } = timedOut;
  const capture = vi.fn((_command: string, _args: string[]) => reply);
  const input = { containerId, io: { capture }, assertAuthority: () => {} };
  expect(() => rebindParticipantIsAbsent(input)).toThrow("session departure inventory is unavailable");
  expect(capture.mock.calls[0][1]).toEqual(["ps", "--all", "--quiet", "--no-trunc", "--filter", `id=${containerId}`]);
  reply = { status: 0, stdout: `${containerId}\n`, stderr: "" };
  expect(rebindParticipantIsAbsent(input)).toBe(false);
  reply = { status: 0, stdout: "", stderr: "" };
  expect(rebindParticipantIsAbsent(input)).toBe(true);
});

test.each([
  ["the container list", "ps", { status: 1, stdout: "", stderr: "Cannot connect to the Docker daemon\nsecond line" },
    "proxy creation inventory is unavailable: proxy container list exited 1: Cannot connect to the Docker daemon; no container was replaced"],
  ["the network inspect", "network", { status: 1, stdout: "[]", stderr: "Error response from daemon: network 1111 not found" },
    "proxy creation inventory is unavailable: retained network inspect exited 1: Error response from daemon: network 1111 not found; no container was replaced"],
  ["a silent timeout", "network", timedOut,
    "proxy creation inventory is unavailable: retained network inspect exited 124 with no stderr; no container was replaced"],
  ["a stderr warning on a zero exit", "ps", { status: 0, stdout: "", stderr: "WARNING: \u001b[31mbusy" },
    "proxy creation inventory is unavailable: proxy container list exited 0: WARNING: ?[31mbusy; no container was replaced"],
])("a refused creation inventory names %s and carries Docker's status and first stderr line", (_label, failing, reply, observation) => {
  const state = fixture();
  const answer = state.capture.getMockImplementation() as NonNullable<ReturnType<typeof state.capture.getMockImplementation>>;
  state.capture.mockImplementation((command, args) => args[0] === failing ? reply : answer(command, args));
  let thrown: unknown;
  try { inspectRebindCreation(state.input); } catch (error) { thrown = error; }
  expect(thrown).toMatchObject({ evidence: { kind: "observation-unavailable", observation } });
});
