// The VM session launch order (plan WP6.5; vm-session.ts header). Fakes stand
// for the lifecycle lock, the daemon, setPolicy, the token sync and the run;
// each records what it did, so a refusal is proved before the side effect.

import { afterEach, describe, expect, test, vi } from "vitest";

const seams = vi.hoisted(() => ({ callbackRequired: false }));
vi.mock("../runtime/session-callback-ports.ts", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../runtime/session-callback-ports.ts")>()),
  sessionMcpCallbackRequired: () => seams.callbackRequired,
}));

import type { ControlActivationResult } from "../control/activation.ts";
import type { RuntimeContext, RuntimeIO } from "../runtime/types.ts";
import type { ProjectdConnection } from "./projectd/client.ts";
import type { VmSessionResult, VmSessionRunInput } from "./session-run.ts";
import type { VmDaemon } from "./vm-backend.ts";
import { launchVmSession, type VmPreparedSession, type VmSessionLaunchDeps, type VmSessionLaunchInput, vmSessionId } from "./vm-session.ts";

const DIGEST = `sha256:${"b".repeat(64)}`;
const context = {
  projectRoot: "/tmp/runfree-vm-session-test",
  project: { config: { agents: {} }, paths: {} },
  runtimeRoot: "/nonexistent",
  env: {},
} as unknown as RuntimeContext;

const prepared: VmPreparedSession = {
  context,
  projectId: "0a1b2c3d4e5f",
  image: { id: `sha256:${"a".repeat(64)}` },
  disk: "/tmp/disk.ext4",
  imageConfig: { imageId: `sha256:${"a".repeat(64)}`, env: {}, user: "", workingDir: "" } as never,
  template: { environment: { PATH: "/usr/bin" }, workingDirectory: "/workspace" },
  shares: [],
  identity: { sessionAgentGenerationDigest: DIGEST, controlPlaneGenerationDigest: DIGEST, admissionContractEpoch: 1 },
};

type World = { log: string[]; locked: boolean; bootIds: (string | null)[]; liveSessions: number; policy: ControlActivationResult; tokens: number; lockBusy: number[]; runs: VmSessionRunInput[]; proxyGeneration: string; selected: string | undefined };

function world(o: Partial<World> = {}): World {
  return { log: [], locked: false, bootIds: ["boot-1"], liveSessions: 0, policy: { kind: "converged", controlGeneration: DIGEST }, tokens: 0, lockBusy: [], runs: [], proxyGeneration: DIGEST, selected: DIGEST, ...o };
}

function daemon(w: World, name: string): VmDaemon {
  const connection = { closed: new Promise<void>(() => undefined), request: async () => ({ ok: true }), close: () => w.log.push(`close ${name}`) } as unknown as ProjectdConnection;
  return {
    hello: { ok: true, protocol: 1, build: "b", proxyBuild: "p", pid: 1, sessions: w.liveSessions, clients: 1 },
    request: async (body) => {
      if (body.op !== "status") throw new Error(`unexpected op ${body.op}`);
      const bootId = w.bootIds.length > 1 ? w.bootIds.shift() as string | null : w.bootIds[0] ?? null;
      w.log.push(`status ${String(bootId)}${w.locked ? " (locked)" : ""}`);
      return { ok: true, sessions: w.liveSessions, proxy: { state: bootId === null ? "down" : "ready", bootId, controlGeneration: w.proxyGeneration } };
    },
    close: () => w.log.push(`close ${name}`),
    connection,
  };
}

function deps(w: World): VmSessionLaunchDeps {
  let lockCalls = 0;
  let starts = 0;
  return {
    lifecycleLock: async () => {
      lockCalls += 1;
      if (w.lockBusy.includes(lockCalls)) {
        w.log.push("lock busy");
        return undefined;
      }
      w.log.push("lock");
      w.locked = true;
      return { assertHeld: () => {}, release: () => {
        w.log.push("unlock");
        w.locked = false;
      } };
    },
    lockBlocker: () => "pid 42 (runfree destroy)",
    start: async () => {
      starts += 1;
      w.log.push(`start${w.locked ? " (locked)" : ""}`);
      return daemon(w, `daemon-${starts}`);
    },
    connect: async () => {
      throw new Error("test: no further connection");
    },
    setPolicy: async () => {
      w.log.push(`setPolicy${w.locked ? " (locked)" : ""}`);
      if (w.policy.kind === "converged") w.proxyGeneration = w.policy.controlGeneration;
      return w.policy;
    },
    selectedGeneration: () => w.selected,
    syncTokens: async () => {
      w.log.push(`tokens${w.locked ? " (locked)" : ""}`);
      return w.tokens;
    },
    registeredHostPorts: () => new Set([47_200]),
    readCa: () => "CA",
    run: async (input: VmSessionRunInput): Promise<VmSessionResult> => {
      w.runs.push(input);
      w.log.push(`addSession${w.locked ? " (locked)" : ""}`);
      input.onAdmitted?.();
      w.log.push(`entry${w.locked ? " (locked)" : ""}`);
      return { outcome: { kind: "exited", status: 0 }, exitCode: 0, key: "k" };
    },
    now: () => new Date("2026-11-25T10:00:00.000Z"),
    randomSuffix: () => "abc123",
  };
}

function launch(w: World, over: Partial<VmSessionLaunchDeps> = {}, input: Partial<VmSessionLaunchInput> = {}) {
  return launchVmSession({
    prepared,
    io: {} as RuntimeIO,
    target: { kind: "shell" },
    launchMode: "interactive",
    stdio: { kind: "pipes", stdout: { write: () => true }, stderr: { write: () => true } },
    signals: { on: () => undefined, off: () => undefined },
    report: () => undefined,
    ...input,
  }, { ...deps(w), ...over });
}

afterEach(() => {
  seams.callbackRequired = false;
});

describe("launchVmSession", () => {
  test("order: lock #1 (start, setPolicy, boot), tokens unlocked, lock #2 (boot check, addSession), entry unlocked", async () => {
    const w = world();
    const r = await launch(w);
    expect(r.result.exitCode).toBe(0);
    expect(r.sessionId).toBe("rf-20261125-abc123");
    expect(w.log).toEqual([
      "lock", "start (locked)", "close daemon-1", "setPolicy (locked)", "start (locked)", "status boot-1 (locked)", "unlock",
      "tokens",
      "lock", "status boot-1 (locked)", "addSession (locked)", "unlock", "entry",
      "close daemon-2",
    ]);
    expect(w.runs[0]?.body).toMatchObject({
      agent: "shell",
      projectId: "0a1b2c3d4e5f",
      sessionId: "rf-20261125-abc123",
      selectedAgentImageId: prepared.image.id,
      sessionAgentGenerationDigest: DIGEST,
      controlPlaneGenerationDigest: DIGEST,
      admissionContractEpoch: 1,
      launchMode: "interactive",
      vm: { disk: prepared.disk, shares: [] },
    });
    expect(w.runs[0]?.callback).toBeUndefined();
  });

  test("an MCP login: the login helper, marked headless, with no stdin and this session's callback", async () => {
    seams.callbackRequired = true;
    const w = world();
    await launch(w, {}, { target: { kind: "mcp-login", agent: "codex", server: "docs" }, launchMode: "headless", credentials: "all", mcpServers: "all" });
    const run = w.runs[0];
    expect(run?.body).toMatchObject({ agent: "codex", launchMode: "headless", credentials: "all", mcpServers: "all" });
    expect(run?.entry).toMatchObject({ tty: false, interactive: false });
    expect(run?.entry.request.argv.slice(-4)).toEqual([
      "/usr/local/libexec/runfree/session-entry", "/usr/local/libexec/runfree/mcp-login", "codex", "docs",
    ]);
    expect(run?.io).toMatchObject({ kind: "pipes", stdin: null });
    expect(run?.callback?.candidates.length).toBeGreaterThan(0);
  });

  test("an admission racing destroy: the proxy boot changed between the locks, so nothing is admitted", async () => {
    const w = world({ bootIds: ["boot-1", "boot-2"] });
    await expect(launch(w)).rejects.toThrow(/the proxy VM restarted while the launch synced its tokens.*run `runfree` again/);
    expect(w.runs).toEqual([]);
    expect(w.log.filter((l) => l.startsWith("addSession"))).toEqual([]);
    expect(w.log.slice(-2)).toEqual(["unlock", "close daemon-2"]);
    // Reclaim: the next launch, on a steady proxy, runs.
    const again = world();
    expect((await launch(again)).result.exitCode).toBe(0);
  });

  test("a destroy holding the lock at admission: refused before addSession, naming the holder", async () => {
    const w = world({ lockBusy: [2] });
    await expect(launch(w)).rejects.toThrow(/lifecycle change is in progress \(pid 42 \(runfree destroy\)\); run `runfree` again/);
    expect(w.runs).toEqual([]);
    expect(w.log.at(-1)).toBe("close daemon-2");
  });

  test("a destroy holding the lock at start: refused before any daemon start", async () => {
    const w = world({ lockBusy: [1] });
    await expect(launch(w)).rejects.toThrow(/lifecycle change is in progress/);
    expect(w.log).toEqual(["lock busy"]);
  });

  test("a proxy VM that is not ready at lock #1 refuses (the boot check needs a boot); nothing is admitted", async () => {
    const w = world({ liveSessions: 1, bootIds: [null] });
    await expect(launch(w)).rejects.toThrow(/the proxy VM is not ready; run `runfree` again/);
    expect(w.log.some((l) => l.startsWith("tokens") || l.startsWith("addSession"))).toBe(false);
  });

  test("the daemon stopping between the locks refuses before addSession", async () => {
    const w = world();
    const base = deps(w);
    let starts = 0;
    const d = { ...base, start: async (c: RuntimeContext) => {
      const daemonOf = await base.start(c);
      starts += 1;
      if (starts < 2) return daemonOf;
      let reads = 0;
      return { ...daemonOf, request: async (body: Readonly<Record<string, unknown>> & { op: string }) => {
        reads += 1;
        if (reads > 1) throw new Error("the project daemon closed the connection");
        return daemonOf.request(body);
      } };
    } };
    await expect(launch(w, d)).rejects.toThrow(/the project daemon stopped while the launch synced its tokens/);
    expect(w.runs).toEqual([]);
  });

  test("review M1: a generation selected between the locks (beside live sessions) is applied under lock #2 before addSession", async () => {
    const NEW = `sha256:${"c".repeat(64)}`;
    const w = world({ liveSessions: 1, selected: NEW, policy: { kind: "converged", controlGeneration: NEW } });
    await launch(w);
    const i = w.log.indexOf("setPolicy (locked)");
    expect(i).toBeGreaterThan(w.log.indexOf("tokens"));
    expect(i).toBeLessThan(w.log.indexOf("addSession (locked)"));
  });

  test("review M1: when that generation does not reach the proxy, nothing is admitted; the refusal names runfree runtime reload-policy", async () => {
    const NEW = `sha256:${"c".repeat(64)}`;
    const w = world({ liveSessions: 1, selected: NEW, policy: { kind: "waiting", reason: "the running proxy is from another Runfree build" } });
    await expect(launch(w)).rejects.toThrow(/does not run the selected effective policy generation .*`runfree runtime reload-policy`/);
    expect(w.runs).toEqual([]);
  });

  test("live sessions: the selected generation is joined, setPolicy is not sent", async () => {
    const w = world({ liveSessions: 1 });
    await launch(w);
    expect(w.log.some((l) => l.startsWith("setPolicy"))).toBe(false);
  });

  test("a policy that did not converge refuses before the token sync and the session", async () => {
    const w = world({ policy: { kind: "waiting", reason: "the running proxy is from another Runfree build; run runfree stop" } });
    await expect(launch(w)).rejects.toThrow(/the session did not start: the running proxy is from another Runfree build/);
    expect(w.log.some((l) => l.startsWith("tokens") || l.startsWith("addSession"))).toBe(false);
    expect(w.log.at(-1)).toBe("unlock");
  });

  test("a failed token sync refuses before lock #2 and the session", async () => {
    const w = world({ tokens: 1 });
    await expect(launch(w)).rejects.toThrow(/token sync failed/);
    expect(w.log.filter((l) => l === "lock")).toHaveLength(1);
    expect(w.runs).toEqual([]);
  });

  test("an OAuth-capable MCP server: the session gets its own callback candidates, registered host-service ports passed", async () => {
    seams.callbackRequired = true;
    const w = world();
    await launch(w);
    const callback = w.runs[0]?.callback;
    expect(callback?.candidates.length).toBeGreaterThan(0);
    expect(callback?.registeredHostPorts).toEqual(new Set([47_200]));
  });

  test("the session id has today's shape", () => {
    expect(vmSessionId(new Date("2026-01-02T00:00:00Z"), "a1b2c3")).toBe("rf-20260102-a1b2c3");
    expect(() => vmSessionId(new Date(), "../x")).toThrow();
  });
});
