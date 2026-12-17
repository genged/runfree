import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { HelloReply } from "@runfree/runtime-contracts/projectd-api";

// Every host step of a policy activation is a recorded fake, so a test can
// prove what did NOT happen before the daemon was asked (publication) and
// what the daemon was asked.
const seams = vi.hoisted(() => ({
  log: [] as string[],
  previous: undefined as { controlGeneration: string } | undefined,
  generation: `sha256:${"a".repeat(64)}`,
  dockerCalls: [] as string[],
  processCalls: [] as string[],
  lockBusy: false,
}));

vi.mock("../control/activation.ts", () => ({
  readPreviousActiveSelection: () => seams.previous,
  deferredUntilApproved: () => undefined,
  publishApprovedGeneration: async () => {
    seams.log.push("publish");
    return { controlGeneration: seams.generation };
  },
  restorePreviousSelection: () => {
    seams.log.push("restore");
  },
}));
vi.mock("../control/effective.ts", async (importOriginal) => ({
  ...await importOriginal<typeof import("../control/effective.ts")>(),
  clearConvergedPolicyReceipt: () => {
    seams.log.push("clear-receipt");
  },
}));
vi.mock("../runtime/docker-client.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../runtime/docker-client.ts")>();
  return {
    ...actual,
    createDockerClient: () => {
      seams.dockerCalls.push("createDockerClient");
      throw new Error("test: no Docker client on the VM backend");
    },
    createAsyncDockerClient: () => {
      seams.dockerCalls.push("createAsyncDockerClient");
      throw new Error("test: no Docker client on the VM backend");
    },
  };
});
// Resume and mcp auth: the recovery item and the MCP entry are stand-ins, so
// the test reaches the launch with no project state.
vi.mock("../runtime/recovery.ts", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../runtime/recovery.ts")>()),
  assertRecoveryClaimOwnerIdentity: () => undefined,
  classifyRecoveryItemLive: (item: object) => ({ ...item, state: "interrupted" }),
  buildResumeLaunchPlan: () => ({ argv: [], env: {}, precision: "exact", label: "x" }),
  sessionContainerRecoveryLiveInputs: () => ({ records: [], unreadable: false }),
  runWithRecoveryClaim: async (_c: unknown, _i: unknown, action: () => Promise<number>) => ({ status: await action(), consumed: false }),
}));
vi.mock("../runtime/mcp-auth.ts", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../runtime/mcp-auth.ts")>()),
  resolveMcpAuthEntry: () => ({ agent: "claude", name: "docs" }),
}));
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  const record = (name: string) => () => {
    seams.processCalls.push(name);
    throw new Error(`test: ${name} must not run`);
  };
  const fake = { ...actual, spawn: record("spawn"), spawnSync: record("spawnSync"), execFile: record("execFile"), execFileSync: record("execFileSync") };
  return { ...fake, default: fake };
});

import type { RuntimeContext, RuntimeIO } from "../runtime/types.ts";
import { createVmRuntimeBackend, type VmBackendDeps, type VmDaemon, vmSetPolicy } from "./vm-backend.ts";

const BUILD = "0.7.0";
const OURS = `sha256:${"1".repeat(64)}`;
const OTHER = `sha256:${"2".repeat(64)}`;
const EPOCH = "e".repeat(64);
const ID = "1".repeat(32);

type FakeDaemon = VmDaemon & { name: string; ops: Record<string, unknown>[]; closed: boolean; proxyBuild: string | null; reply: Record<string, (body: Record<string, unknown>) => Record<string, unknown>> };

function fakeDaemon(name: string, hello: Partial<HelloReply>, reply: FakeDaemon["reply"] = {}): FakeDaemon {
  const full: HelloReply = { ok: true, protocol: 1, build: BUILD, proxyBuild: OURS, pid: 4242, sessions: 0, clients: 1, ...hello };
  const daemon: FakeDaemon = {
    name,
    hello: full,
    ops: [],
    closed: false,
    proxyBuild: full.proxyBuild,
    reply,
    request: async (body) => {
      daemon.ops.push(body);
      seams.log.push(`${name}:${body.op}`);
      const custom = daemon.reply[body.op];
      if (custom) return { ok: true, ...custom(body) } as never;
      if (body.op === "status") {
        return { ok: true, build: full.build, proxyBuild: daemon.proxyBuild, sessions: full.sessions, proxy: { state: "ready" }, audit: { active: false } } as never;
      }
      if (body.op === "setPolicy") {
        daemon.proxyBuild ??= OURS;
        return { ok: true, controlGeneration: seams.generation } as never;
      }
      return { ok: true } as never;
    },
    close: () => {
      daemon.closed = true;
    },
  };
  return daemon;
}

function deps(running: FakeDaemon | undefined, over: Partial<VmBackendDeps> = {}): VmBackendDeps & { replaced: FakeDaemon[]; warnings: string[] } {
  const replaced: FakeDaemon[] = [];
  const warnings: string[] = [];
  return {
    replaced,
    warnings,
    build: BUILD,
    expectedProxyBuild: () => OURS,
    connect: async () => {
      seams.log.push("connect");
      return running;
    },
    replace: async (_context, old) => {
      seams.log.push(`replace:${(old as FakeDaemon).name}`);
      old.close();
      // This build's fresh daemon: no proxy VM until setPolicy boots one.
      const fresh = fakeDaemon("fresh", { proxyBuild: null, sessions: 0 });
      replaced.push(fresh);
      return fresh;
    },
    warn: (line) => warnings.push(line),
    credentials: () => {
      throw new Error("test: no token transport in this test");
    },
    syncTokens: async () => {
      seams.log.push("sync-tokens");
      return { failed: [], stale: [], failedMessages: {} };
    },
    lifecycle: new Proxy({
      lifecycleLock: async () => {
        if (seams.lockBusy) return undefined;
        seams.log.push("lock");
        return { assertHeld: () => {}, release: () => seams.log.push("unlock") };
      },
      lockBlocker: () => "lock: /x/lifecycle.lock",
    } as unknown as VmBackendDeps["lifecycle"], {
      get: (target, name) => {
        if (name in target) return (target as Record<string | symbol, unknown>)[name];
        throw new Error(`test: no lifecycle dep ${String(name)} in this test`);
      },
    }),
    sessions: async () => {
      throw new Error("test: no session deps in this test");
    },
    ingress: {
      connect: async () => running,
      connectRaw: async () => {
        throw new Error("test: no raw connection in this test");
      },
      delay: async () => undefined,
      print: () => undefined,
      hostPortRefusal: () => undefined,
    },
    rebuildImage: async () => {
      throw new Error("test: no image build in this test");
    },
    convertImage: async () => {
      throw new Error("test: no conversion in this test");
    },
    removeAgentImages: async () => {
      throw new Error("test: no image removal in this test");
    },
    ...over,
  };
}

const context = { projectRoot: "/nonexistent-runfree-vm", project: { paths: {} }, runtimeRoot: "/nonexistent", env: {} } as unknown as RuntimeContext;
const io = {} as RuntimeIO;

beforeEach(() => {
  seams.log.length = 0;
  seams.dockerCalls.length = 0;
  seams.processCalls.length = 0;
  seams.previous = undefined;
  seams.lockBusy = false;
});

afterEach(() => {
  vi.restoreAllMocks();
  expect(seams.dockerCalls).toEqual([]);
  expect(seams.processCalls).toEqual([]);
});

const sent = (daemon: FakeDaemon | undefined, op: string) => daemon?.ops.filter((body) => body.op === op) ?? [];

describe("setPolicy on the VM backend: OLD-2 (plan S4, spec VM-PD-7)", () => {
  it("a proxy of another build with live sessions: saved, not applied; setPolicy never sent; names runfree stop", async () => {
    const running = fakeDaemon("old", { proxyBuild: OTHER, sessions: 2 });
    const d = deps(running);
    const result = await vmSetPolicy(context, io, {}, d);
    expect(result.kind).toBe("waiting");
    expect(result.kind === "waiting" && result.reason).toMatch(/another Runfree build.*2 session\(s\) are live.*runfree stop.*runfree policy use-approved/);
    expect(sent(running, "setPolicy")).toEqual([]);
    expect(seams.log).not.toContain("publish");
    expect(d.replaced).toEqual([]);
    expect(running.closed).toBe(true);
  });

  it("a missing proxy label counts as another build: live sessions → saved, not applied", async () => {
    const running = fakeDaemon("old", { proxyBuild: null, sessions: 1 });
    const d = deps(running);
    const result = await vmSetPolicy(context, io, {}, d);
    expect(result).toMatchObject({ kind: "waiting", reason: expect.stringMatching(/no proxy build label.*runfree stop/) });
    expect(sent(running, "setPolicy")).toEqual([]);
    expect(seams.log).not.toContain("publish");
  });

  it("a proxy of another build with zero sessions: the daemon is replaced first, then the change is applied", async () => {
    const running = fakeDaemon("old", { proxyBuild: OTHER, sessions: 0 });
    const d = deps(running);
    const result = await vmSetPolicy(context, io, {}, d);
    expect(result).toEqual({ kind: "converged", controlGeneration: seams.generation });
    expect(sent(running, "setPolicy")).toEqual([]);
    expect(running.closed).toBe(true);
    const fresh = d.replaced[0];
    expect(sent(fresh, "setPolicy")).toEqual([{ op: "setPolicy", build: BUILD }]);
    // Replace before publication, publication before the apply.
    expect(seams.log.indexOf("replace:old")).toBeLessThan(seams.log.indexOf("publish"));
    expect(seams.log.indexOf("publish")).toBeLessThan(seams.log.indexOf("fresh:setPolicy"));
    expect(d.warnings.join("\n")).toMatch(/replaced before the change applies/);
    expect(fresh?.closed).toBe(true);
  });

  it("this build's daemon with no proxy VM running (a fresh daemon on runfree up): applied in place, no replacement, no warning", async () => {
    for (const state of ["down", "failed"]) {
      const running = fakeDaemon("fresh", { proxyBuild: null, partsProxyBuild: OURS, sessions: 0 }, {
        status: () => ({ build: BUILD, proxyBuild: running.proxyBuild, sessions: 0, proxy: { state: running.proxyBuild === null ? state : "ready" } }),
      });
      const d = deps(running);
      expect(await vmSetPolicy(context, io, {}, d)).toEqual({ kind: "converged", controlGeneration: seams.generation });
      expect(d.replaced).toEqual([]);
      expect(d.warnings).toEqual([]);
      expect(sent(running, "setPolicy")).toHaveLength(1);
    }
  });

  it("F4: the same version from another install (other parts label), proxy down → replaced; no setPolicy to the old daemon", async () => {
    for (const parts of [OTHER, null, undefined]) {
      seams.log.length = 0;
      const running = fakeDaemon("old", { proxyBuild: null, partsProxyBuild: parts, sessions: 0 }, {
        status: () => ({ build: BUILD, proxyBuild: null, sessions: 0, proxy: { state: "down" } }),
      });
      const d = deps(running);
      expect((await vmSetPolicy(context, io, {}, d)).kind).toBe("converged");
      expect(seams.log).toContain("replace:old");
      expect(sent(running, "setPolicy")).toEqual([]);
      expect(sent(d.replaced[0], "setPolicy")).toHaveLength(1);
    }
  });

  it("the replacement runs under the lifecycle lock: a lifecycle change in progress refuses it before any stop, and nothing is applied", async () => {
    seams.lockBusy = true;
    const running = fakeDaemon("old", { proxyBuild: OTHER, sessions: 0 });
    const d = deps(running);
    await expect(vmSetPolicy(context, io, {}, d)).rejects.toThrow(/lifecycle change is in progress.*saved.*runfree policy use-approved/);
    expect(d.replaced).toEqual([]);
    expect(seams.log).not.toContain("replace:old");
    expect(seams.log).not.toContain("publish");
    expect(sent(running, "setPolicy")).toEqual([]);
    // Reclaim: once the lock is free, the same change applies.
    seams.lockBusy = false;
    seams.log.length = 0;
    const again = deps(fakeDaemon("old", { proxyBuild: OTHER, sessions: 0 }));
    expect((await vmSetPolicy(context, io, {}, again)).kind).toBe("converged");
    expect(seams.log.indexOf("lock")).toBeLessThan(seams.log.indexOf("replace:old"));
    expect(seams.log.indexOf("replace:old")).toBeLessThan(seams.log.indexOf("unlock"));
  });

  it("a caller that already holds the lifecycle lock (up, rebuild) replaces without taking it again", async () => {
    seams.lockBusy = true;
    const d = deps(fakeDaemon("old", { proxyBuild: OTHER, sessions: 0 }));
    expect((await vmSetPolicy(context, io, { lifecycleLockHeld: true }, d)).kind).toBe("converged");
    expect(seams.log).toContain("replace:old");
    expect(seams.log).not.toContain("lock");
  });

  it("another build's daemon with no proxy VM running is still replaced", async () => {
    const running = fakeDaemon("old", { build: "0.6.9", proxyBuild: null, sessions: 0 }, {
      status: () => ({ build: "0.6.9", proxyBuild: null, sessions: 0, proxy: { state: "down" } }),
    });
    const d = deps(running);
    expect((await vmSetPolicy(context, io, {}, d)).kind).toBe("converged");
    expect(seams.log).toContain("replace:old");
    expect(sent(running, "setPolicy")).toEqual([]);
  });

  it("a missing label with zero sessions is replaced too", async () => {
    const running = fakeDaemon("old", { proxyBuild: null, sessions: 0 });
    const d = deps(running);
    expect((await vmSetPolicy(context, io, {}, d)).kind).toBe("converged");
    expect(seams.log).toContain("replace:old");
    expect(sent(running, "setPolicy")).toEqual([]);
  });

  it("a daemon of another CLI build counts as another build even with a matching proxy label", async () => {
    const running = fakeDaemon("old", { build: "0.6.9", proxyBuild: OURS, sessions: 1 });
    const result = await vmSetPolicy(context, io, {}, deps(running));
    expect(result).toMatchObject({ kind: "waiting", reason: expect.stringMatching(/another Runfree build \(0\.6\.9/) });
    expect(sent(running, "setPolicy")).toEqual([]);
  });

  it("a CLI build that carries no proxy label treats every proxy as another build", async () => {
    const running = fakeDaemon("old", { proxyBuild: OURS, sessions: 1 });
    const result = await vmSetPolicy(context, io, {}, deps(running, { expectedProxyBuild: () => undefined }));
    expect(result).toMatchObject({ kind: "waiting", reason: expect.stringMatching(/carries no proxy build label/) });
    expect(sent(running, "setPolicy")).toEqual([]);
  });

  it("a launch passes proxyFromAnotherBuild: wait — no replacement even with zero sessions", async () => {
    const running = fakeDaemon("old", { proxyBuild: OTHER, sessions: 0 });
    const d = deps(running);
    const result = await vmSetPolicy(context, io, { proxyFromAnotherBuild: "wait" }, d);
    expect(result).toMatchObject({ kind: "waiting", reason: expect.stringMatching(/runfree stop/) });
    expect(d.replaced).toEqual([]);
    expect(sent(running, "setPolicy")).toEqual([]);
  });

  it("reclaim: once the sessions end, the same change applies after the replacement", async () => {
    const running = fakeDaemon("old", { proxyBuild: OTHER, sessions: 1 });
    expect((await vmSetPolicy(context, io, {}, deps(running))).kind).toBe("waiting");
    const drained = fakeDaemon("old", { proxyBuild: OTHER, sessions: 0 });
    const d = deps(drained);
    expect((await vmSetPolicy(context, io, {}, d)).kind).toBe("converged");
    expect(sent(d.replaced[0], "setPolicy")).toHaveLength(1);
  });

  it("this build's proxy: applied in place, no replacement", async () => {
    seams.previous = { controlGeneration: `sha256:${"0".repeat(64)}` };
    const running = fakeDaemon("ours", { proxyBuild: OURS, sessions: 3 });
    const d = deps(running);
    expect(await vmSetPolicy(context, io, {}, d)).toEqual({ kind: "converged", controlGeneration: seams.generation });
    expect(sent(running, "setPolicy")).toEqual([{ op: "setPolicy", build: BUILD }]);
    expect(d.replaced).toEqual([]);
    expect(seams.log).toContain("clear-receipt");
  });

  it("no daemon running: saved and selected, nothing started", async () => {
    const d = deps(undefined);
    expect(await vmSetPolicy(context, io, {}, d)).toEqual({ kind: "selected", controlGeneration: seams.generation });
    expect(d.replaced).toEqual([]);
  });

  it("the proxy changed to another build between the fence and the apply: previous selection restored, setPolicy never sent", async () => {
    const running = fakeDaemon("ours", { proxyBuild: OURS, sessions: 1 });
    running.proxyBuild = OTHER;
    await expect(vmSetPolicy(context, io, {}, deps(running))).rejects.toThrow(/changed to another Runfree build.*restored/);
    expect(sent(running, "setPolicy")).toEqual([]);
    expect(seams.log.indexOf("restore")).toBeGreaterThan(seams.log.indexOf("publish"));
  });

  it("a daemon refusal (build-mismatch) restores the previous selection and reports the change as saved", async () => {
    const running = fakeDaemon("ours", { proxyBuild: OURS, sessions: 0 }, {
      setPolicy: () => ({ ok: false, code: "build-mismatch", message: "this project daemon does not apply it" }),
    });
    await expect(vmSetPolicy(context, io, {}, deps(running))).rejects.toThrow(/did not apply the policy: this project daemon does not apply it.*saved/);
    expect(seams.log).toContain("restore");
  });
});

describe("approvals on the VM backend", () => {
  const pendingRecord = {
    v: 1, id: ID, processEpoch: EPOCH, host: "api.github.com", method: "POST", path: "/repos/x/y/issues", category: "method",
    tokenNames: [], generation: "g", heldAt: "2026-11-23T10:00:00.000Z", expiresAt: "2099-11-23T10:02:00.000Z",
  };

  function approvalsDaemon(extra: FakeDaemon["reply"] = {}): FakeDaemon {
    return fakeDaemon("ours", {}, {
      pending: () => ({ processEpoch: EPOCH, records: [pendingRecord, { v: 1, id: "zz" }], writeApprovals: null }),
      ...extra,
    });
  }

  it("approve sends one decision record over projectd, without decidedAt, bound to the record's epoch", async () => {
    const daemon = approvalsDaemon();
    vi.spyOn(console, "log").mockImplementation(() => undefined);
    const backend = createVmRuntimeBackend(deps(daemon));
    expect(await backend.decide({ id: ID.slice(0, 8), deny: false }, context, io)).toBe(0);
    expect(sent(daemon, "decide")).toEqual([{ op: "decide", record: { v: 1, id: ID, processEpoch: EPOCH, decision: "approve", scope: "request" } }]);
    expect(daemon.closed).toBe(true);
  });

  it("an already-decided reply is reported, not retried", async () => {
    const daemon = approvalsDaemon({ decide: () => ({ ok: false, code: "already-decided", message: "already decided" }) });
    const logged: string[] = [];
    vi.spyOn(console, "log").mockImplementation(() => undefined);
    vi.spyOn(console, "error").mockImplementation((line: string) => logged.push(line));
    expect(await createVmRuntimeBackend(deps(daemon)).decide({ id: ID, deny: true }, context, io)).toBe(1);
    expect(sent(daemon, "decide")).toHaveLength(1);
    expect(logged.join("\n")).toMatch(/already decided/);
  });

  it("no daemon or no ready proxy VM: names runfree up, sends nothing", async () => {
    const out: string[] = [];
    vi.spyOn(console, "log").mockImplementation((line: string) => out.push(line));
    expect(await createVmRuntimeBackend(deps(undefined)).pending({ kind: "list" }, context, io)).toBe(1);
    const booting = fakeDaemon("ours", {}, { status: () => ({ build: BUILD, proxyBuild: null, sessions: 0, proxy: { state: "booting" } }) });
    expect(await createVmRuntimeBackend(deps(booting)).decide({ id: ID, deny: false }, context, io)).toBe(1);
    expect(sent(booting, "decide")).toEqual([]);
    expect(booting.closed).toBe(true);
    expect(out).toEqual(["no running proxy VM — start one with: runfree up", "no running proxy VM — start one with: runfree up"]);
  });

  it("clear-deny names the proxy's current deny nonce from its snapshot", async () => {
    const denyId = "3".repeat(32);
    let cleared = false;
    const snapshot = () => JSON.stringify({
      held: 0, denyId, updatedAt: "2026-11-24T00:00:00.000Z",
      grants: cleared ? [] : [{ effect: "deny", scope: "request", subject: "request", coverage: "host", host: "api.github.com" }],
    });
    const daemon = fakeDaemon("ours", {}, {
      pending: () => ({ processEpoch: EPOCH, records: [], writeApprovals: snapshot() }),
      clearDeny: () => {
        cleared = true;
        return { requestId: "4".repeat(32) };
      },
    });
    vi.useFakeTimers();
    try {
      vi.spyOn(console, "log").mockImplementation(() => undefined);
      const running = createVmRuntimeBackend(deps(daemon)).clearDeny(context, io);
      await vi.advanceTimersByTimeAsync(1_000);
      expect(await running).toBe(0);
    } finally {
      vi.useRealTimers();
    }
    expect(sent(daemon, "clearDeny")).toEqual([{ op: "clearDeny", denyId }]);
  });
});

describe("audit on the VM backend (NET-8)", () => {
  it("up --audit-network turns audit on for the requested window and prints the banner", async () => {
    const daemon = fakeDaemon("ours", {}, { audit: () => ({ active: true, expiresAt: "2099-01-01T00:00:00.000Z" }) });
    const out: string[] = [];
    vi.spyOn(console, "log").mockImplementation((line: string) => out.push(line));
    expect(await createVmRuntimeBackend(deps(daemon)).audit({ kind: "enable", options: { auditDurationMs: 60_000 } }, context, io)).toBe(0);
    expect(sent(daemon, "audit")).toEqual([{ op: "audit", on: true, durationMs: 60_000 }]);
    expect(out.join("\n")).toMatch(/NETWORK AUDIT MODE ACTIVE[\s\S]*until 2099-01-01T00:00:00.000Z/);
  });

  it("status reads the daemon's audit window; off turns it off", async () => {
    const daemon = fakeDaemon("ours", {}, {
      status: () => ({ build: BUILD, proxyBuild: OURS, sessions: 0, proxy: { state: "ready" }, audit: { active: true, expiresAt: new Date(Date.now() + 30 * 60_000).toISOString() } }),
    });
    const out: string[] = [];
    vi.spyOn(console, "log").mockImplementation((line: string) => out.push(line));
    const backend = createVmRuntimeBackend(deps(daemon));
    expect(await backend.audit({ kind: "status" }, context, io)).toBe(0);
    expect(out[0]).toBe("network audit: ACTIVE, expires in 30m");
    expect(out).toContain("disable immediately:   runfree audit off");
    expect(await backend.audit({ kind: "off" }, context, io)).toBe(0);
    expect(sent(daemon, "audit")).toEqual([{ op: "audit", on: false }]);
  });

  it("no daemon: status unknown, off is a no-op, on fails; nothing is started", async () => {
    const out: string[] = [];
    vi.spyOn(console, "log").mockImplementation((line: string) => out.push(line));
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    const backend = createVmRuntimeBackend(deps(undefined));
    expect(await backend.audit({ kind: "status" }, context, io)).toBe(0);
    expect(await backend.audit({ kind: "off" }, context, io)).toBe(0);
    expect(await backend.audit({ kind: "enable", options: { auditDurationMs: 60_000 } }, context, io)).toBe(1);
    expect(out).toEqual(["network audit: unknown (proxy not running)", "network audit: inactive (proxy not running)"]);
  });

});

describe("runtime reload-policy on the VM backend (spec §14)", () => {
  it("--force restarts the proxy VM, then re-reads every source and pushes the tokens again", async () => {
    const daemon = fakeDaemon("ours", {});
    vi.spyOn(console, "log").mockImplementation(() => undefined);
    await createVmRuntimeBackend(deps(daemon)).restart({ force: true }, () => context);
    expect(sent(daemon, "restart")).toEqual([{ op: "restart" }]);
    expect(seams.log.indexOf("ours:restart")).toBeLessThan(seams.log.indexOf("sync-tokens"));
    expect(daemon.closed).toBe(true);
  });

  it("--force: a token that does not sync after the restart fails the command, naming it", async () => {
    const daemon = fakeDaemon("ours", {});
    const errors: string[] = [];
    vi.spyOn(console, "log").mockImplementation(() => undefined);
    vi.spyOn(console, "error").mockImplementation((line: string) => errors.push(line));
    const before = process.exitCode;
    try {
      await createVmRuntimeBackend(deps(daemon, { syncTokens: async () => ({ failed: ["github"], stale: [], failedMessages: { github: "source unavailable" } }) }))
        .restart({ force: true }, () => context);
      expect(process.exitCode).toBe(1);
    } finally {
      process.exitCode = before;
    }
    expect(errors.join("\n")).toMatch(/github: source unavailable[\s\S]*credential sync failed for: github/);
  });

  it("--force with no daemon running restarts nothing and syncs nothing", async () => {
    vi.spyOn(console, "log").mockImplementation(() => undefined);
    await createVmRuntimeBackend(deps(undefined)).restart({ force: true }, () => context);
    expect(seams.log).toEqual(["connect"]);
  });

  it("a refused restart stops before any token sync", async () => {
    const daemon = fakeDaemon("ours", {}, { restart: () => ({ ok: false, code: "proxy-down", message: "boot failed" }) });
    await expect(createVmRuntimeBackend(deps(daemon)).restart({ force: true }, () => context)).rejects.toThrow(/did not restart the proxy VM: boot failed/);
    expect(seams.log).not.toContain("sync-tokens");
  });

  it("without --force it is setPolicy", async () => {
    const daemon = fakeDaemon("ours", {});
    const out: string[] = [];
    vi.spyOn(console, "log").mockImplementation((line: string) => out.push(line));
    await createVmRuntimeBackend(deps(daemon)).restart({ force: false }, () => context);
    expect(sent(daemon, "setPolicy")).toHaveLength(1);
    expect(out).toEqual([`effective policy: live now (effective policy generation ${seams.generation})`]);
  });
});

// S2, restored for WP6.5: every VM session op reaches the VM launch (its
// preparation) and never Docker's launch, a Docker client or a process.
describe("session ops never fall back to Docker (S2)", () => {
  function sessionDeps(prepared: string[]) {
    const stop = new Error("test: stop at the VM preparation");
    return async () => ({
      launch: {} as never,
      lifecycle: {} as never,
      prepare: async (_c: RuntimeContext, _io: RuntimeIO, o: unknown) => {
        prepared.push(JSON.stringify(o));
        throw stop;
      },
      connect: async () => undefined,
      connectRaw: async () => {
        throw new Error("test: no raw connection");
      },
      runtime: async () => ({
        // The host-side reviews pass; the launch they are handed must be the VM's.
        runAgentCommand: async (c: RuntimeContext, i: RuntimeIO, agent: string | undefined, options: object, launch?: (...args: unknown[]) => Promise<number>) => {
          if (launch === undefined) throw new Error("test: the VM path passed no launch: it would run Docker's");
          return launch(c, i, agent ?? "claude", options);
        },
        withWriteApprovalSession: async (_c: RuntimeContext, run: () => Promise<number>) => run(),
        withTokenAutoRefresh: async (_c: RuntimeContext, _i: RuntimeIO, _x: unknown, run: () => Promise<number>) => run(),
        reviewHeadlessAgentLaunch: async () => undefined,
        requireLaunchApprovalSelection: async () => undefined,
        reviewAgentServicesForLaunch: async () => 0,
      }) as never,
      report: () => undefined,
      signals: { on: () => undefined, off: () => undefined },
      terminal: () => ({ input: process.stdin, output: process.stdout }),
    });
  }

  it("resume and mcpCallback reach the VM preparation only", async () => {
    const prepared: string[] = [];
    const vm = createVmRuntimeBackend(deps(undefined, { sessions: sessionDeps(prepared) as never }));
    const item = { id: "r1", agent: "claude", conversationId: "11111111-2222-4333-8444-555555555555" };
    await expect(vm.startSession({ mode: "resume", context, io, item, options: {} } as never)).rejects.toThrow(/stop at the VM preparation/);
    await expect(vm.mcpCallback({ agent: "claude", server: "docs" }, context, io)).rejects.toThrow(/stop at the VM preparation/);
    expect(prepared).toHaveLength(2);
    expect(seams.dockerCalls).toEqual([]);
    expect(seams.processCalls).toEqual([]);
  });

  it.each(["interactive", "shell"] as const)("startSession %s reaches the VM preparation only", async (mode) => {
    const prepared: string[] = [];
    const vm = createVmRuntimeBackend(deps(undefined, { sessions: sessionDeps(prepared) as never }));
    const request = mode === "interactive"
      ? { mode, context, io, agent: "claude", options: { quiet: true, verbose: false } }
      : { mode, context, io, options: { verbose: false } };
    await expect(vm.startSession(request as never)).rejects.toThrow(/stop at the VM preparation/);
    expect(prepared).toHaveLength(1);
    expect(seams.dockerCalls).toEqual([]);
    expect(seams.processCalls).toEqual([]);
  });
});
