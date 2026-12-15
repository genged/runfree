import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, test, vi } from "vitest";
import type { ChildProcess } from "node:child_process";

// The default server privilege proof runs its denied-command probes through
// `spawnSync`; tests replace only that module boundary and pass through to the
// real implementation otherwise.
const childProcessMocks = vi.hoisted(() => ({ spawnSync: undefined as unknown as ReturnType<typeof vi.fn> }));
vi.mock("node:child_process", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:child_process")>();
  childProcessMocks.spawnSync = vi.fn(actual.spawnSync);
  return { ...actual, default: { ...actual, spawnSync: childProcessMocks.spawnSync }, spawnSync: childProcessMocks.spawnSync };
});

import {
  approvalsDecisionsDirFromEnv,
  approvalsPendingDirFromEnv,
} from "@runfree/runtime-contracts/write-approvals";
import {
  SESSION_ELIGIBILITY_PATH,
  SESSION_FILES_DIR,
} from "@runfree/runtime-contracts/session-file";
import { auditMarkerPathFromEnv } from "./audit.ts";
import {
  createFirewallRefreshScheduler,
  createSessionAdmissionScheduler,
  ensureProxyOwnedStateDirs,
  main,
  serverLaunchCommand,
  verifyServerDeniedCommands,
  waitForServerPrivilegeProofOrKill,
} from "./entrypoint.ts";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("proxy entrypoint", () => {
  // Negative-before-side-effect proof for the mandatory source-ip identity
  // mode: `main()` must refuse before its FIRST side effect (the proxy-owned
  // state dirs), which in program order precedes firewall plan construction,
  // nftables setup, and the request-proxy child. The observable evidence is
  // the injectable OAuth state dir: refusal leaves it uncreated.
  test.each([
    [
      "identity mode absent",
      { RUNFREE_PROJECT_ID: "0123456789ab" },
      /RUNFREE_SESSION_IDENTITY_MODE must be "source-ip-v1"/,
    ],
    [
      "identity mode is the retired runtime-wide mode",
      { RUNFREE_SESSION_IDENTITY_MODE: "runtime-v1", RUNFREE_PROJECT_ID: "0123456789ab" },
      /RUNFREE_SESSION_IDENTITY_MODE must be "source-ip-v1"/,
    ],
    [
      "session registry dir configured empty",
      {
        RUNFREE_SESSION_IDENTITY_MODE: "source-ip-v1",
        RUNFREE_SESSION_REGISTRY_DIR: "  ",
        RUNFREE_PROJECT_ID: "0123456789ab",
      },
      /session registry directory/,
    ],
    [
      "project id absent",
      { RUNFREE_SESSION_IDENTITY_MODE: "source-ip-v1" },
      /RUNFREE_PROJECT_ID is required/,
    ],
    [
      // The VM upstream seam can never be turned on in the Docker runtime,
      // even with an otherwise complete environment and the exact VM value.
      "the proxy VM's upstream seam is set",
      {
        RUNFREE_SESSION_IDENTITY_MODE: "source-ip-v1",
        RUNFREE_SESSION_ADMISSION_SOURCE: "files",
        RUNFREE_PROJECT_ID: "0123456789ab",
        RUNFREE_PROXY_UPSTREAM: "http://127.0.0.1:9201",
      },
      /RUNFREE_PROXY_UPSTREAM is for the proxy VM only/,
    ],
    [
      "the upstream seam is set but empty",
      {
        RUNFREE_SESSION_IDENTITY_MODE: "source-ip-v1",
        RUNFREE_SESSION_ADMISSION_SOURCE: "files",
        RUNFREE_PROJECT_ID: "0123456789ab",
        RUNFREE_PROXY_UPSTREAM: "",
      },
      /RUNFREE_PROXY_UPSTREAM is for the proxy VM only/,
    ],
  ])("refuses startup with no state or firewall side effect when %s", async (_label, env, message) => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-entrypoint-refusal-"));
    const oauthDir = path.join(tmp, "oauth-state");
    const savedKeys = [
      "RUNFREE_OAUTH_STATE_DIR",
      "RUNFREE_SESSION_IDENTITY_MODE",
      "RUNFREE_SESSION_REGISTRY_DIR",
      "RUNFREE_PROJECT_ID",
      "RUNFREE_SESSION_ADMISSION_SOURCE",
      "RUNFREE_PROXY_UPSTREAM",
    ] as const;
    const saved = Object.fromEntries(savedKeys.map((key) => [key, process.env[key]]));
    try {
      for (const key of savedKeys) delete process.env[key];
      process.env.RUNFREE_OAUTH_STATE_DIR = oauthDir;
      Object.assign(process.env, env);
      await expect(main()).rejects.toThrow(message);
      expect(fs.existsSync(oauthDir)).toBe(false);
    } finally {
      for (const key of savedKeys) {
        if (saved[key] === undefined) delete process.env[key];
        else process.env[key] = saved[key];
      }
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("server launcher uses setpriv fixed argv and no shell", () => {
    expect(serverLaunchCommand()).toEqual({
      command: "setpriv",
      args: [
        "--reuid=1001",
        "--regid=1001",
        "--clear-groups",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--bounding-set=-net_admin,-net_raw",
        "--no-new-privs",
        process.execPath,
        "server",
      ],
      options: { shell: false },
    });
  });

  test("prepares proxy-owned OAuth state before dropping privileges", () => {
    const mkdir = vi.spyOn(fs, "mkdirSync").mockImplementation(() => undefined as never);
    const chown = vi.spyOn(fs, "chownSync").mockImplementation(() => undefined);
    const chmod = vi.spyOn(fs, "chmodSync").mockImplementation(() => undefined);

    ensureProxyOwnedStateDirs();

    expect(mkdir).toHaveBeenCalledWith("/run/runfree-oauth", { recursive: true, mode: 0o700 });
    expect(chown).toHaveBeenCalledWith("/run/runfree-oauth", 1001, 1001);
    expect(chmod).toHaveBeenCalledWith("/run/runfree-oauth", 0o700);
  });

  test("audit marker dir is root-owned and never handed to the proxy server UID; the spool dir is", () => {
    const mkdir = vi.spyOn(fs, "mkdirSync").mockImplementation(() => undefined as never);
    const chown = vi.spyOn(fs, "chownSync").mockImplementation(() => undefined);
    const chmod = vi.spyOn(fs, "chmodSync").mockImplementation(() => undefined);

    ensureProxyOwnedStateDirs();

    // Host-only enablement linchpin: the marker dir is root-owned (0:0) with
    // a non-group/world-writable mode, so the UID-1001 proxy server — the
    // process most exposed to agent-controlled bytes — cannot create or
    // mutate the audit marker. Only the host CLI's root docker-exec path can.
    expect(mkdir).toHaveBeenCalledWith("/run/runfree-proxy-audit", { recursive: true, mode: 0o755 });
    expect(chown).toHaveBeenCalledWith("/run/runfree-proxy-audit", 0, 0);
    expect(chmod).toHaveBeenCalledWith("/run/runfree-proxy-audit", 0o755);
    expect(chown).not.toHaveBeenCalledWith("/run/runfree-proxy-audit", 1001, 1001);

    // The spool dir is the one intentional UID-1001 → root channel.
    expect(mkdir).toHaveBeenCalledWith("/run/runfree-proxy-audit-spool", { recursive: true, mode: 0o755 });
    expect(chown).toHaveBeenCalledWith("/run/runfree-proxy-audit-spool", 1001, 1001);
    expect(chmod).toHaveBeenCalledWith("/run/runfree-proxy-audit-spool", 0o755);
  });

  test("policy-generation status paths re-assert the audit-style ownership split at startup", () => {
    const mkdir = vi.spyOn(fs, "mkdirSync").mockImplementation(() => undefined as never);
    const chown = vi.spyOn(fs, "chownSync").mockImplementation(() => undefined);
    const chmod = vi.spyOn(fs, "chmodSync").mockImplementation(() => undefined);
    vi.spyOn(fs, "rmSync").mockImplementation(() => undefined);

    ensureProxyOwnedStateDirs();

    // firewall.json lives in the root-owned status root: the UID-1001 request
    // proxy must never be able to fabricate firewall convergence.
    expect(mkdir).toHaveBeenCalledWith("/run/runfree-proxy-status", { recursive: true, mode: 0o755 });
    expect(chown).toHaveBeenCalledWith("/run/runfree-proxy-status", 0, 0);
    expect(chmod).toHaveBeenCalledWith("/run/runfree-proxy-status", 0o755);
    expect(chown).not.toHaveBeenCalledWith("/run/runfree-proxy-status", 1001, 1001);

    // request-proxy.json lives in a uid-1001 subdirectory pre-created here.
    expect(mkdir).toHaveBeenCalledWith("/run/runfree-proxy-status/request-proxy", { recursive: true, mode: 0o755 });
    expect(chown).toHaveBeenCalledWith("/run/runfree-proxy-status/request-proxy", 1001, 1001);
    expect(chmod).toHaveBeenCalledWith("/run/runfree-proxy-status/request-proxy", 0o755);
  });

  test("clears a stale session file and recreates the session-files dir root-owned, and removes eligibility.json, at startup", () => {
    const mkdir = vi.spyOn(fs, "mkdirSync").mockImplementation(() => undefined as never);
    const chown = vi.spyOn(fs, "chownSync").mockImplementation(() => undefined);
    const chmod = vi.spyOn(fs, "chmodSync").mockImplementation(() => undefined);
    const remove = vi.spyOn(fs, "rmSync").mockImplementation(() => undefined);
    vi.spyOn(fs, "existsSync").mockImplementation((target) => target === SESSION_FILES_DIR);
    vi.spyOn(fs, "readdirSync").mockImplementation(
      (target) => (target === SESSION_FILES_DIR ? ["stale-session.json"] : []) as never,
    );

    ensureProxyOwnedStateDirs();

    // A restart always begins deny-all: a session file left behind by a
    // crash or a prior incarnation must never survive into the new process,
    // even though the directory itself is not torn down.
    expect(remove).toHaveBeenCalledWith(
      path.join(SESSION_FILES_DIR, "stale-session.json"),
      { recursive: true, force: true },
    );
    expect(mkdir).toHaveBeenCalledWith(SESSION_FILES_DIR, { recursive: true, mode: 0o755 });
    expect(chown).toHaveBeenCalledWith(SESSION_FILES_DIR, 0, 0);
    expect(chmod).toHaveBeenCalledWith(SESSION_FILES_DIR, 0o755);

    // The host heartbeat republishes eligibility.json; a stale copy must not
    // outlive the process that authorized it.
    expect(remove).toHaveBeenCalledWith(SESSION_ELIGIBILITY_PATH, { force: true });
  });

  test("no approval authorization survives the process that minted it", () => {
    // The approvals and audit directories are per-container tmpfs, so a
    // replacement proxy starts them empty on its own. The path that needs this
    // clear is the in-place `docker restart <proxyId>` the admin reload takes:
    // the tmpfs survives it and the entrypoint re-runs. A decision record is a
    // boundary-widening authorization minted by one host CLI root exec against
    // one proxy process; carrying it into the next incarnation would let a
    // widened write approval outlive the process and the operator that granted
    // it. Same reasoning retires the pending holds and the root-owned audit
    // marker (the host-only enablement switch for audit mode).
    const cleared = [approvalsPendingDirFromEnv(), approvalsDecisionsDirFromEnv(), path.dirname(auditMarkerPathFromEnv())];
    vi.spyOn(fs, "mkdirSync").mockImplementation(() => undefined as never);
    vi.spyOn(fs, "chownSync").mockImplementation(() => undefined);
    vi.spyOn(fs, "chmodSync").mockImplementation(() => undefined);
    const remove = vi.spyOn(fs, "rmSync").mockImplementation(() => undefined);
    vi.spyOn(fs, "existsSync").mockImplementation((target) => cleared.includes(target as string));
    vi.spyOn(fs, "readdirSync").mockImplementation(
      (target) => (cleared.includes(target as string) ? ["left-behind"] : []) as never,
    );

    ensureProxyOwnedStateDirs();

    for (const dir of cleared) {
      expect(remove).toHaveBeenCalledWith(path.join(dir, "left-behind"), { recursive: true, force: true });
    }
  });

  describe("default server privilege proof", () => {
    const PROVEN_STATUS = [
      "Name:\tnode",
      "Uid:\t1001\t1001\t1001\t1001",
      "Gid:\t1001\t1001\t1001\t1001",
      "Groups:\t",
      "NoNewPrivs:\t1",
      "CapInh:\t0000000000000000",
      "CapPrm:\t0000000000000000",
      "CapEff:\t0000000000000000",
      "CapBnd:\t000001ffffffcfff",
      "CapAmb:\t0000000000000000",
      "",
    ].join("\n");
    const ROOT_STATUS = [
      "Name:\tnode",
      "Uid:\t0\t0\t0\t0",
      "Gid:\t0\t0\t0\t0",
      "Groups:\t",
      "NoNewPrivs:\t0",
      "CapInh:\t0000000000000000",
      "CapPrm:\t000001ffffffffff",
      "CapEff:\t000001ffffffffff",
      "CapBnd:\t000001ffffffffff",
      "CapAmb:\t0000000000000000",
      "",
    ].join("\n");

    function fakeChild(): { child: ChildProcess; kill: ReturnType<typeof vi.fn> } {
      const kill = vi.fn();
      const child = { pid: 123, exitCode: null, signalCode: null, kill } as unknown as ChildProcess;
      return { child, kill };
    }

    function fakeProcStatus(next: () => string): ReturnType<typeof vi.fn> {
      const reads = vi.fn(next);
      const realReadFileSync = fs.readFileSync;
      vi.spyOn(fs, "readFileSync").mockImplementation(((target: fs.PathOrFileDescriptor, options?: unknown) => {
        if (target === "/proc/123/status") return reads();
        return (realReadFileSync as (...args: unknown[]) => unknown)(target, options);
      }) as typeof fs.readFileSync);
      return reads;
    }

    function denyProbes(): void {
      childProcessMocks.spawnSync.mockImplementation(() => ({
        pid: 0,
        output: [],
        status: 1,
        signal: null,
        stdout: "",
        stderr: "Operation not permitted",
      }));
    }

    afterEach(() => {
      childProcessMocks.spawnSync.mockReset();
      vi.useRealTimers();
    });

    test("rejects with the last verification error and kills the child when verification never succeeds", async () => {
      vi.useFakeTimers();
      const reads = fakeProcStatus(() => ROOT_STATUS);
      const { child, kill } = fakeChild();

      const outcome = waitForServerPrivilegeProofOrKill(child).then(
        () => ({ resolved: true as const }),
        (error: unknown) => ({ resolved: false as const, error }),
      );
      await vi.advanceTimersByTimeAsync(5_100);
      const result = await outcome;

      expect(result.resolved).toBe(false);
      expect(String((result as { error: unknown }).error)).toContain("proxy server Uid expected 1001 1001 1001 1001, got 0\t0\t0\t0");
      expect(kill).toHaveBeenCalledWith("SIGTERM");
      expect(reads.mock.calls.length).toBeGreaterThan(1);
      expect(childProcessMocks.spawnSync).not.toHaveBeenCalled();
    });

    test("resolves without killing when the server status is unprivileged and probes are denied", async () => {
      const reads = fakeProcStatus(() => PROVEN_STATUS);
      denyProbes();
      vi.spyOn(console, "log").mockImplementation(() => undefined);
      const { child, kill } = fakeChild();

      await expect(waitForServerPrivilegeProofOrKill(child)).resolves.toBeUndefined();

      expect(reads).toHaveBeenCalledTimes(1);
      expect(childProcessMocks.spawnSync).toHaveBeenCalledTimes(3);
      expect(kill).not.toHaveBeenCalled();
    });

    test("resolves without killing when verification first fails and then passes within the deadline", async () => {
      vi.useFakeTimers();
      let attempt = 0;
      const reads = fakeProcStatus(() => (++attempt < 3 ? ROOT_STATUS : PROVEN_STATUS));
      denyProbes();
      vi.spyOn(console, "log").mockImplementation(() => undefined);
      const { child, kill } = fakeChild();

      const outcome = waitForServerPrivilegeProofOrKill(child);
      await vi.advanceTimersByTimeAsync(200);

      await expect(outcome).resolves.toBeUndefined();
      expect(reads).toHaveBeenCalledTimes(3);
      expect(kill).not.toHaveBeenCalled();
    });

    test("rejects without killing when the server child exits before verification", async () => {
      const reads = fakeProcStatus(() => PROVEN_STATUS);
      const kill = vi.fn();
      const child = { pid: 123, exitCode: 1, signalCode: null, kill } as unknown as ChildProcess;

      await expect(waitForServerPrivilegeProofOrKill(child)).rejects.toThrow(
        "server child exited before privilege verification: code=1 signal=null",
      );
      expect(reads).not.toHaveBeenCalled();
      expect(kill).not.toHaveBeenCalled();
    });
  });

  test("server privilege proof denies firewall and route administration commands", () => {
    const probes: string[] = [];

    verifyServerDeniedCommands((probe) => {
      probes.push([probe.command, ...probe.args].join(" "));
      return { status: 1, signal: null, stdout: "", stderr: "Operation not permitted" };
    });

    expect(probes).toEqual([
      "nft list ruleset",
      "nft list set inet runfree_proxy allowed_ipv4",
      "ip route add blackhole 203.0.113.254/32",
    ]);
  });

  test("server privilege proof rejects successful firewall or route probes", () => {
    expect(() => verifyServerDeniedCommands(() => ({ status: 0, signal: null, stdout: "unexpected", stderr: "" })))
      .toThrow(/unexpectedly succeeded/);
  });

  test("serializes firewall refresh ticks and honors the DNS interval", async () => {
    let now = 1_000;
    let releaseFirstRefresh!: () => void;
    const refreshPolicyAndIps = vi.fn((options: { refreshDns: boolean }) => {
      if (refreshPolicyAndIps.mock.calls.length === 1) {
        return new Promise<undefined>((resolve) => {
          releaseFirstRefresh = () => resolve(undefined);
        });
      }
      return Promise.resolve(undefined);
    });
    const scheduler = createFirewallRefreshScheduler({
      controller: { refreshPolicyAndIps },
      policyIntervalMs: 2_000,
      dnsIntervalMs: 300_000,
      nowMs: () => now,
      log: () => {},
    });

    const first = scheduler.tick();
    await scheduler.tick();
    expect(refreshPolicyAndIps).toHaveBeenCalledTimes(1);
    expect(refreshPolicyAndIps).toHaveBeenNthCalledWith(1, { refreshDns: false });

    // The tick that found a refresh running is not dropped: exactly one more
    // pass runs once the first finishes, so a policy edit behind a slow
    // refresh waits for that refresh, never for a whole extra interval.
    releaseFirstRefresh();
    await first;
    expect(refreshPolicyAndIps).toHaveBeenCalledTimes(2);
    expect(refreshPolicyAndIps).toHaveBeenNthCalledWith(2, { refreshDns: false });

    now += 299_000;
    await scheduler.tick();
    expect(refreshPolicyAndIps).toHaveBeenNthCalledWith(3, { refreshDns: false });

    now += 1_000;
    await scheduler.tick();
    expect(refreshPolicyAndIps).toHaveBeenNthCalledWith(4, { refreshDns: true });
  });

  test("a DNS-interval refresh that could not resolve leaves the interval due", async () => {
    let now = 1_000;
    let dnsRefreshed = false;
    const refreshPolicyAndIps = vi.fn(async () => ({ dnsRefreshed }));
    const scheduler = createFirewallRefreshScheduler({
      controller: { refreshPolicyAndIps },
      policyIntervalMs: 2_000,
      dnsIntervalMs: 300_000,
      nowMs: () => now,
      log: () => {},
    });

    now += 300_000;
    await scheduler.tick();
    expect(refreshPolicyAndIps).toHaveBeenLastCalledWith({ refreshDns: true });
    // The policy was unreadable, so nothing was resolved: ask again next tick.
    now += 2_000;
    await scheduler.tick();
    expect(refreshPolicyAndIps).toHaveBeenLastCalledWith({ refreshDns: true });
    dnsRefreshed = true;
    now += 2_000;
    await scheduler.tick();
    expect(refreshPolicyAndIps).toHaveBeenLastCalledWith({ refreshDns: true });
    now += 2_000;
    await scheduler.tick();
    expect(refreshPolicyAndIps).toHaveBeenLastCalledWith({ refreshDns: false });
  });

  test("runs admission independently while maintenance is blocked", async () => {
    let releaseMaintenance!: () => void;
    const refreshPolicyAndIps = vi.fn(() => new Promise<undefined>((resolve) => {
      releaseMaintenance = () => resolve(undefined);
    }));
    const reconcileSessionAdmission = vi.fn(async () => {});
    const maintenance = createFirewallRefreshScheduler({
      controller: { refreshPolicyAndIps },
      policyIntervalMs: 2_000,
      dnsIntervalMs: 300_000,
      log: () => {},
    });
    const admission = createSessionAdmissionScheduler({
      controller: { reconcileSessionAdmission },
      log: () => {},
    });

    const blockedMaintenance = maintenance.tick();
    await admission.tick();

    expect(refreshPolicyAndIps).toHaveBeenCalledTimes(1);
    expect(reconcileSessionAdmission).toHaveBeenCalledTimes(1);
    releaseMaintenance();
    await blockedMaintenance;
  });

  test("coalesces busy admission ticks into one pass over the latest state", async () => {
    let selected = "generation-a";
    let releaseFirst!: () => void;
    const observed: string[] = [];
    const reconcileSessionAdmission = vi.fn(async () => {
      observed.push(selected);
      if (observed.length === 1) {
        await new Promise<void>((resolve) => {
          releaseFirst = resolve;
        });
      }
    });
    const logs: string[] = [];
    const scheduler = createSessionAdmissionScheduler({
      controller: { reconcileSessionAdmission },
      log: (line) => logs.push(line),
    });

    const first = scheduler.tick();
    selected = "generation-b";
    await scheduler.tick();
    selected = "generation-c";
    await scheduler.tick();
    releaseFirst();
    await first;

    expect(observed).toEqual(["generation-a", "generation-c"]);

    reconcileSessionAdmission.mockRejectedValueOnce(new Error("local reconciliation failed"));
    await scheduler.tick();
    await scheduler.tick();
    expect(logs).toContainEqual(expect.stringContaining("local reconciliation failed"));
    expect(reconcileSessionAdmission).toHaveBeenCalledTimes(4);
  });
});

// Launch plan Task 7 is a cadence change: the firewall's session set is now
// rebuilt on an input event as well as on the 100 ms interval. These cases
// re-prove what the old loop gave for free (AGENTS.md: coverage that only held
// because the system was slow is not proof).
describe("event-driven session admission scheduler", () => {
  type FakeWatch = {
    fire: () => void;
    rearms: number;
    closed: boolean;
  };

  function schedulerWithFakeWatch(reconcileSessionAdmission: () => Promise<void>, log: (line: string) => void = () => {}) {
    const fake: FakeWatch & { created: number } = { fire: () => {}, rearms: 0, closed: false, created: 0 };
    const scheduler = createSessionAdmissionScheduler({
      controller: { reconcileSessionAdmission },
      intervalMs: 100,
      log,
      createWatch: (onChange) => {
        fake.created += 1;
        fake.fire = onChange;
        return {
          rearm: () => {
            fake.rearms += 1;
          },
          close: () => {
            fake.closed = true;
          },
          armedCount: () => (fake.closed ? 0 : 3),
        };
      },
    });
    return { scheduler, fake };
  }

  afterEach(() => {
    vi.useRealTimers();
  });

  test("an input event rebuilds the set before the interval would (I1)", async () => {
    vi.useFakeTimers();
    const reconcile = vi.fn(async () => {});
    const { scheduler, fake } = schedulerWithFakeWatch(reconcile);
    scheduler.start();
    // Watch-then-list: start arms and reconciles once, so a file written
    // before the watcher existed is not left to the interval.
    await vi.advanceTimersByTimeAsync(0);
    expect(fake.rearms).toBe(1);
    expect(reconcile).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(10);
    fake.fire();
    await vi.advanceTimersByTimeAsync(0);
    expect(reconcile).toHaveBeenCalledTimes(2);
    scheduler.stop();
  });

  test("with the watcher armed and no event, the interval still rebuilds every tick (I2: lease expiry)", async () => {
    // A lease runs out with no file change, so no event can ever report it.
    vi.useFakeTimers();
    const reconcile = vi.fn(async () => {});
    const { scheduler, fake } = schedulerWithFakeWatch(reconcile);
    scheduler.start();
    await vi.advanceTimersByTimeAsync(0);
    await vi.advanceTimersByTimeAsync(500);
    expect(reconcile).toHaveBeenCalledTimes(6);
    // Every backstop tick also re-arms a failed or replaced watcher (I5).
    expect(fake.rearms).toBe(6);
    scheduler.stop();
  });

  test("a burst of events during a rebuild costs exactly one more rebuild (I6)", async () => {
    let release!: () => void;
    let calls = 0;
    const reconcile = vi.fn(() => {
      calls += 1;
      if (calls !== 2) return Promise.resolve();
      return new Promise<void>((resolve) => {
        release = resolve;
      });
    });
    const { scheduler, fake } = schedulerWithFakeWatch(reconcile);
    vi.useFakeTimers();
    scheduler.start();
    await vi.advanceTimersByTimeAsync(0);
    fake.fire();
    for (let index = 0; index < 50; index += 1) fake.fire();
    release();
    await vi.advanceTimersByTimeAsync(0);
    expect(reconcile).toHaveBeenCalledTimes(3);
    scheduler.stop();
  });

  test("no event rebuilds before start or after stop, and stop closes the watcher (I9)", async () => {
    vi.useFakeTimers();
    const reconcile = vi.fn(async () => {});
    const { scheduler, fake } = schedulerWithFakeWatch(reconcile);
    // Nothing is watched until start, which main() calls only after the
    // controller is initialized.
    await vi.advanceTimersByTimeAsync(1_000);
    expect(fake.created).toBe(0);
    expect(reconcile).not.toHaveBeenCalled();

    scheduler.start();
    await vi.advanceTimersByTimeAsync(0);
    const started = reconcile.mock.calls.length;
    scheduler.stop();
    expect(fake.closed).toBe(true);
    fake.fire();
    await scheduler.tick();
    await vi.advanceTimersByTimeAsync(1_000);
    expect(reconcile).toHaveBeenCalledTimes(started);
  });

  test("a repeating reconcile failure is logged once, not once per event", async () => {
    const logs: string[] = [];
    const reconcile = vi.fn<() => Promise<void>>(async () => {
      throw new Error("nft set verification failed");
    });
    const { scheduler, fake } = schedulerWithFakeWatch(reconcile, (line) => logs.push(line));
    vi.useFakeTimers();
    scheduler.start();
    for (let index = 0; index < 5; index += 1) {
      fake.fire();
      await vi.advanceTimersByTimeAsync(0);
    }
    expect(logs.filter((line) => line.includes("nft set verification failed"))).toHaveLength(1);
    reconcile.mockResolvedValueOnce(undefined);
    fake.fire();
    await vi.advanceTimersByTimeAsync(0);
    fake.fire();
    await vi.advanceTimersByTimeAsync(0);
    // A recovery resets the dedupe, so the next failure is reported again.
    expect(logs.filter((line) => line.includes("nft set verification failed"))).toHaveLength(2);
    scheduler.stop();
  });
});
