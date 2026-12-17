// The VM backend's lifecycle and observation operations on macOS, live:
// lifecycle.vm.test.ts's assertions with the real daemon and its proxy VM
// through rf-vz (MacLiveProject) and the macOS helper scan (plan phase M,
// M1): `darwinProjectVmHelperPids` (ps, plus lsof on Virtualization.framework
// VM processes) and `darwinResidentBytes` (ps rss) in place of the /proc scan.
//
//   status / resources   the real daemon's status, the proxy VM's rf-vz found
//                        by the helper scan, the real OAuth disk
//   logs                 follow with --verbose (marker pushed and removed on
//                        the real proxy VM); the session-end summary reads
//                        the real event log
//   stop / destroy       live session → refused without --force, nothing
//                        removed; --force → daemon, proxy VM and session end,
//                        helpers (rf-vz and the framework's VM process) gone
//                        before the overlay walk; a link planted in an
//                        overlay goes as itself, its host target stays
//
// Not here: agent VM root-disk writes. macOS reports none (vm-backend.ts:
// an APFS clone's unshared bytes are not readable through stat), and the
// session here is a stand-in, as on Linux. No internet: the one request is
// refused by the proxy's policy.

import { EventEmitter } from "node:events";
import childProcess from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import type { RuntimeContext } from "../../../../packages/cli/src/runtime/types.ts";
import { VM_VOLUMES_FOLDER } from "../../../../packages/cli/src/vm/agent-vm.ts";
import { connectProjectd, stopProjectd } from "../../../../packages/cli/src/vm/projectd/client.ts";
import { OAUTH_DISK_FILE } from "../../../../packages/cli/src/vm/projectd/oauth-disk.ts";
import type { VmDaemon } from "../../../../packages/cli/src/vm/vm-backend.ts";
import {
  darwinProjectVmHelperPids,
  darwinResidentBytes,
  randomTrashHex,
  vmDestroy,
  vmFollowLogs,
  type VmLifecycleDeps,
  vmPrintSessionDenialSummary,
  vmResources,
  vmStatus,
  vmStop,
} from "../../../../packages/cli/src/vm/vm-lifecycle.ts";
import { waitFor, waitForAsync } from "../fixture.ts";
import { leftoverMacFixtureState, processArgs, processesNaming } from "./mac-fixture.ts";

/** The framework's per-VM process path component, as vm-lifecycle.ts matches it. */
const VZ_VM_PROCESS = "/com.apple.Virtualization.VirtualMachine.xpc/";
import { addSession, connectThrough, type LiveClient, liveClient, LIVE_BUILD, MacLiveProject } from "./mac-live-project.ts";

describe("VM lifecycle and observation on the real daemon and proxy VM (macOS)", () => {
  const project = new MacLiveProject();
  let owner: LiveClient | undefined;
  let context: RuntimeContext;
  const verboseCalls: string[] = [];

  async function connect(): Promise<VmDaemon | undefined> {
    const connection = await connectProjectd(project.paths, LIVE_BUILD);
    if (connection === undefined || connection.hello === undefined) return undefined;
    return { hello: connection.hello, request: (body, timeoutMs) => connection.request(body, timeoutMs), close: () => connection.close() };
  }

  function deps(signals = new EventEmitter()): VmLifecycleDeps {
    return {
      build: LIVE_BUILD,
      uid: process.getuid?.() ?? 0,
      paths: () => project.paths,
      connect: () => connect(),
      start: () => {
        throw new Error("test: the daemon runs in this process");
      },
      stopDaemon: (paths, force) => stopProjectd(paths, { build: LIVE_BUILD, force }),
      // Test-only: one test file, no concurrent lifecycle change (sessions tests cover the lock).
      lifecycleLock: async () => ({ assertHeld: () => {}, release: () => {} }),
      lockBlocker: () => "test",
      helperPids: (vmDir) => darwinProjectVmHelperPids(vmDir),
      residentBytes: (pids) => darwinResidentBytes(pids),
      // As production on macOS (vm-backend.ts): not reported.
      rootDiskWrites: () => [],
      verbose: async (_context, name, on) => {
        const daemon = await connect();
        if (daemon === undefined) return false;
        try {
          const reply = await daemon.request({ op: "verbose", on, name });
          verboseCalls.push(`${on}:${reply.ok}`);
          return reply.ok === true;
        } finally {
          daemon.close();
        }
      },
      credentials: () => {
        throw new Error("test: no sync one-shot here");
      },
      prepareControls: () => {
        throw new Error("test: up is not run here");
      },
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
      randomHex: randomTrashHex,
      signals: signals as unknown as VmLifecycleDeps["signals"],
    };
  }

  const captured = async (run: () => Promise<number>): Promise<{ code: number; out: string }> => {
    const lines: string[] = [];
    const log = console.log;
    console.log = (line: unknown) => lines.push(String(line));
    try {
      return { code: await run(), out: lines.join("\n") };
    } finally {
      console.log = log;
    }
  };

  beforeAll(async () => {
    const policy = { hosts: ["api.example.com"] };
    project.prepare(policy);
    await project.start({ policy });
    const c = await liveClient(project.paths);
    expect(await c.call("setPolicy", { build: LIVE_BUILD })).toMatchObject({ ok: true });
    c.close();
    context = { projectRoot: project.root, project: { config: { version: 4, runtime: { subnet: "10.9.0.0/24" } }, paths: {} }, runtimeRoot: project.root, env: {} } as unknown as RuntimeContext;
  });

  afterAll(async () => {
    owner?.close();
    await project.stop();
    await waitFor("every helper to be gone", () => processesNaming(project.root).length === 0);
    project.dispose();
    expect(leftoverMacFixtureState()).toEqual([]);
  });

  test("status and resources read the real daemon; the helper scan finds the proxy VM's rf-vz", async () => {
    const status = await captured(() => vmStatus(context, deps()));
    expect(status.code).toBe(0);
    expect(status.out).toMatch(/project daemon: running \(pid \d+, build live-proxy-path\)/);
    expect(status.out).toMatch(/proxy VM: ready \(boot [0-9a-f-]{36}, effective policy generation sha256:[0-9a-f]{12}…\)/);
    expect(status.out).toContain("note: runtime.subnet is set in .runfree/runfree.json and ignored on the VM backend");
    const pids = darwinProjectVmHelperPids(project.paths.vmDir);
    expect(pids?.length ?? 0).toBeGreaterThan(0);
    // The proxy VM's rf-vz is among them (its argv names its sockets in vm/proxy/).
    const rfVz = processesNaming(path.join(project.paths.vmDir, "proxy"));
    expect(rfVz.length).toBeGreaterThan(0);
    for (const pid of rfVz) expect(pids).toContain(pid);
    // Positive control for the lsof attribution: the proxy VM's framework VM
    // process (it serves the VM's disks) must be among them, not only rf-vz and
    // the dialer. On a miss, every Virtualization process and its open files
    // are printed, so the matcher can be fixed from one run.
    const vzPids = (pids ?? []).filter((pid) => (processArgs(pid) ?? "").includes(VZ_VM_PROCESS));
    if (vzPids.length === 0) {
      const all = childProcess.spawnSync("/bin/ps", ["-A", "-ww", "-o", "pid=,uid=,stat=,command="], { encoding: "utf8", env: { LC_ALL: "C" } }).stdout;
      const vz = all.split("\n").filter((line) => line.includes("Virtualization"));
      const detail = vz.map((line) => {
        const pid = /^\s*(\d+)/.exec(line)?.[1] ?? "";
        const lsof = childProcess.spawnSync("/usr/sbin/lsof", ["-n", "-P", "-w", "-F", "n", "-p", pid], { encoding: "utf8", env: { LC_ALL: "C" } });
        return `${line}\n  lsof exit ${lsof.status} stderr ${JSON.stringify(lsof.stderr)}\n${lsof.stdout
          .split("\n")
          .filter((n) => n.startsWith("n"))
          .map((n) => `  ${n}`)
          .join("\n")}`;
      });
      throw new Error(
        `no Virtualization.framework VM process among the helper pids ${JSON.stringify(pids)} (state folder ${project.paths.stateDir}); Virtualization processes and their lsof names:\n${detail.join("\n") || "(none)"}`,
      );
    }
    const resources = await captured(() => vmResources(context, deps()));
    expect(resources.out).toMatch(/VM processes: \d+, [\d.]+ MiB resident/);
    expect(resources.out).toMatch(/MCP OAuth disk: [\d.]+ MiB/);
  });

  test("logs: follow with --verbose pushes and removes the marker on the real proxy VM; the session-end summary reads the real event log", async () => {
    const since = new Date().toISOString();
    owner = await liveClient(project.paths);
    const session = await addSession(owner, project, 1);
    const egress = await project.egress(session.slot);
    expect((await connectThrough(egress, "blocked-wp64.rfvm.test:8443")).status).toBe(403);
    egress.destroy();

    const signals = new EventEmitter();
    const written: string[] = [];
    const code = await vmFollowLogs(context, { verbose: true }, deps(signals), (line) => {
      written.push(line);
      if (line.includes("blocked-wp64.rfvm.test")) setImmediate(() => signals.emit("SIGTERM"));
    });
    expect(code).toBe(143);
    expect(written.some((line) => line.includes("proxy-denial:") && line.includes("blocked-wp64.rfvm.test"))).toBe(true);
    expect(verboseCalls).toEqual(["true:true", "false:true"]);

    const summary = await captured(async () => {
      await vmPrintSessionDenialSummary(context, { sinceIso: since }, deps());
      return 0;
    });
    expect(summary.out).toContain("blocked-wp64.rfvm.test");
  });

  test("stop and destroy refuse while a session lives; destroy --force ends everything, waits for the helpers, removes overlays without following links", async () => {
    const volumes = path.join(project.paths.stateDir, VM_VOLUMES_FOLDER);
    const overlay = path.join(volumes, "runfree-wp64-node-modules");
    fs.mkdirSync(path.join(overlay, "pkg"), { recursive: true, mode: 0o700 });
    fs.chmodSync(volumes, 0o700);
    fs.writeFileSync(path.join(overlay, "pkg", "index.js"), "1");
    const hostFile = path.join(project.root, "host-file");
    fs.writeFileSync(hostFile, "host");
    fs.symlinkSync(hostFile, path.join(overlay, "to-host-file"));
    fs.symlinkSync(project.root, path.join(overlay, "pkg", "to-host-dir"));
    childProcess.execFileSync("/usr/bin/mkfifo", [path.join(overlay, "pipe")]);
    const oauth = path.join(project.paths.stateDir, OAUTH_DISK_FILE);
    expect(fs.existsSync(oauth)).toBe(true);

    await expect(vmStop(context, deps(), {})).rejects.toThrow(/1 session\(s\) are live.*runfree stop --force/);
    await expect(vmDestroy(context, deps(), {})).rejects.toThrow(/nothing was destroyed: 1 session\(s\).*runfree destroy --force/);
    expect(fs.existsSync(overlay)).toBe(true);
    expect(fs.existsSync(oauth)).toBe(true);
    expect((await connect())?.hello.sessions).toBe(1);

    const destroyed = await captured(() => vmDestroy(context, deps(), { force: true }));
    expect(destroyed.code, destroyed.out).toBe(0);
    expect(destroyed.out).toMatch(/stopped the project daemon[\s\S]*removed the dependency overlay folders[\s\S]*destroyed this project's VM runtime/);
    // rf-vz and the framework's VM process with our files open are both gone.
    expect(darwinProjectVmHelperPids(project.paths.vmDir)).toEqual([]);
    expect(await connect()).toBeUndefined();
    expect(fs.existsSync(volumes)).toBe(false);
    expect(fs.existsSync(oauth)).toBe(false);
    expect(fs.readFileSync(hostFile, "utf8")).toBe("host");
    expect(fs.existsSync(path.join(project.root, "prefix"))).toBe(true);
    // The session's owner connection was closed by the daemon (VM-PD-4a).
    await waitForAsync("the session owner to see its connection closed", async () => owner?.socket.destroyed === true || owner?.socket.readableEnded === true);
  });
});
