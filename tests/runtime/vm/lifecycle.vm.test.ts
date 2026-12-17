// The VM backend's lifecycle and observation operations against a real
// project daemon and proxy VM (VM runtime plan WP6.4; spec §14, VM-PD-4a,
// VM-AG-5b). The CLI-level runs on `RUNFREE_BACKEND=vm` are WP6.6; here the
// vm-lifecycle.ts operations run with production transport (projectd.sock,
// `stopProjectd`, the /proc helper scan) and a test-only lifecycle lock.
//
//   status / resources   the real daemon's status, the proxy VM's QEMU found
//                        by the helper scan, the real OAuth disk
//   logs                 follow with --verbose (marker pushed and removed on
//                        the real proxy VM); the session-end summary and audit
//                        report parse the real event log
//   stop / destroy       live session → refused without --force, nothing
//                        removed; --force → daemon, proxy VM and session end,
//                        helpers gone before the overlay walk; a link planted in
//                        an overlay goes as itself, its host target stays

import { EventEmitter } from "node:events";
import childProcess from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import type { RuntimeContext } from "../../../packages/cli/src/runtime/types.ts";
import { VM_VOLUMES_FOLDER } from "../../../packages/cli/src/vm/agent-vm.ts";
import { connectProjectd, stopProjectd } from "../../../packages/cli/src/vm/projectd/client.ts";
import { OAUTH_DISK_FILE } from "../../../packages/cli/src/vm/projectd/oauth-disk.ts";
import type { VmDaemon } from "../../../packages/cli/src/vm/vm-backend.ts";
import {
  agentRootDiskWrites,
  projectVmHelperPids,
  randomTrashHex,
  residentBytes,
  vmDestroy,
  vmFollowLogs,
  type VmLifecycleDeps,
  vmPrintSessionDenialSummary,
  vmResources,
  vmStatus,
  vmStop,
} from "../../../packages/cli/src/vm/vm-lifecycle.ts";
import { leftoverFixtureState, processesMentioning, waitFor, waitForAsync } from "./fixture.ts";
import { addSession, connectThrough, type LiveClient, liveClient, LiveProject, LIVE_BUILD } from "./projectd-live.ts";

afterAll(() => {
  expect(leftoverFixtureState()).toEqual([]);
});

describe("VM lifecycle and observation on the real daemon and proxy VM", () => {
  let project: LiveProject;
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
      // Test-only: one test file, no concurrent lifecycle change (sessions.test.ts covers the lock).
      lifecycleLock: async () => ({ assertHeld: () => {}, release: () => {} }),
      lockBlocker: () => "test",
      helperPids: projectVmHelperPids,
      residentBytes,
      rootDiskWrites: agentRootDiskWrites,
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
    project = new LiveProject();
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
    await waitFor("every helper to be gone", () => processesMentioning(project.root).length === 0);
    fs.rmSync(project.root, { recursive: true, force: true });
  });

  test("status and resources read the real daemon; the helper scan finds the proxy VM's processes", async () => {
    const status = await captured(() => vmStatus(context, deps()));
    expect(status.code).toBe(0);
    expect(status.out).toMatch(/project daemon: running \(pid \d+, build live-proxy-path\)/);
    expect(status.out).toMatch(/proxy VM: ready \(boot [0-9a-f-]{36}, effective policy generation sha256:[0-9a-f]{12}…\)/);
    expect(status.out).toContain("note: runtime.subnet is set in .runfree/runfree.json and ignored on the VM backend");
    const pids = projectVmHelperPids(project.paths.vmDir);
    expect(pids?.length ?? 0).toBeGreaterThan(0);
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
    childProcess.execFileSync("mkfifo", [path.join(overlay, "pipe")]);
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
    expect(projectVmHelperPids(project.paths.vmDir)).toEqual([]);
    expect(await connect()).toBeUndefined();
    expect(fs.existsSync(volumes)).toBe(false);
    expect(fs.existsSync(oauth)).toBe(false);
    expect(fs.readFileSync(hostFile, "utf8")).toBe("host");
    expect(fs.existsSync(path.join(project.root, "prefix"))).toBe(true);
    // The session's owner connection was closed by the daemon (VM-PD-4a).
    await waitForAsync("the session owner to see its connection closed", async () => owner?.socket.destroyed === true || owner?.socket.readableEnded === true);
  });
});
