// The shared proxy VM through projectd on macOS, live (VM runtime spec D3,
// D5, D30, VM-PX-1..13, VM-MX-8..11, VM-PD-7, SEC-4, SEC-11, SEC-17; plan
// phase M, M1): proxy-vm.vm.test.ts's assertions with rf-vz in place of
// QEMU under rfconfine.
//
//   client ─projectd.sock─▶ Projectd (in this process, real socket)
//     setPolicy ─▶ ProxyVm: CA + saved generation read ─▶ rf-vz (VzLauncher)
//       ─▶ `[init] LOCKED` ─▶ muxes ─▶ hello ─▶ CA ─▶ payloads, active.json
//       ─▶ hostsvc + gateway file ─▶ start ─▶ ready by the proxy's status file
//     setToken (bound to boot id and generation) ─▶ /run/runfree-proxy-secrets/<name>
//
// Everything but the lock is production code (defaultProxyVmDeps on darwin:
// the OAuth disk from the verified blank part, rf-vz, the muxes, the control
// receiver, the request proxy and its privilege proof). macOS has no netns
// proof (rf-vz's argv has no network or vsock device), so the Linux S3
// negative (a failed proof kills the VM before any mux) has no macOS form.
// No dialer: nothing in this file leaves the host.

import childProcess from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

import { PROJECTD_PROTOCOL_VERSION } from "@runfree/runtime-contracts/projectd-api";
import { BUILD_LABEL_PATTERN, PROXY_VM_PATHS, VM_CONTROL_PROTOCOL_VERSION } from "@runfree/runtime-contracts/vm-control";
import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { Projectd, type ProjectdDeps, PROXY_CONSOLE_FILE, PROXY_EVENT_LOG_FILE } from "../../../../packages/cli/src/vm/projectd/daemon.ts";
import { mintTestProjectCa, publishTestGeneration } from "../../../../packages/cli/src/vm/projectd/proxy-authority.test-harness.ts";
import { ProxyNet } from "../../../../packages/cli/src/vm/projectd/proxy-net.ts";
import { defaultProxyVmDeps, type ProxyVmDeps } from "../../../../packages/cli/src/vm/projectd/proxy-vm.ts";
import { ensureVmFolder, processAlive, procStartTime, projectdPaths } from "../../../../packages/cli/src/vm/projectd/state.ts";
import { waitFor, waitForAsync } from "../fixture.ts";
import { leftoverMacFixtureState, MacVmFixture, processArgs, processesNaming } from "./mac-fixture.ts";

const HASH = "0a1b2c3d4e5f";
const BUILD = "live-proxy-vm";
const TOKEN = "ghp_RFVMLIVE_sentinel_7f3a9c1e5b2d";
const uid = process.getuid?.() ?? 0;
const fixture = MacVmFixture.create();
const paths = projectdPaths(HASH, { XDG_STATE_HOME: path.join(fixture.root, "s") });
let daemon: Projectd | undefined;
const muxesMade: string[] = [];

beforeAll(() => {
  ensureVmFolder(paths);
  mintTestProjectCa(paths.stateDir);
  publishTestGeneration(paths.stateDir, { hosts: ["api.example.com"], hostServices: { web: { target: "host-loopback", port: 18080 } } });
});

afterAll(async () => {
  await daemon?.stop("test end");
  await waitFor("every proxy VM helper to be gone", () => rfVzPids().length === 0);
  fixture.dispose();
  expect(leftoverMacFixtureState()).toEqual([]);
});

async function startDaemon(): Promise<Projectd> {
  const deps: ProjectdDeps = {
    pid: process.pid,
    owner: { uid },
    holdsLock: () => true,
    startTime: (pid) => procStartTime(pid),
    randomHex: () => Math.floor(Math.random() * 0xffffff).toString(16),
    proxyNet: (log) => new ProxyNet({ log }),
    proxyVm: (log, children): ProxyVmDeps => {
      const real = defaultProxyVmDeps({ paths, uid, children, log, execPath: fixture.execPath, manifest: fixture.manifestWithProxyBuild });
      return {
        ...real,
        mux: (options) => {
          muxesMade.push(options.port);
          return real.mux(options);
        },
      };
    },
  };
  return Projectd.start({ paths, build: BUILD, idleMs: 60 * 60_000, platform: "darwin" }, deps);
}

async function client() {
  const socket = net.createConnection({ path: paths.socket });
  await new Promise<void>((resolve, reject) => {
    socket.once("connect", resolve);
    socket.once("error", reject);
  });
  let buf = "";
  const waiters: ((v: Record<string, unknown>) => void)[] = [];
  socket.on("data", (c: Buffer) => {
    buf += c.toString();
    for (let nl = buf.indexOf("\n"); nl >= 0; nl = buf.indexOf("\n")) {
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 1);
      waiters.shift()?.(JSON.parse(line) as Record<string, unknown>);
    }
  });
  // The token travels in the request line only (S11).
  const call = (op: string, body: Record<string, unknown> = {}) =>
    new Promise<Record<string, unknown>>((resolve) => {
      waiters.push(resolve);
      socket.write(`${JSON.stringify({ v: PROJECTD_PROTOCOL_VERSION, op, ...body })}\n`);
    });
  await call("hello", { build: BUILD });
  return { call, close: () => socket.destroy() };
}

type ProxyStatus = { state: string; bootId: string; controlGeneration: string; boots: number; lastFailure: string | null };
const proxyStatus = async (c: Awaited<ReturnType<typeof client>>) => (await c.call("status")).proxy as ProxyStatus;

/** One raw control request over the real port, past the host client's own allowlist. */
async function rawControl(line: string): Promise<Record<string, unknown>> {
  const stream = (daemon as Projectd).proxyVm?.openControlStream();
  if (stream === undefined) throw new Error("no proxy VM");
  return new Promise((resolve, reject) => {
    let text = "";
    stream.on("data", (chunk: Buffer) => {
      text += chunk.toString();
      const nl = text.indexOf("\n");
      if (nl >= 0) {
        stream.destroy();
        resolve(JSON.parse(text.slice(0, nl)) as Record<string, unknown>);
      }
    });
    stream.once("error", reject);
    stream.write(`${line}\n`);
  });
}

/** The proxy VM's rf-vz processes (`rf-vz boot` naming this test's state folder). */
function rfVzPids(): number[] {
  return processesNaming(paths.vmDir).filter((p) => / boot /.test(processArgs(p) ?? ""));
}

describe("the proxy VM boots through projectd on macOS", () => {
  test("setPolicy brings it to ready: the boot proof, then the muxes, then hello and the control steps", async () => {
    daemon = await startDaemon();
    const c = await client();
    expect(await c.call("setPolicy", { build: BUILD })).toMatchObject({ ok: true });
    expect(await proxyStatus(c)).toMatchObject({ state: "ready", boots: 1, lastFailure: null });
    // The muxes came after the boot proof (no netns proof on macOS), one per port.
    expect(muxesMade).toEqual(["rf.ctl", "rf.net"]);
    const console = fs.readFileSync(path.join(paths.vmDir, PROXY_CONSOLE_FILE), "latin1");
    expect(console.split(/\r?\n/)[0]).toBe("[init] LOCKED");
    c.close();
  });

  test("ready: hello names the proxy build; rf-vz has the fixed shape; vm-entry mounted the OAuth disk; the server passed its privilege proof (VM-PX-4, SEC-11)", async () => {
    const c = await client();
    const hello = await c.call("hello", { build: BUILD });
    expect(String(hello.proxyBuild)).toMatch(BUILD_LABEL_PATTERN);
    if (fixture.proxyBuild !== undefined) expect(hello.proxyBuild).toBe(fixture.proxyBuild);
    const [pid] = rfVzPids();
    expect(pid).toBeDefined();
    const args = processArgs(pid as number) ?? "";
    expect(args).toMatch(/ --cpus 2 --memory-mib 1024 /);
    expect(args).toMatch(/ --disk ro - \S*\/proxy\.squashfs /);
    expect(args).toMatch(/ --disk rw rf-oauth \S*\/proxy-oauth\.ext4/);
    expect(args).toContain("rf.role=proxy");
    expect(args).not.toMatch(/--share|--net|vsock/);
    const console = fs.readFileSync(path.join(paths.vmDir, PROXY_CONSOLE_FILE), "latin1").replace(/\r/g, "");
    expect(console.split("\n")[0]).toBe("[init] LOCKED");
    expect(console).toMatch(/vm-entry: oauth store: persistent \(\/dev\/vd[a-z]\)/);
    expect(console).toContain("proxy server privilege proof uid=1001 gid=1001");
    expect(console).not.toMatch(/privilege probe \S+ succeeded/);
    const events = fs.readFileSync(path.join(paths.vmDir, PROXY_EVENT_LOG_FILE), "utf8");
    expect(events).toMatch(/^\d{4}-\d\d-\d\dT[^ ]+ vm-entry: control receiver ready/m);
    // The OAuth disk: made by the host from the verified blank part, 16 MiB, never a link.
    const disk = fs.lstatSync(path.join(paths.stateDir, "proxy-oauth.ext4"));
    expect(disk.isFile()).toBe(true);
    expect(disk.size).toBe(16 * 1024 * 1024);
    expect(disk.mode & 0o777).toBe(0o600);
    c.close();
  });

  test("SEC-4 over the real port: writes and reads off the allowlist are refused; the receiver still serves", async () => {
    const v = VM_CONTROL_PROTOCOL_VERSION;
    const data = Buffer.from("x").toString("base64");
    for (const target of ["/etc/passwd", `${PROXY_VM_PATHS.secretsDir}/../passwd`, `${PROXY_VM_PATHS.secretsDir}/${"a".repeat(129)}`, `${PROXY_VM_PATHS.secretsDir}/.`, "/run/runfree-control/sock"]) {
      expect(await rawControl(JSON.stringify({ v, op: "put", path: target, data }))).toMatchObject({ ok: false, code: "path-refused" });
    }
    for (const target of [`${PROXY_VM_PATHS.secretsDir}/github`, PROXY_VM_PATHS.caKey, `${PROXY_VM_PATHS.oauthDir}/state.json`]) {
      expect(await rawControl(JSON.stringify({ v, op: "get", path: target }))).toMatchObject({ ok: false, code: "path-refused" });
    }
    expect(await rawControl(JSON.stringify({ v, op: "hello" }))).toMatchObject({ ok: true, started: true });
  });

  test("OLD-2: another build's policy change is saved, not applied; this build's is applied", async () => {
    const c = await client();
    const before = await proxyStatus(c);
    const next = publishTestGeneration(paths.stateDir, { hosts: ["api.github.com"] });
    const refused = await c.call("setPolicy", { build: "runfree-0.0.1-old" });
    expect(refused).toMatchObject({ ok: false, code: "build-mismatch" });
    expect((await proxyStatus(c)).controlGeneration).toBe(before.controlGeneration);
    expect(await c.call("setPolicy", { build: BUILD })).toMatchObject({ ok: true, controlGeneration: next });
    expect(await proxyStatus(c)).toMatchObject({ controlGeneration: next, bootId: before.bootId });
    c.close();
  });
});

describe("tokens (SEC-17, S11)", () => {
  test("pushed with the live binding; after a restart the old binding is refused by projectd and by the receiver; reclaim: re-read and push", async () => {
    const c = await client();
    const first = await proxyStatus(c);
    expect(await c.call("setToken", { name: "github", data: TOKEN, bootId: first.bootId, controlGeneration: first.controlGeneration })).toMatchObject({ ok: true });
    expect(await c.call("restart")).toMatchObject({ ok: true });
    const second = await proxyStatus(c);
    expect(second.bootId).not.toBe(first.bootId);
    expect(await c.call("setToken", { name: "github", data: TOKEN, bootId: first.bootId, controlGeneration: first.controlGeneration })).toMatchObject({ ok: false, code: "binding-stale" });
    const raw = { v: VM_CONTROL_PROTOCOL_VERSION, op: "put", path: `${PROXY_VM_PATHS.secretsDir}/github`, data: Buffer.from(TOKEN).toString("base64"), bind: { bootId: first.bootId, controlGeneration: first.controlGeneration } };
    expect(await rawControl(JSON.stringify(raw))).toMatchObject({ ok: false, code: "binding-stale" });
    expect(await c.call("setToken", { name: "github", data: TOKEN, bootId: second.bootId, controlGeneration: second.controlGeneration })).toMatchObject({ ok: true });
    c.close();
  });

  test("S11: the token is in no log or console, and in no helper's command line or environment (`ps -E`, as macOS has no /proc)", async () => {
    const files = [paths.log, `${paths.log}.1`, path.join(paths.vmDir, PROXY_EVENT_LOG_FILE), `${path.join(paths.vmDir, PROXY_EVENT_LOG_FILE)}.1`, path.join(paths.vmDir, PROXY_CONSOLE_FILE)];
    for (const file of files) {
      if (fs.existsSync(file)) expect(fs.readFileSync(file, "latin1"), file).not.toContain(TOKEN);
    }
    const pids = [process.pid, ...rfVzPids()];
    expect(pids.length).toBeGreaterThanOrEqual(2);
    for (const pid of pids) expect(commandAndEnv(pid), `${pid} ps -E`).not.toContain(TOKEN);
  });
});

describe("helper died (spec §15)", () => {
  test("rf-vz killed: projectd boots a fresh proxy VM, ready with a new boot id; the old token is gone with it", async () => {
    const c = await client();
    const before = await proxyStatus(c);
    const [pid] = rfVzPids();
    process.kill(pid as number, "SIGKILL");
    await waitFor("the killed rf-vz to be gone", () => !processAlive(pid as number));
    const after = await waitForAsync("a fresh proxy VM, ready", async () => {
      const s = await proxyStatus(c);
      return s.state === "ready" && s.bootId !== before.bootId ? s : undefined;
    }, 120_000);
    expect(after.boots).toBe(before.boots + 1);
    expect(fs.readFileSync(paths.log, "utf8")).toContain("the proxy VM stopped");
    expect(await c.call("setToken", { name: "github", data: TOKEN, bootId: before.bootId, controlGeneration: before.controlGeneration })).toMatchObject({ code: "binding-stale" });
    c.close();
  });
});

/** `ps -E -ww -o command=`: one process's command line with its environment appended (this user's processes only). */
function commandAndEnv(pid: number): string {
  const r = childProcess.spawnSync("/bin/ps", ["-E", "-ww", "-o", "command=", "-p", String(pid)], { encoding: "utf8", env: { LC_ALL: "C" } });
  if (r.status !== 0) throw new Error(`ps -E -p ${pid} failed: ${r.stderr}`);
  return r.stdout;
}
