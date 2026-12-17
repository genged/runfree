// The shared proxy VM through projectd, live (VM runtime spec D3, D5, D30,
// VM-PX-1..13, VM-MX-8..11, VM-PD-7, SEC-4, SEC-11, SEC-17; plan WP2.4,
// review S3, S4, S11).
//
//   client ─projectd.sock─▶ Projectd (in this process, real socket)
//     setPolicy ─▶ ProxyVm: CA + saved generation read ─▶ QEMU under rfconfine
//       ─▶ `[init] LOCKED` ─▶ netns proof ─▶ muxes ─▶ hello ─▶ CA ─▶ payloads, active.json
//       ─▶ hostsvc + gateway file ─▶ start ─▶ ready by the proxy's status file
//     setToken (bound to boot id and generation) ─▶ /run/runfree-proxy-secrets/<name>
//
// Everything but the lock is production code: the parts are this tree's
// (`make vm-parts`), hashed before each boot; QEMU, the muxes, the control
// receiver, the request proxy and its privilege proof are real. The test
// stands in for the CLI: it saves a generation and a CA where the CLI does.

import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

import { PROJECTD_PROTOCOL_VERSION } from "@runfree/runtime-contracts/projectd-api";
import { BUILD_LABEL_PATTERN, PROXY_VM_PATHS, VM_CONTROL_PROTOCOL_VERSION } from "@runfree/runtime-contracts/vm-control";
import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { Projectd, type ProjectdDeps, PROXY_CONSOLE_FILE, PROXY_EVENT_LOG_FILE } from "../../../packages/cli/src/vm/projectd/daemon.ts";
import { confinedHelperPid } from "../../../packages/cli/src/vm/helper-pid.ts";
import { QEMU_BINARY } from "../../../packages/cli/src/vm/confine.ts";
import { mintTestProjectCa, publishTestGeneration } from "../../../packages/cli/src/vm/projectd/proxy-authority.test-harness.ts";
import { ProxyNet } from "../../../packages/cli/src/vm/projectd/proxy-net.ts";
import { defaultProxyVmDeps, type ProxyVmDeps } from "../../../packages/cli/src/vm/projectd/proxy-vm.ts";
import { ensureVmFolder, procStartTime, projectdPaths } from "../../../packages/cli/src/vm/projectd/state.ts";
import { cmdline, devPartsManifest, installParts, leftoverFixtureState, processAlive, processesMentioning, VM_FIXTURE_PREFIX, waitFor, waitForAsync } from "./fixture.ts";

const HASH = "0a1b2c3d4e5f";
const BUILD = "live-proxy-vm";
const TOKEN = "ghp_RFVMLIVE_sentinel_7f3a9c1e5b2d";
const uid = process.getuid?.() ?? 0;
const root = fs.mkdtempSync(path.join(os.tmpdir(), VM_FIXTURE_PREFIX));
const paths = projectdPaths(HASH, { XDG_STATE_HOME: path.join(root, "s") });
let execPath: string;
let daemon: Projectd | undefined;
/** Set by a test to fail the netns proof (the S3 negative). */
let failNetns = false;
const muxesMade: string[] = [];

beforeAll(() => {
  execPath = installParts(path.join(root, "prefix"));
  ensureVmFolder(paths);
  mintTestProjectCa(paths.stateDir);
  publishTestGeneration(paths.stateDir, { hosts: ["api.example.com"], hostServices: { web: { target: "host-loopback", port: 18080 } } });
});

afterAll(async () => {
  await daemon?.stop("test end");
  await waitFor("every proxy VM helper to be gone", () => processesMentioning(root).length === 0);
  fs.rmSync(root, { recursive: true, force: true });
  expect(leftoverFixtureState()).toEqual([]);
});

async function startDaemon(): Promise<Projectd> {
  const deps: ProjectdDeps = {
    pid: process.pid,
    owner: { uid },
    holdsLock: () => true,
    startTime: (pid) => procStartTime(pid),
    randomHex: () => Math.floor(Math.random() * 0xffffff).toString(16),
    // No dialer here: nothing in this file leaves the host.
    proxyNet: (log) => new ProxyNet({ log }),
    proxyVm: (log, children): ProxyVmDeps => {
      const real = defaultProxyVmDeps({ paths, uid, children, log, execPath, manifest: devPartsManifest() });
      return {
        ...real,
        proveNetns: (pid) => {
          if (failNetns) throw new Error(`the network namespace of helper process ${pid} is not empty (injected: interface "eth0")`);
          real.proveNetns(pid);
        },
        mux: (options) => {
          muxesMade.push(options.port);
          return real.mux(options);
        },
      };
    },
  };
  return Projectd.start({ paths, build: BUILD, idleMs: 60 * 60_000, platform: "linux" }, deps);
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

/** One raw control request over the real chardev, past the host client's own allowlist. */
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

function qemuPids(): number[] {
  const waiters = processesMentioning(root).filter((p) => cmdline(p)?.[1] === "run");
  return waiters.flatMap((w) => [w, confinedHelperPid(w, QEMU_BINARY) ?? -1]).filter((p) => p > 0);
}

describe("S3: the proxy VM boots through projectd in the proven order", () => {
  test("a failed netns proof kills the VM before any mux or control write (no CA, no token); reclaim: the next boot with a passing proof", async () => {
    daemon = await startDaemon();
    const c = await client();
    failNetns = true;
    const refused = await c.call("setPolicy", { build: BUILD });
    expect(refused).toMatchObject({ ok: false, code: "proxy-down" });
    expect(String(refused.message)).toContain('interface "eth0"');
    // The muxes come after the proof: nothing could have been written into the VM.
    expect(muxesMade).toEqual([]);
    await waitFor("the refused proxy VM's QEMU to be gone", () => qemuPids().length === 0);
    expect(await proxyStatus(c)).toMatchObject({ state: "failed", bootId: null });
    const console = fs.readFileSync(path.join(paths.vmDir, PROXY_CONSOLE_FILE), "latin1");
    expect(console.split(/\r?\n/)[0]).toBe("[init] LOCKED");

    failNetns = false;
    expect(await c.call("setPolicy", { build: BUILD })).toMatchObject({ ok: true });
    const status = await proxyStatus(c);
    expect(status).toMatchObject({ state: "ready", boots: 2, lastFailure: null });
    expect(muxesMade).toEqual(["rf.ctl", "rf.net"]);
    c.close();
  });

  test("ready: hello names the proxy build; QEMU has the fixed shape; vm-entry mounted the OAuth disk; the server passed its privilege proof (VM-PX-4, SEC-11)", async () => {
    const c = await client();
    const hello = await c.call("hello", { build: BUILD });
    expect(String(hello.proxyBuild)).toMatch(BUILD_LABEL_PATTERN);
    // OLD-2 (plan S4): the label is the one the parts build compiled into
    // this CLI as the proxy it contains.
    expect(hello.proxyBuild).toBe(devPartsManifest().proxyBuild);
    const [, qemu] = qemuPids();
    const argv = cmdline(qemu as number) ?? [];
    expect(argv[0]).toBe(QEMU_BINARY);
    expect(argv.join(" ")).toMatch(/ -smp 2 -m 1024 /);
    expect(argv.some((a) => a.includes("readonly=on") && a.includes("proxy.squashfs"))).toBe(true);
    expect(argv).toContain("virtio-blk-device,drive=oauth,serial=rf-oauth");
    expect(argv.find((a) => a.startsWith("console="))).toContain("rf.role=proxy");
    const console = fs.readFileSync(path.join(paths.vmDir, PROXY_CONSOLE_FILE), "latin1").replace(/\r/g, "");
    expect(console.split("\n")[0]).toBe("[init] LOCKED");
    expect(console).toMatch(/vm-entry: oauth store: persistent \(\/dev\/vd[a-z]\)/);
    // Each VM-PX-4 probe (decisions, eligibility, active.json, control socket) was refused for the
    // server user, or the proof would have killed the server and powered the VM off.
    expect(console).toContain("proxy server privilege proof uid=1001 gid=1001");
    expect(console).not.toMatch(/privilege probe \S+ succeeded/);
    // VM-PX-8: proxy lines in the event log, host-stamped.
    const events = fs.readFileSync(path.join(paths.vmDir, PROXY_EVENT_LOG_FILE), "utf8");
    expect(events).toMatch(/^\d{4}-\d\d-\d\dT[^ ]+ vm-entry: control receiver ready/m);
    // The OAuth disk: made by the host, 16 MiB, never a link.
    expect(fs.lstatSync(path.join(paths.stateDir, "proxy-oauth.ext4")).size).toBe(16 * 1024 * 1024);
    c.close();
  });

  test("SEC-4 over the real chardev: writes and reads off the allowlist are refused; the receiver still serves", async () => {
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
    // The receiver's own check, past projectd's.
    const raw = { v: VM_CONTROL_PROTOCOL_VERSION, op: "put", path: `${PROXY_VM_PATHS.secretsDir}/github`, data: Buffer.from(TOKEN).toString("base64"), bind: { bootId: first.bootId, controlGeneration: first.controlGeneration } };
    expect(await rawControl(JSON.stringify(raw))).toMatchObject({ ok: false, code: "binding-stale" });
    expect(await c.call("setToken", { name: "github", data: TOKEN, bootId: second.bootId, controlGeneration: second.controlGeneration })).toMatchObject({ ok: true });
    c.close();
  });

  test("S11: the token is in no log, console, or helper's /proc cmdline or environ", async () => {
    const files = [paths.log, `${paths.log}.1`, path.join(paths.vmDir, PROXY_EVENT_LOG_FILE), `${path.join(paths.vmDir, PROXY_EVENT_LOG_FILE)}.1`, path.join(paths.vmDir, PROXY_CONSOLE_FILE)];
    for (const file of files) {
      if (fs.existsSync(file)) expect(fs.readFileSync(file, "latin1"), file).not.toContain(TOKEN);
    }
    const pids = [process.pid, ...qemuPids()];
    expect(pids.length).toBeGreaterThanOrEqual(3);
    for (const pid of pids) {
      for (const name of ["cmdline", "environ"]) {
        expect(fs.readFileSync(`/proc/${pid}/${name}`, "latin1"), `${pid} ${name}`).not.toContain(TOKEN);
      }
    }
  });
});

describe("helper died (spec §15)", () => {
  test("QEMU killed: projectd boots a fresh proxy VM, ready with a new boot id; the old token is gone with it", async () => {
    const c = await client();
    const before = await proxyStatus(c);
    const [, qemu] = qemuPids();
    process.kill(qemu as number, "SIGKILL");
    await waitFor("the killed QEMU to be gone", () => !processAlive(qemu as number));
    const after = await waitForAsync("a fresh proxy VM, ready", async () => {
      const s = await proxyStatus(c);
      return s.state === "ready" && s.bootId !== before.bootId ? s : undefined;
    }, 120_000);
    expect(after.boots).toBe(before.boots + 1);
    expect(fs.readFileSync(paths.log, "utf8")).toContain("the proxy VM stopped");
    // Tokens are not kept by the daemon: the CLI's sync pushes them again to the new boot.
    expect(await c.call("setToken", { name: "github", data: TOKEN, bootId: before.bootId, controlGeneration: before.controlGeneration })).toMatchObject({ code: "binding-stale" });
    c.close();
  });
});
