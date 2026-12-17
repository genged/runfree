// The proxy VM's production launch on macOS (plan phase M, M1; D39, O9):
// rf-vz through VzLauncher, fake processes, real files. Every refusal comes
// before the console file or any process.

import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";

import { afterEach, describe, expect, test } from "vitest";

import { locateVmParts, parseVmPartsManifest } from "../assets.ts";
import { DEFAULT_CONSOLE_FILE_DEPS } from "../console.ts";
import type { VmHost } from "../host-support.ts";
import { ProjectdChildren } from "./children.ts";
import { defaultProxyLaunch } from "./proxy-vm.ts";
import { projectdPathsForVmDir } from "./state.ts";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

class FakeChild extends EventEmitter {
  static next = 7000;
  readonly pid: number;
  readonly stdout = new PassThrough();
  readonly stderr = new PassThrough();
  readonly signals: string[] = [];
  constructor(
    readonly argv: readonly string[],
    readonly env: unknown,
  ) {
    super();
    FakeChild.next += 1;
    this.pid = FakeChild.next;
  }
  kill(signal: NodeJS.Signals): boolean {
    this.signals.push(signal);
    this.stdout.end();
    this.stderr.end();
    setImmediate(() => this.emit("close", null, signal));
    return true;
  }
}

function setup(o: { host?: VmHost; spike?: boolean; vmDirName?: string; withoutProxyImage?: boolean } = {}) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rf-proxy-vz-")));
  dirs.push(base);
  const prefix = path.join(base, "prefix");
  const assetsRoot = path.join(prefix, "libexec/runfree/0.7.0");
  const partFiles: Record<string, string> = { Image: "K", "agent-initrd.cpio.gz": "i", "converter-initrd.cpio.gz": "ci", "proxy.squashfs": "px", "oauth-blank.ext4": "ob", "rf-vz": "z" };
  fs.mkdirSync(path.join(prefix, "bin"), { recursive: true });
  fs.writeFileSync(path.join(prefix, "bin/runfree"), "b", { mode: 0o755 });
  for (const [name, content] of Object.entries(partFiles)) {
    if (o.withoutProxyImage && name === "proxy.squashfs") continue;
    fs.mkdirSync(path.dirname(path.join(assetsRoot, name)), { recursive: true });
    fs.writeFileSync(path.join(assetsRoot, name), content, { mode: 0o644 });
  }
  for (let p = assetsRoot; p !== base; p = path.dirname(p)) fs.chmodSync(p, 0o755);
  const manifest = parseVmPartsManifest(
    { version: "0.7.0", target: "darwin-arm64", parts: Object.fromEntries(Object.entries(partFiles).map(([n, c]) => [n, createHash("sha256").update(c).digest("hex")])) },
    "test",
  );
  const stateDir = path.join(base, "state");
  const vmDir = path.join(stateDir, o.vmDirName ?? "vm");
  const proxyDir = path.join(vmDir, "proxy");
  fs.mkdirSync(proxyDir, { recursive: true, mode: 0o700 });
  const oauthDisk = path.join(stateDir, "proxy-oauth.ext4");
  fs.writeFileSync(oauthDisk, "", { mode: 0o600 });
  const consolePath = path.join(vmDir, "proxy.console");
  const spawned: FakeChild[] = [];
  const children = new ProjectdChildren({
    pid: 77,
    spawn: (command, args, options) => {
      const c = new FakeChild([command, ...args], options.env);
      spawned.push(c);
      return c as never;
    },
  });
  const accelCalls: string[] = [];
  const launch = defaultProxyLaunch({
    paths: projectdPathsForVmDir(stateDir, vmDir),
    proxyDir,
    parts: () => locateVmParts(manifest, path.join(prefix, "bin/runfree")),
    accel: () => {
      accelCalls.push("accel");
      return "kvm";
    },
    children,
    log: () => {},
    host: o.host ?? { platform: "darwin", arch: "arm64" },
    vz: { env: o.spike === false ? {} : { RUNFREE_VZ_SPIKE: "1" }, devSwitches: true, consoleFile: DEFAULT_CONSOLE_FILE_DEPS, stopGraceMs: 10 },
  });
  return { launch, spawned, assetsRoot, proxyDir, oauthDisk, consolePath, accelCalls };
}

describe("proxy VM on macOS: rf-vz through VzLauncher (plan phase M, M1)", () => {
  test("rf-vz as projectd's child with an empty env: arm64 Image, proxy image ro, OAuth disk rw as rf-oauth, rf.role=proxy, 1 GiB, 2 vCPUs, no share", async () => {
    const s = setup();
    const vm = s.launch({ consolePath: s.consolePath, oauthDisk: s.oauthDisk });
    expect(s.spawned).toHaveLength(1);
    const child = s.spawned[0] as FakeChild;
    expect(child.env).toEqual({});
    const argv = child.argv;
    expect(argv.slice(0, 6)).toEqual([path.join(s.assetsRoot, "rf-vz"), "boot", "--kernel", path.join(s.assetsRoot, "Image"), "--initrd", path.join(s.assetsRoot, "agent-initrd.cpio.gz")]);
    const after = (flag: string, n: number) => argv.flatMap((a, i) => (a === flag ? [argv.slice(i + 1, i + 1 + n)] : []));
    expect(after("--cmdline", 1)[0]?.[0]?.split(" ")).toContain("rf.role=proxy");
    expect(after("--cpus", 1)).toEqual([["2"]]);
    expect(after("--memory-mib", 1)).toEqual([["1024"]]);
    expect(after("--port", 2)).toEqual([
      ["rf.ctl", path.join(s.proxyDir, "ctl")],
      ["rf.net", path.join(s.proxyDir, "net")],
    ]);
    expect(after("--disk", 3)).toEqual([
      ["ro", "-", path.join(s.assetsRoot, "proxy.squashfs")],
      ["rw", "rf-oauth", s.oauthDisk],
    ]);
    expect(argv).not.toContain("--share");
    expect(argv.join(" ")).not.toMatch(/rfconfine|qmp|snapshot/);
    // No QEMU accelerator choice and no waiter: the lifecycle skips the netns proof and QMP.
    expect(s.accelCalls).toEqual([]);
    expect(vm.launcher).toBe("vz");
    expect(vm.waiterPid).toBe(-1);
    // The console: the boot proof from rf-vz's stdout, every chunk to the event log too.
    const seen: string[] = [];
    vm.onConsole((chunk) => seen.push(chunk.toString()));
    child.stdout.write("[init] LOCKED\n");
    await new Promise((resolve) => setImmediate(resolve));
    expect(vm.proof).toBe("locked");
    expect(seen.join("")).toContain("[init] LOCKED");
    expect(fs.existsSync(s.consolePath)).toBe(true);
    // Kill: SIGKILL to rf-vz itself; exited names it.
    child.stderr.write("rf-vz: stopped\n");
    vm.kill();
    vm.kill();
    await expect(vm.exited).resolves.toBe("rf-vz exited (SIGKILL): rf-vz: stopped");
    expect(child.signals[0]).toBe("SIGKILL");
  });

  test("a guest panic line: the console watcher kills rf-vz (VZ reboots a panicked guest in place)", async () => {
    const s = setup();
    const vm = s.launch({ consolePath: s.consolePath, oauthDisk: s.oauthDisk });
    const child = s.spawned[0] as FakeChild;
    child.stdout.write("[init] LOCKED\n[    9.1] Kernel panic - not syncing: Attempted to kill init!\n");
    await expect(vm.exited).resolves.toMatch(/^rf-vz exited \(SIGKILL\)/);
  });

  test.each<[string, Parameters<typeof setup>[0], RegExp]>([
    ["a release build (no spike switch)", { spike: false }, /RUNFREE_VZ_SPIKE=1/],
    ["an Intel Mac", { host: { platform: "darwin", arch: "x64" } }, /no VM launcher for darwin x64/],
    ["a VM folder whose sockets exceed macOS's 103-byte sun_path", { vmDirName: "v".repeat(90) }, /unix socket limit on macOS/],
    ["parts without the proxy image", { withoutProxyImage: true }, /proxy\.squashfs/],
  ])("%s: refused before the console file or any process", (_name, o, message) => {
    const s = setup(o);
    expect(() => s.launch({ consolePath: s.consolePath, oauthDisk: s.oauthDisk })).toThrow(message);
    expect(s.spawned).toEqual([]);
    expect(fs.existsSync(s.consolePath)).toBe(false);
  });
});
