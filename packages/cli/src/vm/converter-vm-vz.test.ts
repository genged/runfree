// The image converter VM on macOS (plan phase M, M1): rf-vz through
// VzLauncher, fake processes, real files. Every refusal comes before the
// converter folder, the console file or any process.

import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";

import { afterEach, describe, expect, test } from "vitest";

import { locateVmParts, parseVmPartsManifest } from "./assets.ts";
import type { VmFolders } from "./confine.ts";
import { DEFAULT_CONSOLE_FILE_DEPS } from "./console.ts";
import { CONVERTER_FORMAT_KERNEL_ARG, ConverterVm, type ConverterVmDeps, type ConverterVmStart } from "./converter-vm.ts";
import { DEFAULT_QEMU_START_DEPS } from "./qemu.ts";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

class FakeRfVz extends EventEmitter {
  readonly pid = 4242;
  readonly stdout = new PassThrough();
  readonly signals: string[] = [];
  constructor(readonly argv: readonly string[]) {
    super();
  }
  kill(signal: NodeJS.Signals): boolean {
    this.signals.push(signal);
    this.end();
    return true;
  }
  end(): void {
    this.stdout.end();
    setImmediate(() => this.emit("close", null, "SIGKILL"));
  }
}

function setup(o: { spike?: boolean; disk?: (folders: VmFolders) => string } = {}) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rf-conv-vz-")));
  dirs.push(base);
  const prefix = path.join(base, "p");
  const assetsRoot = path.join(prefix, "libexec/runfree/0.7.0");
  const partFiles: Record<string, string> = { Image: "K", "agent-initrd.cpio.gz": "i", "converter-initrd.cpio.gz": "ci", "proxy.squashfs": "px", "oauth-blank.ext4": "ob", "rf-vz": "z" };
  fs.mkdirSync(path.join(prefix, "bin"), { recursive: true });
  fs.writeFileSync(path.join(prefix, "bin/runfree"), "b", { mode: 0o755 });
  fs.mkdirSync(assetsRoot, { recursive: true });
  for (const [name, content] of Object.entries(partFiles)) fs.writeFileSync(path.join(assetsRoot, name), content, { mode: 0o644 });
  for (let p = assetsRoot; p !== base; p = path.dirname(p)) fs.chmodSync(p, 0o755);
  const manifest = parseVmPartsManifest(
    { version: "0.7.0", target: "darwin-arm64", parts: Object.fromEntries(Object.entries(partFiles).map(([n, c]) => [n, createHash("sha256").update(c).digest("hex")])) },
    "test",
  );
  const stateDir = path.join(base, "s");
  const vmDir = path.join(stateDir, "vm");
  fs.mkdirSync(vmDir, { recursive: true, mode: 0o700 });
  const folders: VmFolders = { stateDir, vmDir, proxyDir: path.join(vmDir, "proxy") };
  const images = path.join(stateDir, "vm-images");
  fs.mkdirSync(images, { mode: 0o700 });
  const disk = o.disk?.(folders) ?? path.join(images, ".convert-abc123.ext4");
  fs.writeFileSync(disk, "", { mode: 0o600 });
  const spawned: FakeRfVz[] = [];
  const helperPidCalls: number[] = [];
  const netnsProofs: number[] = [];
  const deps: ConverterVmDeps = {
    launcher: "vz",
    vz: {
      host: { platform: "darwin", arch: "arm64" },
      env: o.spike === false ? {} : { RUNFREE_VZ_SPIKE: "1" },
      devSwitches: true,
      consoleFile: DEFAULT_CONSOLE_FILE_DEPS,
      stopGraceMs: 10,
      spawn: (argv) => {
        const c = new FakeRfVz(argv);
        spawned.push(c);
        return c;
      },
    },
    qemu: DEFAULT_QEMU_START_DEPS,
    helperPid: (pid) => {
      helperPidCalls.push(pid);
      return undefined;
    },
    proveEmptyNetns: (pid) => void netnsProofs.push(pid),
  };
  const start: ConverterVmStart = {
    folders,
    parts: locateVmParts(manifest, path.join(prefix, "bin/runfree")),
    disk,
    id: "abc123",
    consolePath: path.join(images, ".convert-abc123.console"),
    formatInGuest: true,
  };
  return { deps, start, spawned, assetsRoot, folders, disk, helperPidCalls, netnsProofs, transportDir: path.join(vmDir, "c-abc123") };
}

describe("converter VM on macOS: rf-vz through VzLauncher (plan phase M, M1)", () => {
  test("rf-vz: arm64 Image, converter initramfs, rf.format=1, the disk read-write, no share, 512 MiB, 1 vCPU; no netns proof; the folder goes when rf-vz exits", async () => {
    const s = setup();
    const booting = ConverterVm.boot(s.start, s.deps);
    expect(s.spawned).toHaveLength(1);
    const child = s.spawned[0] as FakeRfVz;
    const argv = child.argv;
    expect(argv.slice(0, 6)).toEqual([path.join(s.assetsRoot, "rf-vz"), "boot", "--kernel", path.join(s.assetsRoot, "Image"), "--initrd", path.join(s.assetsRoot, "converter-initrd.cpio.gz")]);
    const after = (flag: string, n: number) => argv.flatMap((a, i) => (a === flag ? [argv.slice(i + 1, i + 1 + n)] : []));
    expect(after("--cmdline", 1)[0]?.[0]?.split(" ")).toContain(CONVERTER_FORMAT_KERNEL_ARG);
    expect(after("--cpus", 1)).toEqual([["1"]]);
    expect(after("--memory-mib", 1)).toEqual([["512"]]);
    expect(after("--disk", 3)).toEqual([["rw", "-", s.disk]]);
    expect(after("--port", 2)).toEqual([
      ["rf.ctl", path.join(s.transportDir, "ctl")],
      ["rf.net", path.join(s.transportDir, "net")],
    ]);
    expect(argv).not.toContain("--share");
    expect(argv.join(" ")).not.toMatch(/rfconfine|qmp|snapshot/);
    expect(fs.statSync(s.transportDir).mode & 0o777).toBe(0o700);
    // The boot proof, then rf-vz ends before the mux answers: refused, folder removed.
    child.stdout.write("[init] LOCKED\n");
    await new Promise((resolve) => setTimeout(resolve, 50));
    child.end();
    await expect(booting).rejects.toThrow(/the image converter VM exited during boot/);
    expect(s.helperPidCalls).toEqual([]);
    expect(s.netnsProofs).toEqual([]);
    expect(fs.existsSync(s.transportDir)).toBe(false);
  });

  test("without formatInGuest the cmdline has no rf.format", async () => {
    const s = setup();
    const { formatInGuest: _f, ...start } = s.start;
    const booting = ConverterVm.boot(start, s.deps);
    const child = s.spawned[0] as FakeRfVz;
    expect(child.argv.join(" ")).not.toContain("rf.format");
    child.end();
    await expect(booting).rejects.toThrow();
  });

  test("a first [init] line that is not LOCKED: rf-vz is killed and the folder removed", async () => {
    const s = setup();
    const booting = ConverterVm.boot(s.start, s.deps);
    const child = s.spawned[0] as FakeRfVz;
    child.stdout.write("[init] LOCK-FAILED lockdown\n");
    await expect(booting).rejects.toThrow(/did not lock its kernel/);
    expect(child.signals).toContain("SIGKILL");
    expect(fs.existsSync(s.transportDir)).toBe(false);
  });

  test("a release build (no spike switch): refused before the folder, the console or any process", async () => {
    const s = setup({ spike: false });
    await expect(ConverterVm.boot(s.start, s.deps)).rejects.toThrow(/RUNFREE_VZ_SPIKE|spike/);
    expect(s.spawned).toEqual([]);
    expect(fs.existsSync(s.transportDir)).toBe(false);
    expect(fs.existsSync(s.start.consolePath)).toBe(false);
  });

  test("an output disk inside vm/ but outside the converter's own folder breaks VM-CF-2: refused before the folder or any process", async () => {
    const s = setup({ disk: (f) => path.join(f.vmDir, "other.ext4") });
    await expect(ConverterVm.boot(s.start, s.deps)).rejects.toThrow(/is inside .* but outside the helper's own folder/);
    expect(s.spawned).toEqual([]);
    expect(fs.existsSync(s.transportDir)).toBe(false);
  });

  test("an output disk that is the state folder itself is refused the same way", async () => {
    const s = setup();
    await expect(ConverterVm.boot({ ...s.start, disk: s.folders.stateDir }, s.deps)).rejects.toThrow(/would expose/);
    expect(s.spawned).toEqual([]);
  });

  test("QEMU on Linux without an accelerator is refused, folder removed", async () => {
    const s = setup();
    await expect(ConverterVm.boot(s.start, { ...s.deps, launcher: "qemu" })).rejects.toThrow(/QEMU needs an accelerator/);
    expect(fs.existsSync(s.transportDir)).toBe(false);
  });
});
