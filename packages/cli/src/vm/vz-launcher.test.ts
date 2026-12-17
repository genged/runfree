import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";

import { afterEach, describe, expect, test } from "vitest";

import { locateVmParts, parseVmPartsManifest, VM_PART_AGENT_INITRD, VM_PART_KERNEL_IMAGE, VM_PART_VZ_LAUNCHER, vmPartsDir } from "./assets.ts";
import type { ConsoleFileDeps } from "./console.ts";
import { assertVzSpikeHost, VZ_SPIKE_ENV } from "./host-support.ts";
import { vmLauncherKind } from "./launcher.ts";
import {
  cloneSessionDisk,
  DEFAULT_SESSION_DISK_DEPS,
  rfVzCloneRunner,
  type SpawnSyncClone,
  type SessionDiskDeps,
  VZ_KERNEL_BASE_ARGS,
  type VzChild,
  VzLauncher,
  type VzLauncherDeps,
  type VzLaunchSpec,
  vzLauncherArgv,
  vzSessionDiskPath,
} from "./vz-launcher.ts";

const DIR = "/Users/u/.local/state/runfree/projects/0123456789ab/vm/s-1-abcdef";
const SPEC: VzLaunchSpec = {
  kernel: "/opt/rf/libexec/runfree/0.7.0/Image",
  initrd: "/opt/rf/libexec/runfree/0.7.0/agent-initrd.cpio.gz",
  kernelArgs: ["rf.session=1"],
  memoryMiB: 2048,
  cpus: 2,
  disks: [
    { path: "/Users/u/.local/state/runfree/projects/0123456789ab/vm/s-1-abcdef/root.img", mode: "rw" },
    { path: "/Users/u/.local/state/runfree/projects/0123456789ab/oauth.img", mode: "ro", serial: "rf-oauth" },
  ],
  shares: [
    {
      tag: "rf",
      dirs: [
        { name: "work", path: "/Users/u/code/app", readOnly: false },
        { name: "policy", path: "/Users/u/code/app/.runfree", readOnly: true },
      ],
    },
  ],
  transport: { dir: DIR },
};

describe("rf-vz command line (plan phase M; VM-CF-3 rule applied to the macOS launcher)", () => {
  test("is an exact list: fixed kernel arguments on hvc0, both ports in the VM folder, disks and one share tag", () => {
    expect(vzLauncherArgv("/opt/rf/libexec/runfree/0.7.0/rf-vz", SPEC)).toEqual([
      "/opt/rf/libexec/runfree/0.7.0/rf-vz",
      "boot",
      "--kernel",
      SPEC.kernel,
      "--initrd",
      SPEC.initrd,
      "--cmdline",
      "console=hvc0 root=/dev/vda rw rdinit=/init panic=-1 lockdown=confidentiality quiet rf.session=1",
      "--cpus",
      "2",
      "--memory-mib",
      "2048",
      "--port",
      "rf.ctl",
      `${DIR}/ctl`,
      "--port",
      "rf.net",
      `${DIR}/net`,
      "--disk",
      "rw",
      "-",
      SPEC.disks[0]?.path,
      "--disk",
      "ro",
      "rf-oauth",
      SPEC.disks[1]?.path,
      "--share",
      "rf",
      "work",
      "rw",
      "/Users/u/code/app",
      "--share",
      "rf",
      "policy",
      "ro",
      "/Users/u/code/app/.runfree",
    ]);
    expect(VZ_KERNEL_BASE_ARGS[0]).toBe("console=hvc0");
  });

  test("has no option for a network, vsock or extra serial device, or a console log (stdout is the console)", () => {
    const argv = vzLauncherArgv("/l/rf-vz", SPEC).join(" ");
    expect(argv).not.toMatch(/--(net|nic|network|vsock|socket-device|serial|console-log|fd)\b/);
  });

  test.each([
    ["a snapshot disk (the framework has no throwaway layer)", { disks: [{ path: "/d/root.img", mode: "snapshot" as const }] }, /no snapshot disk layer/],
    ["a relative kernel", { kernel: "Image" }, /kernel must be an absolute, normalized path/],
    ["a dotted initramfs path", { initrd: "/opt/../x" }, /initramfs must be an absolute, normalized path/],
    ["a newline in a share path", { shares: [{ tag: "rf", dirs: [{ name: "w", path: "/a\nb", readOnly: true }] }] }, /shared folder must be/],
    ["a repeated share tag", { shares: [{ tag: "rf", dirs: [{ name: "a", path: "/a", readOnly: true }] }, { tag: "rf", dirs: [{ name: "b", path: "/b", readOnly: true }] }] }, /repeated share tag/],
    ["a repeated folder name", { shares: [{ tag: "rf", dirs: [{ name: "a", path: "/a", readOnly: true }, { name: "a", path: "/b", readOnly: true }] }] }, /repeated folder name/],
    ["a share with no folder", { shares: [{ tag: "rf", dirs: [] }] }, /has no folder/],
    ["a bad disk serial", { disks: [{ path: "/d", mode: "ro" as const, serial: "Bad Serial" }] }, /bad disk serial/],
    ["an override of a fixed kernel key", { kernelArgs: ["console=ttyS0"] }, /kernel argument console is fixed/],
    ["a test hook other than the fail-only one", { kernelArgs: ["rftest=skip-lock"] }, /fail-only/],
    ["too much memory", { memoryMiB: 1 << 20 }, /bad memory size/],
    ["no vCPU", { cpus: 0 }, /bad vCPU count/],
  ])("refuses %s", (_label, change, message) => {
    expect(() => vzLauncherArgv("/l/rf-vz", { ...SPEC, ...change } as VzLaunchSpec)).toThrow(message);
  });

  test("refuses a VM folder whose socket paths exceed the 103-byte macOS sun_path (VM-PD-1a)", () => {
    // `${dir}/ctl` and `${dir}/net` are dir + 4 bytes.
    const fits = `/${"a".repeat(98)}`;
    expect(() => vzLauncherArgv("/l/rf-vz", { ...SPEC, transport: { dir: fits } })).not.toThrow();
    expect(() => vzLauncherArgv("/l/rf-vz", { ...SPEC, transport: { dir: `${fits}b` } })).toThrow(/104 bytes, over the 103-byte unix socket limit on macOS.*XDG_STATE_HOME/);
  });
});

describe("macOS spike gate (RUNFREE_VZ_SPIKE)", () => {
  const MAC = { platform: "darwin" as NodeJS.Platform, arch: "arm64" };
  test("passes only on macOS Apple Silicon, in a developer build, with the switch set to 1", () => {
    expect(() => assertVzSpikeHost(MAC, { [VZ_SPIKE_ENV]: "1" }, true)).not.toThrow();
    expect(() => assertVzSpikeHost(MAC, {}, true)).toThrow(/set RUNFREE_VZ_SPIKE=1 in a developer build/);
    expect(() => assertVzSpikeHost(MAC, { [VZ_SPIKE_ENV]: "yes" }, true)).toThrow(/RUNFREE_VZ_SPIKE=1/);
    expect(() => assertVzSpikeHost({ platform: "darwin", arch: "x64" }, { [VZ_SPIKE_ENV]: "1" }, true)).toThrow(/macOS Apple Silicon only/);
    expect(() => assertVzSpikeHost({ platform: "linux", arch: "x64" }, { [VZ_SPIKE_ENV]: "1" }, true)).toThrow(/macOS Apple Silicon only/);
  });
  test("a release build refuses, and names the switch when it is set", () => {
    expect(() => assertVzSpikeHost(MAC, { [VZ_SPIKE_ENV]: "1" }, false)).toThrow(/not part of this release build.*Unset RUNFREE_VZ_SPIKE/);
    expect(() => assertVzSpikeHost(MAC, {}, false)).toThrow(/not part of this release build of runfree$/);
  });
  test("the launcher kind follows the host: qemu on Linux x86_64, vz on macOS Apple Silicon, none elsewhere", () => {
    expect(vmLauncherKind({ platform: "linux", arch: "x64" })).toBe("qemu");
    expect(vmLauncherKind(MAC)).toBe("vz");
    expect(() => vmLauncherKind({ platform: "linux", arch: "arm64" })).toThrow(/no VM launcher for linux arm64/);
  });
});

// ------------------------------------------------------------------ start()

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) {
    execFileSync("chmod", ["-R", "u+w", d]);
    fs.rmSync(d, { recursive: true, force: true });
  }
});

const sha = (s: string): string => createHash("sha256").update(s).digest("hex");
const FILES: Record<string, string> = { [VM_PART_KERNEL_IMAGE]: "k", [VM_PART_AGENT_INITRD]: "a", "converter-initrd.cpio.gz": "c", "proxy.squashfs": "p", "oauth-blank.ext4": "o", [VM_PART_VZ_LAUNCHER]: "vz" };

function darwinParts() {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rf-vz-")));
  dirs.push(base);
  const binary = path.join(base, "prefix/bin/runfree");
  fs.mkdirSync(path.dirname(binary), { recursive: true, mode: 0o755 });
  fs.writeFileSync(binary, "b", { mode: 0o755 });
  const dir = vmPartsDir(binary, "0.7.0").dir;
  fs.mkdirSync(dir, { recursive: true, mode: 0o755 });
  for (const [n, c] of Object.entries(FILES)) fs.writeFileSync(path.join(dir, n), c, { mode: 0o644 });
  for (let p = dir; p !== base; p = path.dirname(p)) fs.chmodSync(p, 0o755);
  const manifest = parseVmPartsManifest({ version: "0.7.0", target: "darwin-arm64", parts: Object.fromEntries(Object.entries(FILES).map(([n, c]) => [n, sha(c)])) }, "t");
  return { base, dir, parts: locateVmParts(manifest, binary) };
}

class FakeChild extends EventEmitter implements VzChild {
  readonly stdout = new PassThrough();
  readonly pid = 4321;
  readonly signals: NodeJS.Signals[] = [];
  constructor(private readonly obeys: boolean) {
    super();
  }
  kill(signal: NodeJS.Signals): boolean {
    this.signals.push(signal);
    if (signal === "SIGKILL" || this.obeys) setImmediate(() => this.emit("close"));
    return true;
  }
}

function memConsole(): ConsoleFileDeps & { files: Map<string, string> } {
  const files = new Map<string, string>();
  return {
    files,
    removeOld: (p) => void files.delete(p),
    createNew: (p) => {
      files.set(p, "");
      return 3;
    },
    write: () => {},
    close: () => {},
  };
}

function deps(over: Partial<VzLauncherDeps> & { child?: FakeChild } = {}) {
  const spawned: string[][] = [];
  const child = over.child ?? new FakeChild(true);
  const consoleFile = memConsole();
  const d: VzLauncherDeps = {
    host: { platform: "darwin", arch: "arm64" },
    env: { [VZ_SPIKE_ENV]: "1" },
    devSwitches: true,
    spawn: (argv) => {
      spawned.push([...argv]);
      return child;
    },
    consoleFile,
    stopGraceMs: 20,
    ...over,
  };
  return { d, spawned, child, consoleFile };
}

describe("VzLauncher.start (the seam's start → console, transportSockets, stop)", () => {
  const start = (parts: ReturnType<typeof darwinParts>["parts"], vmDir: string) => ({
    parts,
    kernel: VM_PART_KERNEL_IMAGE,
    initrd: VM_PART_AGENT_INITRD,
    consolePath: `${vmDir}/console`,
    kernelArgs: [],
    memoryMiB: 512,
    cpus: 1,
    disks: [],
    shares: [],
    transport: { dir: vmDir },
  });

  test.each([
    ["on Linux", { host: { platform: "linux" as NodeJS.Platform, arch: "x64" } }, /macOS Apple Silicon only/],
    ["without the switch", { env: {} }, /RUNFREE_VZ_SPIKE=1/],
    ["in a release build", { devSwitches: false }, /not part of this release build/],
  ])("refuses %s before any console file or process", (_label, over, message) => {
    const { parts, base } = darwinParts();
    const { d, spawned, consoleFile } = deps(over);
    expect(() => new VzLauncher(d).start(start(parts, `${base}/vm`))).toThrow(message);
    expect(spawned).toEqual([]);
    expect(consoleFile.files.size).toBe(0);
  });

  test("refuses a launcher part that does not match the manifest before any process", () => {
    const { parts, base, dir } = darwinParts();
    execFileSync("chmod", ["u+w", dir]);
    fs.chmodSync(path.join(dir, VM_PART_VZ_LAUNCHER), 0o644);
    fs.writeFileSync(path.join(dir, VM_PART_VZ_LAUNCHER), "swapped");
    const { d, spawned } = deps();
    expect(() => new VzLauncher(d).start(start(parts, `${base}/vm`))).toThrow(/rf-vz does not match this build's manifest/);
    expect(spawned).toEqual([]);
  });

  test("spawns the verified helper with the exact argv, reads the boot proof from its stdout, stops with SIGTERM", async () => {
    const { parts, base, dir } = darwinParts();
    const { d, spawned, child } = deps();
    const vm = new VzLauncher(d).start(start(parts, `${base}/vm`));
    expect(spawned).toEqual([vzLauncherArgv(path.join(dir, VM_PART_VZ_LAUNCHER), { ...start(parts, `${base}/vm`), kernel: path.join(dir, VM_PART_KERNEL_IMAGE), initrd: path.join(dir, VM_PART_AGENT_INITRD) })]);
    expect(vm.transportSockets).toEqual({ "rf.ctl": `${base}/vm/ctl`, "rf.net": `${base}/vm/net` });
    child.stdout.write("[    0.1] booting\n[init] LOCKED\n");
    await new Promise((r) => setImmediate(r));
    expect(vm.console.proof).toBe("locked");
    await vm.stop();
    await vm.stop();
    expect(child.signals).toEqual(["SIGTERM"]);
  });

  test("SIGKILL follows when the helper ignores SIGTERM past the grace", async () => {
    const { parts, base } = darwinParts();
    const { d, child } = deps({ child: new FakeChild(false) });
    const vm = new VzLauncher(d).start(start(parts, `${base}/vm`));
    await vm.stop();
    expect(child.signals).toEqual(["SIGTERM", "SIGKILL"]);
  });

  test("a guest panic line on the console kills the helper at once", async () => {
    const { parts, base } = darwinParts();
    const { d, child } = deps({ child: new FakeChild(false) });
    const vm = new VzLauncher(d).start(start(parts, `${base}/vm`));
    child.stdout.write("Kernel panic - not syncing: Attempted to kill init!\n");
    await vm.exited;
    expect(child.signals).toEqual(["SIGKILL"]);
  });
});

// ------------------------------------------------- snapshot disks (M1 clone)

describe("snapshot disks: a per-session APFS clone in the session's scratch/ (VM-AG-1 on macOS)", () => {
  const IMAGE = "/Users/u/.local/state/runfree/projects/0123456789ab/disks/img.ext4";
  function withDisks(over: Partial<VzLauncherDeps> & { child?: FakeChild; failClone?: number } = {}) {
    const calls: string[] = [];
    const launchers: string[] = [];
    let clones = 0;
    const sessionDisk: SessionDiskDeps = {
      clone: (l, s, t) => {
        launchers.push(l);
        calls.push(`clone ${s} ${t}`);
        clones++;
        if (clones === over.failClone) throw new Error("clone failed");
      },
      remove: (t) => void calls.push(`remove ${t}`),
    };
    const { failClone: _f, ...rest } = over;
    return { ...deps({ ...rest, sessionDisk }), calls, launchers };
  }
  const start = (parts: ReturnType<typeof darwinParts>["parts"], vmDir: string, more: object = {}) => ({
    parts,
    kernel: VM_PART_KERNEL_IMAGE,
    initrd: VM_PART_AGENT_INITRD,
    consolePath: `${vmDir}/console`,
    kernelArgs: [],
    memoryMiB: 512,
    cpus: 1,
    disks: [
      { path: "/d/oauth.img", mode: "ro" as const, serial: "rf-oauth" },
      { path: IMAGE, mode: "snapshot" as const },
    ],
    shares: [],
    transport: { dir: vmDir },
    scratchDir: `${vmDir}/scratch`,
    ...more,
  });

  test("clones the image to scratch/disk-<index>.img before the helper starts, attaches the clone rw, removes it when the helper exits", async () => {
    const { parts, base } = darwinParts();
    const vmDir = `${base}/vm`;
    const { d, spawned, child, calls, launchers } = withDisks();
    const vm = new VzLauncher(d).start(start(parts, vmDir));
    const clone = vzSessionDiskPath(`${vmDir}/scratch`, 1);
    expect(clone).toBe(`${vmDir}/scratch/disk-1.img`);
    expect(calls).toEqual([`clone ${IMAGE} ${clone}`]);
    const argv = spawned[0] as string[];
    // The clone is made by the same verified rf-vz part that boots the VM.
    expect(launchers).toEqual([argv[0]]);
    expect(argv.join(" ")).toContain(`--disk ro rf-oauth /d/oauth.img --disk rw - ${clone}`);
    expect(argv).not.toContain(IMAGE);
    await vm.stop();
    expect(child.signals).toEqual(["SIGTERM"]);
    expect(calls).toEqual([`clone ${IMAGE} ${clone}`, `remove ${clone}`]);
  });

  test.each([
    ["no scratch folder", { scratchDir: undefined }, /snapshot disk needs a scratch folder/],
    ["a relative scratch folder", { scratchDir: "scratch" }, /scratch folder must be an absolute, normalized path/],
    ["a bad kernel argument (argv checks come first)", { kernelArgs: ["console=ttyS0"] }, /kernel argument console is fixed/],
  ])("refuses %s before any clone, console file or process", (_label, more, message) => {
    const { parts, base } = darwinParts();
    const { d, spawned, consoleFile, calls } = withDisks();
    expect(() => new VzLauncher(d).start(start(parts, `${base}/vm`, more))).toThrow(message);
    expect([calls, spawned, consoleFile.files.size]).toEqual([[], [], 0]);
  });

  test("the host gate refuses before any clone", () => {
    const { parts, base } = darwinParts();
    const { d, calls } = withDisks({ env: {} });
    expect(() => new VzLauncher(d).start(start(parts, `${base}/vm`))).toThrow(/RUNFREE_VZ_SPIKE=1/);
    expect(calls).toEqual([]);
  });

  test("a failed clone stops the start: clones made so far are removed, no console file, no process", () => {
    const { parts, base } = darwinParts();
    const vmDir = `${base}/vm`;
    const { d, spawned, consoleFile, calls } = withDisks({ failClone: 2 });
    const two = start(parts, vmDir, { disks: [{ path: IMAGE, mode: "snapshot" }, { path: `${IMAGE}2`, mode: "snapshot" }] });
    expect(() => new VzLauncher(d).start(two)).toThrow(/clone failed/);
    expect(calls).toEqual([`clone ${IMAGE} ${vmDir}/scratch/disk-0.img`, `clone ${IMAGE}2 ${vmDir}/scratch/disk-1.img`, `remove ${vmDir}/scratch/disk-0.img`]);
    expect([spawned, consoleFile.files.size]).toEqual([[], 0]);
  });

  test("a failed spawn removes the clone", () => {
    const { parts, base } = darwinParts();
    const vmDir = `${base}/vm`;
    const { d, calls } = withDisks({
      spawn: () => {
        throw new Error("spawn failed");
      },
    });
    expect(() => new VzLauncher(d).start(start(parts, vmDir))).toThrow(/spawn failed/);
    expect(calls).toEqual([`clone ${IMAGE} ${vmDir}/scratch/disk-1.img`, `remove ${vmDir}/scratch/disk-1.img`]);
  });

  test("a guest-end kill also removes the clone", async () => {
    const { parts, base } = darwinParts();
    const vmDir = `${base}/vm`;
    const { d, child, calls } = withDisks({ child: new FakeChild(false) });
    const vm = new VzLauncher(d).start(start(parts, vmDir));
    child.stdout.write("Kernel panic - not syncing: x\n");
    await vm.exited;
    expect(calls.at(-1)).toBe(`remove ${vmDir}/scratch/disk-1.img`);
  });
});

describe("cloneSessionDisk: a clone or nothing", () => {
  function setup() {
    const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rf-vz-disk-")));
    dirs.push(base);
    const scratch = path.join(base, "scratch");
    fs.mkdirSync(scratch, { mode: 0o700 });
    fs.chmodSync(scratch, 0o700);
    const image = path.join(base, "img.ext4");
    fs.writeFileSync(image, "image-bytes", { mode: 0o444 });
    return { base, scratch, image, target: path.join(scratch, "disk-0.img") };
  }
  // Stands in for rf-vz clone: never overwrites (EEXIST like clonefile(2)).
  const plainCopy = (src: string, dst: string): void => fs.copyFileSync(src, dst, fs.constants.COPYFILE_EXCL);
  const failing =
    (code: string, message = code) =>
    (): never => {
      throw Object.assign(new Error(`clonefile: ${message}`), { code });
    };

  test("the runner makes the target from the image, which is then made 0600", () => {
    const { image, target } = setup();
    const asked: string[][] = [];
    cloneSessionDisk(image, target, (s, t) => {
      asked.push([s, t]);
      plainCopy(s, t);
    });
    expect(asked).toEqual([[image, target]]);
    expect(fs.statSync(target).mode & 0o777).toBe(0o600);
    expect(fs.readFileSync(target, "utf8")).toBe("image-bytes");
  });

  test.each([["ENOTSUP"], ["EXDEV"]])("a volume that cannot clone (%s) is refused, naming APFS and no full-copy fallback; nothing is left", (code) => {
    const { image, target } = setup();
    expect(() => cloneSessionDisk(image, target, failing(code))).toThrow(/must be an APFS clone.*one APFS volume; Runfree does not fall back to a full copy/);
    expect(fs.existsSync(target)).toBe(false);
  });

  test.each([["ENOSYS"], ["EINVAL"], ["EPERM"], [""]])("any other failure (%s) is refused as itself, not as an APFS problem", (code) => {
    const { image, target } = setup();
    let thrown: unknown;
    try {
      cloneSessionDisk(image, target, failing(code, `${code || "no code"} raw-text`));
    } catch (error) {
      thrown = error;
    }
    expect(String(thrown)).toMatch(/the clone failed: clonefile: .*raw-text/);
    expect(String(thrown)).not.toMatch(/APFS/);
    expect(fs.existsSync(target)).toBe(false);
  });

  test("an existing target is refused and left as it was (a session disk is never reused)", () => {
    const { image, target } = setup();
    fs.writeFileSync(target, "old", { mode: 0o600 });
    expect(() => cloneSessionDisk(image, target, plainCopy)).toThrow(/already there; a session disk is never reused/);
    expect(fs.readFileSync(target, "utf8")).toBe("old");
  });

  test("a linked or missing image, or a scratch folder that is a link, not 0700, or missing, is refused before any copy", () => {
    const { base, scratch, image, target } = setup();
    let copies = 0;
    const counting = (s: string, t: string): void => {
      copies++;
      plainCopy(s, t);
    };
    const link = path.join(base, "link.ext4");
    fs.symlinkSync(image, link);
    expect(() => cloneSessionDisk(link, target, counting)).toThrow(/is not a regular file/);
    expect(() => cloneSessionDisk(path.join(base, "none"), target, counting)).toThrow(/is not a regular file/);
    fs.chmodSync(scratch, 0o755);
    expect(() => cloneSessionDisk(image, target, counting)).toThrow(/is not a private folder of this user/);
    fs.chmodSync(scratch, 0o700);
    const linkedDir = path.join(base, "ldir");
    fs.symlinkSync(scratch, linkedDir);
    expect(() => cloneSessionDisk(image, path.join(linkedDir, "disk-0.img"), counting)).toThrow(/is not a private folder/);
    expect(() => cloneSessionDisk(image, path.join(base, "nope", "disk-0.img"), counting)).toThrow(/is not a private folder/);
    expect(copies).toBe(0);
  });

  test("a result that is not a single-link file of the image's size is removed and refused", () => {
    const { base, image, target } = setup();
    const other = path.join(base, "other");
    expect(() =>
      cloneSessionDisk(image, target, (s, t) => {
        plainCopy(s, other);
        fs.linkSync(other, t);
      }),
    ).toThrow(/not a single-link regular file/);
    expect(fs.existsSync(target)).toBe(false);
    expect(() => cloneSessionDisk(image, target, (_s, t) => fs.writeFileSync(t, "short"))).toThrow(/of the image's size/);
    expect(fs.existsSync(target)).toBe(false);
  });

  test("a link put in place of the clone is refused (never followed) and only the link is removed", () => {
    const { base, image, target } = setup();
    const victim = path.join(base, "victim");
    fs.writeFileSync(victim, "image-bytes", { mode: 0o644 });
    expect(() => cloneSessionDisk(image, target, (_s, t) => fs.symlinkSync(victim, t))).toThrow();
    expect(fs.existsSync(target)).toBe(false);
    expect([fs.readFileSync(victim, "utf8"), fs.statSync(victim).mode & 0o777]).toEqual(["image-bytes", 0o644]);
  });

  // rf-vz is built and signed on the Mac only (packages/vm-runtime/macos/rf-vz/build.sh):
  // RUNFREE_TEST_RF_VZ names it; scripts/mac-spike.sh (M1-clone) also checks the clone.
  const realRfVz = process.env.RUNFREE_TEST_RF_VZ;
  test.skipIf(process.platform !== "darwin" || realRfVz === undefined)(
    "this Mac (RUNFREE_TEST_RF_VZ=<built rf-vz>): a real APFS clone, 0600; writes to it leave the image untouched; remove is idempotent",
    () => {
      const { image, target } = setup();
      cloneSessionDisk(image, target, rfVzCloneRunner(realRfVz as string));
      expect(fs.statSync(target).mode & 0o777).toBe(0o600);
      fs.writeFileSync(target, "guest-wrote");
      expect(fs.readFileSync(image, "utf8")).toBe("image-bytes");
      DEFAULT_SESSION_DISK_DEPS.remove(target);
      DEFAULT_SESSION_DISK_DEPS.remove(target);
      expect(fs.existsSync(target)).toBe(false);
    },
  );
});

describe("rfVzCloneRunner: rf-vz clone runs clonefile(2) (Node's FICLONE_FORCE is ENOSYS on macOS)", () => {
  const ok = { status: 0, signal: null, stderr: "" };
  test("runs `<launcher> clone <source> <target>`; exit 0 is a clone", () => {
    const runs: [string, string[]][] = [];
    rfVzCloneRunner("/p/rf-vz", (f, a) => {
      runs.push([f, a]);
      return ok;
    })("/s/img", "/t/disk-0.img");
    expect(runs).toEqual([["/p/rf-vz", ["clone", "/s/img", "/t/disk-0.img"]]]);
  });

  test("clonefile(2)'s errno line becomes the error's code; anything else is reported raw", () => {
    const fails = (r: Partial<ReturnType<SpawnSyncClone>>) => () =>
      rfVzCloneRunner("/p/rf-vz", () => ({ ...ok, status: 1, ...r }))("/s", "/t");
    expect(fails({ stderr: "rf-vz clone: ENOTSUP Operation not supported\n" })).toThrow(expect.objectContaining({ code: "ENOTSUP", message: "clonefile: ENOTSUP Operation not supported" }));
    expect(fails({ stderr: "rf-vz clone: E99 Unknown error: 99\n" })).toThrow(expect.objectContaining({ code: "E99" }));
    expect(fails({ status: 125, stderr: "rf-vz: usage: rf-vz clone ...\n" })).toThrow(/rf-vz clone failed \(exit 125\): rf-vz: usage/);
    expect(fails({ status: null, signal: "SIGKILL", stderr: "" })).toThrow(/rf-vz clone failed \(signal SIGKILL\): no message/);
    expect(fails({ status: null, error: new Error("spawnSync /p/rf-vz ENOENT") })).toThrow(/rf-vz clone did not run: spawnSync \/p\/rf-vz ENOENT/);
  });

  test("the real spawn passes an empty environment and only the three arguments", () => {
    const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rf-vz-clone-")));
    dirs.push(base);
    const out = path.join(base, "out");
    const fake = path.join(base, "rf-vz");
    fs.writeFileSync(fake, `#!/bin/sh\n/usr/bin/env > ${out}.env\nprintf '%s\\n' "$@" > ${out}.args\necho 'rf-vz clone: EXDEV Cross-device link' >&2\nexit 1\n`, { mode: 0o700 });
    const leakMarker = "RF_SHOULD_NOT_LEAK";
    process.env[leakMarker] = "1";
    try {
      expect(() => rfVzCloneRunner(fake)("/s/img", "/t/disk")).toThrow(expect.objectContaining({ code: "EXDEV" }));
    } finally {
      delete process.env[leakMarker];
    }
    expect(fs.readFileSync(`${out}.args`, "utf8")).toBe("clone\n/s/img\n/t/disk\n");
    expect(fs.readFileSync(`${out}.env`, "utf8")).not.toContain(leakMarker);
  });

});
