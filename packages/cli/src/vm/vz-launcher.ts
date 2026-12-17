// The macOS VM launcher, host side (VM runtime plan phase M, M0; spec §18,
// D21, D29, D39, D40). It maps a VM spec to the exact command line of the
// signed Swift helper `rf-vz` (packages/vm-runtime/macos/) and starts it.
// The agent VM starts through it on macOS (agent-vm.ts, M1); it refuses
// unless `assertVzSpikeHost` passes (macOS Apple Silicon, a developer build,
// RUNFREE_VZ_SPIKE=1).
//
//   projectd ─spawn─▶ rf-vz boot <exact argv>      (virtualization entitlement only, O9)
//                       ├─ Virtualization.framework VM: Linux boot loader,
//                       │  virtio console hvc0, ports rf.ctl / rf.net,
//                       │  virtio-blk, virtiofs, entropy, balloon; NO network device
//                       ├─ <vm folder>/ctl, net: 0600 unix socket servers, one
//                       │  client at a time, bridged to the two ports
//                       └─ stdout: the boot console (BootConsole reads the proof)
//
// The argv is fixed by Runfree and tested as an exact list, as QEMU's is
// (VM-CF-3): every path absolute and normalized, socket paths within the
// macOS 103-byte `sun_path` (VM-PD-1a), kernel arguments checked by the same
// rule as QEMU's (no override of a fixed key, no `rftest=` but the fail-only
// one), and no option for a network device, a vsock device, a serial port
// beyond the console, or a pre-connected socket (D30).
//
// The framework has no `snapshot=on` disk layer. A `snapshot` disk (the
// agent image, VM-AG-1) becomes a per-session APFS clone instead (M1):
//
//   <disk cache>/<image>  --clonefile-->  <session>/scratch/disk-<n>.img  (0600, rw)
//
// The clone shares the image's blocks until the guest writes, so it costs
// what QEMU's throwaway layer costs, and the image itself is never written.
// `rf-vz clone` makes it with clonefile(2): Node's COPYFILE_FICLONE_FORCE
// answers ENOSYS on macOS (libuv implements it with the Linux FICLONE ioctl).
// It is a clone or nothing: no full-copy fallback (a full copy of a
// multi-GiB image per session is a disk and time cost the user never chose).
// It goes when the helper exits; a clone left by a crash sits in a dead
// session folder, which the session folder gc removes (session-folder.ts).
//
// Differences from QEMU still open in M1 (recorded, not solved here): no
// QMP and so no `VSERPORT_CHANGE` (VM-MX-10), and no chardev reconnect of its
// own (the helper's socket bridge provides one client at a time, VM-MX-11).

import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { Readable } from "node:stream";

import { CliError } from "../errors.ts";
import { type VmParts, VM_PART_VZ_LAUNCHER, verifyVmParts } from "./assets.ts";
import { isNormalizedAbsolute } from "./confine.ts";
import { BootConsole, type ConsoleFileDeps, DEFAULT_CONSOLE_FILE_DEPS } from "./console.ts";
import { assertVzSpikeHost, CURRENT_VM_HOST, type VmHost } from "./host-support.ts";
import type { LaunchedVm, VmLauncher } from "./launcher.ts";
import { assertKernelArgs, MUX_PORTS, type MuxPort, muxSocketPath } from "./qemu.ts";
import { unixSocketPathMax } from "./sockets.ts";

/**
 * Fixed kernel arguments on macOS: the linux-x64 set (qemu.ts
 * `KERNEL_BASE_ARGS`) with the console on the virtio console `hvc0` (the
 * framework has no UART) and without the x86-only `initcall_blacklist`.
 */
export const VZ_KERNEL_BASE_ARGS: readonly string[] = Object.freeze([
  "console=hvc0",
  "root=/dev/vda",
  "rw",
  "rdinit=/init",
  "panic=-1",
  "lockdown=confidentiality",
  "quiet",
]);

export type VzDisk = Readonly<{
  path: string;
  /**
   * `snapshot`: `VzLauncher.start` attaches a per-session APFS clone in its
   * place, read-write; the argv itself refuses it (the framework has no layer).
   */
  mode: "ro" | "rw" | "snapshot";
  /** The virtio-blk serial (`blockDeviceIdentifier`); the guest finds the disk by it (VM-PX-7). */
  serial?: string;
}>;

/** One folder of a share; one tag serves many folders (D31: one tag, bind-mounted in the guest). */
export type VzShareDir = Readonly<{ name: string; path: string; readOnly: boolean }>;
export type VzShare = Readonly<{ tag: string; dirs: readonly VzShareDir[] }>;

export type VzLaunchSpec = Readonly<{
  kernel: string;
  initrd: string;
  kernelArgs: readonly string[];
  memoryMiB: number;
  cpus: number;
  disks: readonly VzDisk[];
  shares: readonly VzShare[];
  /** The VM's folder (VM-PD-1a): the helper serves `ctl` and `net` there. */
  transport: Readonly<{ dir: string }>;
}>;

const TAG = /^[a-z][a-z0-9-]{0,30}$/;
const SHARE_DIR_NAME = /^[a-z0-9-]{1,32}$/;
const DISK_SERIAL = /^[a-z][a-z0-9-]{0,19}$/;

function refuse(message: string): never {
  throw new CliError(`refusing to start the macOS VM launcher: ${message}`);
}

function plainPath(label: string, p: string): string {
  if (!isNormalizedAbsolute(p) || /[\n\r]/.test(p)) refuse(`${label} must be an absolute, normalized path: ${JSON.stringify(p)}`);
  return p;
}

/** The exact `rf-vz boot` command line. */
export function vzLauncherArgv(launcher: string, o: VzLaunchSpec): string[] {
  if (!Number.isSafeInteger(o.memoryMiB) || o.memoryMiB < 64 || o.memoryMiB > 65536) refuse(`bad memory size ${o.memoryMiB}`);
  if (!Number.isSafeInteger(o.cpus) || o.cpus < 1 || o.cpus > 64) refuse(`bad vCPU count ${o.cpus}`);
  try {
    assertKernelArgs(o.kernelArgs);
  } catch (error) {
    refuse((error as Error).message.replace(/^refusing to start QEMU: /, ""));
  }
  const dir = plainPath("VM folder", o.transport.dir);
  const max = unixSocketPathMax("darwin");
  const ports = MUX_PORTS.flatMap((port: MuxPort) => {
    const sock = muxSocketPath(dir, port);
    const bytes = Buffer.byteLength(sock);
    if (bytes > max) refuse(`transport socket path is ${bytes} bytes, over the ${max}-byte unix socket limit on macOS: ${dir}. Set XDG_STATE_HOME to a shorter folder`);
    return ["--port", port, sock];
  });
  const disks = o.disks.flatMap((d) => {
    if (d.mode === "snapshot") refuse("Virtualization.framework has no snapshot disk layer; start the VM through VzLauncher, which attaches a per-session clone");
    if (d.mode !== "ro" && d.mode !== "rw") refuse(`bad disk mode ${String(d.mode)}`);
    if (d.serial !== undefined && !DISK_SERIAL.test(d.serial)) refuse(`bad disk serial ${JSON.stringify(d.serial)}`);
    return ["--disk", d.mode, d.serial ?? "-", plainPath("disk", d.path)];
  });
  const tags = new Set<string>();
  const shares = o.shares.flatMap((s) => {
    if (!TAG.test(s.tag) || tags.has(s.tag)) refuse(`bad or repeated share tag ${JSON.stringify(s.tag)}`);
    tags.add(s.tag);
    if (s.dirs.length === 0) refuse(`share ${s.tag} has no folder`);
    const names = new Set<string>();
    return s.dirs.flatMap((d) => {
      if (!SHARE_DIR_NAME.test(d.name) || names.has(d.name)) refuse(`bad or repeated folder name ${JSON.stringify(d.name)} in share ${s.tag}`);
      names.add(d.name);
      return ["--share", s.tag, d.name, d.readOnly ? "ro" : "rw", plainPath("shared folder", d.path)];
    });
  });
  return [
    plainPath("launcher", launcher),
    "boot",
    "--kernel",
    plainPath("kernel", o.kernel),
    "--initrd",
    plainPath("initramfs", o.initrd),
    "--cmdline",
    [...VZ_KERNEL_BASE_ARGS, ...o.kernelArgs].join(" "),
    "--cpus",
    String(o.cpus),
    "--memory-mib",
    String(o.memoryMiB),
    ...ports,
    ...disks,
    ...shares,
  ];
}

/** A `snapshot` disk's clone: `<scratch>/disk-<index>.img`, index in the spec's disk list. */
export function vzSessionDiskPath(scratchDir: string, index: number): string {
  return path.join(scratchDir, `disk-${index}.img`);
}

/**
 * clonefile(2) errors that mean "this volume cannot clone here": ENOTSUP (the
 * file system has no clones: not APFS) and EXDEV (image and target on two
 * volumes). Any other error, ENOSYS included, is reported as itself.
 */
const CLONE_UNSUPPORTED = new Set(["ENOTSUP", "EXDEV"]);

/**
 * Makes `target` a clone of `source` or throws; the thrown error's `code` is
 * clonefile(2)'s errno name when it failed there.
 */
export type CloneRunner = (source: string, target: string) => void;

/** `rf-vz clone` may take this long (a clone is metadata only). */
export const RF_VZ_CLONE_TIMEOUT_MS = 30_000;

/** clonefile(2)'s failure line from `rf-vz clone`: `rf-vz clone: <ERRNO> <text>`. */
const RF_VZ_CLONE_ERROR = /^rf-vz clone: (E[A-Z0-9]+) (.*)$/m;

export type SpawnSyncClone = (
  file: string,
  args: string[],
) => Readonly<{ status: number | null; signal: NodeJS.Signals | null; stderr: string; error?: Error | undefined }>;

const DEFAULT_SPAWN_SYNC_CLONE: SpawnSyncClone = (file, args) => {
  const r = spawnSync(file, args, { env: {}, stdio: ["ignore", "ignore", "pipe"], encoding: "utf8", timeout: RF_VZ_CLONE_TIMEOUT_MS, killSignal: "SIGKILL" });
  return { status: r.status, signal: r.signal, stderr: r.stderr ?? "", error: r.error };
};

/**
 * The clone through the verified `rf-vz` part (`rf-vz clone`, clonefile(2)):
 * Node cannot clone on macOS (libuv's COPYFILE_FICLONE_FORCE is the Linux
 * FICLONE ioctl and answers ENOSYS there), and clonefile(2) never copies.
 */
export function rfVzCloneRunner(launcher: string, run: SpawnSyncClone = DEFAULT_SPAWN_SYNC_CLONE): CloneRunner {
  return (source, target) => {
    const r = run(launcher, ["clone", source, target]);
    if (r.error !== undefined) throw new Error(`rf-vz clone did not run: ${r.error.message}`);
    if (r.status === 0) return;
    const m = RF_VZ_CLONE_ERROR.exec(r.stderr);
    const how = r.status === null ? `signal ${r.signal ?? "?"}` : `exit ${r.status}`;
    if (m !== null) throw Object.assign(new Error(`clonefile: ${m[1]} ${m[2]}`), { code: m[1] });
    throw new Error(`rf-vz clone failed (${how}): ${r.stderr.trim().slice(0, 300) || "no message"}`);
  };
}

/**
 * One APFS clone through `clone` (in the product `rfVzCloneRunner`):
 * never a full copy, never over an existing file. The source must be a
 * regular file and the target's folder a real 0700 folder of this user (the
 * session's scratch/). The clone is checked (regular, one link, the image's
 * size) and made 0600 through its own fd opened without following a link;
 * a failed check removes it again.
 */
export function cloneSessionDisk(source: string, target: string, clone: CloneRunner): void {
  const fail = (message: string): never => refuse(`cannot make the session disk ${target}: ${message}`);
  const src = fs.lstatSync(source, { throwIfNoEntry: false });
  if (src === undefined || src.isSymbolicLink() || !src.isFile()) fail(`the image ${source} is not a regular file`);
  const folder = path.dirname(target);
  const dir = fs.lstatSync(folder, { throwIfNoEntry: false });
  const uid = process.getuid?.();
  if (dir === undefined || dir.isSymbolicLink() || !dir.isDirectory() || (uid !== undefined && dir.uid !== uid) || (dir.mode & 0o7777) !== 0o700) {
    fail(`${folder} is not a private folder of this user`);
  }
  try {
    clone(source, target);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? "";
    if (code === "EEXIST") fail("a file is already there; a session disk is never reused");
    if (CLONE_UNSUPPORTED.has(code)) {
      fail(
        `this volume cannot clone ${source} there (${code}). The session disk must be an APFS clone, so the image and the session folder must be on one APFS volume; Runfree does not fall back to a full copy`,
      );
    }
    fail(`the clone failed: ${(error as Error).message}`);
  }
  let fd: number | undefined;
  try {
    fd = fs.openSync(target, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.nlink !== 1 || st.size !== (src as fs.Stats).size) fail("the clone is not a single-link regular file of the image's size");
    fs.fchmodSync(fd, 0o600);
  } catch (error) {
    if (fd !== undefined) fs.closeSync(fd);
    fd = undefined;
    fs.rmSync(target, { force: true });
    throw error;
  }
  fs.closeSync(fd);
}

export type SessionDiskDeps = Readonly<{
  /** `launcher` is the verified `rf-vz` part, which makes the clone. */
  clone(launcher: string, source: string, target: string): void;
  /** Never throws: what is left goes with the session folder (its removal or gc). */
  remove(target: string): void;
}>;

export const DEFAULT_SESSION_DISK_DEPS: SessionDiskDeps = Object.freeze({
  clone: (launcher: string, source: string, target: string) => cloneSessionDisk(source, target, rfVzCloneRunner(launcher)),
  remove: (target: string) => {
    try {
      // unlink never follows a link: a swapped-in link is only unlinked.
      fs.unlinkSync(target);
    } catch {
      // Left for the session folder's removal or gc.
    }
  },
});

export type VzChild = Readonly<{
  readonly stdout: Readable | null;
  readonly pid?: number | undefined;
  kill(signal: NodeJS.Signals): boolean;
  once(event: "close", listener: () => void): unknown;
}>;

export type VzLauncherDeps = Readonly<{
  host: VmHost;
  env: Readonly<Record<string, string | undefined>>;
  devSwitches?: boolean;
  spawn(argv: readonly string[]): VzChild;
  consoleFile: ConsoleFileDeps;
  /** Grace after SIGTERM (the helper stops the VM) before SIGKILL. */
  stopGraceMs: number;
  /** `snapshot` disks' clones; defaults to `DEFAULT_SESSION_DISK_DEPS`. */
  sessionDisk?: SessionDiskDeps;
}>;

export const DEFAULT_VZ_LAUNCHER_DEPS: VzLauncherDeps = Object.freeze({
  host: CURRENT_VM_HOST,
  env: process.env,
  // stdin ignored: the console gets no host input. stderr ignored as QEMU's is.
  // An empty environment, as rfconfine gives every helper: no daemon variable reaches it.
  spawn: (argv: readonly string[]) => spawn(argv[0] as string, argv.slice(1), { stdio: ["ignore", "pipe", "ignore"], env: {} }),
  consoleFile: DEFAULT_CONSOLE_FILE_DEPS,
  stopGraceMs: 5000,
});

export type VzStart = Readonly<{
  /** Located darwin-arm64 parts; the names are manifest names, hashed before this start. */
  parts: VmParts;
  kernel: string;
  initrd: string;
  /** This boot's console file; an older boot's file there is removed first. */
  consolePath: string;
  /** Where `snapshot` disks get their clones: the session folder's `scratch/` (0700). */
  scratchDir?: string;
}> &
  Omit<VzLaunchSpec, "kernel" | "initrd">;

export class VzLauncher implements VmLauncher<VzStart> {
  readonly kind = "vz" as const;
  readonly #deps: VzLauncherDeps;

  constructor(deps: VzLauncherDeps = DEFAULT_VZ_LAUNCHER_DEPS) {
    this.#deps = deps;
  }

  /**
   * Host gate, part hashes and argv checks before any clone, console file or
   * process exists; then the `snapshot` disks' clones, the console, the helper.
   * The clones go when the helper exits, or at once if the start fails.
   */
  start(o: VzStart): LaunchedVm {
    const d = this.#deps;
    const diskDeps = d.sessionDisk ?? DEFAULT_SESSION_DISK_DEPS;
    assertVzSpikeHost(d.host, d.env, d.devSwitches);
    const [launcher, kernel, initrd] = verifyVmParts(o.parts, [VM_PART_VZ_LAUNCHER, o.kernel, o.initrd]);
    const clones: { source: string; target: string }[] = [];
    const disks = o.disks.map((disk, i): VzDisk => {
      if (disk.mode !== "snapshot") return disk;
      if (o.scratchDir === undefined) refuse("a snapshot disk needs a scratch folder for its per-session clone");
      const target = vzSessionDiskPath(plainPath("scratch folder", o.scratchDir), i);
      clones.push({ source: plainPath("disk", disk.path), target });
      return { ...disk, path: target, mode: "rw" };
    });
    const argv = vzLauncherArgv(launcher, { ...o, kernel, initrd, disks });
    const made: string[] = [];
    const removeClones = (): void => {
      for (const t of made.splice(0)) diskDeps.remove(t);
    };
    let child: VzChild | undefined;
    let bootConsole: BootConsole;
    try {
      for (const c of clones) {
        diskDeps.clone(launcher, c.source, c.target);
        made.push(c.target);
      }
      bootConsole = BootConsole.create(o.consolePath, () => child?.kill("SIGKILL"), d.consoleFile);
    } catch (error) {
      removeClones();
      throw error;
    }
    try {
      child = d.spawn(argv);
    } catch (error) {
      bootConsole.close();
      removeClones();
      throw error;
    }
    const started = child;
    started.stdout?.on("data", (chunk: Buffer) => bootConsole.push(chunk));
    let gone = false;
    const exited = new Promise<void>((resolve) => {
      started.once("close", () => {
        gone = true;
        bootConsole.close();
        removeClones();
        resolve();
      });
    });
    let stopping: Promise<void> | undefined;
    const stop = (): Promise<void> => {
      stopping ??= (async () => {
        if (gone) return;
        started.kill("SIGTERM");
        let timer: NodeJS.Timeout | undefined;
        await Promise.race([exited, new Promise<void>((resolve) => (timer = setTimeout(resolve, d.stopGraceMs)))]);
        clearTimeout(timer);
        if (!gone) started.kill("SIGKILL");
        await exited;
      })();
      return stopping;
    };
    const dir = o.transport.dir;
    return {
      console: bootConsole,
      transportSockets: { "rf.ctl": muxSocketPath(dir, "rf.ctl"), "rf.net": muxSocketPath(dir, "rf.net") },
      stop,
      exited,
    };
  }
}
