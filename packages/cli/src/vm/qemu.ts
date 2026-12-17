// The one owner of QEMU's command line (VM runtime spec VM-CF-3, VM-SEL-5,
// VM-AG-8; plan WP1.4, review S10, S12), and the confined start of one VM.
//
// Fixed: `-M microvm`, `-nodefaults`, `-no-user-config`, QEMU's own seccomp
// layer (`-sandbox on,...`), `-no-reboot`, no network device of any kind. KVM
// and TCG command lines differ only in the `-accel` value. The guest
// transport is fixed too (D21, D29, VM-MX-7, VM-CF-3): one virtio-serial
// device with the two muxed ports `rf.ctl` and `rf.net`, and one QMP socket
// for `VSERPORT_CHANGE` events (VM-MX-10), all `server=on,wait=off` unix
// sockets named `ctl`, `net` and `qmp` in that VM's folder (VM-PD-1a,
// `sockets.ts`). No other chardev, monitor or vsock. One virtio-rng device
// (QEMU's builtin getrandom source) gives the guest host entropy.
//
// Kernel arguments from callers are checked: no `rftest=` value except the
// fail-only `rftest=breaklock*` (S10), and no override of a fixed argument.

import type { ChildProcess } from "node:child_process";
import { spawn } from "node:child_process";
import type { Readable } from "node:stream";

import { CliError } from "../errors.ts";
import type { VmAccelerator } from "./accel.ts";
import { type VmParts, verifyVmParts } from "./assets.ts";
import { type ConfineSide, confineArgv, QEMU_BINARY, qemuProfile, type VmFolders } from "./confine.ts";
import { BootConsole, type ConsoleFileDeps, DEFAULT_CONSOLE_FILE_DEPS } from "./console.ts";
import { assertVmHostSupported, CURRENT_VM_HOST, type VmHost } from "./host-support.ts";
import { unixSocketPathMax, VM_CTL_SOCKET, VM_NET_SOCKET, VM_QMP_SOCKET } from "./sockets.ts";

export const QEMU_SANDBOX = "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny";
export const QEMU_MACHINE = "microvm,memory-backend=mem,acpi=off,dump-guest-core=off,rtc=off";
/** Fixed kernel arguments; callers cannot set these keys. */
export const KERNEL_BASE_ARGS: readonly string[] = Object.freeze([
  "console=ttyS0",
  "root=/dev/vda",
  "rw",
  "rdinit=/init",
  "panic=-1",
  "lockdown=confidentiality",
  "quiet",
  "initcall_blacklist=cmos_init,early_resume_init",
]);
/**
 * The one kernel argument that makes the shared initramfs boot the proxy VM
 * image instead of an agent image (VM-PX-11): mount the squashfs read-only
 * and exec `runfree-proxy vm-entry` as PID 1.
 */
export const PROXY_VM_KERNEL_ARG = "rf.role=proxy";
const FIXED_KERNEL_KEYS = new Set([...KERNEL_BASE_ARGS.map((a) => a.split("=")[0] as string), "init", "ro"]);
const FAIL_ONLY_TEST_ARG = /^rftest=breaklock(?:-[a-z0-9-]+)?$/;
/** `key` or `key=value`; a key starts with a letter, so no `--flag` can pass. */
const KERNEL_ARG = /^[A-Za-z][A-Za-z0-9_.-]*(?:=[A-Za-z0-9_.,:/+=-]+)?$/;
const NAME = /^[a-z][a-z0-9-]{0,30}$/;

export type QemuDisk = Readonly<{
  id: string;
  path: string;
  /** `snapshot`: guest writes go to a throwaway layer (agent image). `rw`: converter output and the proxy VM's OAuth disk only. */
  mode: "snapshot" | "ro" | "rw";
  /** The guest finds the disk by this serial (its `serial` file under `/sys/block`), e.g. `rf-oauth` (VM-PX-7). */
  serial?: string;
}>;
const DISK_SERIAL = /^[a-z][a-z0-9-]{0,19}$/;
export type QemuShare = Readonly<{ tag: string; socketPath: string }>;

export type QemuArgs = Readonly<{
  accel: VmAccelerator;
  memoryMiB: number;
  cpus: number;
  kernel: string;
  initrd: string;
  disks: readonly QemuDisk[];
  shares: readonly QemuShare[];
  kernelArgs: readonly string[];
  /** The VM's folder (VM-PD-1a): QEMU creates `ctl`, `net` and `qmp` there. */
  transport: Readonly<{ dir: string }>;
}>;

/**
 * The serial port device ids. QEMU sends `VSERPORT_CHANGE` only for a port
 * device that has an id (VM-MX-10), and names the port by it.
 */
export const MUX_PORT_DEVICE_IDS = Object.freeze({ "rf.ctl": "port-ctl", "rf.net": "port-net" } as const);

/** The two muxed ports of every VM (VM-MX-7): guest port name → socket file in the VM folder. */
export const MUX_PORTS = Object.freeze(["rf.ctl", "rf.net"] as const);
export type MuxPort = (typeof MUX_PORTS)[number];
const MUX_PORT_SOCKET: Readonly<Record<MuxPort, string>> = Object.freeze({ "rf.ctl": VM_CTL_SOCKET, "rf.net": VM_NET_SOCKET });

export function muxSocketPath(dir: string, port: MuxPort): string {
  return `${dir}/${MUX_PORT_SOCKET[port]}`;
}

export function qmpSocketPath(dir: string): string {
  return `${dir}/${VM_QMP_SOCKET}`;
}

function refuse(message: string): never {
  throw new CliError(`refusing to start QEMU: ${message}`);
}

/** QEMU's option parser splits on `,`; a path holding one could add options. */
function optionValue(label: string, value: string): string {
  if (!value.startsWith("/") || /[,\0\n]/.test(value)) refuse(`${label} must be an absolute path without commas: ${JSON.stringify(value)}`);
  return value;
}

export function assertKernelArgs(args: readonly string[]): void {
  for (const arg of args) {
    if (!KERNEL_ARG.test(arg)) refuse(`kernel argument has characters outside the allowed set: ${JSON.stringify(arg)}`);
    const key = arg.split("=")[0] as string;
    if (FIXED_KERNEL_KEYS.has(key)) refuse(`kernel argument ${key} is fixed by Runfree`);
    if (key === "rftest" && !FAIL_ONLY_TEST_ARG.test(arg)) refuse(`only the fail-only rftest=breaklock test argument is accepted: ${arg}`);
  }
}

const NETWORK_FLAGS = new Set(["-netdev", "-nic", "-net"]);

/**
 * VM-CF-3: the virtio-serial transport and QMP as an exact list. QEMU is the
 * server of each socket (`server=on,wait=off`), so a dropped client can
 * reconnect (VM-MX-11); projectd is the only client (VM-MX-8).
 */
export function virtioSerialTransportArgs(dir: string, platform: NodeJS.Platform = process.platform): string[] {
  const d = optionValue("transport folder", dir);
  // The backstop of VM-PD-1a (projectd checks the worst case first): QEMU
  // refuses a path over sun_path at start, after the spawn.
  const max = unixSocketPathMax(platform);
  const longest = Math.max(...[muxSocketPath(d, "rf.ctl"), muxSocketPath(d, "rf.net"), qmpSocketPath(d)].map((p) => Buffer.byteLength(p)));
  if (longest > max) {
    refuse(`transport socket path is ${longest} bytes, over the ${max}-byte unix socket limit on ${platform}: ${d}. Set XDG_STATE_HOME to a shorter folder`);
  }
  const chardev = (id: string, sock: string) => ["-chardev", `socket,id=${id},path=${sock},server=on,wait=off`];
  return [
    "-device",
    "virtio-serial-device",
    ...chardev("rfctl", muxSocketPath(d, "rf.ctl")),
    "-device",
    "virtserialport,chardev=rfctl,name=rf.ctl,id=port-ctl",
    ...chardev("rfnet", muxSocketPath(d, "rf.net")),
    "-device",
    "virtserialport,chardev=rfnet,name=rf.net,id=port-net",
    ...chardev("qmp", qmpSocketPath(d)),
    "-mon",
    "chardev=qmp,mode=control",
  ];
}

/** No network device or backend anywhere in a QEMU command line. */
export function assertNoNetwork(argv: readonly string[]): void {
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i] as string;
    if (NETWORK_FLAGS.has(a)) refuse(`network option ${a}`);
    if (argv[i - 1] === "-device" && /net|nic/i.test(a.split(",")[0] as string)) refuse(`network device ${a}`);
  }
}

export function qemuArgv(o: QemuArgs): string[] {
  if (o.accel !== "kvm" && o.accel !== "tcg") refuse(`unknown accelerator ${String(o.accel)}`);
  if (!Number.isSafeInteger(o.memoryMiB) || o.memoryMiB < 64 || o.memoryMiB > 65536) refuse(`bad memory size ${o.memoryMiB}`);
  if (!Number.isSafeInteger(o.cpus) || o.cpus < 1 || o.cpus > 64) refuse(`bad vCPU count ${o.cpus}`);
  assertKernelArgs(o.kernelArgs);
  const ids = new Set<string>();
  const unique = (id: string): string => {
    if (!NAME.test(id) || ids.has(id) || id === "mem" || id === "rng") refuse(`bad or repeated device id ${JSON.stringify(id)}`);
    ids.add(id);
    return id;
  };
  const drives = o.disks.flatMap((d) => {
    const mode = d.mode === "snapshot" ? ",snapshot=on" : d.mode === "ro" ? ",readonly=on" : "";
    const id = unique(d.id);
    if (d.serial !== undefined && !DISK_SERIAL.test(d.serial)) refuse(`bad disk serial ${JSON.stringify(d.serial)}`);
    return [
      "-drive",
      `id=${id},file=${optionValue("disk", d.path)},format=raw,if=none${mode},werror=report,rerror=report`,
      "-device",
      `virtio-blk-device,drive=${id}${d.serial === undefined ? "" : `,serial=${d.serial}`}`,
    ];
  });
  const shares = o.shares.flatMap((s) => {
    const id = unique(`fs-${s.tag}`);
    if (!NAME.test(s.tag)) refuse(`bad share tag ${JSON.stringify(s.tag)}`);
    return ["-chardev", `socket,id=${id},path=${optionValue("share socket", s.socketPath)}`, "-device", `vhost-user-fs-device,chardev=${id},tag=${s.tag}`];
  });
  const argv = [
    QEMU_BINARY,
    "-M",
    QEMU_MACHINE,
    "-accel",
    o.accel,
    "-cpu",
    "max",
    "-smp",
    String(o.cpus),
    "-m",
    String(o.memoryMiB),
    "-object",
    `memory-backend-memfd,id=mem,size=${o.memoryMiB}M,share=on`,
    "-nodefaults",
    "-no-user-config",
    "-sandbox",
    QEMU_SANDBOX,
    "-display",
    "none",
    "-no-reboot",
    "-serial",
    "stdio",
    "-kernel",
    optionValue("kernel", o.kernel),
    "-initrd",
    optionValue("initramfs", o.initrd),
    "-append",
    [...KERNEL_BASE_ARGS, ...o.kernelArgs].join(" "),
    ...drives,
    ...shares,
    ...virtioSerialTransportArgs(o.transport.dir),
    "-device",
    "virtio-balloon-device,free-page-reporting=on",
    // Host-to-guest entropy only (M1, spec §18): QEMU's own getrandom(2)
    // source, no host file opened; the guest's virtio_rng feeds its pool.
    "-object",
    "rng-builtin,id=rng",
    "-device",
    "virtio-rng-device,rng=rng",
  ];
  assertNoNetwork(argv);
  return argv;
}

export type QemuChild = Pick<ChildProcess, "kill" | "once"> & { readonly stdout: Readable | null; readonly pid?: number | undefined };

export type QemuStartDeps = Readonly<{
  host: VmHost;
  parentPid: number;
  spawn(argv: readonly string[]): QemuChild;
  consoleFile: ConsoleFileDeps;
}>;

export const DEFAULT_QEMU_START_DEPS: QemuStartDeps = Object.freeze({
  host: CURRENT_VM_HOST,
  parentPid: process.pid,
  spawn: (argv: readonly string[]) => spawn(argv[0] as string, argv.slice(1), { stdio: ["ignore", "pipe", "ignore"] }),
  consoleFile: DEFAULT_CONSOLE_FILE_DEPS,
});

export type QemuStart = Readonly<{
  side: ConfineSide;
  folders: VmFolders;
  /** Located VM parts (`locateVmParts`); the names are manifest names, hashed before this start. */
  assets: Readonly<{ parts: VmParts; kernel: string; initrd: string; rfconfine: string }>;
  /** This boot's console file; an older boot's file there is removed first. */
  consolePath: string;
  /** Folders of the sockets QEMU connects to (virtiofsd shares); the transport folder is separate. */
  socketDirs: readonly string[];
  /** The agent VM's `<session>/scratch` (rfconfine `--scratch`, VM-AG-1); every other QEMU keeps the tmpfs. */
  scratchDir?: string;
}> &
  Omit<QemuArgs, "kernel" | "initrd">;

export type StartedQemu = Readonly<{ child: QemuChild; console: BootConsole }>;

/**
 * Host check, asset hash check, profile and argv checks, all before the
 * console file or any process exists; then the confined spawn. The console
 * watcher kills QEMU at once on a guest reset, power-off or panic line.
 */
export function startQemu(o: QemuStart, deps: QemuStartDeps = DEFAULT_QEMU_START_DEPS): StartedQemu {
  assertVmHostSupported(deps.host);
  const [kernel, initrd, rfconfine] = verifyVmParts(o.assets.parts, [o.assets.kernel, o.assets.initrd, o.assets.rfconfine]);
  const profile = qemuProfile({
    side: o.side,
    folders: o.folders,
    accel: o.accel,
    bootFiles: [kernel, initrd],
    roDisks: o.disks.filter((d) => d.mode !== "rw").map((d) => d.path),
    rwDisks: o.disks.filter((d) => d.mode === "rw").map((d) => d.path),
    socketDirs: o.socketDirs,
    serverSocketDir: o.transport.dir,
    ...(o.scratchDir === undefined ? {} : { scratchDir: o.scratchDir }),
  });
  const argv = confineArgv({ rfconfine, parentPid: deps.parentPid, profile, command: qemuArgv({ ...o, kernel, initrd }) });
  let child: QemuChild | undefined;
  const bootConsole = BootConsole.create(o.consolePath, () => child?.kill("SIGKILL"), deps.consoleFile);
  try {
    child = deps.spawn(argv);
  } catch (error) {
    bootConsole.close();
    throw error;
  }
  child.stdout?.on("data", (chunk: Buffer) => bootConsole.push(chunk));
  // `close`, not `exit`: Node may emit `exit` before the last stdout chunks,
  // and those hold a fast-failing boot's `[init] LOCK-FAILED` line.
  child.once("close", () => bootConsole.close());
  return { child, console: bootConsole };
}
