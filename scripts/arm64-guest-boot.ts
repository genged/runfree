// Boots the darwin-arm64 guest parts under qemu-system-aarch64 on a Linux
// host (plan phase M, M0; `make test-vm-arm64-guest`, opt-in, never a gate).
//
// What this proves: the arm64 guest image itself. The pinned Ubuntu arm64
// kernel boots the Runfree initramfs, the init locks the kernel (first
// `[init]` line LOCKED: module loading and kexec off, lockdown
// confidentiality; the agent initramfs also loads the shipped virtiofs and
// virtio_rng modules under lockdown), `vsockbridge` (aarch64 musl) finds its two
// virtio-serial ports by name, the host mux syncs over them, and exec runs.
// The arm64 proxy image boots through the same initramfs (`rf.role=proxy`,
// VM-PX-11) to the arm64 proxy binary's `vm-entry`, which answers the
// control `hello` with the SHA-256 of the binary inside the image (D2).
//
// What this does NOT prove: anything about macOS, Virtualization.framework,
// App Sandbox, Apple Silicon or speed. QEMU runs here under TCG (software
// emulation on an x86_64 host) with devices chosen to look like what the
// framework gives a Linux guest:
//
//   framework device                          QEMU stand-in here
//   VZVirtioConsoleDeviceSerialPortConfiguration  virtio-serial-pci + virtconsole  -> /dev/hvc0
//   VZVirtioConsoleDeviceConfiguration ports      virtio-serial-pci + 2 virtserialport
//     named rf.ctl, rf.net                        named rf.ctl, rf.net -> /dev/vport1p1, p2
//   VZVirtioBlockDeviceConfiguration              virtio-blk-pci
//   VZVirtioEntropyDeviceConfiguration            virtio-rng-pci
//   VZVirtioTraditionalMemoryBalloonDevice        virtio-balloon-pci
//   no network device                             -nic none, -nodefaults
//
// The framework's own port behaviour (no host-connect event, pipe-backed
// attachments, reconnect) is a Mac spike item, not something QEMU shows.

import childProcess from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";

import { VM_CONTROL_PROTOCOL_VERSION } from "@runfree/runtime-contracts/vm-control";

import { VM_PART_AGENT_INITRD, VM_PART_CONVERTER_INITRD, VM_PART_KERNEL_IMAGE, VM_PART_PROXY_IMAGE } from "../packages/cli/src/vm/assets.ts";
import { BootConsole } from "../packages/cli/src/vm/console.ts";
import { CONVERTER_FORMAT_KERNEL_ARG } from "../packages/cli/src/vm/converter-vm.ts";
import { captureExec } from "../packages/cli/src/vm/exec-client.ts";
import { HostMux } from "../packages/cli/src/vm/mux.ts";
import { PROXY_VM_KERNEL_ARG } from "../packages/cli/src/vm/qemu.ts";
import { checkVmPartsFolder } from "./vm-parts.ts";

export const QEMU_AARCH64 = "/usr/bin/qemu-system-aarch64";
/**
 * The darwin-arm64 kernel command line (the VZ launcher passes the same):
 * the console is the virtio console `hvc0`, not a UART; every other value
 * is the linux-x64 `KERNEL_BASE_ARGS` (qemu.ts) minus the x86-only
 * `initcall_blacklist`.
 */
export const ARM64_GUEST_CMDLINE = ["console=hvc0", "root=/dev/vda", "rw", "rdinit=/init", "panic=-1", "lockdown=confidentiality", "quiet"] as const;

export type Arm64GuestBoot = Readonly<{
  kernel: string;
  initrd: string;
  disk: string;
  /** The VM's 0700 folder: `ctl` and `net` are QEMU's socket servers there. */
  dir: string;
  /** The proxy image: attached read-only, as the launcher attaches it. */
  diskReadOnly?: boolean;
  /** Appended to `ARM64_GUEST_CMDLINE`: the proxy VM's `rf.role=proxy`. */
  extraKernelArgs?: readonly string[];
  memoryMiB?: number;
  cpus?: number;
}>;

function plainPath(label: string, p: string): string {
  if (!path.isAbsolute(p) || /[,\0\n]/.test(p)) throw new Error(`${label} must be an absolute path without commas: ${JSON.stringify(p)}`);
  return p;
}

/** The exact QEMU command line; no network device, no monitor, no vsock. */
export function arm64GuestQemuArgv(o: Arm64GuestBoot): string[] {
  const dir = plainPath("VM folder", o.dir);
  return [
    QEMU_AARCH64,
    "-M",
    "virt",
    "-accel",
    "tcg",
    "-cpu",
    "max",
    "-smp",
    String(o.cpus ?? 1),
    "-m",
    String(o.memoryMiB ?? 512),
    "-nodefaults",
    "-no-user-config",
    "-display",
    "none",
    "-no-reboot",
    "-nic",
    "none",
    "-kernel",
    plainPath("kernel", o.kernel),
    "-initrd",
    plainPath("initramfs", o.initrd),
    "-append",
    [...ARM64_GUEST_CMDLINE, ...(o.extraKernelArgs ?? [])].join(" "),
    // The boot console: a one-port virtio console, as hvc0.
    "-device",
    "virtio-serial-pci,id=con,max_ports=1",
    "-chardev",
    "stdio,id=hvc,signal=off",
    "-device",
    "virtconsole,bus=con.0,chardev=hvc",
    // The two muxed ports, named as the framework names them.
    "-device",
    "virtio-serial-pci,id=ports",
    "-chardev",
    `socket,id=rfctl,path=${dir}/ctl,server=on,wait=off`,
    "-device",
    "virtserialport,bus=ports.0,chardev=rfctl,name=rf.ctl",
    "-chardev",
    `socket,id=rfnet,path=${dir}/net,server=on,wait=off`,
    "-device",
    "virtserialport,bus=ports.0,chardev=rfnet,name=rf.net",
    "-drive",
    `id=d0,file=${plainPath("disk", o.disk)},format=raw,if=none${o.diskReadOnly === true ? ",readonly=on" : ""}`,
    "-device",
    "virtio-blk-pci,drive=d0",
    "-device",
    "virtio-rng-pci",
    "-device",
    "virtio-balloon-pci",
  ];
}

export type Check = { name: string; ok: boolean; detail: string };

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** What the guest checks look for, beyond the base set. */
export type GuestKind = "converter" | "agent" | "proxy-like";
export type GuestCheckOptions = Readonly<{
  kind: GuestKind;
  /** The VM folder holding the launcher's `ctl` and `net` sockets. */
  dir: string;
  deadlineMs: number;
  onViolation(): void;
  /** Agent only: mount this virtiofs tag and check ownership and the read-only folder (Mac spike). */
  share?: Readonly<{ tag: string; rwDir: string; roDir: string }>;
  /** Close the ctl mux, connect a new one, run exec again (VM-MX-11 over the launcher's bridge). */
  reconnect?: boolean;
  /** Last: panic the guest from root (the caller checks that the VM ends). */
  panic?: boolean;
}>;

/**
 * The host-side checks once a guest printed `[init] LOCKED`: mux sync on the
 * VM's ports, exec in an aarch64 guest, port names, the lock state. Used for
 * the QEMU boot here and, with `--attach`, for a VM the Mac launcher booted.
 */
export async function guestChecks(o: GuestCheckOptions): Promise<Check[]> {
  const checks: Check[] = [];
  const kind = o.kind;
  const muxKind = kind === "agent" ? "agent" : "converter";
  const started = Date.now();
  const muxes: HostMux[] = [];
  const port = (name: "rf.ctl" | "rf.net") => {
    const m = new HostMux({ path: path.join(o.dir, name === "rf.ctl" ? "ctl" : "net"), vm: muxKind, port: name, onOpen: (st) => st.destroy(), onViolation: o.onViolation });
    muxes.push(m);
    m.start();
    return m;
  };
  try {
    let ctl = port("rf.ctl");
    if (kind === "agent") port("rf.net");
    const synced = (list: readonly HostMux[]) =>
      Promise.race([Promise.all(list.map((m) => m.whenReady())).then(() => true), delay(Math.max(1000, o.deadlineMs - (Date.now() - started))).then(() => false)]);
    const ready = await synced(muxes);
    checks.push({ name: `${kind}: host mux synced on ${muxes.map((m) => m.port).join(" and ")}`, ok: ready, detail: ready ? "sync echo seen" : "no sync before the deadline" });
    if (!ready) return checks;
    const bb = kind === "agent" ? "/run/rf/busybox" : "/bin/busybox";
    const run = async (script: string, uid = 0) => {
      const r = await captureExec(ctl.open(MUX_SERVICES.exec), { argv: [bb, "sh", "-c", script], uid, gid: uid, cwd: "/", env: {} }, { label: `${kind} exec`, timeoutMs: 120_000 });
      return { status: r.status, out: (r.stdout.toString("utf8") + r.stderr.toString("utf8")).trim() };
    };
    const one = (text: string) => text.replace(/\n/g, " ");
    const arch = await run(`${bb} uname -m`);
    checks.push({ name: `${kind}: exec over the mux runs in an aarch64 guest`, ok: arch.status === 0 && arch.out === "aarch64", detail: `uname -m: ${arch.out}` });
    const ports = await run(`for p in /sys/class/virtio-ports/*; do echo "$(${bb} basename $p)=$(${bb} cat $p/name)"; done; ${bb} ls /dev/hvc0`);
    checks.push({
      name: `${kind}: guest sees hvc0 and ports named rf.ctl, rf.net`,
      ok: ports.status === 0 && /=rf\.ctl/.test(ports.out) && /=rf\.net/.test(ports.out) && /\/dev\/hvc0/.test(ports.out),
      detail: one(ports.out),
    });
    const lock = await run(`${bb} cat /proc/sys/kernel/modules_disabled /proc/sys/kernel/kexec_load_disabled /sys/kernel/security/lockdown`);
    checks.push({ name: `${kind}: kernel stays locked after boot`, ok: lock.status === 0 && /^1\n1\n.*\[confidentiality\]/s.test(lock.out), detail: one(lock.out) });
    const net = await run(`${bb} ls /sys/class/net`);
    checks.push({ name: `${kind}: no network device (only lo)`, ok: net.status === 0 && net.out === "lo", detail: one(net.out) });
    // virtio device id 19 (0x0013) is vsock.
    const vsock = await run(`${bb} cat /sys/bus/virtio/devices/*/device | ${bb} grep -c -x 0x0013; ${bb} ls /dev | ${bb} grep -c -x vsock`);
    checks.push({ name: `${kind}: no vsock device`, ok: /^0\s+0$/.test(vsock.out), detail: `virtio vsock devices, /dev/vsock: ${one(vsock.out)}` });
    if (kind === "agent") {
      const fs9 = await run(`${bb} grep -c '^virtiofs ' /proc/modules; ${bb} grep -c virtiofs /proc/filesystems`);
      checks.push({ name: "agent: shipped virtiofs module loaded under lockdown", ok: fs9.status === 0 && fs9.out === "1\n1", detail: one(fs9.out) });
      // The host's virtio-rng device feeds the guest: the shipped virtio_rng
      // module (loaded before the lock) is the current hardware RNG.
      const rng = await run(`${bb} grep -c '^virtio_rng ' /proc/modules; ${bb} cat /sys/class/misc/hw_random/rng_current; ${bb} ls /dev/hwrng`);
      checks.push({ name: "agent: shipped virtio_rng module loaded; the host's virtio-rng device is the current hwrng", ok: rng.status === 0 && /^1\nvirtio_rng\.\d+\n\/dev\/hwrng$/.test(rng.out), detail: one(rng.out) });
    }
    if (kind === "proxy-like") {
      // `serial` has no trailing newline: one echo per file.
      const blk = await run(`for f in /sys/block/vdb/serial /sys/block/vdb/ro /sys/block/vda/ro; do echo "$(${bb} cat $f)"; done`);
      checks.push({ name: "proxy-like: second disk found by serial rf-oauth, first disk read-write, second read-only", ok: blk.status === 0 && blk.out === "rf-oauth\n1\n0", detail: one(blk.out) });
    }
    if (o.share !== undefined && kind === "agent") {
      const m = `/mnt/${o.share.tag}`;
      const mount = await run(`${bb} mkdir -p ${m} && ${bb} mount -t virtiofs ${o.share.tag} ${m} && ${bb} ls ${m} && ${bb} stat -c '%u:%g %a %n' ${m}/${o.share.rwDir} ${m}/${o.share.rwDir}/host-file`);
      checks.push({ name: `agent: virtiofs tag ${o.share.tag} mounts with folders ${o.share.rwDir}, ${o.share.roDir} (one tag, many folders, D31)`, ok: mount.status === 0 && mount.out.includes(o.share.rwDir) && mount.out.includes(o.share.roDir), detail: one(mount.out) });
      if (mount.status === 0) {
        const asAgent = await run(`echo agent > ${m}/${o.share.rwDir}/guest-1000 && ${bb} stat -c '%u:%g' ${m}/${o.share.rwDir}/guest-1000 && ${bb} cat ${m}/${o.share.rwDir}/host-file`, 1000);
        checks.push({ name: "agent: guest uid 1000 writes the rw folder and reads a host (uid 501) file", ok: asAgent.status === 0, detail: `INFO ownership seen in the guest: ${one(asAgent.out)}` });
        const asRoot = await run(`echo root > ${m}/${o.share.rwDir}/guest-root && ${bb} stat -c '%u:%g' ${m}/${o.share.rwDir}/guest-root`);
        checks.push({ name: "agent: guest root writes the rw folder", ok: asRoot.status === 0, detail: `INFO ${one(asRoot.out)}` });
        const ro = await run(`echo x > ${m}/${o.share.roDir}/guest-write 2>&1; echo status=$?`);
        checks.push({ name: "agent: the ro folder refuses a guest write", ok: /status=[1-9]/.test(ro.out), detail: one(ro.out) });
      }
    }
    if (o.reconnect === true) {
      ctl.close();
      muxes.splice(muxes.indexOf(ctl), 1);
      ctl = port("rf.ctl");
      const again = await synced([ctl]);
      const after = again ? await run(`${bb} echo reconnected`) : { status: undefined, out: "" };
      checks.push({ name: `${kind}: a new host client re-syncs rf.ctl and exec works again (VM-MX-11)`, ok: again && after.out === "reconnected", detail: again ? after.out : "no sync after reconnect" });
    }
    if (o.panic === true) {
      // The caller checks that the launcher then exits (panic=-1 + no reboot: the VM ends, VM-MX-10).
      void captureExec(ctl.open(MUX_SERVICES.exec), { argv: [bb, "sh", "-c", "echo c > /proc/sysrq-trigger"], uid: 0, gid: 0, cwd: "/", env: {} }, { label: `${kind} panic`, timeoutMs: 5000 }).catch(() => {});
      await delay(500);
      checks.push({ name: `${kind}: guest panic sent (sysrq c); the launcher must exit next`, ok: true, detail: "see the caller's exit check" });
    }
    return checks;
  } finally {
    for (const m of muxes) m.close();
  }
}

async function bootOne(kind: "converter" | "agent", parts: string, work: string, deadlineMs: number): Promise<Check[]> {
  const checks: Check[] = [];
  const dir = fs.mkdtempSync(path.join(work, `${kind[0]}-`));
  fs.chmodSync(dir, 0o700);
  const disk = path.join(dir, "disk.ext4");
  const mkfs = childProcess.spawnSync("mkfs.ext4", ["-q", "-F", "-E", "root_owner=0:0", disk, "64M"], { encoding: "utf8" });
  if (mkfs.status !== 0) throw new Error(`mkfs.ext4: ${mkfs.stderr}`);
  const argv = arm64GuestQemuArgv({
    kernel: path.join(parts, VM_PART_KERNEL_IMAGE),
    initrd: path.join(parts, kind === "agent" ? VM_PART_AGENT_INITRD : VM_PART_CONVERTER_INITRD),
    disk,
    dir,
  });
  const consolePath = path.join(dir, "console");
  const started = Date.now();
  const child = childProcess.spawn(argv[0] as string, argv.slice(1), { stdio: ["ignore", "pipe", "pipe"] });
  let exited = false;
  child.once("close", () => (exited = true));
  let stderr = "";
  child.stderr.on("data", (c: Buffer) => (stderr = (stderr + c.toString("utf8")).slice(-2000)));
  const bootConsole = BootConsole.create(consolePath, () => child.kill("SIGKILL"));
  child.stdout.on("data", (c: Buffer) => bootConsole.push(c));
  try {
    while (bootConsole.proof === "pending" && !exited && Date.now() - started < deadlineMs) await delay(100);
    const bootS = ((Date.now() - started) / 1000).toFixed(1);
    checks.push({ name: `${kind}: first [init] line is LOCKED`, ok: bootConsole.proof === "locked", detail: `${bootConsole.proofLine ?? "(none)"} after ${bootS} s (TCG)` });
    if (bootConsole.proof !== "locked") return checks;
    checks.push(...(await guestChecks({ kind, dir, deadlineMs: Math.max(1000, deadlineMs - (Date.now() - started)), onViolation: () => child.kill("SIGKILL"), reconnect: kind === "converter" })));
    return checks;
  } finally {
    if (!exited) child.kill("SIGKILL");
    while (!exited) await delay(20);
    bootConsole.close();
    if (checks.some((c) => !c.ok)) {
      const tail = fs.existsSync(consolePath) ? fs.readFileSync(consolePath, "latin1").slice(-1500) : "";
      console.error(`--- ${kind} console tail ---\n${tail}\n--- qemu stderr ---\n${stderr}`);
    }
  }
}

/** The file the format proof unpacks and reads back. */
const FORMAT_PROOF_FILE = "rf-format-proof";
const FORMAT_PROOF_TEXT = "converted by the guest-formatted disk\n";

/** A one-file tar of FORMAT_PROOF_FILE, made with the host's tar (never parsed here). */
function formatProofTar(work: string): Buffer {
  const src = fs.mkdtempSync(path.join(work, "t-"));
  fs.writeFileSync(path.join(src, FORMAT_PROOF_FILE), FORMAT_PROOF_TEXT);
  const r = childProcess.spawnSync("tar", ["-C", src, "-cf", "-", FORMAT_PROOF_FILE], { maxBuffer: 1024 * 1024 });
  fs.rmSync(src, { recursive: true, force: true });
  if (r.status !== 0) throw new Error(`tar: ${r.stderr.toString("utf8")}`);
  return r.stdout;
}

/**
 * The converter guest's checks with `rf.format=1` (macOS has no mkfs.ext4,
 * so the guest formats its own output disk; initramfs/converter/init): the
 * sparse disk is mounted as ext4 at /out with a root-owned root (the Linux
 * host's `mkfs.ext4 -E root_owner=0:0`), a tar unpacks into it, and sync and
 * unmount succeed (the converter's finish step). `readBack` instead checks a
 * second boot without the argument: the init mounts the disk it made and the
 * unpacked file reads back. Used for the TCG boot here; on the Mac the live
 * suite drives the same steps through ConverterVm (tests/runtime/vm/mac).
 */
export async function converterFormatChecks(o: Readonly<{ dir: string; deadlineMs: number; onViolation(): void; tar?: Buffer; readBack?: boolean }>): Promise<Check[]> {
  const checks: Check[] = [];
  const label = o.readBack === true ? "converter read-back" : "converter format";
  const started = Date.now();
  const ctl = new HostMux({ path: path.join(o.dir, "ctl"), vm: "converter", port: "rf.ctl", onOpen: (st) => st.destroy(), onViolation: o.onViolation });
  ctl.start();
  try {
    const ready = await Promise.race([ctl.whenReady().then(() => true), delay(Math.max(1000, o.deadlineMs - (Date.now() - started))).then(() => false)]);
    checks.push({ name: `${label}: host mux synced on rf.ctl`, ok: ready, detail: ready ? "sync echo seen" : "no sync before the deadline" });
    if (!ready) return checks;
    const bb = "/bin/busybox";
    const run = async (argv: readonly string[], stdin?: Buffer) => {
      const r = await captureExec(ctl.open(MUX_SERVICES.exec), { argv, uid: 0, gid: 0, cwd: "/", env: {} }, { label: `${label} exec`, timeoutMs: 120_000, ...(stdin === undefined ? {} : { stdin }) });
      return { status: r.status, out: (r.stdout.toString("utf8") + r.stderr.toString("utf8")).trim() };
    };
    const one = (text: string) => text.replace(/\n/g, " ");
    const mount = await run([bb, "sh", "-c", `${bb} grep ' /out ' /proc/mounts | ${bb} cut -d' ' -f3; ${bb} stat -c '%u:%g' /out`]);
    checks.push({ name: `${label}: the output disk is mounted as ext4 at /out, root folder owned by 0:0`, ok: mount.status === 0 && mount.out === "ext4\n0:0", detail: one(mount.out) });
    if (o.readBack === true) {
      const file = await run([bb, "cat", `/out/${FORMAT_PROOF_FILE}`]);
      checks.push({ name: `${label}: the file unpacked in the first boot reads back`, ok: file.status === 0 && `${file.out}\n` === FORMAT_PROOF_TEXT, detail: one(file.out) });
      return checks;
    }
    const tar = await run([bb, "tar", "-x", "-p", "-f", "-", "-C", "/out"], o.tar);
    checks.push({ name: `${label}: busybox tar unpacks into the guest-formatted disk`, ok: tar.status === 0, detail: tar.out === "" ? `exit ${tar.status}` : one(tar.out) });
    const fin = await run([bb, "sh", "-c", `${bb} sync && ${bb} umount /out`]);
    checks.push({ name: `${label}: sync and unmount (the converter's finish step)`, ok: fin.status === 0, detail: fin.out === "" ? `exit ${fin.status}` : one(fin.out) });
    return checks;
  } finally {
    ctl.close();
  }
}

/** One TCG boot of the converter initramfs on `disk`; `body` runs once the first [init] line is LOCKED. */
async function bootConverterOn(
  label: string,
  parts: string,
  work: string,
  disk: string,
  extraKernelArgs: readonly string[],
  deadlineMs: number,
  body: (dir: string, left: number, onViolation: () => void) => Promise<Check[]>,
): Promise<Check[]> {
  const checks: Check[] = [];
  const dir = fs.mkdtempSync(path.join(work, "f-"));
  fs.chmodSync(dir, 0o700);
  const argv = arm64GuestQemuArgv({ kernel: path.join(parts, VM_PART_KERNEL_IMAGE), initrd: path.join(parts, VM_PART_CONVERTER_INITRD), disk, dir, extraKernelArgs });
  const consolePath = path.join(dir, "console");
  const started = Date.now();
  const child = childProcess.spawn(argv[0] as string, argv.slice(1), { stdio: ["ignore", "pipe", "pipe"] });
  let exited = false;
  child.once("close", () => (exited = true));
  let stderr = "";
  child.stderr.on("data", (c: Buffer) => (stderr = (stderr + c.toString("utf8")).slice(-2000)));
  const bootConsole = BootConsole.create(consolePath, () => child.kill("SIGKILL"));
  child.stdout.on("data", (c: Buffer) => bootConsole.push(c));
  try {
    while (bootConsole.proof === "pending" && !exited && Date.now() - started < deadlineMs) await delay(100);
    checks.push({ name: `${label}: first [init] line is LOCKED`, ok: bootConsole.proof === "locked", detail: `${bootConsole.proofLine ?? "(none)"} after ${((Date.now() - started) / 1000).toFixed(1)} s (TCG)` });
    if (bootConsole.proof !== "locked") return checks;
    checks.push(...(await body(dir, Math.max(1000, deadlineMs - (Date.now() - started)), () => child.kill("SIGKILL"))));
    return checks;
  } finally {
    if (!exited) child.kill("SIGKILL");
    while (!exited) await delay(20);
    bootConsole.close();
    if (checks.some((c) => !c.ok)) {
      const tail = fs.existsSync(consolePath) ? fs.readFileSync(consolePath, "latin1").slice(-1500) : "";
      console.error(`--- ${label} console tail ---\n${tail}\n--- qemu stderr ---\n${stderr}`);
    }
  }
}

/**
 * The macOS conversion path under TCG: a sparse 64 MiB file (no host mkfs),
 * booted with `rf.format=1`; the guest formats, mounts and unpacks into it.
 * A second boot without the argument mounts the same disk and reads the file
 * back; `e2fsck -fn` on the host (where it exists) must find it clean.
 */
async function bootConverterFormat(parts: string, work: string, deadlineMs: number): Promise<Check[]> {
  const disk = path.join(fs.mkdtempSync(path.join(work, "d-")), "out.ext4");
  const fd = fs.openSync(disk, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
  fs.ftruncateSync(fd, 64 * 1024 * 1024);
  fs.closeSync(fd);
  const tar = formatProofTar(work);
  const checks = await bootConverterOn("converter format", parts, work, disk, [CONVERTER_FORMAT_KERNEL_ARG], deadlineMs, (dir, left, onViolation) => converterFormatChecks({ dir, deadlineMs: left, onViolation, tar }));
  if (checks.some((c) => !c.ok)) return checks;
  checks.push(...(await bootConverterOn("converter read-back", parts, work, disk, [], deadlineMs, (dir, left, onViolation) => converterFormatChecks({ dir, deadlineMs: left, onViolation, readBack: true }))));
  const fsck = childProcess.spawnSync("e2fsck", ["-fn", disk], { encoding: "utf8" });
  if (fsck.error === undefined) checks.push({ name: "converter format: e2fsck -fn on the host finds the guest-made ext4 clean", ok: fsck.status === 0, detail: `exit ${fsck.status}` });
  return checks;
}

/**
 * The host-side checks of a proxy VM that printed `[init] LOCKED` (the
 * arm64 proxy image booted with `rf.role=proxy`, VM-PX-11): the mux on both
 * ports (the proxy VM's services, none approved on rf.net), then one control
 * `hello` to vm-entry. With `expectedBuild`, its `build` must be that label,
 * the SHA-256 of the binary inside the image (D2: the one proxy,
 * cross-compiled). Used for the QEMU boot here and, with `--attach --kind
 * proxy`, for a proxy VM the Mac launcher booted.
 */
export async function proxyChecks(o: Readonly<{ dir: string; deadlineMs: number; expectedBuild?: string; onViolation(): void }>): Promise<Check[]> {
  const checks: Check[] = [];
  const started = Date.now();
  const left = () => Math.max(1000, o.deadlineMs - (Date.now() - started));
  const muxes: HostMux[] = [];
  try {
    for (const port of ["rf.ctl", "rf.net"] as const) {
      const m = new HostMux({ path: path.join(o.dir, port === "rf.ctl" ? "ctl" : "net"), vm: "proxy", port, approvedHostServices: () => new Set<number>(), onOpen: (st) => st.destroy(), onViolation: o.onViolation });
      muxes.push(m);
      m.start();
    }
    const synced = await Promise.race([Promise.all(muxes.map((m) => m.whenReady())).then(() => true), delay(left()).then(() => false)]);
    checks.push({ name: "proxy: vm-entry's bridge syncs rf.ctl and rf.net", ok: synced, detail: synced ? "sync echo seen" : "no sync before the deadline" });
    if (!synced) return checks;
    const reply = await Promise.race([
      new Promise<string>((resolve) => {
        const stream = (muxes[0] as HostMux).open(MUX_SERVICES.control);
        let text = "";
        stream.on("data", (c: Buffer) => {
          text += c.toString("utf8");
          if (text.includes("\n")) {
            stream.destroy();
            resolve(text.slice(0, text.indexOf("\n")));
          }
        });
        stream.once("error", () => resolve(text));
        stream.once("close", () => resolve(text));
        stream.write(`${JSON.stringify({ v: VM_CONTROL_PROTOCOL_VERSION, op: "hello" })}\n`);
      }),
      delay(left()).then(() => ""),
    ]);
    let hello: Record<string, unknown> = {};
    try {
      hello = JSON.parse(reply) as Record<string, unknown>;
    } catch {
      // Reported below.
    }
    const build = typeof hello.build === "string" ? hello.build : undefined;
    checks.push({
      name: "proxy: the arm64 proxy binary answers the control hello from vm-entry (PID 1)",
      ok: hello.ok === true && build !== undefined,
      detail: reply === "" ? "no reply before the deadline" : reply.slice(0, 200),
    });
    if (o.expectedBuild !== undefined) {
      checks.push({ name: "proxy: hello names the binary inside the image (D2)", ok: build === o.expectedBuild, detail: `hello ${build ?? "(none)"}, image ${o.expectedBuild}` });
    }
    return checks;
  } finally {
    for (const m of muxes) m.close();
  }
}

/** The arm64 proxy image under QEMU: agent initramfs with `rf.role=proxy`, the image read-only as /dev/vda, then `proxyChecks`. */
async function bootProxy(parts: string, work: string, deadlineMs: number, expectedBuild: string | undefined): Promise<Check[]> {
  const checks: Check[] = [];
  const dir = fs.mkdtempSync(path.join(work, "p-"));
  fs.chmodSync(dir, 0o700);
  const argv = arm64GuestQemuArgv({
    kernel: path.join(parts, VM_PART_KERNEL_IMAGE),
    initrd: path.join(parts, VM_PART_AGENT_INITRD),
    disk: path.join(parts, VM_PART_PROXY_IMAGE),
    diskReadOnly: true,
    extraKernelArgs: [PROXY_VM_KERNEL_ARG],
    dir,
    memoryMiB: 1024,
    cpus: 2,
  });
  const consolePath = path.join(dir, "console");
  const started = Date.now();
  const child = childProcess.spawn(argv[0] as string, argv.slice(1), { stdio: ["ignore", "pipe", "pipe"] });
  let exited = false;
  child.once("close", () => (exited = true));
  let stderr = "";
  child.stderr.on("data", (c: Buffer) => (stderr = (stderr + c.toString("utf8")).slice(-2000)));
  const bootConsole = BootConsole.create(consolePath, () => child.kill("SIGKILL"));
  child.stdout.on("data", (c: Buffer) => bootConsole.push(c));
  try {
    while (bootConsole.proof === "pending" && !exited && Date.now() - started < deadlineMs) await delay(100);
    checks.push({ name: "proxy: first [init] line is LOCKED", ok: bootConsole.proof === "locked", detail: `${bootConsole.proofLine ?? "(none)"} after ${((Date.now() - started) / 1000).toFixed(1)} s (TCG)` });
    if (bootConsole.proof !== "locked") return checks;
    const deadline = Math.max(1000, deadlineMs - (Date.now() - started));
    checks.push(...(await proxyChecks({ dir, deadlineMs: deadline, onViolation: () => child.kill("SIGKILL"), ...(expectedBuild === undefined ? {} : { expectedBuild }) })));
    return checks;
  } finally {
    if (!exited) child.kill("SIGKILL");
    while (!exited) await delay(20);
    bootConsole.close();
    if (checks.some((c) => !c.ok)) {
      const tail = fs.existsSync(consolePath) ? fs.readFileSync(consolePath, "latin1").slice(-1500) : "";
      console.error(`--- proxy console tail ---\n${tail}\n--- qemu stderr ---\n${stderr}`);
    }
  }
}

/** `sha256:<hex>` of the proxy binary inside the image, through the host's `unsquashfs` (squashfs-tools), when it has one. */
function imageProxyBuild(parts: string): string | undefined {
  const r = childProcess.spawnSync("unsquashfs", ["-cat", path.join(parts, VM_PART_PROXY_IMAGE), "app/proxy/runfree-proxy"], { maxBuffer: 512 * 1024 * 1024 });
  if (r.error !== undefined || r.status !== 0) return undefined;
  return `sha256:${createHash("sha256").update(r.stdout).digest("hex")}`;
}

function printChecks(checks: readonly Check[]): number {
  for (const c of checks) console.log(`  ${c.ok ? "PASS" : "FAIL"} ${c.name}: ${c.detail}`);
  const failed = checks.filter((c) => !c.ok).length;
  console.log(failed === 0 ? `all ${checks.length} checks passed` : `${failed} of ${checks.length} checks failed`);
  return failed === 0 ? 0 : 1;
}

/**
 * `--attach <vm folder> --kind <k> [--share <tag>:<rw folder>:<ro folder>] [--reconnect]`:
 * the guest checks against a VM another launcher booted (scripts/mac-spike.sh,
 * after the launcher's console log shows `[init] LOCKED`). Boots nothing.
 * `--kind proxy [--expect-build sha256:<hex>]`: the proxy VM checks instead.
 */
async function attach(argv: readonly string[]): Promise<number> {
  let dir: string | undefined;
  let kind: GuestKind | "proxy" | undefined;
  let expectedBuild: string | undefined;
  let share: { tag: string; rwDir: string; roDir: string } | undefined;
  let reconnect = false;
  let panic = false;
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    const v = argv[i + 1];
    if (a === "--attach" && v !== undefined) dir = path.resolve(argv[++i] as string);
    else if (a === "--kind" && (v === "converter" || v === "agent" || v === "proxy-like" || v === "proxy")) kind = argv[++i] as GuestKind | "proxy";
    else if (a === "--expect-build" && v !== undefined && /^sha256:[0-9a-f]{64}$/.test(v)) expectedBuild = argv[++i] as string;
    else if (a === "--share" && v !== undefined && /^[a-z][a-z0-9-]*:[a-z0-9-]+:[a-z0-9-]+$/.test(v)) {
      const [tag, rwDir, roDir] = (argv[++i] as string).split(":") as [string, string, string];
      share = { tag, rwDir, roDir };
    } else if (a === "--reconnect") reconnect = true;
    else if (a === "--panic") panic = true;
    else {
      console.error("usage: arm64-guest-boot.ts --attach <vm folder> --kind converter|agent|proxy-like|proxy [--share <tag>:<rw>:<ro>] [--reconnect] [--panic] [--expect-build sha256:<hex>]");
      return 2;
    }
  }
  if (dir === undefined || kind === undefined) {
    console.error("--attach needs a VM folder and --kind");
    return 2;
  }
  if (kind === "proxy") {
    const onViolation = () => console.error("mux protocol violation: stop the VM");
    return printChecks(await proxyChecks({ dir, deadlineMs: 60_000, onViolation, ...(expectedBuild === undefined ? {} : { expectedBuild }) }));
  }
  const checks = await guestChecks({ kind, dir, deadlineMs: 60_000, onViolation: () => console.error("mux protocol violation: stop the VM"), reconnect, panic, ...(share === undefined ? {} : { share }) });
  return printChecks(checks);
}

async function main(argv: readonly string[]): Promise<number> {
  const repoRoot = path.resolve(new URL("..", import.meta.url).pathname);
  const version = (JSON.parse(fs.readFileSync(path.join(repoRoot, "package.json"), "utf8")) as { version: string }).version;
  if (argv[0] === "--attach") return attach(argv);
  let parts = path.join(repoRoot, "dist/vm-parts-darwin-arm64/libexec/runfree", version);
  let deadlineS = 600;
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--parts" && argv[i + 1] !== undefined) parts = path.resolve(argv[++i] as string);
    else if (argv[i] === "--deadline-s" && argv[i + 1] !== undefined) deadlineS = Number(argv[++i]);
    else {
      console.error("usage: arm64-guest-boot.ts [--parts <darwin-arm64 parts folder>] [--deadline-s <seconds per boot>]");
      return 2;
    }
  }
  if (!fs.existsSync(QEMU_AARCH64)) {
    console.error(`${QEMU_AARCH64} not found: install the official Ubuntu package qemu-system-arm`);
    return 2;
  }
  // The folder must match its SHA256SUMS before anything boots.
  // The Linux build's folder: rf-vz comes later, on a Mac.
  checkVmPartsFolder(parts, version, "darwin-arm64", { withoutHostBuilt: true });
  // A short folder: socket paths stay far below sun_path.
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "rf-a64-"));
  const checks: Check[] = [];
  try {
    for (const kind of ["converter", "agent"] as const) checks.push(...(await bootOne(kind, parts, work, deadlineS * 1000)));
    checks.push(...(await bootConverterFormat(parts, work, deadlineS * 1000)));
    const expected = imageProxyBuild(parts);
    if (expected === undefined) console.log("  (no unsquashfs on this host: the hello build is not compared with the image's binary)");
    checks.push(...(await bootProxy(parts, work, deadlineS * 1000, expected)));
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
  console.log("darwin-arm64 guest parts under qemu-system-aarch64 (TCG on Linux x86_64).");
  console.log("Evidence for the guest image only: not macOS, Virtualization.framework, App Sandbox or performance evidence.");
  return printChecks(checks);
}

if (process.argv[1] !== undefined && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  // Exit explicitly: a closed mux may still hold a reconnect timer.
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (error: unknown) => {
      console.error(error instanceof Error ? error.message : String(error));
      process.exit(1);
    },
  );
}
