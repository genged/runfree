// Which hosts the VM backend runs on (VM runtime spec VM-SEL-4). The Linux
// half is built for x86_64 only: the pinned guest kernel, `rfconfine` and the
// `virtiofsd` asset are x86_64 builds. macOS on Apple Silicon is phase M: the
// backend runs there only in a developer build with RUNFREE_VZ_SPIKE=1
// (`assertVmBackendHost`). Every VM start calls a gate here first, before any
// file, socket or process exists.

import fs from "node:fs";
import path from "node:path";

import { DEV_SWITCHES_ENABLED } from "../dev-switches.ts";
import { CliError } from "../errors.ts";
import { canOpenKvmDevice, KVM_DEVICE, VM_ACCEL_ENV } from "./accel.ts";
import { locateVmParts } from "./assets.ts";
import { QEMU_BINARY } from "./confine.ts";
import { VM_PARTS_MANIFEST } from "./parts-manifest.generated.ts";
import { SANDBOX_EXEC } from "./seatbelt.ts";

export type VmHost = Readonly<{ platform: NodeJS.Platform; arch: string }>;

export const CURRENT_VM_HOST: VmHost = Object.freeze({ platform: process.platform, arch: process.arch });

export function assertVmHostSupported(host: VmHost = CURRENT_VM_HOST): void {
  if (host.platform === "linux" && host.arch === "x64") return;
  throw new CliError(
    `the VM backend runs on Linux x86_64 only; this host is ${host.platform} ${host.arch}. Unset RUNFREE_BACKEND or set RUNFREE_BACKEND=docker to use the Docker backend.`,
  );
}

/**
 * The macOS spike switch (plan phase M): with it set to `1`, a developer
 * build lets the Virtualization.framework launcher (`VzLauncher`) start a VM
 * on macOS Apple Silicon, and lets the VM backend run there
 * (`assertVmBackendHost`). A release build refuses the switch itself, like
 * RUNFREE_BACKEND (VM-SEL-1, D26), so a release build never runs the VM
 * backend on macOS.
 */
export const VZ_SPIKE_ENV = "RUNFREE_VZ_SPIKE";

export function assertVzSpikeHost(
  host: VmHost = CURRENT_VM_HOST,
  env: Readonly<Record<string, string | undefined>> = process.env,
  devSwitches: boolean = DEV_SWITCHES_ENABLED,
): void {
  if (!devSwitches) {
    throw new CliError(`the macOS VM launcher is not part of this release build of runfree${env[VZ_SPIKE_ENV] === undefined ? "" : `; ${VZ_SPIKE_ENV} is a developer switch it does not read. Unset ${VZ_SPIKE_ENV}`}`);
  }
  if (host.platform !== "darwin" || host.arch !== "arm64") {
    throw new CliError(`the macOS VM launcher runs on macOS Apple Silicon only; this host is ${host.platform} ${host.arch}`);
  }
  if (env[VZ_SPIKE_ENV] !== "1") {
    throw new CliError(`the macOS VM launcher is a phase M spike: set ${VZ_SPIKE_ENV}=1 in a developer build to use it`);
  }
}

/**
 * The VM backend's host gate (`runfree` with RUNFREE_BACKEND=vm, and the
 * hidden `runtime projectd`): Linux x86_64, or macOS Apple Silicon in a
 * developer build with RUNFREE_VZ_SPIKE=1 (plan phase M, M1). Every other
 * host, and macOS in a release build, is refused before any file, socket or
 * process exists. QEMU's own check (`assertVmHostSupported`) stays Linux only.
 */
export function assertVmBackendHost(
  host: VmHost = CURRENT_VM_HOST,
  env: Readonly<Record<string, string | undefined>> = process.env,
  devSwitches: boolean = DEV_SWITCHES_ENABLED,
): void {
  if (host.platform === "darwin") {
    assertVzSpikeHost(host, env, devSwitches);
    return;
  }
  assertVmHostSupported(host);
}

// ── Host prerequisites for `runfree doctor` (VM-AST-1, VM-SEL-4, D27) ───────
//
// Read-only: each check stats a path or opens /dev/kvm and closes it again.
// Nothing is created, spawned or written. Every failing line names what to
// install or change; none names a raw docker command.

export type VmPrerequisite = Readonly<{ name: string; ok: boolean; detail: string }>;

export type VmPrerequisiteDeps = Readonly<{
  host: VmHost;
  env: Readonly<Record<string, string | undefined>>;
  /** True when `file` is an executable regular file. */
  isExecutable(file: string): boolean;
  /** The first executable `name` in `searchPath` (colon-separated), or undefined. */
  findOnPath(name: string, searchPath: string): string | undefined;
  canOpenKvm(): boolean;
  /** Whether this build reads developer switches; default: this build's own answer. */
  devSwitches?: boolean;
  /** Throws when the VM parts folder cannot be used; returns its path. */
  locateParts(): string;
}>;

/** Where projectd looks for `mkfs.ext4` (its helpers get a fixed PATH). */
export const VM_SYSTEM_PATH = "/usr/sbin:/usr/bin:/sbin:/bin";

export function vmHostPrerequisites(deps: VmPrerequisiteDeps, o: Readonly<{ qemuBinary: string; accelEnv: string; kvmDevice: string }>): VmPrerequisite[] {
  const out: VmPrerequisite[] = [];
  // One gate for doctor and for every VM start (assertVmBackendHost), so they cannot disagree.
  const mac = deps.host.platform === "darwin";
  let refusal: string | undefined;
  try {
    assertVmBackendHost(deps.host, deps.env, deps.devSwitches ?? DEV_SWITCHES_ENABLED);
  } catch (error) {
    refusal = mac && error instanceof Error ? error.message : `${deps.host.platform} ${deps.host.arch}: the VM backend runs on Linux x86_64 only`;
  }
  out.push({
    name: "host",
    ok: refusal === undefined,
    detail: refusal ?? (mac ? `macOS Apple Silicon (developer build, ${VZ_SPIKE_ENV}=1)` : "Linux x86_64"),
  });
  // What runs and confines the VMs differs by host; the builder and the parts below do not.
  if (mac) out.push(...macHostPrerequisites(deps));
  else out.push(...linuxHostPrerequisites(deps, o));
  const builder = "docker";
  const docker = deps.findOnPath(builder, deps.env.PATH ?? "");
  out.push({
    name: builder,
    ok: docker !== undefined,
    detail: docker === undefined
      ? `docker not found on PATH: it builds the project image only; install ${mac ? "Docker Desktop (https://docs.docker.com/desktop/setup/install/mac-install/)" : "Docker Engine (https://docs.docker.com/engine/install/)"}`
      : `${docker} (builds the project image only)`,
  });
  try {
    out.push({ name: "parts", ok: true, detail: deps.locateParts() });
  } catch (error) {
    out.push({ name: "parts", ok: false, detail: error instanceof Error ? error.message : String(error) });
  }
  return out;
}

/** Linux: KVM, QEMU, and `mkfs.ext4` for the disks the host formats. */
function linuxHostPrerequisites(deps: VmPrerequisiteDeps, o: Readonly<{ qemuBinary: string; accelEnv: string; kvmDevice: string }>): VmPrerequisite[] {
  const out: VmPrerequisite[] = [];
  const accel = deps.env[o.accelEnv];
  const kvm = deps.canOpenKvm();
  out.push({
    name: "kvm",
    ok: kvm && (accel === undefined || accel === ""),
    detail: accel !== undefined && accel !== ""
      ? `${o.accelEnv} is set; this release runs VMs on KVM only: unset ${o.accelEnv}`
      : kvm
        ? `${o.kvmDevice} opens read-write`
        : `${o.kvmDevice} is missing or not read-write for this user: give this user access (for example, add it to the kvm group and log in again)`,
  });
  const qemu = deps.isExecutable(o.qemuBinary);
  out.push({
    name: "qemu",
    ok: qemu,
    detail: qemu ? o.qemuBinary : `${o.qemuBinary} not found: install QEMU for x86_64 from your distribution (Debian and Ubuntu: the qemu-system-x86 package)`,
  });
  const mkfs = deps.findOnPath("mkfs.ext4", VM_SYSTEM_PATH);
  out.push({
    name: "mkfs.ext4",
    ok: mkfs !== undefined,
    detail: mkfs ?? `mkfs.ext4 not found in ${VM_SYSTEM_PATH}: install e2fsprogs from your distribution`,
  });
  return out;
}

/**
 * macOS: the VMs run in the system's Virtualization.framework through the
 * `rf-vz` part (the parts check covers it) and the guests format their own
 * disks, so the one host tool is `sandbox-exec`, which confines the dialer (D41).
 */
function macHostPrerequisites(deps: VmPrerequisiteDeps): VmPrerequisite[] {
  const sandbox = deps.isExecutable(SANDBOX_EXEC);
  return [{
    name: "sandbox-exec",
    ok: sandbox,
    detail: sandbox ? `${SANDBOX_EXEC} (confines the dialer)` : `${SANDBOX_EXEC} not found: it is part of macOS and confines the dialer; this macOS installation is incomplete or not supported`,
  }];
}

export function vmPrerequisiteLines(checks: readonly VmPrerequisite[]): string[] {
  const lines = ["VM host checks (RUNFREE_BACKEND=vm):"];
  for (const check of checks) lines.push(`  ${check.ok ? "ok  " : "FAIL"} ${check.name}: ${check.detail}`);
  return lines;
}

function isExecutableFile(file: string): boolean {
  try {
    if (!fs.statSync(file).isFile()) return false;
    fs.accessSync(file, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

export function defaultVmPrerequisiteDeps(env: Readonly<Record<string, string | undefined>> = process.env): VmPrerequisiteDeps {
  return {
    host: CURRENT_VM_HOST,
    env,
    isExecutable: isExecutableFile,
    findOnPath: (name, searchPath) => searchPath.split(":").filter((dir) => path.isAbsolute(dir))
      .map((dir) => path.join(dir, name)).find(isExecutableFile),
    canOpenKvm: () => canOpenKvmDevice(),
    locateParts: () => locateVmParts(VM_PARTS_MANIFEST, process.execPath).dir,
  };
}

/** `runfree doctor` with RUNFREE_BACKEND=vm: the host checks, as lines. */
export function vmHostPrerequisiteReport(deps: VmPrerequisiteDeps = defaultVmPrerequisiteDeps()): string[] {
  return vmPrerequisiteLines(vmHostPrerequisites(deps, { qemuBinary: QEMU_BINARY, accelEnv: VM_ACCEL_ENV, kvmDevice: KVM_DEVICE }));
}
