// QEMU accelerator choice (VM runtime spec VM-SEL-4..6, D17, D19, D27).
//
// The first VM release runs on KVM only (D27): KVM when `/dev/kvm` opens
// read-write, otherwise a clear refusal. TCG (software emulation, D17/D19) is
// deferred past the first release, so `RUNFREE_VM_ACCEL` has no accepted
// value yet: any value refuses before `/dev/kvm` is even opened, so a stale
// opt-in from a future design can never pick a weaker sandbox silently. The
// setting is read from the host environment only, never from `.runfree/`.
//
// The module keeps its shape (the `tcg` accelerator name, the env name, the
// deps object) so TCG can return later as an explicit opt-in (plan D-1).

import fs from "node:fs";

import { CliError } from "../errors.ts";

export type VmAccelerator = "kvm" | "tcg";

export const VM_ACCEL_ENV = "RUNFREE_VM_ACCEL";
export const KVM_DEVICE = "/dev/kvm";

export type AcceleratorDeps = Readonly<{
  env: Readonly<Record<string, string | undefined>>;
  /** True when the device opens for read and write. */
  canOpenKvm(): boolean;
}>;

export function canOpenKvmDevice(device = KVM_DEVICE): boolean {
  let fd: number | undefined;
  try {
    fd = fs.openSync(device, fs.constants.O_RDWR);
    return fs.fstatSync(fd).isCharacterDevice();
  } catch {
    return false;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

export const DEFAULT_ACCELERATOR_DEPS: AcceleratorDeps = Object.freeze({
  env: process.env,
  canOpenKvm: () => canOpenKvmDevice(),
});

export function chooseAccelerator(deps: AcceleratorDeps = DEFAULT_ACCELERATOR_DEPS): VmAccelerator {
  const value = deps.env[VM_ACCEL_ENV];
  if (value !== undefined && value !== "") {
    const shown = JSON.stringify(value.length > 64 ? `${value.slice(0, 64)}…` : value);
    throw new CliError(
      `${VM_ACCEL_ENV} is set to ${shown}, but this release has no accelerator choice: VMs run on KVM only (software emulation is not available yet). Unset ${VM_ACCEL_ENV}.`,
    );
  }
  if (deps.canOpenKvm()) return "kvm";
  throw new CliError(
    `the VM backend needs KVM, but ${KVM_DEVICE} is missing or cannot be opened read-write by this user. Give this user access to ${KVM_DEVICE} (for example, add it to the kvm group and log in again). This release does not run VMs without KVM.`,
  );
}
