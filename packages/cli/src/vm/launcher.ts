// The VM launcher seam (VM runtime plan phase M: "qemu.ts sits behind a
// `VmLauncher` type"; spec §18, D21, D29, D39).
//
//   VmLauncher.start(spec) ─▶ { console, transportSockets, stop }
//
//   Linux  qemu  `startQemu` (qemu.ts): QEMU microvm under rfconfine
//   macOS  vz    `VzLauncher` (vz-launcher.ts): the signed Swift helper
//                `rf-vz` on Virtualization.framework (no App Sandbox, O9)
//
// Both give the host the same transport: the two muxed ports `rf.ctl` and
// `rf.net` as unix sockets named `ctl` and `net` in the VM's folder
// (VM-PD-1a, VM-MX-7), served by the launcher, with projectd their only
// client (VM-MX-8); and the boot console as a byte stream the host reads the
// boot proof from (`BootConsole`).
//
// Callers (M1, 2026-11-29): the agent VM (agent-vm.ts) and the proxy VM
// (projectd/proxy-vm.ts) start through `VzLauncher` on macOS and
// `startQemu` on Linux. Neither needs QMP's `VSERPORT_CHANGE` (VM-MX-10) on
// macOS: in both guests a bridge exit ends the VM (agent: the bridge is PID
// 1; proxy: vm-entry, PID 1, powers off). The proxy VM's dialer runs under
// sandbox-exec on macOS (seatbelt.ts, D41); its OAuth disk is the verified
// blank ext4 part there. The converter VM still calls
// `startQemu`, whose host check refuses macOS (the image pipeline).

import { CliError } from "../errors.ts";
import type { BootConsole } from "./console.ts";
import type { VmHost } from "./host-support.ts";
import type { MuxPort } from "./qemu.ts";

export type VmLauncherKind = "qemu" | "vz";

export type LaunchedVm = Readonly<{
  /** This boot's console: the boot proof and the guest-end watch. */
  console: BootConsole;
  /** The launcher's socket servers in the VM folder, one per muxed port. */
  transportSockets: Readonly<Record<MuxPort, string>>;
  /** Ends the VM and resolves once the launcher process is gone. Idempotent. */
  stop(): Promise<void>;
  /** Resolves when the launcher exits by itself or after `stop`. */
  exited: Promise<void>;
}>;

export interface VmLauncher<Spec> {
  readonly kind: VmLauncherKind;
  start(spec: Spec): LaunchedVm;
}

/** Which launcher runs VMs on this host; refuses every other host. */
export function vmLauncherKind(host: VmHost): VmLauncherKind {
  if (host.platform === "linux" && host.arch === "x64") return "qemu";
  if (host.platform === "darwin" && host.arch === "arm64") return "vz";
  throw new CliError(`refusing to start a VM: no VM launcher for ${host.platform} ${host.arch}`);
}
