// One fixture shape for the VM live files that run on both hosts.
//
//   test file ──▶ createHostVmFixture() ──┬─ Linux: VmFixture     (QEMU under rfconfine, virtiofsd; fixture.ts)
//                                         └─ macOS: MacVmFixture  (rf-vz on Virtualization.framework; mac/mac-fixture.ts)
//
// Both boot a VM through this host's production launcher and attach the
// production host muxes. A file that only boots VMs, runs commands in them
// and looks at mux streams needs nothing else, so it is one file for both
// hosts. What only one host has (QEMU's argv, the rfconfine waiter, the netns
// proof, QMP; rf-vz's pid, the APFS clone) stays on that host's own fixture
// and in that host's own files.
//
// The types here are the common part of each pair (AgentVm and MacAgentVm,
// ProxyVm and MacProxyVm, BootOptions and MacBootOptions), written out so
// that either fixture's value is one of them; `satisfies` below fails the
// type check when a fixture drifts.

import type { BootConsole } from "../../../packages/cli/src/vm/console.ts";
import type { CapturedExec, ExecRequest } from "../../../packages/cli/src/vm/exec-client.ts";
import type { HostMux, MuxStream } from "../../../packages/cli/src/vm/mux.ts";
import { type BootOptions, leftoverFixtureState, VmFixture } from "./fixture.ts";
import { leftoverMacFixtureState, type MacBootOptions, MacVmFixture } from "./mac/mac-fixture.ts";

type ExecOptions = Partial<ExecRequest> & { stdin?: string; timeoutMs?: number };

/** Boot options both hosts take. Shares are not here: each host plans them its own way (ConfineShare, MacShare). */
export type HostBootOptions = Omit<BootOptions, "shares"> & Omit<MacBootOptions, "shares">;

/** A booted agent VM, as both hosts see it. */
export type HostAgentVm = {
  readonly slot: number;
  readonly sessionDir: string;
  readonly consolePath: string;
  readonly console: BootConsole;
  ctl?: HostMux;
  netMux?: HostMux;
  readonly violations: Error[];
  /** The console file's text so far. */
  consoleText(): string;
  /** A host-opened exec stream on `rf.ctl`. */
  openExec(): MuxStream;
  /** Runs one command, captured (1 MiB, time-limited). */
  exec(argv: readonly string[], options?: ExecOptions): Promise<CapturedExec>;
  /** `busybox sh -c script`. */
  sh(script: string, options?: ExecOptions): Promise<CapturedExec>;
  stop(): Promise<void>;
};

/** A booted proxy VM, as both hosts see it. */
export type HostProxyVm = {
  readonly consolePath: string;
  readonly console: BootConsole;
  ctl?: HostMux;
  net?: HostMux;
  readonly violations: Error[];
  consoleText(): string;
  /** One control request (JSON line) on a fresh control stream; resolves with the reply line, parsed. */
  control(request: Readonly<Record<string, unknown>>): Promise<Record<string, unknown>>;
  stop(): Promise<void>;
};

export type HostVmFixture = {
  /** Everything the fixture makes is under this folder. */
  readonly root: string;
  /** The agent test image; `/rftest` holds the guest test tools built for this host's guest. */
  readonly imagePath: string;
  readonly lastSlot: number;
  sessionDirFor(slot: number): string;
  boot(options?: HostBootOptions): Promise<HostAgentVm>;
  bootProxy(): Promise<HostProxyVm>;
  /** Stops every VM still up and removes the root. */
  dispose(): Promise<void>;
};

const ON_MAC = process.platform === "darwin";

export function createHostVmFixture(): HostVmFixture {
  if (ON_MAC) {
    const mac = MacVmFixture.create();
    return {
      root: mac.root,
      imagePath: mac.imagePath,
      get lastSlot() {
        return mac.lastSlot;
      },
      sessionDirFor: (slot) => mac.sessionDirFor(slot),
      boot: (options) => mac.boot(options),
      bootProxy: () => mac.bootProxy(),
      dispose: () => mac.disposeVms(),
    } satisfies HostVmFixture;
  }
  const linux = VmFixture.create();
  return {
    root: linux.root,
    imagePath: linux.imagePath,
    get lastSlot() {
      return linux.lastSlot;
    },
    sessionDirFor: (slot) => linux.sessionDirFor(slot),
    boot: (options) => linux.boot(options),
    bootProxy: () => linux.bootProxy(),
    dispose: () => linux.dispose(),
  } satisfies HostVmFixture;
}

/** The leak check after a file: no fixture root and no process naming one is left on this host. */
export function leftoverHostFixtureState(): string[] {
  return ON_MAC ? leftoverMacFixtureState() : leftoverFixtureState();
}
