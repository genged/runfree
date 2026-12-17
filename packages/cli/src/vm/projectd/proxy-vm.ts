// The shared proxy VM of one project, owned by projectd (VM runtime spec D3,
// D5, D30, D32, VM-PX-1..13, VM-MX-8..11, VM-PD-7, VM-PD-8, SEC-2, SEC-4,
// SEC-11, SEC-17; plan WP2.4, review S3, S4).
//
// Boot, in this order (S3); every step waits on a fact with a deadline, and a
// failed step kills the VM before the next one, so nothing is pushed into a VM
// whose kernel lock or empty network namespace was not proven:
//
//   read the CA and the effective generation (refusal: no spawn)
//   host side of the generation first (dialer allowlist, host services)
//   OAuth disk ─▶ QEMU under rfconfine (image ro, OAuth disk rw, 1 GiB, 2 vCPU)
//   ─▶ first `[init]` line of this boot is `LOCKED`        else kill
//   ─▶ netns proof of the QEMU process (VM-CF-3)           else kill
//   ─▶ rf.ctl and rf.net muxes synced, QMP events
//   ─▶ control `hello` (boot id, build) ─▶ put CA ─▶ put payloads, `active.json` last
//   ─▶ daemon-held state (session files, audit, verbose) ─▶ host-service listeners + gateway file
//   ─▶ `start` ─▶ ready: the proxy's own status file names the generation (VM-PX-12)
//   ─▶ tokens: only now, and only by `setToken` (bound to boot id and generation, SEC-17)
//
// A failed boot leaves the state `failed`; the next operation that needs the
// proxy boots afresh (the reclaim). A VM that ends by itself (QEMU crash, a
// guest power-off such as an in-guest out-of-memory kill, a mux violation)
// takes the helper-died path: every session ends with a message, then a fresh
// boot. A boot that failed because the OAuth disk would not mount moves the
// disk aside and boots once more with a fresh one (oauth-disk.ts).
//
// macOS (plan phase M, M1; spec §18, D39, O9): the same steps through
// `rf-vz` (`VzLauncher`), behind the developer spike gate, so a release build
// refuses before any console file or process; as on Linux, where QEMU's host
// check runs at the same point, the proxy folder and the OAuth disk are made
// first (#bootSteps). The backend gate (assertVmBackendHost in vm-backend.ts and
// the projectd command) refuses macOS in a release build before projectd starts.
// rf-vz is projectd's own child (no rfconfine
// waiter), the kernel is the arm64 `Image`, and the attach skips two steps:
//   netns proof  VM-CF-3's fact on macOS is that rf-vz's argv has no network
//                or vsock device option (vzLauncherArgv; the guest sees only
//                `lo`, spike M0)
//   QMP events   none on the framework (VM-MX-10). Not needed here: vm-entry
//                is the guest's PID 1 and powers the VM off when the bridge
//                exits (packages/proxy/src/vm-entry.ts), and its own death
//                panics the guest; either way rf-vz exits (power-off) or the
//                console watcher kills it (panic), and the helper-died path
//                runs, as on Linux
// The OAuth disk on macOS gets the bytes of the verified blank ext4 part
// (no mkfs.ext4 there; oauth-disk.ts). The dialer runs under sandbox-exec
// there (proxy-net.ts, seatbelt.ts, D41).
//
// Lifecycle steps (boot, restart, policy change, token push, stop) run one at
// a time. The daemon keeps no token: after any boot the CLI re-reads its
// sources and calls `setToken` again, as today's sync does.

import fs from "node:fs";
import type { ChildProcess } from "node:child_process";
import type { Duplex } from "node:stream";

import { PROXY_VM_HOST_SERVICE_GATEWAY_IP, PROXY_VM_PATHS, type VmControlBinding } from "@runfree/runtime-contracts/vm-control";
import type { ProxyVmStatus } from "@runfree/runtime-contracts/projectd-api";
import { parseGenerationStatusLine, requestProxyStatusPath, serializeGenerationStatus } from "@runfree/runtime-contracts/proxy-status";
import { MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";

import { CliError } from "../../errors.ts";
import { canOpenKvmDevice, chooseAccelerator, type VmAccelerator } from "../accel.ts";
import { locateVmParts, type VmParts, type VmPartsManifest, verifyVmParts, VM_PART_AGENT_INITRD, VM_PART_KERNEL, VM_PART_KERNEL_IMAGE, VM_PART_PROXY_IMAGE, VM_PART_RFCONFINE } from "../assets.ts";
import { QEMU_BINARY } from "../confine.ts";
import { type BootProof, DEFAULT_CONSOLE_FILE_DEPS } from "../console.ts";
import { confinedHelperPid } from "../helper-pid.ts";
import { HostMux, type HostMuxOptions } from "../mux.ts";
import { proveEmptyNetns } from "../netns-proof.ts";
import { VM_PARTS_MANIFEST } from "../parts-manifest.generated.ts";
import { CURRENT_VM_HOST, type VmHost } from "../host-support.ts";
import { keepGuestTime, sendGuestTime } from "../guest-time.ts";
import { type VmLauncherKind, vmLauncherKind } from "../launcher.ts";
import { DEFAULT_QEMU_START_DEPS, MUX_PORT_DEVICE_IDS, muxSocketPath, PROXY_VM_KERNEL_ARG, qmpSocketPath, startQemu } from "../qemu.ts";
import { QmpEventClient, type QmpEvents } from "../qmp.ts";
import { DEFAULT_VZ_LAUNCHER_DEPS, VzLauncher, type VzLauncherDeps } from "../vz-launcher.ts";
import { ProxyControlClient } from "./control-client.ts";
import type { ProxyEventLog } from "./event-log.ts";
import { blankImageFormat, DEFAULT_OAUTH_DISK_DEPS, OAUTH_MOUNT_FAILED_EVENT, OAuthDisk, readOAuthBlank } from "./oauth-disk.ts";
import { type EffectiveGeneration, hostEffectiveProxyRoot, type ProjectCa, readEffectiveGeneration, readProjectCa } from "./proxy-authority.ts";
import type { ProjectdChildren } from "./children.ts";
import { assertVmFolder, type FolderOwner, type ProjectdPaths, projectdVmFolders } from "./state.ts";

/** VM-PX-13 starting values. */
export const PROXY_VM_MEMORY_MIB = 1024;
export const PROXY_VM_CPUS = 2;
export type ProxyVmDeadlines = Readonly<{ proofMs: number; helperMs: number; muxMs: number; readyMs: number; exitMs: number }>;
export const PROXY_VM_DEADLINES: ProxyVmDeadlines = Object.freeze({
  /** First `[init]` line: the shared initramfs prints it within a second or two on KVM. */
  proofMs: 60_000,
  /** The QEMU process under rfconfine, exec'd. */
  helperMs: 10_000,
  /** Both muxes synced with vm-entry's bridge. */
  muxMs: 60_000,
  /** The request proxy reports the pushed generation (VM-PX-12). */
  readyMs: 60_000,
  /** QEMU gone after a kill. */
  exitMs: 10_000,
});
const READY_POLL_MS = 100;
const HOST_SERVICE_GATEWAY_PATH = "/run/runfree-proxy-status/host-service-gateway.json";
const MARKER_TAIL_BYTES = 4096;

export type ProxyVmErrorCode = "proxy-down" | "no-policy" | "binding-stale" | "boot-failed";

export class ProxyVmError extends Error {
  readonly code: ProxyVmErrorCode;
  constructor(code: ProxyVmErrorCode, message: string) {
    super(message);
    this.name = "ProxyVmError";
    this.code = code;
  }
}

/** One launched QEMU (or rf-vz on macOS), as the lifecycle sees it. */
export type LaunchedQemu = Readonly<{
  /** `vz` (macOS rf-vz): no rfconfine waiter, so no netns proof and no QMP (header). Absent means `qemu`. */
  launcher?: VmLauncherKind;
  /** The rfconfine waiter's pid; -1 for rf-vz. */
  waiterPid: number;
  readonly proof: BootProof;
  readonly proofLine: string | undefined;
  /** Every console chunk from now on (the event log and the OAuth-mount marker). */
  onConsole(listener: (chunk: Buffer) => void): void;
  /** Settles with why QEMU ended. */
  exited: Promise<string>;
  /** SIGKILL to QEMU and its rfconfine waiter. Idempotent. */
  kill(): void;
}>;

/** The parts of a `HostMux` the lifecycle uses. */
export type ProxyMux = Readonly<{
  start(): void;
  whenReady(): Promise<void>;
  open(service: number): Duplex;
  resync(reason: string): void;
  close(): void;
}>;

export type ProxyVmDeps = Readonly<{
  readCa(): ProjectCa;
  /** The active effective generation, or undefined when none is saved. */
  readGeneration(): EffectiveGeneration | undefined;
  oauthDisk: Readonly<{ ensure(): string; quarantine(): string }>;
  /** Makes `vm/proxy/` ready for QEMU's sockets (0700, no leftovers). */
  prepareFolder(): void;
  launch(o: Readonly<{ consolePath: string; oauthDisk: string }>): LaunchedQemu;
  helperPid(waiterPid: number): number | undefined;
  /** VM-CF-3; throws when the namespace is not empty. */
  proveNetns(pid: number): void;
  mux(o: HostMuxOptions): ProxyMux;
  qmp(path: string, events: QmpEvents): Readonly<{ start(): void; close(): void }>;
  sleep(ms: number): Promise<void>;
  now(): number;
}>;

export type ProxyVmOptions = Readonly<{
  proxyDir: string;
  consolePath: string;
  projectId: string;
  writeApprovalHoldSeconds(): number;
  /** The rf.net mux's guest opens (dialer and host services, ProxyNet.muxOptions()). */
  netMux(): Pick<HostMuxOptions, "approvedHostServices" | "onOpen">;
  /** The host side of a generation, before the proxy VM gets it: the dialer allowlist and host services first. */
  onGeneration(generation: EffectiveGeneration): Promise<void>;
  /** After the CA and the generation, before `start`: what the daemon keeps (session files, audit, verbose). */
  onPushed(control: ProxyControlClient): Promise<void>;
  /** The VM ended by itself; called before the fresh boot. Sessions end here, with `reason`. */
  onHelperDied(reason: string): Promise<void>;
  eventLog: ProxyEventLog;
  log(line: string): void;
  deadlines?: Partial<ProxyVmDeadlines>;
}>;

type Boot = {
  readonly seq: number;
  qemu?: LaunchedQemu;
  ctl?: ProxyMux;
  net?: ProxyMux;
  qmp?: Readonly<{ close(): void }>;
  clock?: Readonly<{ stop(): void }>;
  control?: ProxyControlClient;
  bootId?: string;
  build?: string;
  generation?: EffectiveGeneration;
  exited?: string;
  tearingDown: boolean;
  oauthMountFailed: boolean;
  startSent?: boolean;
};

export class ProxyVm {
  readonly #o: ProxyVmOptions;
  readonly #d: ProxyVmDeps;
  readonly #deadlines: ProxyVmDeadlines;
  #state: ProxyVmStatus["state"] | "stopped" = "down";
  #boot: Boot | undefined;
  #boots = 0;
  #lastFailure: string | null = null;
  #queue: Promise<unknown> = Promise.resolve();

  constructor(options: ProxyVmOptions, deps: ProxyVmDeps) {
    this.#o = options;
    this.#d = deps;
    this.#deadlines = { ...PROXY_VM_DEADLINES, ...options.deadlines };
  }

  status(): ProxyVmStatus {
    const ready = this.#state === "ready" ? this.#boot : undefined;
    return Object.freeze({
      state: this.#state === "stopped" ? "down" : this.#state,
      bootId: ready?.bootId ?? null,
      controlGeneration: ready?.generation?.controlGeneration ?? null,
      boots: this.#boots,
      lastFailure: this.#lastFailure,
    });
  }

  /** The running proxy's build label (OLD-2), or null when none is ready. */
  get build(): string | null {
    return this.#state === "ready" ? (this.#boot?.build ?? null) : null;
  }

  /** Boots when no proxy VM is ready. Rejects with the boot's failure. */
  ensureReady(): Promise<void> {
    return this.#serial(async () => {
      if (this.#state === "ready") return;
      await this.#bootFresh();
    });
  }

  /** `restart` (and VM-PD-8): a fresh boot, whatever the state. */
  restart(reason: string): Promise<void> {
    return this.#serial(async () => {
      this.#o.log(`proxy VM restart: ${reason}`);
      await this.#teardownCurrent(`restart: ${reason}`);
      await this.#bootFresh();
    });
  }

  /**
   * `setPolicy`: the active generation on the host reaches the proxy. Host
   * side first (dialer allowlist, host services), then payloads, then
   * `active.json`; resolves once the request proxy reports it (VM-PX-12).
   * No proxy VM ready → a boot, which pushes it.
   */
  applyGeneration(): Promise<string> {
    return this.#serial(async () => {
      if (this.#state !== "ready") {
        await this.#bootFresh();
        return this.#boot?.generation?.controlGeneration as string;
      }
      const boot = this.#boot as Boot;
      const generation = this.#d.readGeneration();
      if (generation === undefined) throw new ProxyVmError("no-policy", "no effective policy is saved for this project");
      if (generation.controlGeneration === boot.generation?.controlGeneration) return generation.controlGeneration;
      await this.#pushGeneration(boot, generation);
      return generation.controlGeneration;
    });
  }

  /**
   * `setToken`: push (data) or remove (null) one token, bound to the boot id
   * and generation the CLI checked (SEC-17). Checked here before any write,
   * against this daemon's view and the request proxy's own status file
   * (WP2.1 note); the receiver checks the binding again.
   */
  setToken(name: string, data: Buffer | null, bind: VmControlBinding | undefined): Promise<void> {
    return this.#serial(async () => {
      const boot = this.#readyBoot();
      const target = `${PROXY_VM_PATHS.secretsDir}/${name}`;
      if (data === null) {
        // A revoke is never refused for its binding (CRED-4).
        await (boot.control as ProxyControlClient).remove(target);
        return;
      }
      if (bind === undefined || bind.bootId !== boot.bootId || bind.controlGeneration !== boot.generation?.controlGeneration) {
        throw new ProxyVmError("binding-stale", "the proxy VM restarted or its policy changed since the token was checked; read the status again and retry");
      }
      const reported = await this.#reportedGeneration(boot.control as ProxyControlClient);
      if (reported !== bind.controlGeneration) {
        throw new ProxyVmError("binding-stale", "the request proxy does not report the control plane generation the token was checked against; read the status again and retry");
      }
      await (boot.control as ProxyControlClient).put(target, data, bind);
    });
  }

  /** The live control client; throws `proxy-down` when no proxy VM is ready. */
  control(): ProxyControlClient {
    return this.#readyBoot().control as ProxyControlClient;
  }

  /**
   * The control client for a session write (file, IP binding, renewal):
   * the live VM's, or the booting VM's once its `hello` answered (the boot's
   * re-push runs inside the boot). Never waits for a boot: undefined when
   * no VM can take a write now, and the caller fails at once.
   */
  pushControl(): ProxyControlClient | undefined {
    if (this.#state !== "ready" && this.#state !== "booting") return undefined;
    return this.#boot?.control;
  }

  /** A host-opened control stream (930) on the live VM. */
  openControlStream(): Duplex {
    return (this.#readyBoot().ctl as ProxyMux).open(MUX_SERVICES.control);
  }

  /** A host-opened session stream on the live rf.net mux; throws when it is not up. */
  open(service: number): Duplex {
    return (this.#readyBoot().net as ProxyMux).open(service);
  }

  /** Stops the VM for good (daemon stop). */
  stop(): Promise<void> {
    return this.#serial(async () => {
      await this.#teardownCurrent("projectd stopping");
      this.#state = "stopped";
    });
  }

  #readyBoot(): Boot {
    const boot = this.#boot;
    if (this.#state !== "ready" || boot === undefined || boot.control === undefined) {
      throw new ProxyVmError("proxy-down", `the proxy VM is ${this.#state}${this.#lastFailure ? ` (${this.#lastFailure})` : ""}`);
    }
    return boot;
  }

  #serial<T>(step: () => Promise<T>): Promise<T> {
    const run = this.#queue.then(() => {
      if (this.#state === "stopped") throw new ProxyVmError("proxy-down", "the project daemon is stopping");
      return step();
    });
    this.#queue = run.catch(() => undefined);
    return run;
  }

  async #bootFresh(): Promise<void> {
    try {
      await this.#bootOnce();
    } catch (error) {
      const failed = this.#lastBootOAuthFailed;
      if (!failed) throw error;
      // Reclaim: the OAuth disk would not mount. Move it aside; one more boot gets a fresh one.
      const aside = this.#d.oauthDisk.quarantine();
      this.#o.log(`the proxy VM could not mount its OAuth disk; moved it to ${aside} and booting with a fresh one (MCP OAuth logins start over)`);
      await this.#bootOnce();
    }
  }

  #lastBootOAuthFailed = false;

  async #bootOnce(): Promise<void> {
    this.#lastBootOAuthFailed = false;
    const boot: Boot = { seq: ++this.#boots, tearingDown: false, oauthMountFailed: false };
    this.#boot = boot;
    this.#state = "booting";
    try {
      await this.#bootSteps(boot);
      this.#state = "ready";
      this.#lastFailure = null;
      this.#o.log(`proxy VM ready: boot ${boot.seq} id ${boot.bootId} generation ${boot.generation?.controlGeneration} build ${boot.build}`);
      this.#o.eventLog.note(`proxy VM boot ${boot.seq} ready`);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.#lastBootOAuthFailed = boot.oauthMountFailed;
      await this.#teardown(boot);
      this.#state = "failed";
      this.#lastFailure = `boot ${boot.seq} failed: ${message}`.slice(0, 500);
      this.#o.log(`proxy VM ${this.#lastFailure}`);
      this.#o.eventLog.note(`proxy VM boot ${boot.seq} failed`);
      if (error instanceof ProxyVmError) throw error;
      throw new ProxyVmError("boot-failed", `the proxy VM did not start: ${message}`);
    }
  }

  async #bootSteps(boot: Boot): Promise<void> {
    const d = this.#d;
    const o = this.#o;
    // Refusals: nothing is spawned without the CA and a saved generation.
    const ca = d.readCa();
    const generation = d.readGeneration();
    if (generation === undefined) throw new ProxyVmError("no-policy", "no effective policy is saved for this project; run runfree to save one");
    await o.onGeneration(generation);
    d.prepareFolder();
    const disk = d.oauthDisk.ensure();

    const qemu = d.launch({ consolePath: o.consolePath, oauthDisk: disk });
    boot.qemu = qemu;
    o.eventLog.note(`proxy VM boot ${boot.seq}`);
    // The OAuth-mount marker counts only as a whole line printed before `start`:
    // until then only root vm-entry writes to the console (L1 of the WP2.4 review).
    let pending = "";
    qemu.onConsole((chunk) => {
      o.eventLog.push(chunk);
      if (boot.oauthMountFailed || boot.startSent) return;
      pending += chunk.toString("latin1");
      const lines = pending.split("\n");
      pending = (lines.pop() ?? "").slice(-MARKER_TAIL_BYTES);
      if (lines.some((line) => line.replace(/\r$/, "").startsWith(`[proxy] ${OAUTH_MOUNT_FAILED_EVENT} `))) boot.oauthMountFailed = true;
    });
    void qemu.exited.then((why) => this.#onExit(boot, why));

    // 1. Kernel lock: the first `[init]` line of this boot's stream.
    await this.#until(boot, "the proxy VM's boot proof", this.#deadlines.proofMs, () => qemu.proof !== "pending" || undefined);
    if (qemu.proof !== "locked") throw new Error(`the proxy VM kernel did not lock: first [init] line ${JSON.stringify(qemu.proofLine ?? "")}`);
    // 2. Netns proof of QEMU itself (VM-CF-3), before any attach. macOS: rf-vz's
    // argv has no network device (header).
    if (qemu.launcher !== "vz") {
      const pid = await this.#until(boot, "QEMU under rfconfine", this.#deadlines.helperMs, () => d.helperPid(qemu.waiterPid));
      d.proveNetns(pid);
    }

    // 3. The two muxes (projectd is their only client, VM-MX-8) and QMP events (VM-MX-10).
    const onViolation = (error: Error): void => {
      o.log(`proxy VM mux violation, stopping the VM: ${error.message}`);
      qemu.kill();
    };
    boot.ctl = d.mux({ path: muxSocketPath(o.proxyDir, "rf.ctl"), vm: "proxy", port: "rf.ctl", onOpen: (s) => s.destroy(), onViolation });
    boot.net = d.mux({ path: muxSocketPath(o.proxyDir, "rf.net"), vm: "proxy", port: "rf.net", ...o.netMux(), onViolation });
    boot.ctl.start();
    boot.net.start();
    const muxes = Promise.all([boot.ctl.whenReady(), boot.net.whenReady()]);
    await this.#race(boot, "the proxy VM's rf.ctl and rf.net mux sync", this.#deadlines.muxMs, muxes);
    // No QMP on macOS (VM-MX-10; header): a bridge exit powers the guest off.
    if (qemu.launcher !== "vz") {
      const qmp = d.qmp(qmpSocketPath(o.proxyDir), {
        onPortChange: (id, open) => {
          const mux = id === MUX_PORT_DEVICE_IDS["rf.ctl"] ? boot.ctl : id === MUX_PORT_DEVICE_IDS["rf.net"] ? boot.net : undefined;
          if (mux === undefined || boot.tearingDown) return;
          o.log(`proxy VM serial port ${id} ${open ? "opened" : "closed"} by the guest: re-sync`);
          mux.resync(`guest ${open ? "opened" : "closed"} ${id}`);
        },
        log: o.log,
      });
      boot.qmp = qmp;
      qmp.start();
    }

    // 4. The clock first (guest-time.ts): a guest on Virtualization.framework boots at 1970, and
    // the CA, the minted certificates and every upstream check below need the real time.
    const ctl = boot.ctl;
    await this.#race(boot, "the proxy VM's clock", this.#deadlines.muxMs, sendGuestTime(() => ctl.open(MUX_SERVICES.time)));
    // And again later: a guest paused while the Mac slept wakes with the old time.
    boot.clock = keepGuestTime(() => ctl.open(MUX_SERVICES.time), { log: (line) => o.log(`proxy VM: ${line}`) });
    // Control: who is there.
    const control = new ProxyControlClient(() => ctl.open(MUX_SERVICES.control));
    const hello = await this.#race(boot, "the proxy VM's hello", this.#deadlines.muxMs, control.hello());
    if (hello.started) throw new Error("a fresh proxy VM reports its request proxy already started");
    boot.bootId = hello.bootId;
    boot.build = hello.build;
    boot.control = control;
    // 5. CA, then 6. the whole generation, payloads first and active.json last.
    await control.put(PROXY_VM_PATHS.caCert, ca.cert);
    await control.put(PROXY_VM_PATHS.caKey, ca.key);
    for (const file of generation.files) await control.put(file.path, file.data);
    // 7. What the daemon keeps across boots, then the host-service listeners.
    await o.onPushed(control);
    await this.#pushHostServices(control, generation);
    // 8. Start, 9. ready by the proxy's own status file.
    boot.startSent = true;
    await this.#race(boot, "the request proxy's start", this.#deadlines.readyMs, control.start(o.projectId, o.writeApprovalHoldSeconds()));
    await this.#untilAsync(boot, "the request proxy's readiness", this.#deadlines.readyMs, async () => (await this.#reportedGeneration(control)) === generation.controlGeneration || undefined);
    boot.generation = generation;
  }

  async #pushGeneration(boot: Boot, generation: EffectiveGeneration): Promise<void> {
    const control = boot.control as ProxyControlClient;
    const previous = boot.generation as EffectiveGeneration;
    await this.#o.onGeneration(generation);
    let activeTried = false;
    try {
      for (const file of generation.files) {
        if (file.path.endsWith("/active.json")) activeTried = true;
        await control.put(file.path, file.data);
      }
      await this.#untilAsync(boot, "the request proxy to apply the new policy", this.#deadlines.readyMs, async () => (await this.#reportedGeneration(control)) === generation.controlGeneration || undefined);
      await this.#pushHostServices(control, generation);
    } catch (error) {
      if (!activeTried) {
        // The receiver never saw the new selection: the proxy keeps the old one, and so does the host side.
        await this.#o.onGeneration(previous).catch(() => undefined);
        throw error;
      }
      // Once active.json was tried, the receiver may hold the new generation while this
      // daemon does not know it: a retry would hit immutable files and every token
      // binding would be stale. Fail closed into a fresh boot, which pushes the saved
      // generation from the start (the reclaim); if that fails, the state is `failed`.
      const message = error instanceof Error ? error.message : String(error);
      this.#o.log(`proxy VM policy push failed after active.json (${message}); booting a fresh proxy VM`);
      await this.#teardownCurrent(`policy push failed: ${message}`);
      await this.#bootFresh();
      return;
    }
    boot.generation = generation;
    this.#o.log(`proxy VM policy: generation ${generation.controlGeneration}`);
    // The old generation's files are no longer selected; best effort.
    for (const file of previous.files) {
      if (file.path.endsWith("/active.json") || generation.files.some((f) => f.path === file.path)) continue;
      await control.remove(file.path).catch((error: unknown) => this.#o.log(`could not remove ${file.path}: ${(error as Error).message}`));
    }
  }

  async #pushHostServices(control: ProxyControlClient, generation: EffectiveGeneration): Promise<void> {
    await control.hostsvc(generation.hostServicePorts);
    // VM-PX-6: names the current policy generation; rewritten on every change.
    await control.put(HOST_SERVICE_GATEWAY_PATH, serializeGenerationStatus({
      schemaVersion: 1,
      policyGeneration: generation.policyGeneration,
      gatewayIp: PROXY_VM_HOST_SERVICE_GATEWAY_IP,
      writtenAt: new Date(this.#d.now()).toISOString(),
    }));
  }

  /** The control generation the request proxy's own status file names, or undefined. */
  async #reportedGeneration(control: ProxyControlClient): Promise<string | undefined> {
    const data = await control.get(requestProxyStatusPath());
    if (data === undefined) return undefined;
    return parseGenerationStatusLine(data.toString("utf8").trim())?.controlGeneration;
  }

  #onExit(boot: Boot, why: string): void {
    boot.exited = why;
    if (boot.tearingDown || boot !== this.#boot) return;
    if (this.#state !== "ready") return; // a boot in progress fails on its own wait
    // Helper died (spec §15 reclaim table): sessions end with a message, then a fresh boot.
    const reason = `the proxy VM stopped: ${why}`;
    this.#state = "failed";
    this.#lastFailure = reason;
    this.#o.log(`${reason}; ending its sessions and booting a fresh proxy VM`);
    this.#o.eventLog.note(reason);
    void this.#serial(async () => {
      if (this.#boot !== boot) return;
      await this.#teardown(boot);
      await this.#o.onHelperDied(reason);
      await this.#bootFresh();
    }).catch((error: unknown) => this.#o.log(`proxy VM restart after it stopped failed: ${(error as Error).message}`));
  }

  async #teardownCurrent(why: string): Promise<void> {
    const boot = this.#boot;
    if (boot === undefined) return;
    this.#o.log(`proxy VM boot ${boot.seq} going down: ${why}`);
    await this.#teardown(boot);
    this.#state = "down";
  }

  async #teardown(boot: Boot): Promise<void> {
    boot.tearingDown = true;
    boot.clock?.stop();
    boot.qmp?.close();
    boot.ctl?.close();
    boot.net?.close();
    const qemu = boot.qemu;
    if (qemu !== undefined && boot.exited === undefined) {
      qemu.kill();
      await Promise.race([qemu.exited, this.#d.sleep(this.#deadlines.exitMs)]);
    }
    this.#o.eventLog.endBoot();
  }

  /** Polls `check` until it gives a value; fails when QEMU exits or the deadline passes. */
  async #until<T>(boot: Boot, what: string, ms: number, check: () => T | undefined): Promise<T> {
    return this.#untilAsync(boot, what, ms, async () => check());
  }

  async #untilAsync<T>(boot: Boot, what: string, ms: number, check: () => Promise<T | undefined>): Promise<T> {
    const end = this.#d.now() + ms;
    for (;;) {
      if (boot.exited !== undefined) throw new Error(`the proxy VM ended while waiting for ${what}: ${boot.exited}`);
      const value = await check();
      if (value !== undefined) return value;
      if (this.#d.now() >= end) throw new Error(`timed out after ${ms} ms waiting for ${what}`);
      await this.#d.sleep(READY_POLL_MS);
    }
  }

  async #race<T>(boot: Boot, what: string, ms: number, promise: Promise<T>): Promise<T> {
    let settled = false;
    const guarded = promise.finally(() => {
      settled = true;
    });
    guarded.catch(() => undefined);
    await this.#until(boot, what, ms, () => (settled ? true : undefined));
    return guarded;
  }
}

/** `vm/proxy/`: made 0700 when absent, checked like `vm/` (SEC-12); leftover sockets go, anything else refuses. */
export function prepareProxyFolder(dir: string, owner?: FolderOwner): void {
  try {
    fs.mkdirSync(dir, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }
  assertVmFolder(dir, owner);
  for (const name of fs.readdirSync(dir)) {
    const file = `${dir}/${name}`;
    if (!fs.lstatSync(file).isSocket()) throw new CliError(`refusing to start the proxy VM: ${file} is not a socket; remove it and run \`runfree\` again`);
    fs.unlinkSync(file);
  }
}

/**
 * Production launch: the proxy image (hashed against the compiled-in
 * manifest before each boot, VM-AST-3) read-only, the OAuth disk read-write
 * with serial `rf-oauth`, `rf.role=proxy`, 1 GiB and 2 vCPUs, QEMU spawned by
 * projectd under `rfconfine run <projectd pid>` with an empty env.
 * macOS: the same disks, sizes and role through rf-vz (`vzProxyLaunch`).
 */
export type ProxyLaunchOptions = Readonly<{
  paths: ProjectdPaths;
  proxyDir: string;
  parts: () => VmParts;
  accel: () => VmAccelerator;
  children: ProjectdChildren;
  log(line: string): void;
  /** Defaults to this host; darwin takes rf-vz. */
  host?: VmHost;
  /** macOS: rf-vz's launcher deps; `spawn` is projectd's tracked child spawn. Default `DEFAULT_VZ_LAUNCHER_DEPS`. */
  vz?: Omit<VzLauncherDeps, "spawn" | "host">;
}>;

export function defaultProxyLaunch(o: ProxyLaunchOptions): ProxyVmDeps["launch"] {
  return ({ consolePath, oauthDisk }) => {
    const host = o.host ?? CURRENT_VM_HOST;
    if (host.platform === "darwin") return vzProxyLaunch(o, host, { consolePath, oauthDisk });
    const parts = o.parts();
    const [image] = verifyVmParts(parts, [VM_PART_PROXY_IMAGE]);
    let child: ChildProcess | undefined;
    let stderr = "";
    const started = startQemu(
      {
        side: { kind: "proxy" },
        folders: projectdVmFolders(o.paths),
        assets: { parts, kernel: VM_PART_KERNEL, initrd: VM_PART_AGENT_INITRD, rfconfine: VM_PART_RFCONFINE },
        consolePath,
        socketDirs: [],
        accel: o.accel(),
        memoryMiB: PROXY_VM_MEMORY_MIB,
        cpus: PROXY_VM_CPUS,
        disks: [
          { id: "proxy", path: image, mode: "ro" },
          { id: "oauth", path: oauthDisk, mode: "rw", serial: "rf-oauth" },
        ],
        shares: [],
        kernelArgs: [PROXY_VM_KERNEL_ARG],
        transport: { dir: o.proxyDir },
      },
      {
        ...DEFAULT_QEMU_START_DEPS,
        consoleFile: DEFAULT_CONSOLE_FILE_DEPS,
        spawn: (argv) => {
          child = o.children.spawnArgv(argv, ["ignore", "pipe", "pipe"]);
          child.stderr?.on("data", (chunk: Buffer) => {
            if (stderr.length < 16 * 1024) stderr += chunk.toString("utf8");
          });
          return child;
        },
      },
    );
    const waiter = child as ChildProcess;
    const exited = new Promise<string>((resolve) => {
      waiter.once("close", (code, signal) => resolve(`QEMU exited (${signal ?? `code ${code}`})${stderr.trim() ? `: ${stderr.trim().slice(0, 300)}` : ""}`));
    });
    let helper: number | undefined;
    return {
      waiterPid: waiter.pid ?? -1,
      get proof() {
        return started.console.proof;
      },
      get proofLine() {
        return started.console.proofLine;
      },
      onConsole: (listener) => {
        waiter.stdout?.on("data", listener);
      },
      exited,
      kill: () => {
        helper ??= waiter.pid === undefined ? undefined : confinedHelperPid(waiter.pid, QEMU_BINARY);
        for (const pid of [helper, waiter.pid]) {
          if (pid === undefined) continue;
          try {
            process.kill(pid, "SIGKILL");
          } catch {
            // Gone already.
          }
        }
      },
    };
  };
}

/**
 * macOS: rf-vz through `VzLauncher` (spike gate, part hashes and the whole
 * argv, sun_path included, before any console file or process): the arm64
 * `Image`, the proxy image read-only, the OAuth disk read-write with serial
 * `rf-oauth`, `rf.role=proxy`, 1 GiB and 2 vCPUs; rf-vz is projectd's own
 * tracked child with an empty env, and the kill is SIGKILL to it. Intel Macs
 * are refused (`vmLauncherKind`).
 */
function vzProxyLaunch(o: ProxyLaunchOptions, host: VmHost, launch: Readonly<{ consolePath: string; oauthDisk: string }>): LaunchedQemu {
  vmLauncherKind(host);
  const parts = o.parts();
  const [image] = verifyVmParts(parts, [VM_PART_PROXY_IMAGE]);
  let child: ChildProcess | undefined;
  let stderr = "";
  const started = new VzLauncher({
    ...DEFAULT_VZ_LAUNCHER_DEPS,
    ...o.vz,
    host,
    spawn: (argv) => {
      child = o.children.spawnArgv(argv, ["ignore", "pipe", "pipe"]);
      child.stderr?.on("data", (chunk: Buffer) => {
        if (stderr.length < 16 * 1024) stderr += chunk.toString("utf8");
      });
      return child;
    },
  }).start({
    parts,
    kernel: VM_PART_KERNEL_IMAGE,
    initrd: VM_PART_AGENT_INITRD,
    consolePath: launch.consolePath,
    kernelArgs: [PROXY_VM_KERNEL_ARG],
    memoryMiB: PROXY_VM_MEMORY_MIB,
    cpus: PROXY_VM_CPUS,
    disks: [
      { path: image, mode: "ro" },
      { path: launch.oauthDisk, mode: "rw", serial: "rf-oauth" },
    ],
    shares: [],
    transport: { dir: o.proxyDir },
  });
  const rfVz = child as ChildProcess;
  const exited = new Promise<string>((resolve) => {
    rfVz.once("close", (code, signal) => resolve(`rf-vz exited (${signal ?? `code ${code}`})${stderr.trim() ? `: ${stderr.trim().slice(0, 300)}` : ""}`));
  });
  return {
    launcher: "vz",
    waiterPid: -1,
    get proof() {
      return started.console.proof;
    },
    get proofLine() {
      return started.console.proofLine;
    },
    onConsole: (listener) => {
      rfVz.stdout?.on("data", listener);
    },
    exited,
    kill: () => {
      try {
        rfVz.kill("SIGKILL");
      } catch {
        // Gone already.
      }
    },
  };
}

/**
 * Production side effects of the proxy VM lifecycle: parts located next to
 * the installed runfree and hashed before each boot, the project's CA and
 * saved generation, the OAuth disk, rfconfine'd QEMU, the real netns proof,
 * muxes and QMP. The daemon runs with an allowlisted env (review R3), so
 * `RUNFREE_VM_ACCEL` never reaches it: KVM only (D27).
 */
export function defaultProxyVmDeps(o: Readonly<{ paths: ProjectdPaths; uid: number; children: ProjectdChildren; log(line: string): void; execPath?: string; manifest?: VmPartsManifest | null; host?: VmHost }>): ProxyVmDeps {
  const proxyDir = projectdVmFolders(o.paths).proxyDir;
  const execPath = o.execPath ?? process.execPath;
  const manifest = o.manifest === undefined ? VM_PARTS_MANIFEST : o.manifest;
  // macOS has no mkfs.ext4: a new OAuth disk gets the verified blank image's bytes.
  const oauth = new OAuthDisk(
    o.paths.stateDir,
    (o.host ?? CURRENT_VM_HOST).platform === "darwin"
      ? { ...DEFAULT_OAUTH_DISK_DEPS, format: blankImageFormat(() => readOAuthBlank(locateVmParts(manifest, execPath))) }
      : DEFAULT_OAUTH_DISK_DEPS,
  );
  return {
    readCa: () => readProjectCa(o.paths.stateDir, o.uid),
    readGeneration: () => readEffectiveGeneration(hostEffectiveProxyRoot(o.paths.stateDir)),
    oauthDisk: oauth,
    prepareFolder: () => prepareProxyFolder(proxyDir, { uid: o.uid }),
    launch: defaultProxyLaunch({
      paths: o.paths,
      proxyDir,
      parts: () => locateVmParts(manifest, execPath),
      accel: () => chooseAccelerator({ env: {}, canOpenKvm: () => canOpenKvmDevice() }),
      children: o.children,
      log: o.log,
      ...(o.host === undefined ? {} : { host: o.host }),
    }),
    helperPid: (waiter) => confinedHelperPid(waiter, QEMU_BINARY),
    proveNetns: (pid) => proveEmptyNetns(pid),
    mux: (options) => new HostMux(options),
    qmp: (socketPath, events) => new QmpEventClient(socketPath, events),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    now: () => Date.now(),
  };
}
