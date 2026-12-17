// One session's agent VM, started by projectd inside `addSession` (VM runtime
// spec D29, D30, D31, VM-AG-1, VM-AG-5, VM-AG-5a, VM-AG-6, VM-AG-10,
// VM-PD-1a, VM-PD-4a, VM-PD-6, VM-CF-1, VM-CF-2; plan WP3.1, review S1, S7).
//
// The CLI sends the launch spec (agent-vm-spec.ts) and never spawns a helper
// or holds a socket: projectd is the parent of both helpers (D30) and the only
// client of the VM's chardev sockets (VM-MX-8).
//
//   checks (refusals: nothing made, nothing spawned)
//     host, parts hashed (rfconfine, virtiofsd, kernel, initramfs), KVM,
//     disk a regular file, every dir share a folder, every file share a
//     regular single-link file, state folder not reached through a link,
//     both helpers' profiles and socket paths (against a stand-in folder name)
//   ─── side effects below; a failure undoes them ───
//   volume folders <state>/vm-volumes/<name> (made once, kept like Docker volumes)
//   session folder vm/s-<slot>-<6 hex>/ (session-folder.ts, one mkdir)
//   read-only file shares copied into f/<share>/<file>, a folder holding only that file (VM-AG-5a)
//   virtiofsd under rfconfine: /share/<name> per share, ro shares bound ro (D31, VM-AG-6)
//   ─▶ its socket fs/s
//   QEMU under rfconfine: 2 GiB, 2 vCPUs, disk snapshot=on, one vhost-user-fs tag,
//     ctl, net and qmp sockets in the session folder (qemu.ts)
//   ─▶ attach (WP3.3, review S3), each step waiting on a fact with a deadline:
//        first `[init]` line of this boot is `LOCKED`            else kill
//        ─▶ netns proof of the QEMU and the virtiofsd process     else kill
//        ─▶ rf.ctl and rf.net muxes synced (projectd their only client), QMP events
//      Only then does addSession reply, so no exec stream (shares, session
//      entry) can reach a VM whose lock or empty network namespace was not proven.
//
//   abort (the session ended while this runs: its connection closed,
//     removeSession, daemon stop): kill at once, during the waits above too
//     (user decision 2026-11-24), instead of after the launch settles
//
//   kill (removeSession, connection closed, VM ended, mux violation, daemon stop)
//     muxes closed ─▶ SIGKILL to both helpers ─▶ both gone ─▶ folder removed (inode
//     checked) ─▶ gc of dead session folders
//     (a helper that outlives SIGKILL keeps its folder live, unwalked, until it is gone)
//
// If projectd dies instead, rfconfine's parent-death signal kills both
// helpers, and the next daemon sweeps the folder at start (VM-PD-6).
//
// macOS (plan phase M, M1; spec §18, D39, O9): one helper, `rf-vz` through
// `VzLauncher`, behind the developer spike gate (`assertVzSpikeHost`, the
// launch's first check), so a release build refuses before any folder, clone
// or process. VM-CF-2 has no helper profile to check here, so the same rule
// runs over rf-vz's shares and session disk (assertVzPathsOutsideAuthority).
//   shares     the framework's own virtiofs device, one tag, one folder per
//              share, ro shares read-only (D31); no virtiofsd
//   disk       `snapshot` becomes an APFS clone in scratch/ (vz-launcher.ts)
//   attach     the boot proof and the muxes as above; no netns proof and no
//              QMP. VM-CF-3's fact on macOS is that rf-vz's argv has no
//              network or vsock device option (vzLauncherArgv; the guest
//              sees only `lo`, spike M0); rf-vz itself runs unsandboxed (O9),
//              the guest inside the framework's sandboxed VM process. No QMP
//              (VM-MX-10): the agent's bridge is its PID 1, so a bridge crash
//              panics the guest and the console watcher ends the VM.
//   kill       SIGKILL to rf-vz (projectd's own child, no waiter); rf-vz
//              follows its parent, so a dead projectd ends it too (D30), and
//              the next daemon's sweep removes the folder (VM-PD-6).
//
// Single-file shares (VM-AG-5a), two forms:
//   read-only   a copy made at launch in a folder holding only it. This matches
//               Docker exactly: the host replaces those files by rename, which
//               a Docker file bind never sees either.
//   read-write  the file's own folder, shared as it is, so the guest's writes
//               persist (`.claude.json`, claude-json.ts). The folder must hold
//               only that file, checked here before any side effect: a planner
//               mistake can never share a folder with neighbours (the state
//               folder's control/, proxy-ca/private, sessions).

import type { ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { Duplex } from "node:stream";

import { CliError } from "../errors.ts";
import { canOpenKvmDevice, chooseAccelerator, type VmAccelerator } from "./accel.ts";
import { type AgentVmShare, guestShareFile } from "./agent-vm-spec.ts";
import {
  locateVmParts,
  type VerifiedVmPart,
  type VmParts,
  type VmPartsManifest,
  verifyVmParts,
  VM_PART_AGENT_INITRD,
  VM_PART_KERNEL,
  VM_PART_KERNEL_IMAGE,
  VM_PART_RFCONFINE,
  VM_PART_VIRTIOFSD,
  VM_PART_VZ_LAUNCHER,
} from "./assets.ts";
import { assertPathsOutsideAuthority, assertStateSharesAreRunfreeOwn, type ConfineShare, type ConfineSide, QEMU_BINARY, qemuProfile, type VmFolders, virtiofsdProfile } from "./confine.ts";
import { type BootProof, DEFAULT_CONSOLE_FILE_DEPS } from "./console.ts";
import { HostMux, type HostMuxOptions } from "./mux.ts";
import { proveEmptyNetns } from "./netns-proof.ts";
import { QmpEventClient, type QmpEvents } from "./qmp.ts";
import { MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";

import { keepGuestTime, sendGuestTime } from "./guest-time.ts";
import { confinedHelperPid } from "./helper-pid.ts";
import { assertVmHostSupported, assertVzSpikeHost, CURRENT_VM_HOST, type VmHost } from "./host-support.ts";
import { type VmLauncherKind, vmLauncherKind } from "./launcher.ts";
import { VM_PARTS_MANIFEST } from "./parts-manifest.generated.ts";
import { DEFAULT_QEMU_START_DEPS, MUX_PORT_DEVICE_IDS, muxSocketPath, qmpSocketPath, startQemu, virtioSerialTransportArgs } from "./qemu.ts";
import { FILE_SHARES_FOLDER, SESSION_CONSOLE_FILE, SESSION_SCRATCH_FOLDER, type SessionFolder, SessionFolders } from "./session-folder.ts";
import { sessionVmFolderName, VIRTIOFSD_FOLDER, VIRTIOFSD_SOCKET } from "./sockets.ts";
import { virtiofsdArgv } from "./virtiofs.ts";
import { DEFAULT_VZ_LAUNCHER_DEPS, VzLauncher, type VzLauncherDeps, type VzLaunchSpec, type VzShare, vzLauncherArgv, vzSessionDiskPath } from "./vz-launcher.ts";
import type { ProjectdChildren } from "./projectd/children.ts";
import type { AgentVmHandle, AgentVmLaunch } from "./projectd/sessions.ts";
import { processAlive, type ProjectdPaths, projectdVmFolders } from "./projectd/state.ts";

/** VM-AG-10: the hard cap (D10). */
export const AGENT_VM_MEMORY_MIB = 2048;
export const AGENT_VM_CPUS = 2;
/** The one virtiofs tag of every agent VM (D31); the guest mounts it and binds `/<name>` subfolders into place. */
export const AGENT_SHARE_TAG = "share";
/** Volume shares' host folders, in the project state folder (VM-AG-5b). */
export const VM_VOLUMES_FOLDER = "vm-volumes";
/** A single-file share is copied; anything larger is refused. */
export const FILE_SHARE_MAX_BYTES = 16 * 1024 * 1024;

export type AgentVmDeadlines = Readonly<{ socketMs: number; exitMs: number }>;
export const AGENT_VM_DEADLINES: AgentVmDeadlines = Object.freeze({
  /** virtiofsd binds `fs/s` within a few milliseconds of exec. */
  socketMs: 10_000,
  /** Both helpers gone after SIGKILL. */
  exitMs: 10_000,
});

export type AgentVmAttachDeadlines = Readonly<{ proofMs: number; helperMs: number; muxMs: number }>;
/** The proxy VM's values (proxy-vm.ts): each bounds only a lost boot. */
export const AGENT_VM_ATTACH_DEADLINES: AgentVmAttachDeadlines = Object.freeze({
  /** The first `[init]` line of this boot. */
  proofMs: 60_000,
  /** rfconfine forked the helper and it exec'd its binary. */
  helperMs: 10_000,
  /** Both muxes synced with the guest bridge. */
  muxMs: 60_000,
});
const POLL_MS = 20;
/** How often a helper that outlived its kill is checked again. */
const STUCK_POLL_MS = 1000;

/** What the launch leaves for the attach step (WP3.3). */
export type LaunchedAgentVm = Readonly<{
  folder: SessionFolder;
  side: ConfineSide;
  /** The planned shares as virtiofsd serves them, `/share/<name>`. */
  shares: readonly (ConfineShare & Readonly<{ target: string; kind: AgentVmShare["kind"]; file?: string }>)[];
  /** This boot's console: the first `[init]` line (VM-AG-4). */
  console(): Readonly<{ proof: BootProof; proofLine: string | undefined }>;
  /**
   * `vz` (macOS): one helper, rf-vz, with no rfconfine waiter; the attach then
   * runs no netns proof and no QMP (see the header). Absent means `qemu`.
   */
  launcher?: VmLauncherKind;
  /** The rfconfine waiters; the helpers are their children (helper-pid.ts). */
  qemuWaiterPid: number;
  virtiofsdWaiterPid: number;
  virtiofsdArgv0: string;
  /** Settles with why the first helper ended. */
  exited: Promise<string>;
  /** Kills the VM (both helpers) and removes its folder; `why` becomes the session's end reason. Idempotent. */
  kill(why: string): Promise<void>;
}>;

/** The VM after its proofs: host streams on its rf.ctl, and the muxes to close on kill. */
export type AttachedAgentVm = Readonly<{ openCtl(service: number): Duplex; close(): void }>;

/**
 * Boot proof (first `[init]` line `LOCKED`), netns proof of the QEMU and
 * virtiofsd processes, then the rf.ctl and rf.net muxes (rf.net's guest
 * opens go to `launch.onNetOpen`) and QMP. A rejection kills the VM; so does
 * `launch.signal`.
 */
export type AgentVmAttach = (vm: LaunchedAgentVm, launch: AgentVmLaunch) => Promise<AttachedAgentVm>;

/** The parts of a `HostMux` the attach uses. */
export type AgentMux = Pick<HostMux, "start" | "whenReady" | "open" | "resync" | "close">;

export type AgentVmAttachDeps = Readonly<{
  helperPid(waiterPid: number, argv0: string): number | undefined;
  /** VM-CF-3: throws unless the pid's network namespace carries nothing. */
  proveNetns(pid: number): void;
  mux(o: HostMuxOptions): AgentMux;
  qmp(path: string, events: QmpEvents): Readonly<{ start(): void; close(): void }>;
  sleep(ms: number): Promise<void>;
  now(): number;
  log(line: string): void;
  deadlines?: Partial<AgentVmAttachDeadlines>;
}>;

/** The session ended while its VM was starting (`launch.signal`). */
export class AgentVmLaunchAborted extends CliError {
  constructor() {
    super("the session ended while its agent VM was starting; the VM was stopped");
    this.name = "AgentVmLaunchAborted";
  }
}

/**
 * The attach of one agent VM, in this order (review S3); nothing reaches
 * the guest before both proofs pass, and a failed step leaves no mux or QMP
 * client running (the launcher then kills the VM):
 *
 *   first `[init]` line LOCKED ─▶ QEMU and virtiofsd pids ─▶ netns proof of each
 *   ─▶ rf.ctl (guest opens nothing, VM-MX-7) and rf.net (egress → the relay) synced ─▶ QMP
 *
 * After it resolves: a mux violation (VM-MX-2) stops the VM at once and is
 * never followed by a re-sync or reconnect (VM-MX-11); a guest port change
 * reported by QMP (link loss, VM-MX-10) re-syncs that port's mux.
 */
export function createAgentVmAttach(deps: AgentVmAttachDeps): AgentVmAttach {
  const deadlines = { ...AGENT_VM_ATTACH_DEADLINES, ...deps.deadlines };
  return async (vm, launch) => {
    let ended: string | undefined;
    void vm.exited.then((why) => (ended = why));
    const until = async <T>(what: string, ms: number, check: () => T | undefined): Promise<T> => {
      const end = deps.now() + ms;
      for (;;) {
        if (launch.signal.aborted) throw new AgentVmLaunchAborted();
        if (ended !== undefined) throw new Error(`the agent VM ended while waiting for ${what}: ${ended}`);
        const value = check();
        if (value !== undefined) return value;
        if (deps.now() >= end) throw new Error(`timed out after ${ms} ms waiting for ${what}`);
        await deps.sleep(POLL_MS);
      }
    };

    // 1. Kernel lock: the first `[init]` line of this boot (VM-AG-4).
    await until("the agent VM's boot proof", deadlines.proofMs, () => vm.console().proof !== "pending" || undefined);
    const { proof, proofLine } = vm.console();
    if (proof !== "locked") throw new CliError(`the agent VM kernel did not lock: first [init] line ${JSON.stringify(proofLine ?? "")}`);
    // 2. Netns proof of both helpers (VM-CF-3), before any attach. On macOS
    // there is no namespace to prove: rf-vz's argv has no network device (header).
    if (vm.launcher !== "vz") {
      const qemuPid = await until("QEMU under rfconfine", deadlines.helperMs, () => deps.helperPid(vm.qemuWaiterPid, QEMU_BINARY));
      const fsPid = await until("virtiofsd under rfconfine", deadlines.helperMs, () => deps.helperPid(vm.virtiofsdWaiterPid, vm.virtiofsdArgv0));
      deps.proveNetns(qemuPid);
      deps.proveNetns(fsPid);
    }
    if (launch.signal.aborted) throw new AgentVmLaunchAborted();

    // 3. The two muxes and QMP events. From here a failure closes them before it rejects.
    const dir = vm.folder.path;
    let closed = false;
    let violated = false;
    const onViolation = (error: Error): void => {
      if (violated || closed) return;
      violated = true;
      deps.log(`agent VM ${vm.folder.name}: mux violation, stopping the VM: ${error.message}`);
      void vm.kill(`mux violation: ${error.message}`);
    };
    const ctl = deps.mux({ path: muxSocketPath(dir, "rf.ctl"), vm: "agent", port: "rf.ctl", onOpen: (s) => s.destroy(), onViolation });
    const net = deps.mux({ path: muxSocketPath(dir, "rf.net"), vm: "agent", port: "rf.net", onOpen: (s) => launch.onNetOpen(s), onViolation });
    let qmp: Readonly<{ start(): void; close(): void }> | undefined;
    let clock: Readonly<{ stop(): void }> | undefined;
    const close = (): void => {
      closed = true;
      clock?.stop();
      qmp?.close();
      ctl.close();
      net.close();
    };
    try {
      ctl.start();
      net.start();
      let synced = false;
      void Promise.all([ctl.whenReady(), net.whenReady()]).then(
        () => (synced = true),
        () => undefined,
      );
      await until("the agent VM's rf.ctl and rf.net mux sync", deadlines.muxMs, () => {
        if (violated) throw new Error("a mux violation during the sync");
        return synced || undefined;
      });
      // The clock before any exec (guest-time.ts): a guest on Virtualization.framework boots at 1970.
      await sendGuestTime(() => ctl.open(MUX_SERVICES.time), { timeoutMs: deadlines.muxMs });
      // And again later: a guest paused while the Mac slept wakes with the old time.
      clock = keepGuestTime(() => ctl.open(MUX_SERVICES.time), { log: (line) => deps.log(`agent VM ${vm.folder.name}: ${line}`) });
      // No QMP on macOS (VM-MX-10; header): the agent's bridge is PID 1.
      if (vm.launcher !== "vz") qmp = deps.qmp(qmpSocketPath(dir), {
        onPortChange: (id, open) => {
          // Link loss only (VM-MX-11): never after a violation, never once closed.
          const mux = id === MUX_PORT_DEVICE_IDS["rf.ctl"] ? ctl : id === MUX_PORT_DEVICE_IDS["rf.net"] ? net : undefined;
          if (mux === undefined || violated || closed) return;
          deps.log(`agent VM ${vm.folder.name}: serial port ${id} ${open ? "opened" : "closed"} by the guest: re-sync`);
          mux.resync(`guest ${open ? "opened" : "closed"} ${id}`);
        },
        log: deps.log,
      });
      qmp?.start();
    } catch (error) {
      close();
      throw error;
    }
    return Object.freeze({ openCtl: (service: number) => ctl.open(service), close });
  };
}

/** Production attach deps: the real netns proof, `HostMux`, QMP. */
export function defaultAgentVmAttachDeps(log: (line: string) => void): AgentVmAttachDeps {
  return {
    helperPid: (waiter, argv0) => confinedHelperPid(waiter, argv0),
    proveNetns: (pid) => proveEmptyNetns(pid),
    mux: (options) => new HostMux(options),
    qmp: (socketPath, events) => new QmpEventClient(socketPath, events),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    now: () => Date.now(),
    log,
  };
}

export type AgentVmDeps = Readonly<{
  paths: ProjectdPaths;
  uid: number;
  host: VmHost;
  /** projectd's pid: rfconfine's parent-death target (VM-PD-6). */
  parentPid: number;
  folders: SessionFolders;
  children: ProjectdChildren;
  parts(): VmParts;
  accel(): VmAccelerator;
  helperPid(waiterPid: number, argv0: string): number | undefined;
  /** SIGKILL to one pid; a gone pid is not an error. */
  kill(pid: number): void;
  /** The pid still runs (a zombie does not: it can no longer touch a file). */
  alive(pid: number): boolean;
  isSocket(file: string): boolean;
  sleep(ms: number): Promise<void>;
  now(): number;
  attach: AgentVmAttach;
  log(line: string): void;
  deadlines?: Partial<AgentVmDeadlines>;
  /** macOS: rf-vz's launcher deps; `spawn` is projectd's tracked child spawn. Default `DEFAULT_VZ_LAUNCHER_DEPS`. */
  vz?: Omit<VzLauncherDeps, "spawn">;
  /** macOS: a share source's real path for the authority-socket rule. Default `fs.realpathSync.native` (realpath(3)). */
  realpath?: (file: string) => string;
}>;

function refuse(message: string): never {
  throw new CliError(`refusing to start the agent VM: ${message}`);
}

function lstatOrRefuse(file: string, label: string): fs.Stats {
  try {
    return fs.lstatSync(file);
  } catch (error) {
    refuse(`${label} ${file} cannot be read: ${(error as Error).message}`);
  }
}

/** Refusals that need the host, before any side effect. */
function checkSources(disk: string, shares: readonly AgentVmShare[], uid: number): void {
  const image = lstatOrRefuse(disk, "the image disk");
  if (!image.isFile()) refuse(`the image disk ${disk} is not a regular file`);
  for (const share of shares) {
    if (share.kind === "volume") continue;
    const stat = lstatOrRefuse(share.source, "the share source");
    if (share.kind === "dir" && !stat.isDirectory()) refuse(`the share source ${share.source} is not a folder`);
    if (share.kind === "file" && (!stat.isFile() || stat.nlink !== 1 || stat.size > FILE_SHARE_MAX_BYTES)) {
      refuse(`the share source ${share.source} is not a regular, single-link file of at most ${FILE_SHARE_MAX_BYTES} bytes`);
    }
    if (share.kind === "file" && !share.readOnly) checkOwnFolder(share.source, uid);
  }
}

/**
 * VM-AG-5a: a read-write file is shared through its own folder, which must be
 * a real folder of this user holding nothing but that file. Never repaired
 * here: the CLI's launch preparation moves other names aside (claude-json.ts).
 */
function checkOwnFolder(source: string, uid: number): void {
  const dir = path.dirname(source);
  const stat = lstatOrRefuse(dir, "the folder of the read-write file share");
  if (!stat.isDirectory() || stat.uid !== uid) refuse(`${dir} is not a folder of this user`);
  const names: string[] = [];
  const listing = fs.opendirSync(dir);
  try {
    for (let e = listing.readSync(); e !== null && names.length < 2; e = listing.readSync()) names.push(e.name);
  } finally {
    listing.closeSync();
  }
  if (names.length !== 1 || names[0] !== path.basename(source)) {
    refuse(`${dir} must hold only ${path.basename(source)} to be shared read-write; run \`runfree\` again, which moves anything else aside`);
  }
}

/** Where virtiofsd finds a share on the host: the folder itself, a volume folder, a read-write file's own folder, or a read-only file's copy folder in the session folder. */
function shareHostPath(share: AgentVmShare, sessionDir: string, volumes: string): string {
  if (share.kind === "dir") return share.source;
  if (share.kind === "volume") return path.join(volumes, share.source);
  if (!share.readOnly) return path.dirname(share.source);
  return path.join(sessionDir, FILE_SHARES_FOLDER, share.name);
}

/**
 * The authority-socket rule (S1, VM-CF-2) compares paths as text, so the
 * state and VM folders must be their own real paths: reached through a link
 * (an `XDG_STATE_HOME` inside the project, say), a share could hold
 * `projectd.sock` under another name.
 */
function assertRealStateFolder(paths: ProjectdPaths): void {
  for (const dir of [paths.stateDir, paths.vmDir]) {
    let real: string;
    try {
      real = fs.realpathSync(dir);
    } catch (error) {
      refuse(`cannot resolve ${dir}: ${(error as Error).message}`);
    }
    if (real !== dir) refuse(`${dir} is reached through a link (its real path is ${real}); set XDG_STATE_HOME to a folder without links`);
  }
}

/**
 * The authority-socket rule (S1, VM-CF-2) on macOS. rf-vz has no confinement
 * profile, so the rule runs over what it serves the guest: every share's host
 * folder and the session disk's clone. A share whose source the caller names
 * (a folder, or a read-write file's own folder) is taken at its real path
 * (realpath(3): a link above it is followed); a volume folder or a read-only
 * file's copy is built here from the state or session folder, already real.
 * APFS is case- and normalization-insensitive by default, so both sides are
 * compared folded (NFD, lower case): on a case-sensitive volume that refuses
 * more, never less.
 */
function assertVzPathsOutsideAuthority(
  shares: readonly AgentVmShare[],
  hostPath: (share: AgentVmShare) => string,
  disk: string,
  sessionDir: string,
  folders: VmFolders,
  realpath: (file: string) => string,
): void {
  const fold = (p: string): string => p.normalize("NFD").toLowerCase();
  const real = (p: string): string => {
    try {
      return realpath(p);
    } catch (error) {
      return refuse(`cannot resolve the share folder ${p}: ${(error as Error).message}`);
    }
  };
  const paths = shares.map((share): string => {
    const p = hostPath(share);
    return share.kind === "volume" || (share.kind === "file" && share.readOnly) ? p : real(p);
  });
  const side: ConfineSide = { kind: "session", sessionDir: fold(sessionDir) };
  const folded: VmFolders = { stateDir: fold(folders.stateDir), vmDir: fold(folders.vmDir), proxyDir: fold(folders.proxyDir) };
  assertPathsOutsideAuthority([...paths, disk].map(fold), side, folded);
  assertStateSharesAreRunfreeOwn(paths.map(fold), side, folded);
}

/** A real folder of this user, made 0700 with one mkdir when absent; never repaired. */
function ensurePrivateFolder(dir: string, uid: number): void {
  try {
    fs.mkdirSync(dir, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }
  const stat = fs.lstatSync(dir);
  if (stat.isSymbolicLink() || !stat.isDirectory() || stat.uid !== uid) refuse(`${dir} is not a folder of this user (a link or another file is in its place)`);
}

/** VM-AG-5a: a copy of `source` alone in `dir`, by the inode `lstat` saw; never through a link. */
function copyFileShare(source: string, dir: string, name: string): void {
  const before = fs.lstatSync(source);
  const fd = fs.openSync(source, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  try {
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.nlink !== 1 || opened.dev !== before.dev || opened.ino !== before.ino || opened.size > FILE_SHARE_MAX_BYTES) {
      refuse(`the share source ${source} changed while it was copied`);
    }
    // O_NOFOLLOW covers the last name only: a link in a parent component is refused too.
    let real: string;
    try {
      real = fs.realpathSync(source);
    } catch (error) {
      refuse(`cannot resolve the share source ${source}: ${(error as Error).message}`);
    }
    const target = fs.statSync(real);
    if (real !== source || target.dev !== opened.dev || target.ino !== opened.ino) refuse(`the share source ${source} is reached through a link (its real path is ${real})`);
    const data = fs.readFileSync(fd);
    if (data.length > FILE_SHARE_MAX_BYTES) refuse(`the share source ${source} grew while it was copied`);
    fs.mkdirSync(dir, { mode: 0o700 });
    fs.writeFileSync(path.join(dir, name), data, { flag: "wx", mode: opened.mode & 0o777 });
  } finally {
    fs.closeSync(fd);
  }
}

/** The agent VM on macOS (rf-vz): the QEMU sizes, the image disk, one tag of folders (D31). */
function agentVzSpec(diskPath: string, mode: "rw" | "snapshot", dirs: VzShare["dirs"], dir: string): Omit<VzLaunchSpec, "kernel" | "initrd"> {
  return { kernelArgs: [], memoryMiB: AGENT_VM_MEMORY_MIB, cpus: AGENT_VM_CPUS, disks: [{ path: diskPath, mode }], shares: [{ tag: AGENT_SHARE_TAG, dirs }], transport: { dir } };
}

/** `confined`: an rfconfine waiter whose child is the helper; rf-vz on macOS is projectd's own child. */
type Helper = { readonly child: ChildProcess; readonly argv0: string; readonly confined: boolean; closed: boolean; why?: string; stderr: string };

function track(child: ChildProcess, argv0: string, label: string, confined = true): Helper {
  const helper: Helper = { child, argv0, confined, closed: false, stderr: "" };
  child.stderr?.on("data", (chunk: Buffer) => {
    if (helper.stderr.length < 16 * 1024) helper.stderr += chunk.toString("utf8");
  });
  child.once("close", (code: number | null, signal: NodeJS.Signals | null) => {
    helper.closed = true;
    const detail = helper.stderr.trim();
    helper.why = `${label} exited (${signal ?? `code ${code}`})${detail ? `: ${detail.slice(0, 300)}` : ""}`;
  });
  child.once("error", (error) => {
    helper.closed = true;
    helper.why = `${label} did not start: ${error.message}`;
  });
  return helper;
}

function ended(helper: Helper): Promise<string> {
  if (helper.closed) return Promise.resolve(helper.why ?? "exited");
  return new Promise((resolve) => {
    const done = (): void => resolve(helper.why ?? "exited");
    helper.child.once("close", () => setImmediate(done));
    helper.child.once("error", () => setImmediate(done));
  });
}

export class AgentVmLauncher {
  readonly #d: AgentVmDeps;
  readonly #deadlines: AgentVmDeadlines;

  constructor(deps: AgentVmDeps) {
    this.#d = deps;
    this.#deadlines = { ...AGENT_VM_DEADLINES, ...deps.deadlines };
  }

  /**
   * SessionHooks.launchAgentVm: resolves once the VM is attached; on any
   * failure the VM and its folder are gone first. An abort of
   * `launch.signal` kills the VM at once, whatever step is running.
   */
  async launch(launch: AgentVmLaunch): Promise<AgentVmHandle> {
    const d = this.#d;
    const { disk, shares } = launch.vm;
    const { signal } = launch;
    // Refusals.
    if (signal.aborted) throw new AgentVmLaunchAborted();
    // macOS Apple Silicon takes rf-vz (Intel Macs refused); every other host is QEMU's check.
    if (d.host.platform !== "darwin") assertVmHostSupported(d.host);
    const kind: VmLauncherKind = d.host.platform === "darwin" ? vmLauncherKind(d.host) : "qemu";
    const vzDeps = d.vz ?? DEFAULT_VZ_LAUNCHER_DEPS;
    if (kind === "vz") assertVzSpikeHost(d.host, vzDeps.env, vzDeps.devSwitches);
    const parts = d.parts();
    const volumes = path.join(d.paths.stateDir, VM_VOLUMES_FOLDER);
    const planned = path.join(d.paths.vmDir, sessionVmFolderName(launch.slot, "000000"));
    let qemuParts: Readonly<{ rfconfine: VerifiedVmPart<typeof VM_PART_RFCONFINE>; assetDir: VerifiedVmPart<typeof VM_PART_VIRTIOFSD>; accel: VmAccelerator }> | undefined;
    if (kind === "qemu") {
      const [rfconfine, assetDir, kernel, initrd] = verifyVmParts(parts, [VM_PART_RFCONFINE, VM_PART_VIRTIOFSD, VM_PART_KERNEL, VM_PART_AGENT_INITRD]);
      const accel = d.accel();
      checkSources(disk, shares, d.uid);
      assertRealStateFolder(d.paths);
      // Both helpers' profiles and QEMU's socket paths, checked against a stand-in
      // folder of the same name length before the real one exists.
      const plannedSide: ConfineSide = { kind: "session", sessionDir: planned };
      virtiofsdProfile({ side: plannedSide, folders: projectdVmFolders(d.paths), assetDir, socketDir: path.join(planned, VIRTIOFSD_FOLDER), shares: shares.map((sh) => ({ name: sh.name, hostPath: shareHostPath(sh, planned, volumes), readOnly: sh.readOnly })) });
      qemuProfile({ side: plannedSide, folders: projectdVmFolders(d.paths), accel, bootFiles: [kernel, initrd], roDisks: [disk], socketDirs: [], serverSocketDir: planned, scratchDir: path.join(planned, SESSION_SCRATCH_FOLDER) });
      virtioSerialTransportArgs(planned);
      qemuParts = { rfconfine, assetDir, accel };
    } else {
      const [launcherPath, kernel, initrd] = verifyVmParts(parts, [VM_PART_VZ_LAUNCHER, VM_PART_KERNEL_IMAGE, VM_PART_AGENT_INITRD]);
      checkSources(disk, shares, d.uid);
      assertRealStateFolder(d.paths);
      // rf-vz's whole argv (socket paths within macOS's sun_path, share names, paths), against the stand-in folder.
      const dirs = shares.map((sh) => ({ name: sh.name, path: shareHostPath(sh, planned, volumes), readOnly: sh.readOnly }));
      const clone = vzSessionDiskPath(path.join(planned, SESSION_SCRATCH_FOLDER), 0);
      vzLauncherArgv(launcherPath, { kernel, initrd, ...agentVzSpec(clone, "rw", dirs, planned) });
      // VM-CF-2: what QEMU's and virtiofsd's profiles check on Linux.
      assertVzPathsOutsideAuthority(shares, (sh) => shareHostPath(sh, planned, volumes), clone, planned, projectdVmFolders(d.paths), d.realpath ?? fs.realpathSync.native);
    }

    // Side effects.
    if (shares.some((s) => s.kind === "volume")) ensurePrivateFolder(volumes, d.uid);
    for (const s of shares) if (s.kind === "volume") ensurePrivateFolder(path.join(volumes, s.source), d.uid);
    const folder = d.folders.claim(launch.slot);
    const side: ConfineSide = { kind: "session", sessionDir: folder.path };
    const helpers: Helper[] = [];
    let attached: AttachedAgentVm | undefined;
    let killing: Promise<void> | undefined;
    let stopReason: string | undefined;
    // Rejects once the launch is aborted or the VM is killed (a mux violation during the attach).
    let onStopped: (error: Error) => void = () => {};
    const abortedOrKilled = new Promise<never>((_, reject) => (onStopped = reject));
    abortedOrKilled.catch(() => undefined);
    const kill = (why?: string): Promise<void> => {
      stopReason ??= why;
      killing ??= this.#kill(folder, helpers, () => attached?.close());
      onStopped(new Error(stopReason ?? "the agent VM was stopped while it started"));
      return killing;
    };
    // The session ended while this runs: kill now, not once the launch settles.
    const onAbort = (): void => {
      onStopped(new AgentVmLaunchAborted());
      void kill("the session ended while its VM was starting");
    };
    signal.addEventListener("abort", onAbort, { once: true });
    const aborted = (): void => {
      if (signal.aborted) throw new AgentVmLaunchAborted();
    };
    try {
      const served = shares.map((s) => {
        const hostPath = shareHostPath(s, folder.path, volumes);
        // The file's name inside the share: the copy is named like its target, the read-write file keeps its own name.
        const file = guestShareFile(s);
        if (s.kind === "file" && s.readOnly) copyFileShare(s.source, hostPath, file as string);
        return Object.freeze({ name: s.name, hostPath, readOnly: s.readOnly, target: s.target, kind: s.kind, ...(file === undefined ? {} : { file }) });
      });
      d.folders.check(folder);
      aborted();

      let vm: LaunchedAgentVm;
      if (qemuParts === undefined) {
        // macOS: rf-vz alone, as projectd's tracked child (D30).
        let vzChild: ChildProcess | undefined;
        const started = new VzLauncher({
          ...vzDeps,
          host: d.host,
          spawn: (argv) => {
            vzChild = d.children.spawnArgv(argv, ["ignore", "pipe", "pipe"]);
            return vzChild;
          },
        }).start({
          parts,
          kernel: VM_PART_KERNEL_IMAGE,
          initrd: VM_PART_AGENT_INITRD,
          consolePath: path.join(folder.path, SESSION_CONSOLE_FILE),
          // VM-AG-1 (M1): the image's per-session APFS clone, in this session's folder.
          scratchDir: path.join(folder.path, SESSION_SCRATCH_FOLDER),
          ...agentVzSpec(disk, "snapshot", served.map(({ name, hostPath, readOnly }) => ({ name, path: hostPath, readOnly })), folder.path),
        });
        const rfVz = track(vzChild as ChildProcess, VM_PART_VZ_LAUNCHER, "rf-vz", false);
        helpers.push(rfVz);
        vm = Object.freeze({
          folder,
          side,
          shares: Object.freeze(served),
          console: () => ({ proof: started.console.proof, proofLine: started.console.proofLine }),
          launcher: "vz",
          qemuWaiterPid: -1,
          virtiofsdWaiterPid: -1,
          virtiofsdArgv0: "",
          exited: ended(rfVz),
          kill: (why: string) => kill(why),
        });
      } else {
        const { rfconfine, assetDir, accel } = qemuParts;
        // virtiofsd first: QEMU connects to its socket at start.
        const fsSocket = path.join(folder.path, VIRTIOFSD_SOCKET);
        const fsProfile = virtiofsdProfile({ side, folders: projectdVmFolders(d.paths), assetDir, socketDir: path.join(folder.path, VIRTIOFSD_FOLDER), shares: served.map(({ name, hostPath, readOnly }) => ({ name, hostPath, readOnly })) });
        const fsCommand = virtiofsdArgv({ assetDir, socketPath: fsSocket });
        const virtiofsd = track(d.children.spawnConfined({ rfconfine, profile: fsProfile, command: fsCommand }), fsCommand[0] as string, "virtiofsd");
        helpers.push(virtiofsd);
        await this.#until("virtiofsd's socket", () => {
          aborted();
          if (virtiofsd.closed) throw new Error(virtiofsd.why ?? "virtiofsd exited");
          return d.isSocket(fsSocket) || undefined;
        });
        aborted();

        let qemuChild: ChildProcess | undefined;
        const started = startQemu(
          {
            side,
            folders: projectdVmFolders(d.paths),
            assets: { parts, kernel: VM_PART_KERNEL, initrd: VM_PART_AGENT_INITRD, rfconfine: VM_PART_RFCONFINE },
            consolePath: path.join(folder.path, SESSION_CONSOLE_FILE),
            // virtiofsd's socket is in the session folder, QEMU's own transport folder.
            socketDirs: [],
            accel,
            memoryMiB: AGENT_VM_MEMORY_MIB,
            cpus: AGENT_VM_CPUS,
            disks: [{ id: "image", path: disk, mode: "snapshot" }],
            shares: [{ tag: AGENT_SHARE_TAG, socketPath: fsSocket }],
            kernelArgs: [],
            transport: { dir: folder.path },
            // VM-AG-1 (M1): the snapshot layer on host disk, in this session's folder, not in a RAM tmpfs.
            scratchDir: path.join(folder.path, SESSION_SCRATCH_FOLDER),
          },
          {
            ...DEFAULT_QEMU_START_DEPS,
            host: d.host,
            parentPid: d.parentPid,
            consoleFile: DEFAULT_CONSOLE_FILE_DEPS,
            spawn: (argv) => {
              qemuChild = d.children.spawnArgv(argv, ["ignore", "pipe", "pipe"]);
              return qemuChild;
            },
          },
        );
        const qemu = track(qemuChild as ChildProcess, QEMU_BINARY, "QEMU");
        helpers.push(qemu);
        const exited = Promise.race([ended(qemu), ended(virtiofsd)]);
        vm = Object.freeze({
          folder,
          side,
          shares: Object.freeze(served),
          console: () => ({ proof: started.console.proof, proofLine: started.console.proofLine }),
          qemuWaiterPid: qemu.child.pid ?? -1,
          virtiofsdWaiterPid: virtiofsd.child.pid ?? -1,
          virtiofsdArgv0: virtiofsd.argv0,
          exited,
          kill: (why: string) => kill(why),
        });
      }
      // The attach honours the signal too; the race keeps an abort from waiting on it either way.
      const attaching = d.attach(vm, launch);
      attaching.then(
        (late) => {
          if (killing !== undefined) late.close();
        },
        () => undefined,
      );
      attached = await Promise.race([attaching, abortedOrKilled]);
      aborted();
      if (killing !== undefined) throw new Error(stopReason ?? "the agent VM was stopped while it started");
      d.log(`agent VM ${folder.name} started: ${served.length} share(s), ${AGENT_VM_MEMORY_MIB} MiB, ${AGENT_VM_CPUS} vCPUs`);
      const ready = attached;
      return Object.freeze({
        openCtl: (service: number) => ready.openCtl(service),
        kill: () => kill(),
        // Killed or ended by itself: the folder is gone once this settles.
        exited: vm.exited.then(async (why) => {
          await kill();
          return stopReason ?? why;
        }),
      });
    } catch (error) {
      await kill();
      throw error;
    } finally {
      signal.removeEventListener("abort", onAbort);
    }
  }

  async #kill(folder: SessionFolder, helpers: readonly Helper[], closeMuxes: () => void): Promise<void> {
    const d = this.#d;
    try {
      closeMuxes();
    } catch (error) {
      d.log(`agent VM ${folder.name}: closing its muxes failed: ${(error as Error).message}`);
    }
    const pids: number[] = [];
    for (const h of helpers) {
      if (h.closed) continue;
      // The helper is the waiter's child, with its own parent-death target (projectd): kill both.
      const pid = !h.confined || h.child.pid === undefined ? undefined : d.helperPid(h.child.pid, h.argv0);
      for (const p of [pid, h.child.pid]) if (p !== undefined) d.kill(p);
      // The waiter is watched by its close event; the helper, reparented once its waiter dies, by pid.
      if (pid !== undefined) pids.push(pid);
    }
    const gone = (): boolean => helpers.every((h) => h.closed) && pids.every((p) => !d.alive(p));
    const end = d.now() + this.#deadlines.exitMs;
    while (!gone() && d.now() < end) await d.sleep(POLL_MS);
    if (gone()) {
      d.folders.release(folder);
      d.folders.gc();
      return;
    }
    // A helper that outlived SIGKILL (stuck in the kernel) may still finish a
    // file operation in a share, a link swapped in included; walking the
    // folder now could follow it. The folder stays live, so no gc walks it
    // either, until every helper is gone; if that never happens, the next
    // daemon's start sweep removes it (VM-PD-6).
    d.log(`agent VM ${folder.name}: a helper outlived its kill; its folder stays until it is gone`);
    void (async () => {
      while (!gone()) await d.sleep(STUCK_POLL_MS);
      d.folders.release(folder);
      d.folders.gc();
    })();
  }

  async #until<T>(what: string, check: () => T | undefined): Promise<T> {
    const end = this.#d.now() + this.#deadlines.socketMs;
    for (;;) {
      const value = check();
      if (value !== undefined) return value;
      if (this.#d.now() >= end) throw new Error(`timed out after ${this.#deadlines.socketMs} ms waiting for ${what}`);
      await this.#d.sleep(POLL_MS);
    }
  }
}

/**
 * Production side effects: parts next to the installed runfree (hashed before
 * each launch, VM-AST-3), KVM only (D27; the daemon's env is allowlisted, so
 * `RUNFREE_VM_ACCEL` never reaches it), helpers as projectd's children under
 * `rfconfine run <projectd pid>`, the real boot proof, netns proof, muxes
 * and QMP (`defaultAgentVmAttachDeps`).
 */
export function defaultAgentVmDeps(
  o: Readonly<{ paths: ProjectdPaths; uid: number; children: ProjectdChildren; log(line: string): void; execPath?: string; manifest?: VmPartsManifest | null; attach?: AgentVmAttach; deadlines?: Partial<AgentVmDeadlines> }>,
): AgentVmDeps {
  const manifest = o.manifest === undefined ? VM_PARTS_MANIFEST : o.manifest;
  const execPath = o.execPath ?? process.execPath;
  return {
    paths: o.paths,
    uid: o.uid,
    host: CURRENT_VM_HOST,
    parentPid: process.pid,
    folders: new SessionFolders(o.paths.vmDir, { uid: o.uid, randomBytes: (n) => randomBytes(n), log: o.log }),
    children: o.children,
    parts: () => locateVmParts(manifest, execPath),
    accel: () => chooseAccelerator({ env: {}, canOpenKvm: () => canOpenKvmDevice() }),
    helperPid: (waiter, argv0) => confinedHelperPid(waiter, argv0),
    kill: (pid) => {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // Gone already.
      }
    },
    alive: (pid) => processAlive(pid),
    isSocket: (file) => {
      try {
        return fs.lstatSync(file).isSocket();
      } catch {
        return false;
      }
    },
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    now: () => Date.now(),
    attach: o.attach ?? createAgentVmAttach(defaultAgentVmAttachDeps(o.log)),
    log: o.log,
    ...(o.deadlines === undefined ? {} : { deadlines: o.deadlines }),
  };
}
