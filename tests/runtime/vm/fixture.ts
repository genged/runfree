// Host fixture for the VM live suite (`make test-runtime-vm`; plan WP1.6,
// spec §16 VM-T-1, VM-T-4).
//
// Boots a real agent VM through the production pieces, in production order:
//
//   assertVmHostSupported ─▶ chooseAccelerator (KVM only; TCG is deferred, D27)
//     ─▶ locateVmParts / verifyVmParts (compiled-in manifest, SEC-18)
//     ─▶ ensureVmFolder (socket budget, 0700 vm/) ─▶ virtiofsd under rfconfine (virtiofsdProfile, exact argv)
//     ─▶ startQemu (qemuProfile, exact QEMU argv, BootConsole)
//     ─▶ boot proof: first `[init]` line of this boot (VM-AG-4, SEC-9)
//     ─▶ netns proof of the real QEMU and virtiofsd pids (VM-CF-3)
//     ─▶ HostMux on `rf.ctl` and `rf.net` (VM-MX-7) ─▶ exec client (§8)
//
// `bootProxy` boots the proxy VM the same way from the shipped image
// (WP2.8), up to vm-entry's control receiver; its lifecycle is WP2.4.
//
// Test-only glue, standing in for code later phases build (projectd, WP2/3):
//   - the proxy and session folders, made here with the modes projectd will
//     use (the `vm/` folder itself is made by projectd's real `ensureVmFolder`);
//   - the spawn of virtiofsd and the order of the steps above (projectd's
//     `addSession`, D30);
//   - the agent image: a small ext4 made with `mkfs.ext4 -d` (the converter
//     is WP2.2), holding a hostile `/init` and `/sbin/init` (SEC-7) and the
//     static test tools (`probe`, `guest_mux_open`, `guest_bridge_kill`);
//   - stand-in listeners on `projectd.sock`, the proxy folder sockets and a
//     second session's `ctl`, so the S1 negatives have a live target;
//   - an install prefix copied from `dist/vm-parts` (`make vm-parts`), so a
//     test can tamper with its own copy;
//   - in the image, a stand-in session entry and agent (`STAND_IN_*`) and
//     `/bin` links to Runfree's busybox for the applets the active-session
//     inspector calls (WP3.3; the real entry and agents are WP3.4's).
//
// Every wait waits on a fact (a socket file, a console proof, a pid, a mux
// state) with a deadline that only bounds a lost run (plan §2, VM-T-6).
// Teardown kills every helper by pid and waits for /proc to drop it; the
// leak check after each file finds no process and no file under the root.

import childProcess, { type ChildProcess } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";

import { assertVmHostSupported } from "../../../packages/cli/src/vm/host-support.ts";
import { canOpenKvmDevice, chooseAccelerator, type VmAccelerator } from "../../../packages/cli/src/vm/accel.ts";
import {
  locateVmParts,
  verifyVmParts,
  VM_PART_AGENT_INITRD,
  VM_PART_KERNEL,
  VM_PART_PROXY_IMAGE,
  VM_PART_RFCONFINE,
  VM_PART_VIRTIOFSD,
  type VmParts,
  type VmPartsManifest,
} from "../../../packages/cli/src/vm/assets.ts";
import { type ConfineProfile, type ConfineShare, type ConfineSide, confineArgv, QEMU_BINARY, qemuProfile, virtiofsdProfile, type VmFolders } from "../../../packages/cli/src/vm/confine.ts";
import { type BootConsole, DEFAULT_CONSOLE_FILE_DEPS } from "../../../packages/cli/src/vm/console.ts";
import { captureExec, type CapturedExec, type ExecRequest } from "../../../packages/cli/src/vm/exec-client.ts";
import { HostMux, type HostMuxOptions, type MuxStream } from "../../../packages/cli/src/vm/mux.ts";
import { proveEmptyNetns } from "../../../packages/cli/src/vm/netns-proof.ts";
import { VM_PARTS_MANIFEST } from "../../../packages/cli/src/vm/parts-manifest.generated.ts";
import { DEFAULT_QEMU_START_DEPS, muxSocketPath, PROXY_VM_KERNEL_ARG, startQemu, type QemuChild } from "../../../packages/cli/src/vm/qemu.ts";
import { ensureVmFolder, projectdPathsForVmDir } from "../../../packages/cli/src/vm/projectd/state.ts";
import { PROJECTD_SOCKET, PROXY_VM_FOLDER, sessionVmFolderName, VIRTIOFSD_FOLDER, VIRTIOFSD_SOCKET } from "../../../packages/cli/src/vm/sockets.ts";
import { virtiofsdArgv } from "../../../packages/cli/src/vm/virtiofs.ts";

import { shortTmpRoot } from "../../support/short-tmp.ts";

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
/**
 * Prefix of every fixture root; the leak check matches on it. It names this
 * run: each file runs in a fork of the one Vitest process (`pool: "forks"`),
 * so the parent pid is shared by every file of a run and by no other run. A
 * second suite running at the same time (another checkout, another agent)
 * then neither trips this run's leak check nor is tripped by it.
 */
export const VM_FIXTURE_PREFIX = `rfvm-${process.ppid}-`;
/** Production sizes (VM-AG-10). */
export const AGENT_VM_MEMORY_MIB = 2048;
export const AGENT_VM_CPUS = 2;
/** VM-PX-13 starting values. */
export const PROXY_VM_MEMORY_MIB = 1024;
export const PROXY_VM_CPUS = 2;
/** The guest's busybox, copied to its tmpfs by the initramfs (VM-AG-2). */
export const GUEST_BUSYBOX = "/run/rf/busybox";
export const GUEST_PATH = "/run/rf";
export const AGENT_UID = 1000;
/** The virtiofs tag the fixture's QEMU exposes; the guest mounts it as root (VM-AG-7). */
export const SHARE_TAG = "share";
/** Hostile image init scripts print this; it must never reach the console (SEC-7). */
export const HOSTILE_INIT_MARKER = "RFVM-HOSTILE-IMAGE-INIT-RAN";

const CRATES_TARGET = path.join(REPO_ROOT, "packages/vm-runtime/crates/target/debug/examples");
/** Static test tools (`cargo build --examples`), not parts. */
export const PROBE = path.join(CRATES_TARGET, "probe");
export const GUEST_MUX_OPEN = path.join(CRATES_TARGET, "guest_mux_open");
export const GUEST_BRIDGE_KILL = path.join(CRATES_TARGET, "guest_bridge_kill");

const BOOT_DEADLINE_MS = 60_000;
const STEP_DEADLINE_MS = 20_000;
const POLL_MS = 20;

// ------------------------------------------------------------ waits

export async function waitFor<T>(what: string, check: () => T | undefined | false, deadlineMs = STEP_DEADLINE_MS): Promise<T> {
  const end = Date.now() + deadlineMs;
  for (;;) {
    const value = check();
    if (value !== undefined && value !== false) return value;
    if (Date.now() > end) throw new Error(`timed out after ${deadlineMs} ms waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, POLL_MS));
  }
}

/** `waitFor` with an async check (each check may itself be a guest exec). */
export async function waitForAsync<T>(what: string, check: () => Promise<T | undefined | false>, deadlineMs = STEP_DEADLINE_MS): Promise<T> {
  const end = Date.now() + deadlineMs;
  for (;;) {
    const value = await check();
    if (value !== undefined && value !== false) return value;
    if (Date.now() > end) throw new Error(`timed out after ${deadlineMs} ms waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, POLL_MS));
  }
}

// ------------------------------------------------------------ host processes
//
// Linux reads /proc; macOS has none, so the same four questions go to `ps`.
// Everything above them (leak checks, the CLI fixture) is one code path.

const HOST_HAS_PROC = process.platform === "linux";

/** One `ps` column of one process, or of every process (`pid` undefined) as `pid value` lines. */
function ps(column: string, pid?: number): string | undefined {
  const args = pid === undefined ? ["-axww", "-o", "pid=", "-o", `${column}=`] : ["-ww", "-o", `${column}=`, "-p", String(pid)];
  const r = childProcess.spawnSync("/bin/ps", args, { encoding: "utf8", env: { LC_ALL: "C" }, maxBuffer: 64 * 1024 * 1024 });
  return r.status === 0 ? r.stdout : undefined;
}

function psTable(column: string): Array<readonly [number, string]> {
  const rows: Array<readonly [number, string]> = [];
  for (const line of (ps(column) ?? "").split("\n")) {
    const m = /^\s*(\d+)\s+(.*)$/.exec(line);
    if (m !== null) rows.push([Number(m[1]), m[2] as string]);
  }
  return rows;
}

export function processAlive(pid: number): boolean {
  // A zombie still has a process entry; it is gone for our purposes.
  if (!HOST_HAS_PROC) {
    const state = ps("stat", pid)?.trim();
    return state !== undefined && state !== "" && !state.startsWith("Z");
  }
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    return stat.slice(stat.lastIndexOf(")") + 2, stat.lastIndexOf(")") + 3) !== "Z";
  } catch {
    return false;
  }
}

/** The arguments of `pid`. On macOS `ps` joins them with spaces, so an argument that holds a space comes back split. */
export function cmdline(pid: number): string[] | undefined {
  if (!HOST_HAS_PROC) {
    const args = ps("args", pid)?.trim();
    return args === undefined || args === "" ? undefined : args.split(/\s+/);
  }
  try {
    return fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0").slice(0, -1);
  } catch {
    return undefined;
  }
}

/** The pids of the direct children of `pid` (all threads). */
export function childPids(pid: number): number[] {
  if (!HOST_HAS_PROC) return psTable("ppid").filter(([, parent]) => Number(parent) === pid).map(([child]) => child);
  const out: number[] = [];
  let tasks: string[];
  try {
    tasks = fs.readdirSync(`/proc/${pid}/task`);
  } catch {
    return out;
  }
  for (const tid of tasks) {
    try {
      for (const c of fs.readFileSync(`/proc/${pid}/task/${tid}/children`, "utf8").trim().split(/\s+/)) if (c !== "") out.push(Number(c));
    } catch {
      // The task ended.
    }
  }
  return out;
}

/**
 * Every live process with an argument, or a QEMU `key=value,...` option
 * value, that starts with the path `prefix`: every helper the fixture starts
 * names a file under its root that way. A shell whose script text merely
 * mentions the path does not match.
 */
export function processesMentioning(prefix: string): number[] {
  const names = (args: readonly string[]): boolean => args.some((a) => a.split(/[,=]/).some((token) => token.startsWith(prefix)));
  const found: number[] = [];
  if (!HOST_HAS_PROC) {
    // One `ps` for all: a zombie shows as `(name)` with no arguments, so it never matches.
    for (const [pid, args] of psTable("args")) if (pid !== process.pid && names(args.split(/\s+/))) found.push(pid);
    return found;
  }
  for (const entry of fs.readdirSync("/proc")) {
    if (!/^[0-9]+$/.test(entry)) continue;
    const pid = Number(entry);
    if (pid === process.pid) continue;
    if (cmdline(pid) !== undefined && names(cmdline(pid) as string[]) && processAlive(pid)) found.push(pid);
  }
  return found;
}

// ------------------------------------------------------------ parts

/**
 * The manifest `make vm-parts` compiled in. The committed module is `null`
 * (a build without parts); the suite refuses then, naming the target.
 */
export function devPartsManifest(): VmPartsManifest {
  if (VM_PARTS_MANIFEST === null) {
    throw new Error("this tree carries no VM parts manifest: run `make vm-parts` (or `make test-runtime-vm`, which runs it) first");
  }
  return VM_PARTS_MANIFEST;
}

/**
 * The parts folder the compiled-in manifest names: `make vm-parts`'s on
 * Linux; on macOS the folder `make test-runtime-vm-mac` was given
 * (RUNFREE_VM_PARTS_DIR: the darwin-arm64 parts with rf-vz added).
 */
export function devPartsDir(manifest: VmPartsManifest = devPartsManifest()): string {
  if (process.platform === "darwin") {
    const dir = process.env.RUNFREE_VM_PARTS_DIR;
    if (dir === undefined || dir === "") throw new Error("set RUNFREE_VM_PARTS_DIR to the darwin-arm64 parts folder (make test-runtime-vm-mac)");
    if (path.basename(path.resolve(dir)) !== manifest.version) throw new Error(`RUNFREE_VM_PARTS_DIR (${dir}) is not the version ${manifest.version} folder the compiled-in parts manifest names`);
    return path.resolve(dir);
  }
  return path.join(REPO_ROOT, "dist/vm-parts/libexec/runfree", manifest.version);
}

/** Where fixture roots are made: the temp folder, or a short one when it is too long for the VM socket paths (macOS). */
export function fixtureTmpRoot(): string {
  return shortTmpRoot();
}

/** A fresh install prefix (`<prefix>/bin/runfree`, `<prefix>/libexec/runfree/<ver>/`) holding a copy of the dev parts. */
export function installParts(prefix: string, manifest: VmPartsManifest = devPartsManifest()): string {
  const bin = path.join(prefix, "bin");
  fs.mkdirSync(bin, { recursive: true, mode: 0o755 });
  fs.writeFileSync(path.join(bin, "runfree"), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
  const dest = path.join(prefix, "libexec/runfree", manifest.version);
  fs.rmSync(dest, { recursive: true, force: true });
  fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o755 });
  fs.cpSync(devPartsDir(manifest), dest, { recursive: true });
  childProcess.execFileSync("chmod", ["-R", "go-w", prefix]);
  return path.join(bin, "runfree");
}

// ------------------------------------------------------------ image

/**
 * Stand-in for `/usr/local/libexec/runfree/session-entry` (the real one waits
 * for the proxy's readiness answer; WP3.4 runs it): `[--stdin-file F] agent
 * args...`, the prompt file as the agent's stdin, as the real entry's final
 * `exec` does.
 */
export const STAND_IN_SESSION_ENTRY = `#!${GUEST_BUSYBOX} sh
if [ "$1" = --stdin-file ]; then f=$2; shift 2; exec "$@" < "$f"; fi
exec "$@"
`;

/**
 * Stand-in agent, `/rftest/agent MODE`. Prints `started` once running.
 *   info     id, tty, cwd, RUNFREE_SESSION_ID; exit 7
 *   cat      stdin to stdout, `err` to stderr; exit 5
 *   show F   prints F; exit 0
 *   write F  appends `agent-write` to F; prints the result of a write to ~/.gitconfig; exit 0
 *   term D   on SIGTERM writes D/got-term and exits 143; else waits
 *   ignore   ignores SIGTERM and waits
 *   wait     waits
 */
export const STAND_IN_AGENT = `#!${GUEST_BUSYBOX} sh
B=${GUEST_BUSYBOX}
mode=$1
case $mode in
  term) trap "echo got-term > $2/got-term; exit 143" TERM ;;
  ignore) trap "" TERM ;;
esac
echo started
case $mode in
  info) echo "id=$($B id -u):$($B id -g) tty=$($B tty) cwd=$($B pwd) sid=$RUNFREE_SESSION_ID"; exit 7 ;;
  cat) $B cat; echo err >&2; exit 5 ;;
  show) $B cat "$2"; exit 0 ;;
  write) echo agent-write >> "$2" && echo wrote; echo x >> "$HOME/.gitconfig" 2>/dev/null && echo gitconfig-writable || echo gitconfig-readonly; exit 0 ;;
esac
while :; do $B sleep 0.1; done
`;

export type ImageOptions = Readonly<{ hostileInit?: boolean }>;

/**
 * The agent image: an ext4 disk with the mount points init needs, a hostile
 * `/init` and `/sbin/init` (they print the marker if anything ever runs
 * them), and the static test tools under `/rftest`. Booted `snapshot=on`.
 */
export function makeAgentImage(file: string, work: string, size = "64M", tools: readonly string[] = [PROBE, GUEST_MUX_OPEN, GUEST_BRIDGE_KILL]): void {
  const tree = path.join(work, "image-tree");
  agentImageTree(tree, tools);
  fs.rmSync(file, { force: true });
  const r = childProcess.spawnSync("mkfs.ext4", ["-q", "-F", "-E", "root_owner=0:0", "-d", tree, file, size], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`mkfs.ext4 failed: ${r.stderr}`);
  fs.rmSync(tree, { recursive: true, force: true });
}

/**
 * The agent image's file tree, before it becomes an ext4 disk: the one
 * content of both hosts' test images. The Linux suite formats it with the
 * host's mkfs.ext4 (`makeAgentImage`); the macOS suite's image is formatted
 * in the parts Dockerfile, which adds the arm64 tools (scripts/vm-test-image.ts).
 */
export function agentImageTree(tree: string, tools: readonly string[]): void {
  fs.rmSync(tree, { recursive: true, force: true });
  for (const d of ["run", "proc", "sys", "dev", "tmp", "sbin", "rftest", "mnt", "home/agent"]) fs.mkdirSync(path.join(tree, d), { recursive: true });
  fs.chmodSync(path.join(tree, "tmp"), 0o1777);
  // Every console device either guest has (x86-64 ttyS0, arm64 VZ hvc0); exit 0 whichever is missing.
  const hostile = `#!${GUEST_BUSYBOX} sh\nfor c in /dev/console /dev/ttyS0 /dev/hvc0; do [ -c "$c" ] && echo ${HOSTILE_INIT_MARKER} > "$c"; done\nexit 0\n`;
  fs.writeFileSync(path.join(tree, "init"), hostile, { mode: 0o755 });
  fs.writeFileSync(path.join(tree, "sbin/init"), hostile, { mode: 0o755 });
  fs.writeFileSync(path.join(tree, "rftest/not-executable"), "#!/run/rf/busybox sh\necho never\n", { mode: 0o644 });
  // Test-only stand-ins for the base image's session entry and an agent (WP3.3 live), and the
  // applets `inspect-active-sessions.sh` calls by name, as links to Runfree's busybox.
  fs.mkdirSync(path.join(tree, "usr/local/libexec/runfree"), { recursive: true });
  fs.writeFileSync(path.join(tree, "usr/local/libexec/runfree/session-entry"), STAND_IN_SESSION_ENTRY, { mode: 0o755 });
  fs.writeFileSync(path.join(tree, "rftest/agent"), STAND_IN_AGENT, { mode: 0o755 });
  fs.mkdirSync(path.join(tree, "bin"));
  for (const applet of ["sh", "readlink", "tr", "cat", "sed", "head", "sleep"]) fs.symlinkSync(GUEST_BUSYBOX, path.join(tree, "bin", applet));
  for (const tool of tools) {
    if (!fs.existsSync(tool)) throw new Error(`${tool} is missing: run \`cargo build --locked --examples\` in packages/vm-runtime/crates (make test-runtime-vm does)`);
    fs.copyFileSync(tool, path.join(tree, "rftest", path.basename(tool)));
    fs.chmodSync(path.join(tree, "rftest", path.basename(tool)), 0o755);
  }
}

// ------------------------------------------------------------ helpers

/** One confined helper as spawned: the rfconfine waiter, and the real helper (its one child). */
export type Helper = {
  readonly name: string;
  readonly waiter: ChildProcess | QemuChild;
  readonly waiterPid: number;
  stderr: string;
  exited: boolean;
  exitCode: number | null;
  /** Host pid of the helper itself (QEMU or virtiofsd), once rfconfine forked it. */
  helperPid?: number;
};

// `close`: the exit status and every stdio byte (the console tail) are in.
function trackExit(h: Helper): void {
  h.waiter.once("close", (code: number | null, signal: NodeJS.Signals | null) => {
    h.exited = true;
    h.exitCode = code ?? (signal === null ? null : 128 + (os.constants.signals[signal] ?? 0));
  });
}

function collectStderr(h: Helper, child: ChildProcess): void {
  child.stderr?.on("data", (chunk: Buffer) => {
    if (h.stderr.length < 64 * 1024) h.stderr += chunk.toString("utf8");
  });
}

/** Waits until the rfconfine waiter forked its helper and the helper exec'd `argv0`. */
async function helperPid(h: Helper, argv0: string): Promise<number> {
  return waitFor(`${h.name} to exec ${argv0} under rfconfine`, () => {
    if (h.exited) throw new Error(`${h.name} exited (${h.exitCode}) before it started: ${h.stderr}`);
    for (const pid of childPids(h.waiterPid)) if (cmdline(pid)?.[0] === argv0) return pid;
    return undefined;
  });
}

async function killHelper(h: Helper | undefined): Promise<void> {
  if (h === undefined) return;
  const pids = [h.waiterPid, ...(h.helperPid === undefined ? [] : [h.helperPid])];
  for (const pid of pids) {
    try {
      process.kill(pid, "SIGKILL");
    } catch {
      // Already gone.
    }
  }
  await waitFor(`${h.name} (pids ${pids.join(", ")}) to be gone`, () => pids.every((p) => !processAlive(p)));
}

// ------------------------------------------------------------ fixture

export type BootOptions = Readonly<{
  /** Fail-only kernel test args (`rftest=breaklock`). */
  kernelArgs?: readonly string[];
  /** Pre-seeds the console path with this text before the boot (SEC-9 stale line). */
  staleConsole?: string;
  /** Planned shares (D31); default: none. */
  shares?: readonly ConfineShare[];
  /** The image disk, attached `snapshot=on`; default: the fixture's agent image. */
  disk?: string;
  /** Wait for `[init] LOCKED`, the netns proofs and both muxes; default true. */
  ready?: boolean;
  /** The agent rf.net mux's guest-open handler (the relay in production); default: reset. */
  onNetOpen?: (stream: MuxStream) => void;
  /** The agent rf.ctl mux's guest-open handler; the VM-MX-7 table allows none, so it must never run. */
  onCtlOpen?: (stream: MuxStream) => void;
  /** Every guest open a host mux refused (the guest got RST). */
  onRefused?: (port: "rf.ctl" | "rf.net", verdict: Parameters<NonNullable<HostMuxOptions["onRefused"]>>[0], service: number) => void;
}>;

export type AgentVm = {
  readonly slot: number;
  readonly sessionDir: string;
  readonly consolePath: string;
  readonly console: BootConsole;
  readonly qemu: Helper;
  readonly virtiofsd: Helper;
  readonly side: ConfineSide;
  ctl?: HostMux;
  netMux?: HostMux;
  readonly violations: Error[];
  /** The console file's text so far. */
  consoleText(): string;
  /** A host-opened exec stream on `rf.ctl`. */
  openExec(): MuxStream;
  /** Runs one command, captured (1 MiB, time-limited). */
  exec(argv: readonly string[], options?: Partial<ExecRequest> & { stdin?: string; timeoutMs?: number }): Promise<CapturedExec>;
  /** `busybox sh -c script`. */
  sh(script: string, options?: Partial<ExecRequest> & { stdin?: string; timeoutMs?: number }): Promise<CapturedExec>;
  stop(): Promise<void>;
};

/**
 * A proxy VM booted from the shipped image (WP2.8): kernel, shared
 * initramfs with `rf.role=proxy`, `proxy.squashfs` read-only. The control
 * client and the boot order of WP2.4 are not here: only what reaches
 * vm-entry's control receiver.
 */
export type ProxyVm = {
  readonly consolePath: string;
  readonly console: BootConsole;
  readonly qemu: Helper;
  ctl?: HostMux;
  net?: HostMux;
  readonly violations: Error[];
  consoleText(): string;
  /** One control request (JSON line) on a fresh control stream; resolves with the reply line, parsed. */
  control(request: Readonly<Record<string, unknown>>): Promise<Record<string, unknown>>;
  stop(): Promise<void>;
};

export class VmFixture {
  readonly root: string;
  readonly prefix: string;
  readonly execPath: string;
  readonly manifest: VmPartsManifest;
  readonly folders: VmFolders;
  readonly imagePath: string;
  readonly accel: VmAccelerator;
  readonly vms = new Set<AgentVm>();
  readonly proxies = new Set<ProxyVm>();
  /** Which helpers each boot spawned, in order (`virtiofsd`, `qemu`): the "refused before spawn" record. */
  readonly spawned: ("virtiofsd" | "qemu")[] = [];
  readonly #servers: net.Server[] = [];
  #boots = 0;
  readonly #exitHook = (): void => this.#killAllSync();

  private constructor(root: string) {
    this.root = root;
    this.manifest = devPartsManifest();
    assertVmHostSupported();
    this.accel = chooseAccelerator({ env: {}, canOpenKvm: () => canOpenKvmDevice() });
    this.prefix = path.join(root, "prefix");
    this.execPath = installParts(this.prefix, this.manifest);
    const stateDir = path.join(root, "state");
    const vmDir = path.join(stateDir, "vm");
    this.folders = { stateDir, vmDir, proxyDir: path.join(vmDir, PROXY_VM_FOLDER) };
    // The real projectd folder step: socket budget, then a checked 0700 vm/ (SEC-12).
    ensureVmFolder(projectdPathsForVmDir(stateDir, vmDir));
    fs.mkdirSync(this.folders.proxyDir, { mode: 0o700 });
    fs.mkdirSync(path.join(root, "logs"), { mode: 0o700 });
    this.imagePath = path.join(root, "image", "agent.ext4");
    fs.mkdirSync(path.dirname(this.imagePath), { mode: 0o755 });
    makeAgentImage(this.imagePath, root);
    process.once("exit", this.#exitHook);
  }

  static create(): VmFixture {
    const root = fs.mkdtempSync(path.join(fixtureTmpRoot(), VM_FIXTURE_PREFIX));
    try {
      return new VmFixture(root);
    } catch (error) {
      fs.rmSync(root, { recursive: true, force: true });
      throw error;
    }
  }

  /** Located parts of this fixture's install prefix (the real `locateVmParts`). */
  parts(): VmParts {
    return locateVmParts(this.manifest, this.execPath);
  }

  /** Fresh share folders under the fixture root (never inside `vm/`). */
  makeShares(specs: readonly { name: string; readOnly: boolean }[]): ConfineShare[] {
    const base = path.join(this.root, "shares");
    fs.mkdirSync(base, { recursive: true, mode: 0o755 });
    return specs.map(({ name, readOnly }) => {
      const hostPath = path.join(base, name);
      fs.mkdirSync(hostPath, { recursive: true, mode: 0o755 });
      return { name, hostPath, readOnly };
    });
  }

  /** A stand-in listener (S1 negatives). Records every connection it accepts. */
  async listen(socketPath: string): Promise<{ accepted: number }> {
    fs.mkdirSync(path.dirname(socketPath), { recursive: true, mode: 0o700 });
    const record = { accepted: 0 };
    const server = net.createServer((socket) => {
      record.accepted += 1;
      socket.destroy();
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(socketPath, resolve);
    });
    this.#servers.push(server);
    return record;
  }

  /** The slot of the latest boot. */
  get lastSlot(): number {
    return this.#boots;
  }

  sessionDirFor(slot: number): string {
    return path.join(this.folders.vmDir, sessionVmFolderName(slot, (0xa00000 + slot).toString(16)));
  }

  /** Boots one agent VM; on any failure the VM is stopped before this rejects. */
  async boot(options: BootOptions = {}): Promise<AgentVm> {
    this.#boots += 1;
    const slot = this.#boots;
    const sessionDir = this.sessionDirFor(slot);
    const fsDir = path.join(sessionDir, VIRTIOFSD_FOLDER);
    fs.mkdirSync(sessionDir, { mode: 0o700 });
    fs.mkdirSync(fsDir, { mode: 0o700 });
    const side: ConfineSide = { kind: "session", sessionDir };
    const consolePath = path.join(this.root, "logs", `console-${slot}`);
    if (options.staleConsole !== undefined) fs.writeFileSync(consolePath, options.staleConsole);
    const parts = this.parts();
    const shares = options.shares ?? [];

    // virtiofsd first: QEMU connects to its socket at start.
    const [assetDir, rfconfine] = verifyVmParts(parts, [VM_PART_VIRTIOFSD, VM_PART_RFCONFINE]);
    const fsProfile = virtiofsdProfile({ side, folders: this.folders, assetDir, socketDir: fsDir, shares });
    const fsCommand = virtiofsdArgv({ assetDir, socketPath: path.join(sessionDir, VIRTIOFSD_SOCKET) });
    const fsArgv = confineArgv({ rfconfine, parentPid: process.pid, profile: fsProfile, command: fsCommand });
    this.spawned.push("virtiofsd");
    const fsChild = childProcess.spawn(fsArgv[0] as string, fsArgv.slice(1), { stdio: ["ignore", "ignore", "pipe"] });
    const virtiofsd: Helper = { name: `virtiofsd s${slot}`, waiter: fsChild, waiterPid: fsChild.pid ?? -1, stderr: "", exited: false, exitCode: null };
    collectStderr(virtiofsd, fsChild);
    trackExit(virtiofsd);

    let qemu: Helper | undefined;
    const vm: Partial<AgentVm> & { violations: Error[] } = { slot, sessionDir, consolePath, side, virtiofsd, violations: [] };
    const stop = async (): Promise<void> => {
      vm.ctl?.close();
      vm.netMux?.close();
      await killHelper(qemu);
      await killHelper(virtiofsd);
      fs.rmSync(sessionDir, { recursive: true, force: true });
      this.vms.delete(vm as AgentVm);
    };
    vm.stop = stop;
    this.vms.add(vm as AgentVm);
    try {
      virtiofsd.helperPid = await helperPid(virtiofsd, fsCommand[0] as string);
      await waitFor(`virtiofsd s${slot} socket`, () => {
        if (virtiofsd.exited) throw new Error(`virtiofsd exited (${virtiofsd.exitCode}): ${virtiofsd.stderr}`);
        return fs.existsSync(path.join(sessionDir, VIRTIOFSD_SOCKET));
      });

      let qemuStderr: ChildProcess | undefined;
      const started = startQemu(
        {
          side,
          folders: this.folders,
          assets: { parts, kernel: VM_PART_KERNEL, initrd: VM_PART_AGENT_INITRD, rfconfine: VM_PART_RFCONFINE },
          consolePath,
          // The share socket sits in the session folder QEMU serves its chardevs in.
          socketDirs: [],
          accel: this.accel,
          memoryMiB: AGENT_VM_MEMORY_MIB,
          cpus: AGENT_VM_CPUS,
          disks: [{ id: "image", path: options.disk ?? this.imagePath, mode: "snapshot" }],
          shares: [{ tag: SHARE_TAG, socketPath: path.join(sessionDir, VIRTIOFSD_SOCKET) }],
          kernelArgs: options.kernelArgs ?? [],
          transport: { dir: sessionDir },
        },
        {
          ...DEFAULT_QEMU_START_DEPS,
          consoleFile: DEFAULT_CONSOLE_FILE_DEPS,
          // As production, plus stderr kept for failure messages.
          spawn: (argv) => {
            this.spawned.push("qemu");
            qemuStderr = childProcess.spawn(argv[0] as string, argv.slice(1), { stdio: ["ignore", "pipe", "pipe"] });
            return qemuStderr;
          },
        },
      );
      qemu = { name: `qemu s${slot}`, waiter: started.child, waiterPid: started.child.pid ?? -1, stderr: "", exited: false, exitCode: null };
      if (qemuStderr !== undefined) collectStderr(qemu, qemuStderr);
      trackExit(qemu);
      Object.assign(vm, { qemu, console: started.console, consoleText: () => readConsole(consolePath) });
      const q = qemu;
      q.helperPid = await helperPid(q, QEMU_BINARY);

      // The boot proof: the first `[init]` line of this boot's console stream.
      await waitFor(`the boot proof of s${slot}`, () => started.console.proof !== "pending" || q.exited, BOOT_DEADLINE_MS);
      if (options.ready === false) return vm as AgentVm;
      if (started.console.proof !== "locked") {
        throw new Error(`s${slot} did not lock: first [init] line ${JSON.stringify(started.console.proofLine)}; qemu stderr: ${q.stderr}`);
      }
      // VM-CF-3: before any attach, both helpers' network namespaces carry nothing.
      proveEmptyNetns(q.helperPid);
      proveEmptyNetns(virtiofsd.helperPid);

      const onViolation = (error: Error): void => {
        vm.violations.push(error);
        void killHelper(q);
      };
      vm.ctl = new HostMux({
        path: muxSocketPath(sessionDir, "rf.ctl"),
        vm: "agent",
        port: "rf.ctl",
        onOpen: options.onCtlOpen ?? ((s) => s.destroy()),
        onViolation,
        onRefused: (verdict, service) => options.onRefused?.("rf.ctl", verdict, service),
      });
      vm.netMux = new HostMux({
        path: muxSocketPath(sessionDir, "rf.net"),
        vm: "agent",
        port: "rf.net",
        onOpen: options.onNetOpen ?? ((s) => s.destroy()),
        onViolation,
        onRefused: (verdict, service) => options.onRefused?.("rf.net", verdict, service),
      });
      vm.ctl.start();
      vm.netMux.start();
      await withDeadline(`the rf.ctl and rf.net mux sync of s${slot}`, Promise.all([vm.ctl.whenReady(), vm.netMux.whenReady()]), BOOT_DEADLINE_MS);
      const ctl = vm.ctl;
      vm.openExec = () => ctl.open(MUX_SERVICES.exec);
      vm.exec = (argv, o = {}) => {
        const request: ExecRequest = { argv, uid: o.uid ?? AGENT_UID, gid: o.gid ?? AGENT_UID, cwd: o.cwd ?? "/", env: o.env ?? { PATH: GUEST_PATH } };
        return captureExec(ctl.open(MUX_SERVICES.exec), request, {
          label: argv.join(" "),
          timeoutMs: o.timeoutMs ?? STEP_DEADLINE_MS,
          ...(o.stdin === undefined ? {} : { stdin: Buffer.from(o.stdin) }),
        });
      };
      vm.sh = (script, o = {}) => (vm.exec as AgentVm["exec"])([GUEST_BUSYBOX, "sh", "-c", script], o);
      return vm as AgentVm;
    } catch (error) {
      await stop();
      throw error;
    }
  }

  /** Boots the proxy VM from the shipped image; on any failure it is stopped before this rejects. */
  async bootProxy(): Promise<ProxyVm> {
    const consolePath = path.join(this.root, "logs", "console-proxy");
    const parts = this.parts();
    const [image] = verifyVmParts(parts, [VM_PART_PROXY_IMAGE]);
    const dir = this.folders.proxyDir;
    let qemu: Helper | undefined;
    const vm: Partial<ProxyVm> & { violations: Error[] } = { consolePath, violations: [] };
    const stop = async (): Promise<void> => {
      vm.ctl?.close();
      vm.net?.close();
      await killHelper(qemu);
      for (const name of fs.readdirSync(dir)) fs.rmSync(path.join(dir, name), { force: true });
      this.proxies.delete(vm as ProxyVm);
    };
    vm.stop = stop;
    this.proxies.add(vm as ProxyVm);
    try {
      let qemuStderr: ChildProcess | undefined;
      const started = startQemu(
        {
          side: { kind: "proxy" },
          folders: this.folders,
          assets: { parts, kernel: VM_PART_KERNEL, initrd: VM_PART_AGENT_INITRD, rfconfine: VM_PART_RFCONFINE },
          consolePath,
          socketDirs: [],
          accel: this.accel,
          memoryMiB: PROXY_VM_MEMORY_MIB,
          cpus: PROXY_VM_CPUS,
          disks: [{ id: "proxy", path: image, mode: "ro" }],
          shares: [],
          kernelArgs: [PROXY_VM_KERNEL_ARG],
          transport: { dir },
        },
        {
          ...DEFAULT_QEMU_START_DEPS,
          consoleFile: DEFAULT_CONSOLE_FILE_DEPS,
          spawn: (argv) => {
            this.spawned.push("qemu");
            qemuStderr = childProcess.spawn(argv[0] as string, argv.slice(1), { stdio: ["ignore", "pipe", "pipe"] });
            return qemuStderr;
          },
        },
      );
      qemu = { name: "qemu proxy", waiter: started.child, waiterPid: started.child.pid ?? -1, stderr: "", exited: false, exitCode: null };
      if (qemuStderr !== undefined) collectStderr(qemu, qemuStderr);
      trackExit(qemu);
      Object.assign(vm, { qemu, console: started.console, consoleText: () => readConsole(consolePath) });
      const q = qemu;
      q.helperPid = await helperPid(q, QEMU_BINARY);
      await waitFor("the boot proof of the proxy VM", () => started.console.proof !== "pending" || q.exited, BOOT_DEADLINE_MS);
      if (started.console.proof !== "locked") {
        throw new Error(`the proxy VM did not lock: first [init] line ${JSON.stringify(started.console.proofLine)}; qemu stderr: ${q.stderr}`);
      }
      proveEmptyNetns(q.helperPid);
      const onViolation = (error: Error): void => {
        vm.violations.push(error);
        void killHelper(q);
      };
      const mux = (port: "rf.ctl" | "rf.net") =>
        // No host services approved: every guest open on rf.net is reset.
        new HostMux({ path: muxSocketPath(dir, port), vm: "proxy", port, approvedHostServices: () => new Set<number>(), onOpen: (s) => s.destroy(), onViolation });
      vm.ctl = mux("rf.ctl");
      vm.net = mux("rf.net");
      vm.ctl.start();
      vm.net.start();
      await withDeadline("the proxy VM's rf.ctl and rf.net mux sync", Promise.all([vm.ctl.whenReady(), vm.net.whenReady()]), BOOT_DEADLINE_MS);
      const ctl = vm.ctl;
      vm.control = (request) =>
        withDeadline(
          `the proxy VM's reply to ${String(request.op)}`,
          new Promise<Record<string, unknown>>((resolve, reject) => {
            const stream = ctl.open(MUX_SERVICES.control);
            let text = "";
            stream.on("data", (chunk: Buffer) => {
              text += chunk.toString("utf8");
              const end = text.indexOf("\n");
              if (end >= 0) {
                stream.destroy();
                try {
                  resolve(JSON.parse(text.slice(0, end)) as Record<string, unknown>);
                } catch (error) {
                  reject(error);
                }
              }
            });
            stream.once("error", reject);
            stream.once("close", () => reject(new Error(`control stream closed before a reply: ${JSON.stringify(text)}`)));
            stream.write(`${JSON.stringify(request)}\n`);
          }),
          STEP_DEADLINE_MS,
        );
      return vm as ProxyVm;
    } catch (error) {
      await stop();
      throw error;
    }
  }

  /** Stops every VM, closes the stand-ins, removes the root, then checks nothing is left. */
  async dispose(): Promise<void> {
    for (const vm of [...this.proxies]) await vm.stop();
    for (const vm of [...this.vms]) await vm.stop();
    for (const server of this.#servers.splice(0)) await new Promise<void>((resolve) => server.close(() => resolve()));
    process.off("exit", this.#exitHook);
    fs.rmSync(this.root, { recursive: true, force: true });
    assertNoLeaks(this.root);
  }

  #killAllSync(): void {
    for (const vm of [...this.vms, ...this.proxies]) {
      for (const h of [vm.qemu, "virtiofsd" in vm ? vm.virtiofsd : undefined]) {
        for (const pid of [h?.waiterPid, h?.helperPid]) {
          try {
            if (pid !== undefined && pid > 0) process.kill(pid, "SIGKILL");
          } catch {
            // Gone.
          }
        }
      }
    }
  }
}

function readConsole(file: string): string {
  try {
    return fs.readFileSync(file, "latin1");
  } catch {
    return "";
  }
}

export async function withDeadline<T>(what: string, promise: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`timed out after ${ms} ms waiting for ${what}`)), ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** After a file: no process mentions the root, and nothing under it is left. */
export function assertNoLeaks(root: string): void {
  const procs = processesMentioning(root);
  if (procs.length > 0) throw new Error(`leaked processes from ${root}: ${procs.map((p) => `${p} ${(cmdline(p) ?? []).slice(0, 3).join(" ")}`).join("; ")}`);
  if (fs.existsSync(root)) throw new Error(`leaked fixture folder ${root}`);
}

/** Any fixture root or helper left by this run (the suite-wide check; other runs have other prefixes). */
export function leftoverFixtureState(): string[] {
  const left: string[] = [];
  const base = fixtureTmpRoot();
  for (const entry of fs.readdirSync(base)) if (entry.startsWith(VM_FIXTURE_PREFIX)) left.push(path.join(base, entry));
  for (const pid of processesMentioning(path.join(base, VM_FIXTURE_PREFIX))) left.push(`pid ${pid}: ${(cmdline(pid) ?? []).slice(0, 2).join(" ")}`);
  return left;
}

/** `rfconfine run` of the static probe under `profile` plus the probe's own folder (test-only; S10 keeps this out of production). */
export function runProbeUnder(fixture: VmFixture, profile: ConfineProfile, args: readonly string[]): { status: number | null; stdout: string; stderr: string } {
  const [rfconfine] = verifyVmParts(fixture.parts(), [VM_PART_RFCONFINE]);
  const widened: ConfineProfile = { ...profile, ro: [...profile.ro, path.dirname(PROBE)] };
  const argv = confineArgv({ rfconfine, parentPid: process.pid, profile: widened, command: [PROBE, ...args] });
  const r = childProcess.spawnSync(argv[0] as string, argv.slice(1), { encoding: "utf8", timeout: STEP_DEADLINE_MS });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

/** The production profiles of slot `vm`'s helpers, rebuilt with the same inputs the fixture used. */
export function helperProfiles(fixture: VmFixture, vm: AgentVm, shares: readonly ConfineShare[] = []): { qemu: ConfineProfile; virtiofsd: ConfineProfile } {
  const parts = fixture.parts();
  const [kernel, initrd, assetDir] = verifyVmParts(parts, [VM_PART_KERNEL, VM_PART_AGENT_INITRD, VM_PART_VIRTIOFSD]);
  return {
    qemu: qemuProfile({ side: vm.side, folders: fixture.folders, accel: fixture.accel, bootFiles: [kernel, initrd], roDisks: [fixture.imagePath], socketDirs: [], serverSocketDir: vm.sessionDir }),
    virtiofsd: virtiofsdProfile({ side: vm.side, folders: fixture.folders, assetDir, socketDir: path.join(vm.sessionDir, VIRTIOFSD_FOLDER), shares }),
  };
}

export { PROJECTD_SOCKET };
