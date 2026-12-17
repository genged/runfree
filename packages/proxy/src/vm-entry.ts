// `runfree-proxy vm-entry`: the root side of the proxy VM (VM runtime spec
// VM-PX-3, VM-PX-4, VM-PX-5, VM-PX-7, VM-PX-8, VM-PX-12; plan WP2.1). The
// shared initramfs hands over to it after the kernel lock (VM-PX-11), so it
// runs as root, as PID 1. It stands where the container entrypoint stands in
// the Docker runtime, minus the firewall: the VM has no network card.
//
//   host projectd ── control stream ──▶ vsockbridge ──▶ control receiver (root, here)
//                                                        │ put CA, generation, tokens…
//                                                        ▼ start
//   setpriv uid 1001 ──▶ runfree-proxy server ──CONNECT──▶ 127.0.0.1:9201 ──▶ dialer stream
//
// Boot order: OAuth disk, state folders (the shipped ensureProxyOwnedStateDirs
// plus the VM-only ones), control socket, then the bridge. The host then
// pushes the CA and the whole effective generation and sends `start`
// (plan S3); only then does the request proxy run. Readiness is the proxy's
// own status file, which the host reads over `get` (VM-PX-12).
//
// Any exit of the server or the bridge powers the VM off; the host restarts
// it (VM-PX-13, the helper-died path). Nothing here survives a boot.
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";

import { loadEffectiveProxyControl } from "@runfree/runtime-contracts/effective-control";
import { SESSION_ELIGIBILITY_PATH } from "@runfree/runtime-contracts/session-file";
import { APPROVALS_DECISIONS_DIR, APPROVALS_PENDING_DIR } from "@runfree/runtime-contracts/write-approvals";
import {
  PROXY_EVENT_LINE_PREFIX,
  PROXY_EVENT_MAX_LINE_BYTES,
  PROXY_VM_DIALER_UPSTREAM,
  PROXY_VM_OAUTH_DISK_SERIAL,
  PROXY_VM_PATHS,
  PROXY_VM_SESSION_TARGET,
  type StartRequest,
} from "@runfree/runtime-contracts/vm-control";

import {
  ensureProxyOwnedStateDirs,
  runServerDeniedCommand,
  serverLaunchCommand,
  serverPrivilegeProof,
  verifyServerDeniedCommands,
  waitForServerPrivilegeProofOrKill,
  type ServerDeniedCommandProbe,
} from "./entrypoint.js";
import { PROXY_SERVER_GID, PROXY_SERVER_UID } from "./firewall/index.js";
import { PROXY_UPSTREAM_ENV } from "./proxy-upstream.js";
import { createControlReceiver, nodeControlFs, serveControlReceiver } from "./vm-control-receiver.js";

const SERVER_UID = Number(PROXY_SERVER_UID);
const SERVER_GID = Number(PROXY_SERVER_GID);

/**
 * The fixed environment of the proxy VM: the same keys and values the
 * Docker compose file gives the proxy container, with the VM's paths. The
 * server gets exactly this plus `vmServerEnv`'s additions, never the
 * environment vm-entry was started with.
 */
export function vmBaseEnv(): Record<string, string> {
  return {
    PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    RUNFREE_EFFECTIVE_PROXY_ROOT: PROXY_VM_PATHS.effectiveRoot,
    PROXY_SECRET_DIR: PROXY_VM_PATHS.secretsDir,
    PROXY_AUDIT_MARKER_PATH: "/run/runfree-proxy-audit/active.json",
    PROXY_AUDIT_SPOOL_PATH: "/run/runfree-proxy-audit-spool/spool.txt",
    PROXY_AUDIT_RESOLVED_HOSTS_PATH: "/run/runfree-proxy-audit/resolved-hosts.json",
    PROXY_VERBOSE_MARKER_DIR: PROXY_VM_PATHS.verboseDir,
    RUNFREE_OAUTH_STATE_DIR: PROXY_VM_PATHS.oauthDir,
    RUNFREE_APPROVALS_PENDING_DIR: APPROVALS_PENDING_DIR,
    RUNFREE_APPROVALS_DECISIONS_DIR: APPROVALS_DECISIONS_DIR,
    RUNFREE_SESSION_IDENTITY_MODE: "source-ip-v1",
    RUNFREE_SESSION_REGISTRY_DIR: "/run/runfree-sessions",
    RUNFREE_SESSION_ADMISSION_SOURCE: "files",
    CA_CERT: PROXY_VM_PATHS.caCert,
    CA_KEY: PROXY_VM_PATHS.caKey,
  };
}

/** The server's environment: the base, the project, the hold window (VM-PX-10) and the dialer seam. */
export function vmServerEnv(request: Pick<StartRequest, "projectId" | "writeApprovalHoldSeconds">): Record<string, string> {
  return {
    ...vmBaseEnv(),
    RUNFREE_PROJECT_ID: request.projectId,
    RUNFREE_WRITE_APPROVAL_HOLD_SECONDS: String(request.writeApprovalHoldSeconds),
    [PROXY_UPSTREAM_ENV]: PROXY_VM_DIALER_UPSTREAM,
  };
}

// VM-PX-4: what the dropped server user must not be able to do here. Each
// probe is this binary's `privilege-probe` role run under the same setpriv
// drop as the server; it exits 1 only on EACCES or EPERM.
export const PRIVILEGE_PROBES = Object.freeze({
  decisions: { kind: "write", target: path.posix.join(APPROVALS_DECISIONS_DIR, "probe") },
  eligibility: { kind: "write", target: SESSION_ELIGIBILITY_PATH },
  effective: { kind: "write", target: path.posix.join(PROXY_VM_PATHS.effectiveRoot, "active.json") },
  control: { kind: "connect", target: PROXY_VM_PATHS.controlSocket },
} as const);
export type PrivilegeProbeName = keyof typeof PRIVILEGE_PROBES;
export const PRIVILEGE_PROBE_REFUSED = 1;
export const PRIVILEGE_PROBE_SUCCEEDED = 0;
export const PRIVILEGE_PROBE_ERROR = 3;

export function isPrivilegeProbeName(value: string): value is PrivilegeProbeName {
  return Object.hasOwn(PRIVILEGE_PROBES, value);
}

export function vmServerDeniedCommandProbes(execPath: string = process.execPath): ServerDeniedCommandProbe[] {
  return Object.keys(PRIVILEGE_PROBES).map((name) => ({
    command: execPath,
    args: ["privilege-probe", name],
    deniedStatus: PRIVILEGE_PROBE_REFUSED,
  }));
}

type ProbeIo = Readonly<{
  openForWrite: (target: string) => void;
  connect: (target: string) => Promise<void>;
  stderr: (line: string) => void;
}>;

const defaultProbeIo: ProbeIo = {
  openForWrite(target) {
    const { O_WRONLY, O_CREAT, O_NOFOLLOW } = fs.constants;
    fs.closeSync(fs.openSync(target, O_WRONLY | O_CREAT | O_NOFOLLOW, 0o600));
  },
  connect: (target) => new Promise((resolve, reject) => {
    const socket = net.connect(target);
    socket.once("connect", () => {
      socket.destroy();
      resolve();
    });
    socket.once("error", reject);
  }),
  stderr: (line) => process.stderr.write(`${line}\n`),
};

/** The `privilege-probe <name>` role: 0 when the action worked (a failed proof), 1 when refused. */
export async function runPrivilegeProbe(name: PrivilegeProbeName, io: ProbeIo = defaultProbeIo): Promise<number> {
  const probe = PRIVILEGE_PROBES[name];
  try {
    if (probe.kind === "write") io.openForWrite(probe.target);
    else await io.connect(probe.target);
    io.stderr(`runfree-proxy: privilege probe ${name} succeeded on ${probe.target}`);
    return PRIVILEGE_PROBE_SUCCEEDED;
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "EACCES" || code === "EPERM") return PRIVILEGE_PROBE_REFUSED;
    io.stderr(`runfree-proxy: privilege probe ${name} failed with ${code ?? String(error)}`);
    return PRIVILEGE_PROBE_ERROR;
  }
}

/**
 * Line framing for the event log (VM-PX-8): every whole line of the
 * server's output is written once, with the event prefix, so the host can
 * tell proxy lines from kernel and init lines on the console and stamp each
 * with its receive time. A line over the limit is cut and marked.
 */
export function createEventLineForwarder(write: (text: string) => void): { push(chunk: Buffer | string): void; end(): void } {
  let pending = "";
  let dropping = false;
  const emit = (line: string, cut: boolean): void => {
    write(`${PROXY_EVENT_LINE_PREFIX}${line}${cut ? " [line cut]" : ""}\n`);
  };
  return {
    push(chunk) {
      pending += typeof chunk === "string" ? chunk : chunk.toString("utf8");
      for (let index = pending.indexOf("\n"); index >= 0; index = pending.indexOf("\n")) {
        const line = pending.slice(0, index).replace(/\r$/, "");
        pending = pending.slice(index + 1);
        if (dropping) dropping = false;
        else emit(line, false);
      }
      if (!dropping && Buffer.byteLength(pending, "utf8") > PROXY_EVENT_MAX_LINE_BYTES) {
        emit(Buffer.from(pending, "utf8").subarray(0, PROXY_EVENT_MAX_LINE_BYTES).toString("utf8"), true);
        dropping = true;
      }
      if (dropping) pending = "";
    },
    end() {
      if (!dropping && pending !== "") emit(pending, false);
      pending = "";
      dropping = false;
    },
  };
}

/** Console budget for proxy output (bytes per second, and the burst on top). */
export const PROXY_CONSOLE_BYTES_PER_SECOND = 64 * 1024;
export const PROXY_CONSOLE_BURST_BYTES = 256 * 1024;

/**
 * Caps the proxy output vm-entry writes to the console, so a flooding
 * server (or a console the host stopped reading) cannot hold PID 1's event
 * loop, which also serves the control receiver. Lines over the budget are
 * dropped and counted; the count is reported once the budget allows.
 */
export function createConsoleBudget(
  write: (text: string) => void,
  options: { bytesPerSecond?: number; burstBytes?: number; nowMs?: () => number } = {},
): (text: string) => void {
  const rate = options.bytesPerSecond ?? PROXY_CONSOLE_BYTES_PER_SECOND;
  const burst = options.burstBytes ?? PROXY_CONSOLE_BURST_BYTES;
  const nowMs = options.nowMs ?? (() => performance.now());
  let tokens = burst;
  let last = nowMs();
  let dropped = 0;
  return (text) => {
    const now = nowMs();
    tokens = Math.min(burst, tokens + ((now - last) / 1000) * rate);
    last = now;
    const notice = dropped > 0 ? `${PROXY_EVENT_LINE_PREFIX}vm-entry: ${dropped} proxy output lines dropped (console rate cap)\n` : "";
    const cost = Buffer.byteLength(notice + text, "utf8");
    // A line larger than the whole burst still goes out once the bucket is
    // full; the balance then goes negative and refills.
    if (tokens < Math.min(cost, burst)) {
      dropped += 1;
      return;
    }
    tokens -= cost;
    dropped = 0;
    write(notice + text);
  };
}

/** How long the bridge may take to answer a host-service list. */
export const BRIDGE_REPLY_TIMEOUT_MS = 10_000;
const BRIDGE_REPLY_MAX_BYTES = 1024;

/**
 * The bridge's host-service listeners over its stdin and stdout (`hostsvc`,
 * plan WP2.4): one line `ports P...` out, one line `ok` or `err <why>` back.
 * One list at a time (the control receiver runs one request at a time). The
 * bridge's stdout carries nothing else; its logs go to stderr.
 */
export function bridgeHostServices(
  stdin: NodeJS.WritableStream,
  stdout: NodeJS.ReadableStream,
  timeoutMs = BRIDGE_REPLY_TIMEOUT_MS,
): (ports: readonly number[]) => Promise<void> {
  let buffered = "";
  let waiting: { resolve(): void; reject(error: Error): void } | undefined;
  const settle = (error?: Error): void => {
    const w = waiting;
    waiting = undefined;
    if (w === undefined) return;
    if (error === undefined) w.resolve();
    else w.reject(error);
  };
  stdout.on("data", (chunk: Buffer | string) => {
    buffered += typeof chunk === "string" ? chunk : chunk.toString("utf8");
    for (let nl = buffered.indexOf("\n"); nl >= 0; nl = buffered.indexOf("\n")) {
      const reply = buffered.slice(0, nl);
      buffered = buffered.slice(nl + 1);
      if (reply === "ok") settle();
      else settle(new Error(reply.startsWith("err ") ? reply.slice(4, 200) : "the bridge sent an unknown reply"));
    }
    if (buffered.length > BRIDGE_REPLY_MAX_BYTES) {
      buffered = "";
      settle(new Error("the bridge sent an overlong reply"));
    }
  });
  stdout.on("end", () => settle(new Error("the bridge closed its stdout")));
  return (ports) => new Promise<void>((resolve, reject) => {
    if (waiting !== undefined) {
      reject(new Error("a host-service list is already in flight"));
      return;
    }
    const timer = setTimeout(() => settle(new Error("the bridge did not answer in time")), timeoutMs);
    waiting = {
      resolve: () => {
        clearTimeout(timer);
        resolve();
      },
      reject: (error) => {
        clearTimeout(timer);
        reject(error);
      },
    };
    stdin.write(`ports${ports.map((p) => ` ${p}`).join("")}\n`);
  });
}

/** The OAuth disk (VM-PX-7) by its QEMU serial, or undefined when the VM has none. */
export function findOAuthDisk(sysBlock = "/sys/block"): string | undefined {
  let entries: string[];
  try {
    entries = fs.readdirSync(sysBlock);
  } catch {
    return undefined;
  }
  for (const entry of entries.sort()) {
    if (!/^vd[a-z]+$/.test(entry)) continue;
    try {
      if (fs.readFileSync(path.join(sysBlock, entry, "serial"), "latin1").trim() === PROXY_VM_OAUTH_DISK_SERIAL) return `/dev/${entry}`;
    } catch {
      // No serial: not ours.
    }
  }
  return undefined;
}

function ensureOwnedDir(dir: string, uid: number, gid: number, mode: number): void {
  fs.mkdirSync(dir, { recursive: true, mode });
  const stat = fs.lstatSync(dir);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error(`${dir} is not a folder`);
  fs.chownSync(dir, uid, gid);
  fs.chmodSync(dir, mode);
}

/** The shipped state folders, then the ones the Docker runtime gets from compose and bind mounts. */
function prepareStateDirs(): void {
  // Compose creates the parents of its tmpfs mounts 0755; so does this.
  ensureOwnedDir("/run/runfree-approvals", 0, 0, 0o755);
  ensureProxyOwnedStateDirs();
  ensureOwnedDir("/run/runfree-ca", 0, 0, 0o755);
  ensureOwnedDir(PROXY_VM_PATHS.caPublicDir, 0, 0, 0o755);
  ensureOwnedDir(PROXY_VM_PATHS.caPrivateDir, SERVER_UID, SERVER_GID, 0o700);
  ensureOwnedDir(PROXY_VM_PATHS.effectiveRoot, 0, 0, 0o755);
  ensureOwnedDir(path.posix.join(PROXY_VM_PATHS.effectiveRoot, "generations"), 0, 0, 0o755);
  ensureOwnedDir(PROXY_VM_PATHS.secretsDir, SERVER_UID, SERVER_GID, 0o700);
  ensureOwnedDir(PROXY_VM_PATHS.verboseDir, 0, 0, 0o755);
  ensureOwnedDir(PROXY_VM_PATHS.controlDir, 0, 0, 0o700);
}

function mountOAuthDisk(log: (line: string) => void): void {
  ensureOwnedDir(PROXY_VM_PATHS.oauthDir, 0, 0, 0o700);
  const disk = findOAuthDisk();
  if (disk === undefined) {
    log("oauth store: temporary (no OAuth disk attached; MCP OAuth state ends with this boot)");
    return;
  }
  // sync,dirsync: every write is on the disk before it returns, so a hard
  // stop of the VM loses nothing. The host never mounts this disk.
  const mounted = spawnSync("mount", ["-t", "ext4", "-o", "nosuid,nodev,noexec,sync,dirsync", disk, PROXY_VM_PATHS.oauthDir], {
    encoding: "utf8",
    shell: false,
  });
  if (mounted.status !== 0) {
    throw new Error(`mounting the OAuth disk ${disk} failed: ${(mounted.stderr || mounted.error?.message || "").trim()}`);
  }
  log(`oauth store: persistent (${disk})`);
}

function readBootId(): string {
  return fs.readFileSync("/proc/sys/kernel/random/boot_id", "latin1").trim();
}

function executableDigest(file: string): string {
  const hash = crypto.createHash("sha256");
  const fd = fs.openSync(file, "r");
  try {
    const buffer = Buffer.alloc(1024 * 1024);
    for (let read = fs.readSync(fd, buffer); read > 0; read = fs.readSync(fd, buffer)) hash.update(buffer.subarray(0, read));
  } finally {
    fs.closeSync(fd);
  }
  return `sha256:${hash.digest("hex")}`;
}

const log = (line: string): void => {
  process.stdout.write(`${PROXY_EVENT_LINE_PREFIX}vm-entry: ${line}\n`);
};

let poweringOff = false;
function powerOff(reason: string): void {
  if (poweringOff) return;
  poweringOff = true;
  log(`${reason}; powering the proxy VM off`);
  // Give the console the line, then power off; QEMU then exits and the host
  // takes the helper-died restart path.
  setTimeout(() => {
    try {
      // Only as the VM's init: run by mistake elsewhere, it just exits.
      if (process.pid === 1) fs.writeFileSync("/proc/sysrq-trigger", "o");
    } finally {
      process.exit(1);
    }
  }, 200);
}

const consoleWrite = createConsoleBudget((text) => process.stdout.write(text));

function pipeToEventLog(stream: NodeJS.ReadableStream | null): void {
  if (stream === null) return;
  const forward = createEventLineForwarder(consoleWrite);
  stream.on("data", (chunk: Buffer) => forward.push(chunk));
  stream.on("end", () => forward.end());
}

async function startServer(request: StartRequest): Promise<void> {
  const launch = serverLaunchCommand("all");
  const child: ChildProcess = spawn(launch.command, launch.args, {
    ...launch.options,
    cwd: "/",
    env: vmServerEnv(request),
    stdio: ["ignore", "pipe", "pipe"],
  });
  pipeToEventLog(child.stdout);
  pipeToEventLog(child.stderr);
  child.once("exit", (code, signal) => powerOff(`request proxy exited (code=${code} signal=${signal})`));
  log(`launched proxy server pid=${child.pid ?? "<unknown>"}`);
  try {
    await waitForServerPrivilegeProofOrKill(
      child,
      serverPrivilegeProof(
        () => verifyServerDeniedCommands((probe) => runServerDeniedCommand(probe, "all"), vmServerDeniedCommandProbes()),
        { requireNoCapabilities: true },
      ),
    );
  } catch (error) {
    powerOff(`privilege proof failed: ${error instanceof Error ? error.message : String(error)}`);
    throw error;
  }
}

/**
 * The `vm-entry` role. Resolves once the control receiver and the bridge
 * run; the process then lives on their handles. Any failure, at boot or
 * later, powers the VM off rather than leaving PID 1 to exit into a kernel
 * panic; the host restarts the VM (helper-died path).
 */
export async function runVmEntry(): Promise<void> {
  if (process.pid !== 1 || process.getuid?.() !== 0) {
    throw new Error("vm-entry runs only as the proxy VM's init (PID 1, root)");
  }
  process.on("uncaughtException", (error) => powerOff(`vm-entry failed: ${error.message}`));
  process.on("unhandledRejection", (error) => powerOff(`vm-entry failed: ${error instanceof Error ? error.message : String(error)}`));
  try {
    await main();
  } catch (error) {
    powerOff(`vm-entry failed at boot: ${error instanceof Error ? error.message : String(error)}`);
  }
}

async function main(): Promise<void> {
  // The process env only feeds ensureProxyOwnedStateDirs' paths; the server
  // gets its own fixed env (vmServerEnv).
  for (const key of Object.keys(process.env)) delete process.env[key];
  Object.assign(process.env, vmBaseEnv());
  mountOAuthDisk(log);
  prepareStateDirs();

  const bootId = readBootId();
  let build: string | undefined;
  let setHostServices: ((ports: readonly number[]) => Promise<void>) | undefined;
  const receiver = createControlReceiver({
    fs: nodeControlFs(),
    ids: { root: 0, proxy: SERVER_UID },
    bootId,
    buildLabel: () => (build ??= executableDigest(process.execPath)),
    loadEffectiveGeneration: () => loadEffectiveProxyControl(PROXY_VM_PATHS.effectiveRoot).active.controlGeneration,
    startServer,
    setHostServices: async (ports) => {
      if (setHostServices === undefined) throw new Error("the bridge is not running yet");
      await setHostServices(ports);
    },
    fatal: powerOff,
  });
  fs.rmSync(PROXY_VM_PATHS.controlSocket, { force: true });
  await serveControlReceiver(receiver, PROXY_VM_PATHS.controlSocket, log);
  fs.chmodSync(PROXY_VM_PATHS.controlSocket, 0o600);

  const bridge = spawn(PROXY_VM_PATHS.bridge, [
    "proxy",
    "--control-socket", PROXY_VM_PATHS.controlSocket,
    "--session-target", PROXY_VM_SESSION_TARGET,
  ], { cwd: "/", env: vmBaseEnv(), stdio: ["pipe", "pipe", "inherit"], shell: false });
  bridge.once("error", (error) => powerOff(`guest bridge failed to start: ${error.message}`));
  if (bridge.stdin === null || bridge.stdout === null) throw new Error("the guest bridge has no stdin or stdout pipe");
  bridge.stdin.on("error", () => {});
  setHostServices = bridgeHostServices(bridge.stdin, bridge.stdout);
  bridge.once("exit", (code, signal) => powerOff(`guest bridge exited (code=${code} signal=${signal})`));
  log(`control receiver ready boot=${bootId}`);
}
