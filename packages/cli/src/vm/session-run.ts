// One agent session on the VM backend, CLI side (VM runtime spec VM-AG-5,
// VM-AG-5a, VM-AG-7, VM-AG-11, VM-PD-4a, VM-EX-3, VM-EX-6, D29, D30; plan
// WP3.3, review S3).
//
//   CLI                                   projectd (one connection owns the session)
//   addSession {.., vm} ────────────────▶ slot, files, relay, agent VM:
//                                           boot proof LOCKED ─▶ netns proof of QEMU
//                                           and virtiofsd ─▶ muxes      (else VM killed,
//   ◀──────────────────── {ok, key}         addSession fails: nothing below runs)
//   openStream exec (a new connection each) ─▶ the VM's rf.ctl exec stream
//     1. root: mount the share tag, bind each share into place (ro ones ro), unmount the tag
//     2. root: install the project proxy CA (session-env.ts)
//     2b. only with `callback`: bind this session's MCP OAuth callback on host
//         127.0.0.1:P (ingress.ts, its own key only, MCP-6), then write the port
//         file as uid 1000; closed before the connection on every path out
//     3. uid 1000: the session entry with today's argv, pty or pipes
//   entry exits ─▶ close the owning connection ─▶ projectd kills the VM
//
// Ends (VM-PD-4a, VM-AG-11):
//   first SIGHUP/SIGINT/SIGTERM   K SIGTERM to the entry's process group (as
//                                 `docker stop` sends it), wait up to the grace,
//                                 then close the daemon connection; exit 129/130/143
//   second signal                 close at once
//   cancellation (`--timeout`)    the same, with `cancelled` as the outcome
//   a stop before the entry runs  close at once: no agent process to signal yet;
//                                 projectd aborts a launch still in flight
//   daemon connection closed      its VM is dead or dying (VM-PD-6): report, exit 129
//   exec stream lost              the VM stopped (helper died, mux violation): report, exit 1
//   CLI crash                     the kernel closes the connection: projectd kills the VM
//
// The CLI never holds a VM process or socket (D30): everything reaches the
// VM through projectd. A failed share mount or CA install refuses the
// session (`VmSessionRefused`) after closing the connection, so the VM is
// killed; the next run boots a fresh VM, as after any refusal (spec §15).

import type { Duplex, Readable } from "node:stream";

import { EXEC_SIGNALS } from "@runfree/runtime-contracts/vm-exec-frames";

import { CliError } from "../errors.ts";
import { SESSION_CONTAINER_STOP_SECONDS } from "../runtime/session-container-contract.ts";
import { assertSessionLaunchTarget, type SessionLaunchTarget } from "../runtime/session-launch.ts";
import { deferSignalExit, SIGNAL_EXIT_CODES } from "../signal-exit.ts";
import { type AgentVmShare, type AgentVmSpec, guestShareFile } from "./agent-vm-spec.ts";
import { AGENT_SHARE_TAG } from "./agent-vm.ts";
import {
  captureExec,
  type ExecChannel,
  type ExecOutcome,
  type ExecRequest,
  type ExecSink,
  type ExecTerminal,
  runAttachedExec,
  runPipedExec,
} from "./exec-client.ts";
import type { ProjectdConnection, ProjectdReply } from "./projectd/client.ts";
import { callbackPortFileRequest, type IngressListener, projectdIngressOpener, startSessionCallback } from "./ingress.ts";
import { GUEST_BUSYBOX, GUEST_RF_DIR, guestCaInstall, VM_DEFAULT_PATH, vmSessionExecRequest, type VmImageConfig } from "./session-env.ts";

/** Today's `docker stop` grace for a session container. */
export const VM_SESSION_STOP_GRACE_MS = SESSION_CONTAINER_STOP_SECONDS * 1000;
/** What the first stop sends the entry's process group: Docker's stop signal. */
export const VM_SESSION_STOP_SIGNAL = EXEC_SIGNALS.SIGTERM;
/** The share tag's mount point while the shares are bound; unmounted after, so the agent sees only the targets. */
export const GUEST_SHARE_ROOT = `${GUEST_RF_DIR}/share`;
/**
 * The exit code when the session entry's exec stream is gone without a
 * status while the daemon still serves (the VM was stopped: mux violation,
 * helper died). Today's Docker launch maps a non-numeric status to 1
 * (docs/cli.md, 1-63); `EXEC_LOST_EXIT_CODE` (255) is only the exec
 * client's own sentinel and never the CLI's exit.
 */
export const VM_SESSION_LOST_EXIT_CODE = 1;
/** Bound on each setup exec (share mount, CA install). */
export const VM_SESSION_SETUP_TIMEOUT_MS = 60_000;
/** After a lost exec stream, how long to wait for the daemon connection's close, only to name the cause. */
const CAUSE_WAIT_MS = 500;
/** Setup stderr kept for a refusal message. */
const SETUP_DETAIL_BYTES = 500;

export type VmSessionSignal = keyof typeof SIGNAL_EXIT_CODES;
export const VM_SESSION_SIGNALS: readonly VmSessionSignal[] = Object.freeze(["SIGHUP", "SIGINT", "SIGTERM"]);

export type VmSessionSignalSource = Readonly<{
  on(signal: VmSessionSignal, listener: () => void): unknown;
  off(signal: VmSessionSignal, listener: () => void): unknown;
}>;

/** A refusal before the session entry ran; the daemon connection is closed, so the VM is gone. */
export class VmSessionRefused extends CliError {
  constructor(message: string) {
    super(message);
    this.name = "VmSessionRefused";
  }
}

// ---------------------------------------------------------------- daemon

/** projectd as one session uses it. */
export type VmSessionDaemon = Readonly<{
  /** addSession on the owning connection. */
  addSession(body: Readonly<Record<string, unknown>>): Promise<ProjectdReply>;
  /** Settles once the owning connection closed, by either end. */
  readonly closed: Promise<void>;
  /** Closes the owning connection: projectd kills the session's VM (VM-PD-4a). */
  close(): void;
  /** A new connection, turned into an exec stream on the session's VM (openStream, D29). */
  openExec(key: string): Promise<Duplex>;
  /** A new connection, turned into an ingress stream to the session VM's 127.0.0.1:port (WP5.1). */
  openIngress(key: string, port: number): Promise<Duplex>;
}>;

/** The production daemon side: `owner` adds the session; each exec stream gets its own connection. */
export function projectdSessionDaemon(owner: ProjectdConnection, connect: () => Promise<ProjectdConnection>): VmSessionDaemon {
  return Object.freeze({
    addSession: (body: Readonly<Record<string, unknown>>) => owner.request({ ...body, op: "addSession" }),
    closed: owner.closed,
    close: () => owner.close(),
    openExec: async (key: string) => {
      const connection = await connect();
      return connection.openStream({ key, service: "exec" });
    },
    openIngress: projectdIngressStream(connect),
  });
}

function projectdIngressStream(connect: () => Promise<ProjectdConnection>): (key: string, port: number) => Promise<Duplex> {
  return (key, port) => projectdIngressOpener(connect, key)(port);
}

// ---------------------------------------------------------------- guest setup

/**
 * Root script that puts the shares in place (VM-AG-5, VM-AG-5a, VM-AG-7):
 * mount the one virtiofs tag, bind each share's folder (or a file share's
 * one file) onto its target, remount the read-only ones read-only (the host
 * enforces it anyway, VM-AG-6), then unmount the tag. Arguments: the share
 * root, then `name kind ro|rw target file` per share, parents first. Only
 * Runfree's busybox runs; the values arrive as argv, never as script text.
 */
export const GUEST_MOUNT_SHARES_SCRIPT = [
  "set -u",
  `B=${GUEST_BUSYBOX}`,
  'R=$1; shift',
  `$B mkdir -p "$R" && $B mount -t virtiofs ${AGENT_SHARE_TAG} "$R" || exit 1`,
  'while [ $# -ge 5 ]; do',
  '  name=$1 kind=$2 mode=$3 target=$4 file=$5; shift 5',
  '  if [ "$kind" = file ]; then',
  '    src="$R/$name/$file"',
  '    [ -f "$src" ] || { echo "share $name: no file $file" >&2; exit 1; }',
  '    $B mkdir -p "$($B dirname "$target")" || exit 1',
  '    [ -e "$target" ] || $B touch "$target" || exit 1',
  '  else',
  '    src="$R/$name"',
  '    $B mkdir -p "$target" || exit 1',
  '  fi',
  '  $B mount --bind "$src" "$target" || { echo "share $name: cannot bind $target" >&2; exit 1; }',
  '  if [ "$mode" = ro ]; then $B mount -o remount,bind,ro "$target" || exit 1; fi',
  'done',
  '[ $# -eq 0 ] || exit 2',
  '$B umount "$R" || exit 1',
].join("\n");

function targetDepth(target: string): number {
  return target.split("/").length;
}

/**
 * The share mount exec. Parents before children, by target depth and
 * otherwise in the planner's order, as Docker sorts a container's mounts, so
 * an overlay inside the workspace lands on top of the workspace bind.
 */
export function guestShareMount(shares: readonly AgentVmShare[]): ExecRequest {
  const ordered = shares.map((share, index) => ({ share, index })).sort((a, b) => targetDepth(a.share.target) - targetDepth(b.share.target) || a.index - b.index);
  const args: string[] = [];
  for (const { share } of ordered) {
    args.push(share.name, share.kind === "file" ? "file" : "dir", share.readOnly ? "ro" : "rw", share.target, guestShareFile(share) ?? "-");
  }
  return Object.freeze({
    argv: Object.freeze([GUEST_BUSYBOX, "sh", "-c", GUEST_MOUNT_SHARES_SCRIPT, "mount-shares", GUEST_SHARE_ROOT, ...args]),
    uid: 0,
    gid: 0,
    cwd: "/",
    env: Object.freeze({ PATH: GUEST_RF_DIR }),
  });
}

/** The session entry's exec (VM-AG-7): today's typed launch target, as uid 1000 in the project root. */
export type VmSessionEntry = Readonly<{ request: ExecRequest; tty: boolean; interactive: boolean }>;

export function vmSessionEntry(
  target: SessionLaunchTarget,
  template: Readonly<{ environment: Readonly<Record<string, string>>; workingDirectory: string }>,
  image: VmImageConfig,
): VmSessionEntry {
  assertSessionLaunchTarget(target);
  return Object.freeze({ request: vmSessionExecRequest(template, image, [target.path, ...target.args]), tty: target.tty, interactive: target.interactive });
}

/** `inspect-active-sessions.sh` over exec, as `docker exec -i --user 1000:1000 <agent> sh -s` runs it today. */
export function inspectActiveSessionsRequest(): ExecRequest {
  return Object.freeze({ argv: Object.freeze(["sh", "-s"]), uid: 1000, gid: 1000, cwd: "/", env: Object.freeze({ PATH: VM_DEFAULT_PATH }) });
}

/**
 * Runs the inspector on one session's VM and returns its stdout for today's
 * parser. Capped and time-limited (LIFE-12); a non-zero status or a capture
 * failure throws, and the caller treats the session as live, as today.
 */
export async function inspectActiveSessions(transport: Duplex, source: string): Promise<string> {
  const result = await captureExec(transport, inspectActiveSessionsRequest(), { label: "active agent sessions", stdin: Buffer.from(source, "utf8") });
  if (result.status !== 0) throw new CliError(`could not inspect active agent sessions: the inspector exited ${result.status}: ${result.stderr.toString("utf8").slice(0, SETUP_DETAIL_BYTES).trim()}`);
  return result.stdout.toString("utf8");
}

// ---------------------------------------------------------------- run

export type VmSessionIo =
  | Readonly<{ kind: "terminal"; terminal: ExecTerminal }>
  | Readonly<{ kind: "pipes"; stdin: Readable | null; stdout: ExecSink; stderr: ExecSink }>;

export type VmSessionRunInput = Readonly<{
  daemon: VmSessionDaemon;
  /** The addSession body (identity fields and the VM launch spec). */
  body: Readonly<Record<string, unknown>> & Readonly<{ vm: AgentVmSpec }>;
  /** The project proxy CA certificate (never its key). */
  caPem: string;
  entry: VmSessionEntry;
  io: VmSessionIo;
  /** SIGHUP, SIGINT, SIGTERM (`process`, or a test emitter). */
  signals: VmSessionSignalSource;
  /** A headless run's `--timeout`: `signal` stops with the grace, `escalate` closes at once. */
  cancellation?: Readonly<{ signal: AbortSignal; escalate: AbortSignal }>;
  /** One line for the user (stderr). */
  report(line: string): void;
  graceMs?: number;
  setupTimeoutMs?: number;
  /**
   * Called once addSession settled (a reply, a refusal or an error), and in
   * any case before this call returns: the launch holds the project
   * lifecycle lock across addSession only (vm-session.ts).
   */
  onAdmitted?: () => void;
  /**
   * The session's MCP OAuth callback (MCP-6, plan WP5.1): a host listener
   * bound to this session's key only, set up after the CA and before the
   * entry, closed before the daemon connection on every path out. Given only
   * when the project has an OAuth-capable MCP server (today's
   * `sessionMcpCallbackRequired`).
   */
  callback?: Readonly<{
    /** Ordered host ports to try (today's `sessionCallbackPortCandidates`). */
    candidates: readonly number[];
    registeredHostPorts?: ReadonlySet<number>;
    ipv6Free?: (port: number) => Promise<boolean>;
    /** Told the port once the listener and the port file are in place. */
    onReady?: (port: number) => void;
  }>;
}>;

export type VmSessionOutcome =
  | Readonly<{ kind: "exited"; status: number }>
  | Readonly<{ kind: "signal"; signal: VmSessionSignal }>
  | Readonly<{ kind: "cancelled" }>
  | Readonly<{ kind: "daemon-closed" }>
  | Readonly<{ kind: "lost"; reason: string }>;

export type VmSessionResult = Readonly<{ outcome: VmSessionOutcome; exitCode: number; key?: string }>;

type StopReason = Readonly<{ kind: "signal"; signal: VmSessionSignal }> | Readonly<{ kind: "cancelled" }>;

/**
 * Starts one session on projectd and runs it to its end. Resolves with the
 * outcome and the CLI's exit code; throws `VmSessionRefused` (connection
 * closed first) when the session did not start. The daemon connection is
 * closed on every path out, so the VM never outlives this call.
 */
export async function runVmSession(input: VmSessionRunInput): Promise<VmSessionResult> {
  const { daemon, entry, io } = input;
  if (entry.tty !== (io.kind === "terminal")) throw new Error("a tty session entry needs the terminal, and only it");
  if (io.kind === "pipes" && !entry.interactive && io.stdin !== null) throw new Error("a session entry with no stdin contract takes no host stdin");
  const graceMs = input.graceMs ?? VM_SESSION_STOP_GRACE_MS;
  const setupTimeoutMs = input.setupTimeoutMs ?? VM_SESSION_SETUP_TIMEOUT_MS;

  let stop: StopReason | undefined;
  let closedByUs = false;
  let channel: ExecChannel | undefined;
  let graceTimer: NodeJS.Timeout | undefined;
  const transports = new Set<Duplex>();

  // Closing the owning connection is what ends the VM (VM-PD-4a).
  const closeAll = (): void => {
    if (graceTimer !== undefined) clearTimeout(graceTimer);
    closedByUs = true;
    daemon.close();
    for (const t of transports) t.destroy();
  };
  let daemonClosed = false;
  void daemon.closed.then(() => {
    daemonClosed = true;
    // Not ours: the VM is dead or dying; end every stream now.
    if (!closedByUs) for (const t of transports) t.destroy();
  });

  // The first stop: K to a running entry, then the grace; before the entry runs, close at once.
  // K signals the entry's whole process group (VM-EX-1: the command runs in
  // its own session), where Docker's init signals only the entry; after the
  // grace both end everything (here projectd kills the VM).
  const beginStop = (): void => {
    if (channel === undefined) {
      closeAll();
      return;
    }
    channel.signal(VM_SESSION_STOP_SIGNAL);
    graceTimer = setTimeout(closeAll, graceMs);
  };
  const requestStop = (reason: StopReason): void => {
    if (stop !== undefined) {
      if (reason.kind === "signal") closeAll();
      return;
    }
    stop = reason;
    beginStop();
  };
  const handlers = VM_SESSION_SIGNALS.map((signal) => [signal, (): void => requestStop({ kind: "signal", signal })] as const);
  const onCancel = (): void => requestStop({ kind: "cancelled" });
  const onEscalate = (): void => {
    if (stop !== undefined) closeAll();
  };
  const releaseSignalExit = deferSignalExit();
  for (const [signal, handler] of handlers) input.signals.on(signal, handler);
  input.cancellation?.signal.addEventListener("abort", onCancel, { once: true });
  input.cancellation?.escalate.addEventListener("abort", onEscalate, { once: true });
  if (input.cancellation?.signal.aborted) onCancel();

  const stopped = (key?: string): VmSessionResult => {
    const reason = stop as StopReason;
    if (reason.kind === "signal") return Object.freeze({ outcome: reason, exitCode: SIGNAL_EXIT_CODES[reason.signal], ...(key === undefined ? {} : { key }) });
    return Object.freeze({ outcome: reason, exitCode: SIGNAL_EXIT_CODES.SIGTERM, ...(key === undefined ? {} : { key }) });
  };
  const daemonGone = (key?: string): VmSessionResult => {
    input.report("runfree: the project daemon closed this session's connection (it stopped or crashed); the agent VM is gone. Run `runfree` again to start a fresh one.");
    return Object.freeze({ outcome: Object.freeze({ kind: "daemon-closed" }), exitCode: SIGNAL_EXIT_CODES.SIGHUP, ...(key === undefined ? {} : { key }) });
  };
  const openExec = async (key: string): Promise<Duplex> => {
    const transport = await daemon.openExec(key);
    transports.add(transport);
    if (closedByUs || daemonClosed) {
      transport.destroy();
      throw new Error("the session is ending");
    }
    return transport;
  };
  const setup = async (key: string, what: string, request: ExecRequest, stdin?: Buffer): Promise<void> => {
    const result = await captureExec(await openExec(key), request, { label: what, timeoutMs: setupTimeoutMs, ...(stdin === undefined ? {} : { stdin }) });
    if (result.status !== 0) {
      const detail = result.stderr.toString("utf8").slice(0, SETUP_DETAIL_BYTES).trim();
      throw new VmSessionRefused(`the agent VM did not start the session: ${what} exited ${result.status}${detail ? `: ${detail}` : ""}. The VM was stopped; run \`runfree\` again for a fresh one.`);
    }
  };

  let key: string | undefined;
  let callback: IngressListener | undefined;
  let admitted = false;
  const admit = (): void => {
    if (admitted) return;
    admitted = true;
    input.onAdmitted?.();
  };
  try {
    // 1. addSession: projectd boots the VM and proves it; closing the connection aborts that.
    let reply: ProjectdReply;
    try {
      reply = await daemon.addSession(input.body);
      admit();
    } catch (error) {
      admit();
      if (stop !== undefined) return stopped();
      if (daemonClosed && !closedByUs) return daemonGone();
      throw error;
    }
    if (stop !== undefined) return stopped();
    if (!reply.ok || typeof reply.key !== "string") {
      throw new VmSessionRefused(`the session did not start: ${String(reply.message ?? reply.code ?? "projectd refused addSession")}`);
    }
    key = reply.key;

    // 2. Shares, then the CA, as root (VM-AG-7).
    try {
      await setup(key, "the share mount", guestShareMount(input.body.vm.shares));
      const ca = guestCaInstall(input.caPem);
      await setup(key, "the proxy CA install", ca.request, ca.stdin);
    } catch (error) {
      if (stop !== undefined) return stopped(key);
      if (daemonClosed && !closedByUs) return daemonGone(key);
      throw error;
    }
    if (stop !== undefined) return stopped(key);

    // 2b. The MCP OAuth callback: this session's key only; the port file before any agent process runs.
    if (input.callback !== undefined) {
      const sessionKey = key;
      try {
        callback = await startSessionCallback({
          open: async (port) => {
            const transport = await daemon.openIngress(sessionKey, port);
            if (closedByUs || daemonClosed) {
              transport.destroy();
              throw new Error("the session is ending");
            }
            return transport;
          },
          candidates: input.callback.candidates,
          ...(input.callback.registeredHostPorts === undefined ? {} : { registeredHostPorts: input.callback.registeredHostPorts }),
          ...(input.callback.ipv6Free === undefined ? {} : { ipv6Free: input.callback.ipv6Free }),
          writePortFile: (port) => setup(sessionKey, "the MCP OAuth callback port file", callbackPortFileRequest(port)),
        });
      } catch (error) {
        if (stop !== undefined) return stopped(key);
        if (daemonClosed && !closedByUs) return daemonGone(key);
        throw new VmSessionRefused(error instanceof Error ? error.message : String(error));
      }
      if (stop !== undefined) return stopped(key);
      input.callback.onReady?.(callback.port);
    }

    // 3. The session entry as uid 1000, with a pty or pipes.
    const transport = await openExec(key);
    const onStarted = (started: ExecChannel): void => {
      channel = started;
      if (stop !== undefined) beginStop();
    };
    if (io.kind === "terminal") await runAttachedExec(transport, entry.request, io.terminal, onStarted);
    else await runPipedExec(transport, entry.request, { stdin: io.stdin, stdout: io.stdout, stderr: io.stderr }, onStarted);
    const outcome: ExecOutcome = await (channel as ExecChannel).exit;

    if (stop !== undefined) return stopped(key);
    if (outcome.kind === "exited") return Object.freeze({ outcome, exitCode: outcome.status, key });
    // Lost without an exit status: a closed daemon connection names the cause.
    if (!daemonClosed) await Promise.race([daemon.closed, new Promise((resolve) => setTimeout(resolve, CAUSE_WAIT_MS).unref())]);
    if (daemonClosed && !closedByUs) return daemonGone(key);
    input.report(`runfree: lost the agent VM (${outcome.reason}); the session ended. The project daemon log says why; the next \`runfree\` starts a fresh VM.`);
    return Object.freeze({ outcome: Object.freeze({ kind: "lost", reason: outcome.reason }), exitCode: VM_SESSION_LOST_EXIT_CODE, key });
  } catch (error) {
    if (error instanceof VmSessionRefused) throw error;
    if (stop !== undefined) return stopped(key);
    throw error;
  } finally {
    // MCP-6: the callback route goes before the session (closing the connection ends the VM).
    void callback?.close();
    closeAll();
    admit();
    for (const [signal, handler] of handlers) input.signals.off(signal, handler);
    input.cancellation?.signal.removeEventListener("abort", onCancel);
    input.cancellation?.escalate.removeEventListener("abort", onEscalate);
    releaseSignalExit();
  }
}
