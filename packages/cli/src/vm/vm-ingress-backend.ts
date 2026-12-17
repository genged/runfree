// `runfree forward` and `runfree vnc` on the VM backend (VM runtime spec D36,
// §14 ingress rows; plan WP6.5), and `proxyStatusFile` (MCP OAuth clear).
//
//   start    one live session (today's rule) ─▶ [vnc: x11vnc guest-detached]
//            ─▶ projectd `forward {key, hostPort, guestPort, purpose}`: the
//            daemon refuses another project's host-service port before the
//            bind, binds 127.0.0.1 only, and holds the listener; the command
//            returns at once. The forward ends with its session.
//   stop     projectd `unforward` of this purpose (one host port, or all)
//   status   projectd `listForwards` of this purpose
//
// Nothing here starts a daemon: with none running there is no session to
// forward to. The ingress stream lands on the guest's loopback, so a service
// listening only on 127.0.0.1 in the session is reachable (today's "listen on
// 0.0.0.0" hint does not apply here).

import childProcess from "node:child_process";

import { parseForwards, parseLiveSessions, type ProjectdForward, type ProjectdForwardPurpose } from "@runfree/runtime-contracts/projectd-api";
import { parseGenerationStatusLine, type ParsedGenerationStatus } from "@runfree/runtime-contracts/proxy-status";

import { CliError } from "../errors.ts";
import type { ForwardOptions } from "../runtime/forward.ts";
import type { RuntimeContext } from "../runtime/types.ts";
import type { VncOptions } from "../runtime/vnc.ts";
import { vmCredentialDeps, type VmCredentialDeps } from "./credential-runtime.ts";
import { captureExec, type ExecRequest } from "./exec-client.ts";
import { chooseIngressSession, startVncServer } from "./ingress.ts";
import type { ProjectdConnection, ProjectdReply } from "./projectd/client.ts";
import { reservedGuestPortRefusal, VM_AGENT_HOME, VM_DEFAULT_PATH } from "./session-env.ts";
import type { VmDaemon } from "./vm-backend.ts";

export type VmIngressDeps = Readonly<{
  connect(context: RuntimeContext): Promise<VmDaemon | undefined>;
  connectRaw(context: RuntimeContext): Promise<ProjectdConnection>;
  delay(ms: number): Promise<void>;
  print(line: string): void;
  /** Another project's host-service port (HS7, A4); checked before any agent-side setup, as today. projectd checks again before the bind. */
  hostPortRefusal(context: RuntimeContext, port: number): string | undefined;
}>;

const NO_SESSION = `no live session for this project - start one with \`runfree\` first`;

function refused(reply: ProjectdReply, what: string): CliError {
  return new CliError(`${what}: ${String(reply.message ?? reply.code ?? "the project daemon refused")}`);
}

async function withDaemon<T>(context: RuntimeContext, deps: VmIngressDeps, absent: () => T, run: (daemon: VmDaemon) => Promise<T>): Promise<T> {
  const daemon = await deps.connect(context);
  if (daemon === undefined) return absent();
  try {
    return await run(daemon);
  } finally {
    daemon.close();
  }
}

async function forwardsOf(daemon: VmDaemon, purpose: ProjectdForwardPurpose): Promise<readonly ProjectdForward[]> {
  const reply = await daemon.request({ op: "listForwards", purpose }, 5_000);
  const forwards = parseForwards(reply);
  if (forwards === undefined) throw reply.ok ? new CliError("the project daemon sent a malformed forward list") : refused(reply, "the project daemon did not list its forwards");
  return forwards;
}

async function liveSession(daemon: VmDaemon) {
  const reply = await daemon.request({ op: "status" }, 5_000);
  const sessions = parseLiveSessions(reply);
  if (sessions === undefined) throw new CliError(`the project daemon answered status with ${reply.ok ? "a malformed session list" : `a refusal: ${String(reply.message)}`}`);
  return chooseIngressSession(sessions);
}

async function openForward(daemon: VmDaemon, key: string, hostPort: number, guestPort: number, purpose: ProjectdForwardPurpose): Promise<ProjectdForward> {
  const reply = await daemon.request({ op: "forward", key, hostPort, guestPort, purpose }, 15_000);
  if (!reply.ok) throw refused(reply, `the forward of host port ${hostPort} was not opened`);
  return reply.forward as ProjectdForward;
}

function said(deps: VmIngressDeps, line: string): number {
  deps.print(line);
  return 0;
}

function describe(f: ProjectdForward): string {
  return `127.0.0.1:${f.hostPort} -> agent:${f.guestPort} (session ${f.sessionId})`;
}

/** `runfree forward [<port>] [start|stop|status]` on the VM backend. */
export async function vmForward(options: ForwardOptions, context: RuntimeContext, deps: VmIngressDeps): Promise<number> {
  switch (options.action) {
    case "status":
      return withDaemon(context, deps, () => said(deps, "no port forwards open"), async (daemon) => {
        const forwards = await forwardsOf(daemon, "port");
        if (forwards.length === 0) deps.print("no port forwards open");
        for (const f of forwards) deps.print(`forward open: ${describe(f)}`);
        return 0;
      });
    case "stop":
      return withDaemon(context, deps, () => said(deps, "no port forwards to stop"), async (daemon) => {
        const reply = await daemon.request({ op: "unforward", purpose: "port", ...(options.hostPort === undefined ? {} : { hostPort: Number(options.hostPort) }) }, 5_000);
        if (!reply.ok) throw refused(reply, "the port forwards were not closed");
        const closed = Array.isArray(reply.closed) ? reply.closed as number[] : [];
        if (closed.length === 0) deps.print("no port forwards to stop");
        for (const port of closed) deps.print(`forward closed: 127.0.0.1:${port}`);
        return 0;
      });
    case "start": {
      if (options.hostPort === undefined || options.agentPort === undefined) throw new CliError("forward start requires a port\nusage: runfree forward [<port>] [start|stop|status] [--host-port PORT] [--agent-port PORT]");
      const hostPort = Number(options.hostPort);
      const agentPort = Number(options.agentPort);
      const reserved = reservedGuestPortRefusal(agentPort);
      if (reserved !== undefined) throw new CliError(reserved);
      return withDaemon(context, deps, () => {
        throw new CliError(NO_SESSION);
      }, async (daemon) => {
        const session = await liveSession(daemon);
        const forward = await openForward(daemon, session.key, hostPort, agentPort, "port");
        deps.print(`forward open: ${describe(forward)}`);
        deps.print(`  it closes when that session ends, or with: runfree forward ${forward.hostPort} stop`);
        return 0;
      });
    }
  }
}

/** The agent user's exec on one session's VM, captured. */
function agentExec(deps: VmIngressDeps, context: RuntimeContext, key: string) {
  return {
    capture: async (request: ExecRequest) => {
      const connection = await deps.connectRaw(context);
      const stream = await connection.openStream({ key, service: "exec" });
      return captureExec(stream, request, { label: "the VNC server", timeoutMs: 30_000 });
    },
  };
}

/** `runfree vnc [start|stop|restart|status]` on the VM backend. */
export async function vmVnc(options: VncOptions, context: RuntimeContext, deps: VmIngressDeps): Promise<number> {
  switch (options.action) {
    case "status":
      return withDaemon(context, deps, () => said(deps, "no vnc forward found"), async (daemon) => {
        const forwards = await forwardsOf(daemon, "vnc");
        if (forwards.length === 0) deps.print("no vnc forward found");
        for (const f of forwards) deps.print(`vnc forward: ${describe(f)}`);
        return 0;
      });
    case "stop":
      // Only the forward: x11vnc lives as long as the VM (D36).
      return withDaemon(context, deps, () => said(deps, "no vnc forward found"), async (daemon) => {
        const reply = await daemon.request({ op: "unforward", purpose: "vnc", ...(options.hostPortExplicit ? { hostPort: Number(options.hostPort) } : {}) }, 5_000);
        if (!reply.ok) throw refused(reply, "the vnc forward was not closed");
        const closed = Array.isArray(reply.closed) ? reply.closed as number[] : [];
        if (closed.length === 0) deps.print("no vnc forward found");
        for (const port of closed) deps.print(`stopping vnc forward: 127.0.0.1:${port}`);
        return 0;
      });
    case "start":
    case "restart": {
      // Before x11vnc starts in the guest (today's order, vnc.ts): a refused
      // port leaves nothing running.
      const refusal = reservedGuestPortRefusal(Number(options.agentPort)) ?? deps.hostPortRefusal(context, Number(options.hostPort));
      if (refusal !== undefined) throw new CliError(refusal);
      return withDaemon(context, deps, () => {
        throw new CliError(NO_SESSION);
      }, async (daemon) => {
        const session = await liveSession(daemon);
        if (options.startServer) {
          const state = await startVncServer(agentExec(deps, context, session.key), {
            agentPort: Number(options.agentPort),
            display: options.display,
            password: options.password,
            clipboard: options.clipboard,
            env: { PATH: VM_DEFAULT_PATH, HOME: VM_AGENT_HOME },
          }, deps.delay);
          deps.print(state === "running" ? `x11vnc is already listening in session ${session.sessionId} on port ${options.agentPort}` : `started x11vnc in session ${session.sessionId} on port ${options.agentPort}`);
        }
        await openForward(daemon, session.key, Number(options.hostPort), Number(options.agentPort), "vnc");
        deps.print(`ready: vnc://127.0.0.1:${options.hostPort}`);
        if (options.password && options.startServer) deps.print(`password: ${options.password}`);
        deps.print(`TigerVNC: vncviewer 127.0.0.1::${options.hostPort}`);
        return 0;
      });
    }
  }
}

/** The `runfree status` forward lines: this project's open forwards, from the daemon's own `status`. */
export function forwardStatusLines(reply: ProjectdReply): string[] {
  const forwards = parseForwards({ ok: true, forwards: reply.forwards });
  if (forwards === undefined) return ["forwards: unreadable (malformed daemon reply)"];
  if (forwards.length === 0) return ["forwards: none"];
  return forwards.map((f) => `forward (${f.purpose}): ${describe(f)}`);
}

/**
 * `proxyStatusFile` on the VM backend: the request proxy's status file,
 * read over the control channel by projectd (`requestProxyStatus`), parsed
 * here with the same strict reader. Undefined when no proxy VM serves.
 * Synchronous (as the interface is): the CLI's bounded one-shot carries it.
 */
export function vmProxyStatusFile(context: RuntimeContext, transport: VmCredentialDeps = defaultTransport(context)): ParsedGenerationStatus | undefined {
  if (!transport.daemonPresent()) return undefined;
  const reply = transport.call({ op: "requestProxyStatus" });
  if (!reply.ok) {
    if (reply.code === "proxy-down") return undefined;
    throw new CliError(`the project daemon did not read the request proxy status: ${String(reply.message)}`);
  }
  if (reply.status === null) return undefined;
  if (typeof reply.status !== "string") throw new CliError("the project daemon sent a malformed request proxy status");
  return parseGenerationStatusLine(reply.status);
}

function defaultTransport(context: RuntimeContext): VmCredentialDeps {
  return vmCredentialDeps({
    projectRoot: context.projectRoot,
    env: { ...process.env, ...context.env },
    spawnSync: (command, args, options) => childProcess.spawnSync(command, [...args], { ...options, timeout: 15_000 }),
  });
}

