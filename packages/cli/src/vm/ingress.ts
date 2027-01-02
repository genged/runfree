// Ingress on the VM backend: host loopback into one agent VM's loopback
// (VM runtime spec §14 ingress rows, §7 `ingress`, VM-EX-6, MCP-6; plan WP5.1).
//
//   host 127.0.0.1:H  (listenIngress; one listener, bound to one session key)
//     each accepted connection ─▶ a new projectd connection ─▶ openStream
//       {key, service: "ingress", port: P} ─▶ the VM's rf.ctl ingress stream,
//       first line "P\n" (written by projectd) ─▶ vsockbridge ─▶ guest 127.0.0.1:P
//
// It replaces today's socat containers (`runtime/ingress-forwarder.ts`):
//
//   - `runfree forward` / `runfree vnc`: the session is resolved once, by the
//     one-live-session rule (`chooseIngressSession`, today's
//     `resolveAgentExecTarget`), and the listener keeps that session's key.
//     A later connection never moves to another session: once that session
//     ends, projectd refuses the open and the connection is closed.
//   - `runfree vnc`: `x11vnc` runs as uid 1000, started guest-detached by
//     a capture exec through busybox `setsid` (D36); it lives as long as the
//     VM, and `vnc stop` closes only the forward.
//   - MCP OAuth callback: the session's own CLI holds a listener bound to its
//     own key (MCP-6), picks the port, and writes the port file over exec
//     before the entry runs. There is no in-session bridge: the ingress
//     stream lands on the guest's loopback, where the agent's callback server
//     listens. The listener dies with the CLI, so nothing is left to reclaim.
//
// Every refusal here comes before a bind or an open: a bad port, a host port
// a caller refuses (another project's host service), more than one live
// session, a malformed status reply. The guest bridge checks the port line
// again (vsockbridge `ingress_port`), and the host mux lets only the host
// open ingress (VM-MX-5, SEC-1). The port is routing, not a secret: the
// client checks OAuth state, PKCE and issuer, as today (MCP-6).
//
// `runfree forward` and `vnc` do not hold a listener in the CLI: projectd
// holds it through its `forward` op (projectd/forwards.ts, D36), built on
// `listenIngress`. The MCP OAuth callback stays the session CLI's own.

import net from "node:net";
import type { Duplex } from "node:stream";

import { parseLiveSessions, type ProjectdLiveSession } from "@runfree/runtime-contracts/projectd-api";

import { CliError } from "../errors.ts";
import { remedy } from "../remedies.ts";
import type { CapturedExec, ExecRequest } from "./exec-client.ts";
import type { ProjectdConnection } from "./projectd/client.ts";
import { endThenDestroy } from "./projectd/relay.ts";
import { GUEST_BUSYBOX, GUEST_RF_DIR } from "./session-env.ts";

/** The only address an ingress listener binds. */
export const INGRESS_BIND_HOST = "127.0.0.1";
/** How long one accepted connection waits for its ingress stream before it is closed. */
export const INGRESS_OPEN_TIMEOUT_MS = 10_000;
/** After the guest ends cleanly, how long the host client may go without write progress before it is destroyed. */
export const INGRESS_DRAIN_IDLE_MS = 5_000;
/** The guest's agent user (`DEFAULT_AGENT_USER`). */
export const INGRESS_AGENT_UID = 1000;
export const INGRESS_AGENT_GID = 1000;
/**
 * The in-guest port file the Claude and Codex wrappers read
 * (`claude-runfree.sh`, `codex-runfree.sh`); equal to today's
 * `SESSION_MCP_CALLBACK_PORT_FILE` (asserted by ingress.test.ts; not
 * imported, so this module loads no Docker code).
 */
export const GUEST_CALLBACK_PORT_FILE = "/tmp/runfree-mcp-oauth-callback-port";

/** Opens one ingress stream to the bound session's guest port. Rejects when projectd refuses. */
export type IngressOpen = (agentPort: number) => Promise<Duplex>;

/** A port 1..65535 as an integer; anything else is a refusal before any side effect. */
export function ingressPort(value: unknown, what: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1 || value > 65535) {
    throw new CliError(`${what} must be a port number between 1 and 65535`);
  }
  return value;
}

// ---------------------------------------------------------------- session choice

/**
 * The one-live-session rule (today's `resolveAgentExecTarget`): exactly one
 * live session, or a refusal naming what is there. A consumer acting on
 * "the" session never picks between several.
 */
export function chooseIngressSession(sessions: readonly ProjectdLiveSession[]): ProjectdLiveSession {
  if (sessions.length === 0) throw new CliError("no live session for this project - start one with `runfree` first");
  if (sessions.length > 1) {
    throw new CliError(
      `cannot resolve the agent session: ${sessions.length} sessions are live (${sessions.map((s) => s.sessionId).join(", ")}); this operation needs exactly one`,
    );
  }
  return sessions[0] as ProjectdLiveSession;
}

/** `status`, then the rule. A malformed list is a refusal, never a guess. */
export async function resolveIngressSession(connection: Pick<ProjectdConnection, "request">): Promise<ProjectdLiveSession> {
  const reply = await connection.request({ op: "status" });
  const sessions = parseLiveSessions(reply);
  if (sessions === undefined) {
    throw new CliError(`the project daemon answered status with ${reply.ok ? "a malformed session list" : `a refusal: ${String(reply.message)}`}`);
  }
  return chooseIngressSession(sessions);
}

/** Each call: a new projectd connection, turned into an ingress stream on `key`'s VM (D29). */
export function projectdIngressOpener(connect: () => Promise<ProjectdConnection>, key: string): IngressOpen {
  return async (agentPort) => {
    const connection = await connect();
    return connection.openStream({ key, service: "ingress", port: ingressPort(agentPort, "the agent port") });
  };
}

// ---------------------------------------------------------------- listener

export type IngressListenerOptions = Readonly<{
  hostPort: number;
  agentPort: number;
  open: IngressOpen;
  /** A reason to refuse this host port (today's `registeredHostServicePortRefusal`), checked before the bind. */
  hostPortRefusal?: (port: number) => string | undefined;
  openTimeoutMs?: number;
}>;

export type IngressListener = Readonly<{
  host: string;
  port: number;
  agentPort: number;
  /** Accepted connections still open. */
  connections(): number;
  /** Stops accepting and cuts every open connection. Idempotent. */
  close(): Promise<void>;
}>;

/** The host port is taken (by anything); the callback picks another, a forward reports it. */
export class IngressPortInUse extends CliError {
  readonly port: number;
  constructor(port: number) {
    super(`host port ${INGRESS_BIND_HOST}:${port} is already in use`);
    this.name = "IngressPortInUse";
    this.port = port;
  }
}

/**
 * Binds `127.0.0.1:hostPort` only, and splices each accepted connection to a
 * fresh ingress stream. Half-close passes both ways (VM-MX-4). A connection
 * whose open fails or takes longer than the timeout is closed; the listener
 * goes on.
 */
export async function listenIngress(o: IngressListenerOptions): Promise<IngressListener> {
  const hostPort = ingressPort(o.hostPort, "the host port");
  const agentPort = ingressPort(o.agentPort, "the agent port");
  const refusal = o.hostPortRefusal?.(hostPort);
  if (refusal !== undefined) throw new CliError(refusal);
  const openTimeoutMs = o.openTimeoutMs ?? INGRESS_OPEN_TIMEOUT_MS;
  const live = new Set<Duplex>();
  const clients = new Set<net.Socket>();
  let closing = false;

  const server = net.createServer({ allowHalfOpen: true, pauseOnConnect: true }, (client) => {
    client.on("error", () => client.destroy());
    if (closing) {
      client.destroy();
      return;
    }
    live.add(client);
    clients.add(client);
    client.once("close", () => {
      live.delete(client);
      clients.delete(client);
    });
    const timer = setTimeout(() => client.destroy(), openTimeoutMs);
    o.open(agentPort).then(
      (stream) => {
        clearTimeout(timer);
        if (closing || client.destroyed) {
          stream.destroy();
          return;
        }
        live.add(stream);
        stream.on("error", () => stream.destroy());
        stream.once("close", () => {
          live.delete(stream);
          // A clean end may leave piped bytes queued for the client: end it
          // and let them go out (bounded). A reset or a cut resets the client.
          if (stream.readableEnded && stream.writableFinished) endThenDestroy(client, INGRESS_DRAIN_IDLE_MS);
          else client.destroy();
        });
        client.once("close", () => stream.destroy());
        client.pipe(stream);
        stream.pipe(client);
        client.resume();
      },
      () => {
        clearTimeout(timer);
        client.destroy();
      },
    );
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", (error: NodeJS.ErrnoException) => {
      reject(error.code === "EADDRINUSE" || error.code === "EACCES" ? new IngressPortInUse(hostPort) : error);
    });
    server.listen({ host: INGRESS_BIND_HOST, port: hostPort, exclusive: true }, () => resolve());
  });
  const bound = server.address() as net.AddressInfo;
  if (bound.address !== INGRESS_BIND_HOST || bound.port !== hostPort) {
    server.close();
    throw new Error(`the ingress listener bound ${bound.address}:${bound.port}, not ${INGRESS_BIND_HOST}:${hostPort}`);
  }
  server.on("error", () => undefined);

  let closed: Promise<void> | undefined;
  return Object.freeze({
    host: bound.address,
    port: bound.port,
    agentPort,
    connections: () => clients.size,
    close: () => {
      closed ??= new Promise<void>((resolve) => {
        closing = true;
        server.close(() => resolve());
        for (const s of live) s.destroy();
        live.clear();
        clients.clear();
      });
      return closed;
    },
  });
}

// ---------------------------------------------------------------- MCP OAuth callback

/** Advisory: whether a host process holds `[::1]:port` (a browser may try `localhost` there first). A host without IPv6 loopback counts as free. */
export async function ipv6LoopbackFree(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const probe = net.createServer();
    probe.once("error", (error: NodeJS.ErrnoException) => resolve(error.code === "EADDRNOTAVAIL" || error.code === "EAFNOSUPPORT"));
    probe.listen({ host: "::1", port, exclusive: true, ipv6Only: true }, () => probe.close(() => resolve(true)));
  });
}

/** The exec that records the callback port for the agent wrappers: uid 1000, Runfree's busybox, the value as argv. */
export function callbackPortFileRequest(port: number): ExecRequest {
  ingressPort(port, "the callback port");
  return Object.freeze({
    argv: Object.freeze([GUEST_BUSYBOX, "sh", "-c", 'umask 077 && printf "%s\\n" "$1" > "$2"', "callback-port", String(port), GUEST_CALLBACK_PORT_FILE]),
    uid: INGRESS_AGENT_UID,
    gid: INGRESS_AGENT_GID,
    cwd: "/",
    env: Object.freeze({ PATH: GUEST_RF_DIR }),
  });
}

export type SessionCallbackOptions = Readonly<{
  /** This session's opener only (MCP-6): `projectdIngressOpener(connect, key)` with the session's own key. */
  open: IngressOpen;
  /** Ordered candidates (today's `sessionCallbackPortCandidates`). */
  candidates: readonly number[];
  /** Ports any project approved as a host service: never a candidate (HS7). */
  registeredHostPorts?: ReadonlySet<number>;
  ipv6Free?: (port: number) => Promise<boolean>;
  /** Runs `callbackPortFileRequest(port)` in the session's VM; rejects on a non-zero status. */
  writePortFile(port: number): Promise<void>;
}>;

/**
 * The session's callback, before its entry runs: the first candidate whose
 * host loopback port is free on both families is bound (the bind is the
 * reservation), then the port file is written. Any failure closes the
 * listener and throws, so the caller refuses the session.
 */
export async function startSessionCallback(o: SessionCallbackOptions): Promise<IngressListener> {
  const ipv6Free = o.ipv6Free ?? ipv6LoopbackFree;
  let listener: IngressListener | undefined;
  let tried = 0;
  for (const port of o.candidates) {
    if (o.registeredHostPorts?.has(port)) continue;
    tried += 1;
    if (!(await ipv6Free(port))) continue;
    try {
      listener = await listenIngress({ hostPort: port, agentPort: port, open: o.open });
      break;
    } catch (error) {
      if (error instanceof IngressPortInUse) continue;
      throw error;
    }
  }
  if (listener === undefined) {
    throw new CliError(`the MCP OAuth callback for this session could not be set up: no free loopback port among ${tried} candidates. Nothing was left running for this session; retry the command`);
  }
  try {
    await o.writePortFile(listener.port);
  } catch (error) {
    await listener.close();
    throw new CliError(`the MCP OAuth callback for this session could not be set up: ${error instanceof Error ? error.message : String(error)}. Nothing was left running for this session; retry the command`);
  }
  return listener;
}

// ---------------------------------------------------------------- VNC

export type VncServerOptions = Readonly<{
  agentPort: number;
  display: string;
  /** Empty: no password (`--no-password`). */
  password: string;
  clipboard: boolean;
  /** The session environment (PATH, HOME, ...) the agent user runs with. */
  env: Readonly<Record<string, string>>;
}>;

export type VncExec = Readonly<{
  /** One exec on the session's VM, captured; it ends when its command ends. */
  capture(request: ExecRequest): Promise<CapturedExec>;
}>;

/** Today's x11vnc command (`runtime/vnc.ts`); clipboard exchange is off unless asked. */
export const X11VNC_SCRIPT = `
set -eu
log="/tmp/x11vnc-\${VNC_PORT}.log"
sel_args="-nosel"
if [ "\${VNC_CLIPBOARD:-0}" = "1" ]; then sel_args=""; fi
if [ -n "\${VNC_PASSWORD:-}" ]; then
  exec x11vnc -display "$VNC_DISPLAY" -rfbport "$VNC_PORT" -forever -shared $sel_args -passwd "$VNC_PASSWORD" -o "$log"
fi
exec x11vnc -display "$VNC_DISPLAY" -rfbport "$VNC_PORT" -forever -shared $sel_args -nopw -o "$log"
`;

/** Exit 0 when something listens on TCP port $1 (any address), read from /proc with Runfree's busybox: no image tool needed. */
export const VNC_LISTENING_SCRIPT = `
p=$(${GUEST_BUSYBOX} printf '%04X' "$1")
${GUEST_BUSYBOX} cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | ${GUEST_BUSYBOX} grep -Eq "^ *[0-9]+: [0-9A-F]+:$p [0-9A-F]+:[0-9A-F]{4} 0A "
`;

const VNC_DISPLAY = /^[A-Za-z0-9_.:-]+$/;
const VNC_START_POLLS = 10;
const VNC_START_POLL_MS = 500;

function agentRequest(argv: readonly string[], env: Readonly<Record<string, string>>): ExecRequest {
  return Object.freeze({ argv: Object.freeze([...argv]), uid: INGRESS_AGENT_UID, gid: INGRESS_AGENT_GID, cwd: "/", env: Object.freeze({ ...env }) });
}

/**
 * Starts today's x11vnc script detached in the guest (spec D36): Runfree's
 * busybox `setsid` forks it into its own session, with no stdin and its
 * output discarded, and the exec returns at once. The exec's process group
 * is not x11vnc's, so the end of the exec stream (VM-EX-3) does not hang it
 * up: x11vnc lives as long as the VM.
 */
export function detachedX11vncRequest(env: Readonly<Record<string, string>>): ExecRequest {
  return agentRequest(
    [GUEST_BUSYBOX, "sh", "-c", `exec ${GUEST_BUSYBOX} setsid sh -c "$1" x11vnc </dev/null >/dev/null 2>&1`, "start-x11vnc", X11VNC_SCRIPT],
    env,
  );
}

/**
 * `runfree vnc`'s server bootstrap, as today: an x11vnc already listening on
 * the port is kept (`"running"`); else x11vnc must be in the image, starts
 * guest-detached (`detachedX11vncRequest`), and must listen within five
 * seconds. Nothing on the host holds it: `vnc stop` closes only the forward.
 */
export async function startVncServer(
  exec: VncExec,
  o: VncServerOptions,
  delay: (ms: number) => Promise<void> = (ms) => new Promise((r) => setTimeout(r, ms)),
): Promise<"running" | "started"> {
  const port = ingressPort(o.agentPort, "--agent-port");
  if (!VNC_DISPLAY.test(o.display)) throw new CliError("--display requires a value like :0");
  const listening = async (): Promise<boolean> => (await exec.capture(agentRequest([GUEST_BUSYBOX, "sh", "-c", VNC_LISTENING_SCRIPT, "listening", String(port)], o.env))).status === 0;
  if (await listening()) return "running";
  const probe = await exec.capture(agentRequest(["sh", "-c", "command -v x11vnc >/dev/null 2>&1"], o.env));
  if (probe.status !== 0) {
    throw new CliError(`x11vnc not found in the agent image; add x11vnc and an X server (for example xvfb) to .runfree/image/Dockerfile and run \`${remedy.rebuild()}\``);
  }
  const started = await exec.capture(detachedX11vncRequest({
    ...o.env,
    VNC_PORT: String(port),
    VNC_PASSWORD: o.password,
    VNC_DISPLAY: o.display,
    VNC_CLIPBOARD: o.clipboard ? "1" : "0",
  }));
  if (started.status !== 0) {
    // Guest output: control characters replaced before it reaches the terminal (review L5).
    const detail = started.stderr.toString("utf8").slice(0, 300).replace(/[\u0000-\u001f\u007f-\u009f]/g, "?").trim();
    throw new CliError(`x11vnc did not start in the session (exit ${started.status}): ${detail}`);
  }
  for (let attempt = 0; attempt < VNC_START_POLLS; attempt += 1) {
    if (await listening()) return "started";
    await delay(VNC_START_POLL_MS);
  }
  throw new CliError(`x11vnc did not start on agent port ${port}; it logs to /tmp/x11vnc-${port}.log in the session's VM`);
}
