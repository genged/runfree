// The project daemon core (VM runtime spec VM-PD-1..9, SEC-12, D12, D28, D30;
// plan WP2.3). One daemon per project, started detached by the first CLI that
// needs it, as `rfconfine lock vm/projectd.lock -- runfree runtime projectd`.
//
// Start order: every refusal comes before any side effect.
//
//   socket budget (VM-PD-1a) ─▶ vm/ folder 0700 + owner (SEC-12)
//     ─▶ this pid holds projectd.lock (/proc/locks on Linux, lsof on macOS)
//     ─▶ nothing but a socket at projectd.sock
//     ─── refusals above, side effects below ───
//     ─▶ projectd.log ─▶ projectd.pid ─▶ sweep leftover s-* folders (VM-PD-6)
//     ─▶ unlink the leftover socket inode ─▶ bind (umask 077) ─▶ serve
//
// Sessions are connection-scoped (VM-PD-4, VM-PD-4a): a session lives as long
// as the connection that added it; when it closes, the session table kills
// its agent VMs and removes their sessions (sessions.ts, WP2.6). The session
// table launches each agent VM inside addSession (agent-vm.ts: boot proof,
// netns proof and muxes before the reply, WP3.1, WP3.3); a connection that
// closes while its VM starts aborts that launch at once. A daemon started
// without a session table refuses session ops with `not-built`. The shared proxy VM (proxy-vm.ts,
// WP2.4) boots on the first op that needs it (`setPolicy`, `addSession`,
// `restart`), never at daemon start; its ops are in proxy-ops.ts.
// `openStream` turns its connection into that stream's raw bytes after the
// `{ok:true}` line (D29); a refused one leaves it a request connection. Idle exit (VM-PD-5): no client and no
// session for `idleMs` → stop. Helpers die with the daemon through
// rfconfine's parent-death signal (VM-PD-6); an orderly stop kills them too.

import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import type { Duplex } from "node:stream";

import {
  type HelloReply,
  PROJECTD_FROZEN_OPS,
  PROJECTD_MAX_REPLY_BYTES,
  PROJECTD_MAX_REQUEST_BYTES,
  PROJECTD_PROTOCOL_VERSION,
  type ProjectdError,
  projectdError,
  type ProjectdRequest,
  parseProjectdRequest,
} from "@runfree/runtime-contracts/projectd-api";

import { CliError } from "../../errors.ts";
import { assertVmSocketBudget } from "../sockets.ts";
import { ProjectdChildren } from "./children.ts";
import { ProxyEventLog } from "./event-log.ts";
import { holdsProjectdLock } from "./lock.ts";
import { RotatingLog } from "./log.ts";
import { defaultDialerLauncher, DialerSupervisor, ProxyNet } from "./proxy-net.ts";
import { ProxyOps, proxyFailure } from "./proxy-ops.ts";
import { defaultProxyVmDeps, ProxyVm, type ProxyVmDeps, type ProxyVmOptions } from "./proxy-vm.ts";
import { spliceStreams } from "./relay.ts";
import { ForwardTable } from "./forwards.ts";
import { listenIngress } from "../ingress.ts";
import { registeredHostServicePortRefusal } from "../../host-service-registry.ts";
import { AgentVmLauncher, defaultAgentVmDeps } from "../agent-vm.ts";
import { sweepSessionFolders } from "../session-folder.ts";
import { defaultSessionTableDeps, type SessionProxy, SessionTable } from "./sessions.ts";
import { assertVmFolder, type FolderOwner, isProjectHash, procStartTime, type ProjectdPaths, projectdVmFolders, readPidFile, writePidFile } from "./state.ts";

/** VM-PD-5 default (O2 proposed number). */
export const PROJECTD_IDLE_MS = 10 * 60 * 1000;

/** The proxy VM's console (a new file each boot, VM-PX-9) and event log (VM-PX-8), in `vm/`. */
export const PROXY_CONSOLE_FILE = "proxy.console";
export const PROXY_EVENT_LOG_FILE = "proxy-events.log";

const NOT_BUILT: Readonly<Record<string, string>> = Object.freeze({
  addSession: "WP3.1: the session table, which this daemon was started without",
  removeSession: "WP3.1: the session table, which this daemon was started without",
  openStream: "WP3.1: the session table, which this daemon was started without",
  forward: "WP3.1: the session table, which this daemon was started without",
  unforward: "WP3.1: the session table, which this daemon was started without",
  listForwards: "WP3.1: the session table, which this daemon was started without",
});
const PROXY_OPS = new Set(["setPolicy", "setToken", "pending", "decide", "clearDeny", "audit", "verbose", "logs", "restart", "requestProxyStatus"]);

export type ProjectdOptions = Readonly<{
  paths: ProjectdPaths;
  /** This daemon's build label. */
  build: string;
  idleMs?: number;
  platform?: NodeJS.Platform;
  /** Test-only: the API protocol this daemon speaks, to stand in for an older or newer build (VM-PD-7). */
  protocol?: number;
  /** The proxy build label of the parts this daemon boots (its manifest's `proxyBuild`); reported in `hello`. */
  partsProxyBuild?: string | null;
}>;

export type ProjectdDeps = Readonly<{
  pid: number;
  owner: FolderOwner;
  holdsLock(lockFile: string, pid: number): boolean;
  startTime(pid: number): string | undefined;
  children?: ProjectdChildren;
  randomHex(): string;
  /** The session table over the proxy VM and agent VM hooks (WP2.4, WP3.1); absent → session ops refuse `not-built`. */
  sessions?: (log: (line: string) => void, proxyNet: ProxyNet | undefined, proxy: SessionProxy | undefined, children: ProjectdChildren) => SessionTable;
  /** The dialer and host services the proxy VM's rf.net reaches (WP2.5); started after the socket binds. */
  proxyNet?: (log: (line: string) => void) => ProxyNet;
  /** The proxy VM's side effects (WP2.4); absent → proxy ops refuse `not-built`. */
  proxyVm?: (log: (line: string) => void, children: ProjectdChildren) => ProxyVmDeps;
  /** Test deadlines for the proxy VM boot steps. */
  proxyVmDeadlines?: ProxyVmOptions["deadlines"];
  /** Test-only: a smaller cap per event log file than the 8 MiB default, so rotation is reachable live. */
  proxyEventLogCap?: number;
  /** Why a forward may not bind this host port (default: the host-service port registry, HS7). */
  forwardHostPortRefusal?: (port: number) => string | undefined;
  /** The forward listener (default `listenIngress`: 127.0.0.1 only). */
  listenForward?: typeof listenIngress;
}>;

export function defaultProjectdDeps(paths?: ProjectdPaths): ProjectdDeps {
  if (typeof process.getuid !== "function") throw new CliError("refusing to start the project daemon: this platform has no user id");
  return {
    pid: process.pid,
    owner: { uid: process.getuid() },
    holdsLock: (lockFile, pid) => holdsProjectdLock(lockFile, pid),
    startTime: (pid) => procStartTime(pid),
    randomHex: () => Math.floor(Math.random() * 0xffffffff).toString(16),
    ...(paths === undefined
      ? {}
      : {
          proxyNet: (log: (line: string) => void) => new ProxyNet({ dialer: new DialerSupervisor(defaultDialerLauncher(paths), log), log }),
          proxyVm: (log: (line: string) => void, children: ProjectdChildren) => defaultProxyVmDeps({ paths, uid: process.getuid?.() ?? -1, children, log }),
          // D30: agent VMs are projectd's children, launched inside addSession.
          sessions: (log: (line: string) => void, _net: ProxyNet | undefined, proxy: SessionProxy | undefined, children: ProjectdChildren) => {
            if (proxy === undefined) throw new CliError("the session table needs the proxy VM");
            const launcher = new AgentVmLauncher(defaultAgentVmDeps({ paths, uid: process.getuid?.() ?? -1, children, log }));
            return new SessionTable(defaultSessionTableDeps({ proxy, launchAgentVm: (launch) => launcher.launch(launch) }, log, path.basename(paths.stateDir)));
          },
        }),
  };
}

function refuse(message: string): never {
  throw new CliError(`refusing to start the project daemon: ${message}`);
}

/** Leftover projectd.sock: absent, or a socket inode. Anything else refuses (VM-PD-2, SEC-12). */
function leftoverSocket(socketPath: string): "none" | "socket" {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(socketPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return "none";
    throw error;
  }
  if (stat.isSocket()) return "socket";
  refuse(`${socketPath} is not a socket; something else is in its place. Remove it and run \`runfree\` again.`);
}

type Client = {
  readonly socket: net.Socket;
  hello: boolean;
  /** An openStream line was read: no more JSON lines; bytes after it belong to the stream. */
  raw: boolean;
  rawPending: Buffer[];
  pending: Buffer[];
  pendingBytes: number;
  queue: Promise<void>;
};

export class Projectd {
  readonly paths: ProjectdPaths;
  readonly build: string;
  readonly #partsProxyBuild: string | null;
  readonly idleMs: number;
  readonly protocol: number;
  readonly exited: Promise<number>;
  readonly #deps: ProjectdDeps;
  readonly #children: ProjectdChildren;
  readonly #clients = new Set<Client>();
  readonly #log: RotatingLog;
  readonly #sessions: SessionTable | undefined;
  readonly #proxyNet: ProxyNet | undefined;
  readonly #proxy: ProxyVm | undefined;
  readonly #ops: ProxyOps | undefined;
  readonly #eventLog: ProxyEventLog | undefined;
  readonly #forwards: ForwardTable | undefined;
  #server: net.Server | undefined;
  #socketIno: bigint | undefined;
  #idle: NodeJS.Timeout | undefined;
  #stopping = false;
  #resolveExit!: (code: number) => void;

  private constructor(options: ProjectdOptions, deps: ProjectdDeps, rotating: RotatingLog) {
    this.paths = options.paths;
    this.build = options.build;
    this.#partsProxyBuild = options.partsProxyBuild ?? null;
    this.idleMs = options.idleMs ?? PROJECTD_IDLE_MS;
    this.protocol = options.protocol ?? PROJECTD_PROTOCOL_VERSION;
    this.#deps = deps;
    this.#children = deps.children ?? new ProjectdChildren();
    this.#log = rotating;
    const log = (line: string): void => this.log(line);
    this.#proxyNet = deps.proxyNet?.(log);
    if (deps.proxyVm !== undefined) {
      const eventLogFile = path.join(this.paths.vmDir, PROXY_EVENT_LOG_FILE);
      const eventLog = new ProxyEventLog(eventLogFile, deps.proxyEventLogCap === undefined ? {} : { cap: deps.proxyEventLogCap });
      this.#eventLog = eventLog;
      let ops: ProxyOps | undefined;
      const proxy = new ProxyVm(
        {
          proxyDir: projectdVmFolders(this.paths).proxyDir,
          consolePath: path.join(this.paths.vmDir, PROXY_CONSOLE_FILE),
          projectId: path.basename(this.paths.stateDir),
          writeApprovalHoldSeconds: () => (ops as ProxyOps).writeApprovalHoldSeconds,
          netMux: () => this.#proxyNet?.muxOptions() ?? { approvedHostServices: () => new Set<number>(), onOpen: (s) => s.destroy() },
          onGeneration: (generation) => (ops as ProxyOps).onGeneration(generation),
          onPushed: (control) => (ops as ProxyOps).onPushed(control),
          onHelperDied: (reason) => (ops as ProxyOps).onHelperDied(reason),
          eventLog,
          log,
          ...(deps.proxyVmDeadlines ? { deadlines: deps.proxyVmDeadlines } : {}),
        },
        deps.proxyVm(log, this.#children),
      );
      this.#proxy = proxy;
      ops = new ProxyOps({ build: this.build, proxy, proxyNet: this.#proxyNet, sessions: () => this.#sessions, eventLogFile, log });
      this.#ops = ops;
    }
    this.#sessions = deps.sessions?.(log, this.#proxyNet, this.#ops?.sessionProxy(), this.#children);
    const sessions = this.#sessions;
    if (sessions !== undefined) {
      const projectId = path.basename(this.paths.stateDir);
      const forwards = new ForwardTable({
        listen: deps.listenForward ?? listenIngress,
        open: async (key, guestPort) => {
          const opened = sessions.openStream({ key, service: "ingress", port: guestPort });
          if ("ok" in opened) throw new Error(opened.message);
          return opened;
        },
        session: (key) => sessions.liveSession(key),
        hostPortRefusal: deps.forwardHostPortRefusal ?? ((port) => registeredHostServicePortRefusal(process.env, port, projectId)),
        log,
      });
      sessions.onSessionEnd((key) => forwards.endSession(key));
      this.#forwards = forwards;
    }
    this.exited = new Promise((resolve) => (this.#resolveExit = resolve));
  }

  /** Checks, then starts serving. Resolves once `projectd.sock` accepts connections. */
  static async start(options: ProjectdOptions, deps: ProjectdDeps = defaultProjectdDeps(options.paths)): Promise<Projectd> {
    const { paths } = options;
    // Refusals, in spec order, before any side effect.
    assertVmSocketBudget(paths.vmDir, options.platform ?? process.platform);
    assertVmFolder(paths.vmDir, deps.owner);
    if (!deps.holdsLock(paths.lock, deps.pid)) {
      refuse(`process ${deps.pid} does not hold ${paths.lock}; the daemon runs only under its lock (\`runfree\` starts it)`);
    }
    if (deps.proxyVm !== undefined && !isProjectHash(path.basename(paths.stateDir))) {
      refuse(`the project state folder ${paths.stateDir} is not named by a 12-hex project hash`);
    }
    const leftover = leftoverSocket(paths.socket);
    const startTime = deps.startTime(deps.pid);
    if (startTime === undefined) refuse(`cannot read the start time of process ${deps.pid}`);

    // Side effects.
    const daemon = new Projectd(options, deps, new RotatingLog(paths.log));
    daemon.log(`starting: pid=${deps.pid} build=${options.build} protocol=${daemon.protocol}`);
    try {
      writePidFile(paths.pidFile, { pid: deps.pid, startTime });
      // Never a start refusal: what will not go stays as trash for the next gc (guest-written trees).
      const kept: string[] = [];
      const swept = sweepSessionFolders(paths.vmDir, deps.randomHex, kept);
      if (swept.length > 0) daemon.log(`swept leftover session folders: ${swept.join(" ")}`);
      for (const k of kept) daemon.log(`sweep left ${k}`);
      if (leftover === "socket") {
        leftoverSocket(paths.socket);
        fs.unlinkSync(paths.socket);
        daemon.log("removed a leftover projectd.sock");
      }
      await daemon.#listen();
    } catch (error) {
      daemon.log(`start failed: ${(error as Error).message}`);
      await daemon.stop("start failed", 1);
      throw error;
    }
    daemon.log(`ready: ${paths.socket}`);
    daemon.#proxyNet?.start();
    daemon.#armIdle();
    return daemon;
  }

  get clients(): number {
    return this.#clients.size;
  }

  get sessions(): number {
    return this.#sessions?.size ?? 0;
  }

  get children(): ProjectdChildren {
    return this.#children;
  }

  get proxyNet(): ProxyNet | undefined {
    return this.#proxyNet;
  }

  get proxyVm(): ProxyVm | undefined {
    return this.#proxy;
  }

  log(line: string): void {
    this.#log.write(`[projectd] ${line}`);
  }

  async #listen(): Promise<void> {
    const server = net.createServer({ allowHalfOpen: false }, (socket) => this.#accept(socket));
    this.#server = server;
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      // The bind happens inside listen(): a 077 umask makes the socket 0700.
      const previous = process.umask(0o077);
      try {
        server.listen(this.paths.socket, () => {
          server.off("error", reject);
          resolve();
        });
      } finally {
        process.umask(previous);
      }
    });
    server.on("error", (error) => this.log(`server error: ${error.message}`));
    const stat = fs.lstatSync(this.paths.socket, { bigint: true });
    if (!stat.isSocket() || Number(stat.uid) !== this.#deps.owner.uid || (Number(stat.mode) & 0o077) !== 0) {
      refuse(`${this.paths.socket} was not created as a private socket`);
    }
    this.#socketIno = stat.ino;
  }

  #armIdle(): void {
    if (this.#idle !== undefined) clearTimeout(this.#idle);
    this.#idle = undefined;
    if (this.#stopping || this.#clients.size > 0 || this.sessions > 0) return;
    this.#idle = setTimeout(() => void this.stop("idle"), this.idleMs);
  }

  #accept(socket: net.Socket): void {
    if (this.#stopping) {
      socket.destroy();
      return;
    }
    const client: Client = { socket, hello: false, raw: false, rawPending: [], pending: [], pendingBytes: 0, queue: Promise.resolve() };
    this.#clients.add(client);
    this.#armIdle();
    socket.on("data", (chunk: Buffer) => this.#onData(client, chunk));
    socket.on("error", () => socket.destroy());
    socket.once("close", () => this.#onClose(client));
  }

  #onClose(client: Client): void {
    this.#clients.delete(client);
    // VM-PD-4, VM-PD-4a: the connection's sessions end with it: VM killed, relay cut, file deleted.
    const sessions = this.#sessions;
    if (sessions === undefined || sessions.owned(client) === 0) {
      this.#armIdle();
      return;
    }
    void sessions.endOwner(client, "its connection closed").finally(() => this.#armIdle());
  }

  #onData(client: Client, chunk: Buffer): void {
    if (client.raw) {
      client.rawPending.push(Buffer.from(chunk));
      return;
    }
    let start = 0;
    for (;;) {
      const nl = chunk.indexOf(0x0a, start);
      if (nl < 0) break;
      const piece = chunk.subarray(start, nl);
      const bytes = client.pendingBytes + piece.length;
      const line = client.pending.length === 0 ? piece : Buffer.concat([...client.pending, piece]);
      client.pending = [];
      client.pendingBytes = 0;
      start = nl + 1;
      if (bytes > PROJECTD_MAX_REQUEST_BYTES) {
        this.#refuseAndClose(client, projectdError("too-large", `request is over ${PROJECTD_MAX_REQUEST_BYTES} bytes`));
        return;
      }
      const text = line.toString("utf8");
      const parsed = parseProjectdRequest(text);
      if (!("ok" in parsed) && parsed.op === "openStream") {
        // D29: everything after this line is the stream's, never a request.
        client.raw = true;
        client.socket.pause();
        const rest = chunk.subarray(start);
        if (rest.length > 0) client.rawPending.push(Buffer.from(rest));
        client.queue = client.queue.then(() => this.#handleOpenStream(client, parsed));
        return;
      }
      client.queue = client.queue.then(() => this.#handleLine(client, text));
    }
    const rest = chunk.subarray(start);
    if (rest.length === 0) return;
    client.pendingBytes += rest.length;
    if (client.pendingBytes > PROJECTD_MAX_REQUEST_BYTES) {
      this.#refuseAndClose(client, projectdError("too-large", `request is over ${PROJECTD_MAX_REQUEST_BYTES} bytes`));
      return;
    }
    client.pending.push(Buffer.from(rest));
  }

  #refuseAndClose(client: Client, error: ProjectdError): void {
    client.pending = [];
    client.pendingBytes = 0;
    client.socket.pause();
    client.queue = client.queue.then(() => {
      this.#send(client, error);
      client.socket.end();
      client.socket.destroySoon?.();
    });
  }

  #send(client: Client, reply: Readonly<Record<string, unknown>>): void {
    if (client.socket.destroyed || !client.socket.writable) return;
    let line = `${JSON.stringify(reply)}\n`;
    if (Buffer.byteLength(line) > PROJECTD_MAX_REPLY_BYTES) {
      line = `${JSON.stringify(projectdError("too-large", `reply is over ${PROJECTD_MAX_REPLY_BYTES} bytes`))}\n`;
    }
    client.socket.write(line);
  }

  async #handleLine(client: Client, line: string): Promise<void> {
    if (client.socket.destroyed) return;
    const parsed = parseProjectdRequest(line);
    if ("ok" in parsed) {
      this.#send(client, parsed);
      return;
    }
    this.#send(client, await this.#handle(client, parsed));
  }

  /** openStream: one reply line, then the connection is the stream (D29); after a refusal it carries requests again. */
  async #handleOpenStream(client: Client, request: ProjectdRequest): Promise<void> {
    if (client.socket.destroyed) return;
    let reply: Readonly<Record<string, unknown>> = await this.#handle(client, request);
    let stream: Duplex | undefined;
    if (reply.ok === true && this.#sessions !== undefined && "body" in request) {
      const opened = this.#sessions.openStream(request.body);
      if ("ok" in opened) reply = opened;
      else stream = opened;
    }
    this.#send(client, reply);
    if (stream === undefined) {
      // Refused: back to request lines; bytes held since then are read as requests.
      client.raw = false;
      const held = client.rawPending.splice(0);
      for (const bytes of held) this.#onData(client, bytes);
      if (!client.raw) client.socket.resume();
      return;
    }
    const { socket } = client;
    socket.removeAllListeners("data");
    for (const bytes of client.rawPending.splice(0)) stream.write(bytes);
    spliceStreams(socket, stream, () => undefined);
    socket.resume();
  }

  #helloReply(): HelloReply {
    return {
      ok: true,
      protocol: this.protocol,
      build: this.build,
      // OLD-2 (S4): the running proxy's own build label; null when none is ready.
      proxyBuild: this.#proxy?.build ?? null,
      partsProxyBuild: this.#partsProxyBuild,
      pid: this.#deps.pid,
      sessions: this.sessions,
      clients: this.#clients.size,
    };
  }

  async #handle(client: Client, request: ProjectdRequest): Promise<Readonly<Record<string, unknown>>> {
    if (!client.hello && request.op !== "hello") return projectdError("hello-first", "send hello before any other request");
    if (!PROJECTD_FROZEN_OPS.has(request.op) && request.v !== this.protocol) {
      return projectdError("protocol-mismatch", `this daemon speaks protocol ${this.protocol}, not ${request.v}`);
    }
    if (this.#stopping && request.op !== "hello") return projectdError("stopping", "the project daemon is stopping");
    switch (request.op) {
      case "hello":
        client.hello = true;
        return this.#helloReply();
      case "status":
        return {
          ...this.#helloReply(),
          proxy: this.#proxy?.status() ?? { state: "down", bootId: null, controlGeneration: null, boots: 0, lastFailure: null },
          liveSessions: this.#sessions?.live() ?? [],
          audit: this.#ops?.auditState ?? { active: false },
          tokens: this.#ops?.tokenNames ?? [],
          forwards: this.#forwards?.forwards() ?? [],
        };
      case "stop": {
        const sessions = this.sessions;
        if (sessions > 0 && !request.force) {
          return projectdError("sessions-live", `${sessions} session(s) are live; end them first, or stop with force (runfree stop --force)`);
        }
        this.log(`stop requested${request.force ? " (force)" : ""}`);
        setImmediate(() => void this.stop(request.force ? "stop --force" : "stop"));
        return { ok: true, stopping: true };
      }
      case "addSession": {
        if (this.#sessions === undefined) break;
        if (this.#proxy !== undefined) {
          // The proxy VM serves before any session write (a write never waits for a boot).
          try {
            await this.#proxy.ensureReady();
          } catch (error) {
            return proxyFailure("addSession", error);
          }
        }
        const reply = await this.#sessions.add(client, request.body);
        // The connection closed before the session was in the table: end it now (VM-PD-4).
        if (reply.ok && !this.#clients.has(client)) await this.#sessions.endOwner(client, "its connection closed");
        return reply;
      }
      case "removeSession": {
        if (this.#sessions === undefined) break;
        const reply = await this.#sessions.remove(client, request.body);
        this.#armIdle();
        return reply;
      }
      case "openStream":
        // Checked and opened by #handleOpenStream once this reply says ok.
        if (this.#sessions === undefined) break;
        return { ok: true };
      case "forward":
        if (this.#forwards === undefined || !("body" in request)) break;
        return this.#forwards.forward(request.body);
      case "unforward":
        if (this.#forwards === undefined || !("body" in request)) break;
        return this.#forwards.unforward(request.body);
      case "listForwards":
        if (this.#forwards === undefined || !("body" in request)) break;
        return this.#forwards.list(request.body);
      case "audit":
      case "clearDeny":
      case "decide":
      case "logs":
      case "pending":
      case "requestProxyStatus":
      case "restart":
      case "setPolicy":
      case "setToken":
      case "verbose":
        if (PROXY_OPS.has(request.op) && this.#ops !== undefined && "body" in request) return this.#proxyOp(request.op, request.body);
        break;
    }
    if (PROXY_OPS.has(request.op)) return projectdError("not-built", `${request.op} needs the proxy VM, which this daemon was started without`);
    return projectdError("not-built", `${request.op} is not built yet (VM runtime plan ${NOT_BUILT[request.op] ?? "later work"})`);
  }

  async #proxyOp(op: string, body: Readonly<Record<string, unknown>>): Promise<Readonly<Record<string, unknown>>> {
    const ops = this.#ops as ProxyOps;
    switch (op) {
      case "setPolicy":
        return ops.setPolicy(body, this.sessions);
      case "setToken":
        return ops.setToken(body);
      case "pending":
        return ops.pending(body);
      case "decide":
        return ops.decide(body);
      case "clearDeny":
        return ops.clearDeny(body);
      case "audit":
        return ops.audit(body);
      case "verbose":
        return ops.verbose(body);
      case "logs":
        return ops.logs(body);
      case "requestProxyStatus":
        return ops.requestProxyStatus(body);
      default:
        if (Object.keys(body).length > 0) return projectdError("bad-request", "restart takes no fields");
        return ops.restart();
    }
  }

  /** Orderly stop: no new requests, every client closed (its sessions end), helpers killed, files removed. Idempotent. */
  async stop(reason: string, code = 0): Promise<void> {
    if (this.#stopping) {
      await this.exited;
      return;
    }
    this.#stopping = true;
    if (this.#idle !== undefined) clearTimeout(this.#idle);
    this.log(`stopping: ${reason}`);
    // Our socket goes first, by inode. libuv unlinks the bound path again on
    // close, whatever is there; the lock keeps any newer daemon from binding
    // it while this one lives, so that second unlink finds nothing.
    this.#removeOwnFiles();
    const server = this.#server;
    const closed = server === undefined ? Promise.resolve() : new Promise<void>((resolve) => server.close(() => resolve()));
    // Let queued replies (the stop reply) reach their clients first.
    await Promise.all([...this.#clients].map((c) => c.queue));
    for (const c of this.#clients) c.socket.end();
    for (const c of this.#clients) c.socket.destroySoon?.();
    // D36: forwards first, then every session ends: relay cut, agent VM killed, file deleted (SESS-8 order).
    await this.#forwards?.closeAll();
    await this.#sessions?.stopAll(reason);
    await this.#proxy?.stop().catch((error: unknown) => this.log(`proxy VM stop failed: ${(error as Error).message}`));
    this.#proxyNet?.close();
    await this.#children.killAll();
    this.#eventLog?.close();
    setTimeout(() => {
      for (const c of this.#clients) c.socket.destroy();
    }, 1000).unref();
    await closed;
    this.log(`stopped: ${reason}`);
    this.#log.close();
    this.#resolveExit(code);
  }

  /** Our socket and pid file only: a newer daemon may already own the names. */
  #removeOwnFiles(): void {
    try {
      const stat = fs.lstatSync(this.paths.socket, { bigint: true });
      if (stat.isSocket() && stat.ino === this.#socketIno) fs.unlinkSync(this.paths.socket);
    } catch {
      // Already gone.
    }
    const record = readPidFile(this.paths.pidFile);
    if (record?.pid === this.#deps.pid) fs.rmSync(this.paths.pidFile, { force: true });
  }
}

/**
 * Process wiring for `runfree runtime projectd`: umask, output into the log,
 * signals, crashes. Resolves with the exit code once the daemon stopped.
 */
export async function runProjectdProcess(options: ProjectdOptions): Promise<number> {
  process.umask(0o077);
  const daemon = await Projectd.start(options);
  const toLog = (chunk: unknown): boolean => {
    daemon.log(typeof chunk === "string" ? chunk : Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk));
    return true;
  };
  process.stdout.write = toLog as typeof process.stdout.write;
  process.stderr.write = toLog as typeof process.stderr.write;
  // The CLI's own signal exit (signal-exit.ts) would end the process before
  // the orderly stop; the daemon owns these signals instead.
  for (const signal of ["SIGTERM", "SIGINT", "SIGHUP", "SIGPIPE"] as const) process.removeAllListeners(signal);
  for (const signal of ["SIGTERM", "SIGINT"] as const) process.on(signal, () => void daemon.stop(signal));
  for (const signal of ["SIGHUP", "SIGPIPE"] as const) process.on(signal, () => daemon.log(`ignored ${signal}`));
  const crash = (error: unknown): void => {
    daemon.log(`crash: ${error instanceof Error ? (error.stack ?? error.message) : String(error)}`);
    void daemon.stop("crash", 70);
  };
  process.on("uncaughtException", crash);
  process.on("unhandledRejection", crash);
  const code = await daemon.exited;
  // Nothing else may keep a stopped daemon alive.
  process.exit(code);
}
