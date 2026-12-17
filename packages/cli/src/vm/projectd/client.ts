// CLI side of `projectd.sock` (VM runtime spec VM-PD-1..7; plan WP2.3, D-2,
// D-3, review S9, S11).
//
//   ensureProjectd ─▶ ensureVmFolder (budget, 0700) ─▶ connect + hello (5 s) ─▶ connection
//        │ no daemon                                     │ no hello reply in 5 s
//        ▼                                               ▼
//   spawn `rfconfine lock … -- runfree runtime projectd --project <hash>`
//   (detached; exit 75 = another daemon      refusal naming `runfree stop --force`
//    holds the lock: connect, or retry once it frees)
//
// A daemon with a protocol this CLI does not support is stopped and replaced
// when it has no sessions; with live sessions the CLI refuses and names
// `runfree stop` (VM-PD-7). Requests travel over the socket, or over a
// child's stdin for the sync wrapper; never in argv or env (S11).

import childProcess, { type SpawnOptions, type SpawnSyncReturns } from "node:child_process";
import fs from "node:fs";
import net from "node:net";

import {
  type HelloReply,
  PROJECTD_MAX_REPLY_BYTES,
  PROJECTD_MAX_REQUEST_BYTES,
  PROJECTD_PROTOCOL_VERSION,
  PROJECTD_SUPPORTED_PROTOCOLS,
  parseHelloReply,
  parseProjectdReply,
} from "@runfree/runtime-contracts/projectd-api";

import { DEV_SWITCHES_ENABLED } from "../../dev-switches.ts";
import { CliError } from "../../errors.ts";
import { VZ_SPIKE_ENV } from "../host-support.ts";
import { forceStopProjectd, type ForceStopDeps, type ForceStopResult, PROJECTD_LOCK_BUSY_EXIT, projectdLockArgv } from "./lock.ts";
import { ensureVmFolder, type ProjectdPaths } from "./state.ts";

/** S9: a daemon that does not answer `hello` within this is treated as hung. */
export const PROJECTD_HELLO_TIMEOUT_MS = 5_000;
/** How long a fresh daemon may take to accept its first connection. */
export const PROJECTD_START_TIMEOUT_MS = 15_000;
/** After exit 75 with nobody answering, spawn again after this long. */
export const PROJECTD_BUSY_RETRY_MS = 250;

export type ProjectdReply = Readonly<Record<string, unknown> & { ok: boolean }>;

/** The command that runs this CLI again (`resolveRunfreeSelfInvocation`). */
export type SelfInvocation = Readonly<{ command: string; args: readonly string[] }>;

export class ProjectdHungError extends CliError {
  constructor(socket: string) {
    super(
      `the project daemon at ${socket} holds its lock but did not answer within ${PROJECTD_HELLO_TIMEOUT_MS / 1000} s. ` +
        "Run `runfree stop --force` to stop it (live sessions of this project end), then run runfree again.",
    );
    this.name = "ProjectdHungError";
  }
}

/** One open connection to the daemon: requests in order, one reply each. */
export class ProjectdConnection {
  readonly socket: net.Socket;
  /** Settles once the connection closed, by either end. */
  readonly closed: Promise<void>;
  #buffer: Buffer[] = [];
  #bufferBytes = 0;
  #waiters: { resolve(reply: ProjectdReply): void; reject(error: Error): void }[] = [];
  #closedError: Error | undefined;
  #hello: HelloReply | undefined;
  /** Set by `openStream`: the next reply ends the line protocol on this connection. */
  #streamNext = false;
  readonly #onDataListener = (chunk: Buffer): void => this.#onData(chunk);
  readonly #onErrorListener = (error: Error): void => this.#fail(error);
  readonly #onCloseListener = (): void => this.#fail(new ProjectdClosedError("the project daemon closed the connection"));

  constructor(socket: net.Socket) {
    this.socket = socket;
    this.closed = new Promise((resolve) => socket.once("close", () => resolve()));
    socket.on("data", this.#onDataListener);
    socket.on("error", this.#onErrorListener);
    socket.on("close", this.#onCloseListener);
  }

  get hello(): HelloReply | undefined {
    return this.#hello;
  }

  #fail(error: Error): void {
    this.#closedError ??= error;
    for (const w of this.#waiters.splice(0)) w.reject(this.#closedError);
  }

  #onData(chunk: Buffer): void {
    let start = 0;
    for (;;) {
      const nl = chunk.indexOf(0x0a, start);
      if (nl < 0) break;
      const line = Buffer.concat([...this.#buffer, chunk.subarray(start, nl)]).toString("utf8");
      this.#buffer = [];
      this.#bufferBytes = 0;
      start = nl + 1;
      const waiter = this.#waiters.shift();
      if (waiter === undefined) {
        this.#fail(new CliError("the project daemon sent a reply nobody asked for"));
        this.socket.destroy();
        return;
      }
      const reply = parseProjectdReply(line);
      if (this.#streamNext && reply.ok) {
        // D29: from here on the connection is the stream's raw bytes, never replies.
        this.socket.off("data", this.#onDataListener);
        this.socket.pause();
        const rest = chunk.subarray(start);
        if (rest.length > 0) this.socket.unshift(Buffer.from(rest));
        waiter.resolve(reply);
        return;
      }
      this.#streamNext = false;
      waiter.resolve(reply);
    }
    const rest = chunk.subarray(start);
    this.#bufferBytes += rest.length;
    if (this.#bufferBytes > PROJECTD_MAX_REPLY_BYTES) {
      this.#fail(new CliError(`the project daemon sent a reply over ${PROJECTD_MAX_REPLY_BYTES} bytes`));
      this.socket.destroy();
      return;
    }
    if (rest.length > 0) this.#buffer.push(Buffer.from(rest));
  }

  /** Sends one request (`v` added) and waits for its reply. */
  request(body: Readonly<Record<string, unknown>> & { op: string }, timeoutMs?: number): Promise<ProjectdReply> {
    if (this.#closedError !== undefined) return Promise.reject(this.#closedError);
    const line = `${JSON.stringify({ v: PROJECTD_PROTOCOL_VERSION, ...body })}\n`;
    if (Buffer.byteLength(line) > PROJECTD_MAX_REQUEST_BYTES + 1) {
      return Promise.reject(new CliError(`refusing to send a project daemon request over ${PROJECTD_MAX_REQUEST_BYTES} bytes`));
    }
    return new Promise<ProjectdReply>((resolve, reject) => {
      let timer: NodeJS.Timeout | undefined;
      const waiter = {
        resolve: (reply: ProjectdReply) => {
          if (timer !== undefined) clearTimeout(timer);
          resolve(reply);
        },
        reject: (error: Error) => {
          if (timer !== undefined) clearTimeout(timer);
          reject(error);
        },
      };
      this.#waiters.push(waiter);
      if (timeoutMs !== undefined) {
        timer = setTimeout(() => {
          const index = this.#waiters.indexOf(waiter);
          if (index >= 0) this.#waiters.splice(index, 1);
          reject(new ProjectdTimeout());
        }, timeoutMs);
      }
      this.socket.write(line);
    });
  }

  /** `hello` within the S9 deadline; a missing reply is `ProjectdHungError`. */
  async sayHello(build: string, socketPath: string, timeoutMs = PROJECTD_HELLO_TIMEOUT_MS): Promise<HelloReply> {
    let reply: ProjectdReply;
    try {
      reply = await this.request({ op: "hello", build }, timeoutMs);
    } catch (error) {
      this.close();
      if (error instanceof ProjectdTimeout) throw new ProjectdHungError(socketPath);
      throw error;
    }
    const hello = parseHelloReply(reply);
    if (hello === undefined) {
      this.close();
      throw new CliError(`the project daemon at ${socketPath} answered hello with ${reply.ok ? "a malformed reply" : `a refusal: ${String(reply.message)}`}`);
    }
    this.#hello = hello;
    return hello;
  }

  /**
   * openStream (D29): one reply line, then this connection is the stream.
   * Resolves to the raw socket (paused; the caller reads it) once the daemon
   * said ok; a refusal throws and leaves the connection for requests. Only
   * one request may be in flight.
   */
  async openStream(body: Readonly<{ key: string; service: "exec" | "ingress"; port?: number }>, timeoutMs?: number): Promise<net.Socket> {
    if (this.#waiters.length > 0) throw new Error("openStream needs an idle connection");
    this.#streamNext = true;
    let reply: ProjectdReply;
    try {
      reply = await this.request({ op: "openStream", ...body }, timeoutMs);
    } catch (error) {
      this.close();
      throw error;
    }
    if (!reply.ok) {
      this.#streamNext = false;
      throw new CliError(`the project daemon refused the ${body.service} stream: ${String(reply.message ?? reply.code ?? "no reason")}`);
    }
    this.socket.off("error", this.#onErrorListener);
    this.socket.off("close", this.#onCloseListener);
    return this.socket;
  }

  close(): void {
    this.socket.destroy();
  }
}

class ProjectdTimeout extends Error {}

/** The daemon end closed or reset the connection. */
class ProjectdClosedError extends CliError {}

/** Closed or reset before any reply: the listener went away without serving. */
function closedBeforeReply(error: unknown): boolean {
  if (error instanceof ProjectdClosedError) return true;
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return code === "ECONNRESET" || code === "EPIPE";
}

/** Connects; `undefined` when no daemon listens (no socket file, or nobody accepts). */
export async function connectSocket(socketPath: string): Promise<net.Socket | undefined> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ path: socketPath });
    socket.once("connect", () => {
      socket.removeAllListeners("error");
      resolve(socket);
    });
    socket.once("error", (error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT" || error.code === "ECONNREFUSED") resolve(undefined);
      // The code is kept: a reset while a stopping daemon closes its listener is not a failure (waitForSocketGone).
      else reject(Object.assign(new CliError(`cannot reach the project daemon at ${socketPath}: ${error.message}`), { code: error.code }));
    });
  });
}

/**
 * Connect and hello. `undefined` when no daemon runs; throws
 * `ProjectdHungError` for a hung one.
 *
 * A connection closed or reset before the hello reply also means no daemon
 * runs. On Linux a SIGKILLed Node daemon shows as a zombie, and frees its
 * lock (the holder's parent-death signal fires on the main thread's exit),
 * while its other threads still hold the open files: the listener lives a
 * little longer, takes the connect into its backlog, then resets it. The
 * caller then starts a daemon, which waits for the lock (exit 75) as for any
 * dying daemon.
 */
export async function connectProjectd(paths: ProjectdPaths, build: string, helloTimeoutMs = PROJECTD_HELLO_TIMEOUT_MS): Promise<ProjectdConnection | undefined> {
  const socket = await connectSocket(paths.socket);
  if (socket === undefined) return undefined;
  const connection = new ProjectdConnection(socket);
  try {
    await connection.sayHello(build, paths.socket, helloTimeoutMs);
  } catch (error) {
    if (closedBeforeReply(error)) {
      connection.close();
      return undefined;
    }
    throw error;
  }
  return connection;
}

export type StartDeps = Readonly<{
  spawn(command: string, args: readonly string[], options: SpawnOptions): childProcess.ChildProcess;
  sleep(ms: number): Promise<void>;
}>;

export const DEFAULT_START_DEPS: StartDeps = Object.freeze({
  spawn: (command: string, args: readonly string[], options: SpawnOptions) => childProcess.spawn(command, args, options),
  sleep: (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
});

export type EnsureOptions = Readonly<{
  paths: ProjectdPaths;
  hash: string;
  build: string;
  /** The verified `rfconfine` part. */
  rfconfine: string;
  self: SelfInvocation;
  idleSeconds?: number;
  helloTimeoutMs?: number;
  startTimeoutMs?: number;
  platform?: NodeJS.Platform;
}>;

/** The daemon's argv under the lock. No secret is ever in it (S11). */
export function projectdDaemonArgv(o: Pick<EnsureOptions, "paths" | "hash" | "rfconfine" | "self" | "idleSeconds">): string[] {
  const idle = o.idleSeconds === undefined ? [] : ["--idle-seconds", String(o.idleSeconds)];
  return projectdLockArgv({
    rfconfine: o.rfconfine,
    lockFile: o.paths.lock,
    command: [o.self.command, ...o.self.args, "runtime", "projectd", "--project", o.hash, ...idle],
  });
}

/**
 * The only variables the long-lived daemon inherits (review R3): it outlives
 * the CLI, so a shell token (`GH_TOKEN`, cloud keys, ...) in the CLI's
 * environment must not ride along. `HOME` and `XDG_STATE_HOME` place the
 * state folder (`projectdPaths`); `PATH`, `TMPDIR` and the locale are
 * process basics. The daemon runs no docker client (the image converter runs
 * in the CLI), so no `DOCKER_*`; its helpers get rfconfine's fixed
 * environment anyway.
 */
export const PROJECTD_ENV_ALLOWLIST: readonly string[] = Object.freeze(["HOME", "XDG_STATE_HOME", "PATH", "TMPDIR", "LANG", "LC_ALL", "TZ"]);

/**
 * Plus the macOS spike switch (RUNFREE_VZ_SPIKE=1), in a developer build
 * only and only when it is exactly `1`: the daemon's own launches pass the
 * same gate as the CLI (`assertVmBackendHost`, `assertVzSpikeHost`). A
 * release build never passes it on, and refuses it anyway.
 */
export function projectdDaemonEnvironment(env: NodeJS.ProcessEnv = process.env, devSwitches: boolean = DEV_SWITCHES_ENABLED): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  for (const name of PROJECTD_ENV_ALLOWLIST) if (env[name] !== undefined) out[name] = env[name];
  if (devSwitches && env[VZ_SPIKE_ENV] === "1") out[VZ_SPIKE_ENV] = "1";
  return out;
}

/**
 * Spawns the daemon detached under the lock. Its stdout and stderr go to
 * `projectd.log` (opened without following links), so rfconfine's own
 * refusals land there too. The caller watches the child's exit code.
 */
function spawnDaemon(o: EnsureOptions, deps: StartDeps): childProcess.ChildProcess {
  const [command, ...args] = projectdDaemonArgv(o);
  const logFd = fs.openSync(o.paths.log, fs.constants.O_WRONLY | fs.constants.O_APPEND | fs.constants.O_CREAT | fs.constants.O_NOFOLLOW, 0o600);
  try {
    const child = deps.spawn(command as string, args, { detached: true, stdio: ["ignore", logFd, logFd], env: projectdDaemonEnvironment() });
    child.unref();
    return child;
  } finally {
    fs.closeSync(logFd);
  }
}

function lastLogLine(file: string): string {
  try {
    const text = fs.readFileSync(file, "utf8").trimEnd();
    const line = text.slice(text.lastIndexOf("\n") + 1);
    return line.length > 300 ? `${line.slice(0, 300)}…` : line;
  } catch {
    return "";
  }
}

/** Connects to a running daemon or starts one; replaces one whose protocol this CLI does not speak (VM-PD-7). */
export async function ensureProjectd(o: EnsureOptions, deps: StartDeps = DEFAULT_START_DEPS): Promise<ProjectdConnection> {
  const helloTimeout = o.helloTimeoutMs ?? PROJECTD_HELLO_TIMEOUT_MS;
  // Budget and SEC-12 before the first connect, so the CLI never talks to a
  // socket in a folder it would refuse to start a daemon in.
  ensureVmFolder(o.paths, o.platform);
  let connection = await connectProjectd(o.paths, o.build, helloTimeout);
  if (connection !== undefined && !PROJECTD_SUPPORTED_PROTOCOLS.includes(connection.hello?.protocol ?? -1)) {
    const hello = connection.hello as HelloReply;
    if (hello.sessions > 0) {
      connection.close();
      throw new CliError(
        `the running project daemon speaks protocol ${hello.protocol}, which this runfree does not support, and ${hello.sessions} session(s) still use it. ` +
          "Run `runfree stop` after those sessions end, then run runfree again.",
      );
    }
    await stopOverConnection(connection, o.paths, false, deps);
    connection = undefined;
  }
  if (connection !== undefined) return connection;

  const until = Date.now() + (o.startTimeoutMs ?? PROJECTD_START_TIMEOUT_MS);
  let exit: number | null | undefined;
  let busySince: number | undefined;
  const spawn = (): void => {
    exit = undefined;
    busySince = undefined;
    const child = spawnDaemon(o, deps);
    child.once("exit", (code, signal) => (exit = code ?? (signal === null ? null : 128)));
    child.once("error", () => (exit = 127));
  };
  spawn();
  for (;;) {
    const attempt = await connectProjectd(o.paths, o.build, helloTimeout);
    if (attempt !== undefined) {
      if (!PROJECTD_SUPPORTED_PROTOCOLS.includes(attempt.hello?.protocol ?? -1)) {
        attempt.close();
        throw new CliError(`the project daemon that started speaks protocol ${attempt.hello?.protocol}, which this runfree does not support`);
      }
      return attempt;
    }
    if (exit !== undefined && exit !== PROJECTD_LOCK_BUSY_EXIT) {
      const last = lastLogLine(o.paths.log);
      throw new CliError(`the project daemon did not start (exit ${exit}).${last === "" ? "" : ` Last line of ${o.paths.log}: ${last}`}`);
    }
    if (Date.now() >= until) throw new CliError(`the project daemon did not accept connections within ${(o.startTimeoutMs ?? PROJECTD_START_TIMEOUT_MS) / 1000} s; see ${o.paths.log}`);
    // 75: another daemon holds the lock. It is starting (it will answer) or
    // dying (the kernel frees the lock when its holder exits): try again soon.
    if (exit === PROJECTD_LOCK_BUSY_EXIT) {
      busySince ??= Date.now();
      if (Date.now() - busySince >= PROJECTD_BUSY_RETRY_MS) spawn();
    }
    await deps.sleep(25);
  }
}

/** Test seam for the stop wait's connects (a reset cannot be timed from a real listener). */
type StopConnectDeps = Readonly<{ connectSocket?: (socketPath: string) => Promise<net.Socket | undefined> }>;

async function waitForSocketGone(paths: ProjectdPaths, deps: Pick<StartDeps, "sleep"> & StopConnectDeps, deadlineMs = 15_000): Promise<void> {
  const until = Date.now() + deadlineMs;
  const connect = deps.connectSocket ?? connectSocket;
  for (;;) {
    let socket: net.Socket | undefined;
    try {
      socket = await connect(paths.socket);
    } catch (error) {
      // A connect reset while the daemon closes its listener: still stopping.
      if (!closedBeforeReply(error)) throw error;
      if (Date.now() >= until) throw new CliError(`the project daemon did not stop within ${deadlineMs / 1000} s`);
      await deps.sleep(25);
      continue;
    }
    if (socket === undefined) return;
    socket.destroy();
    if (Date.now() >= until) throw new CliError(`the project daemon did not stop within ${deadlineMs / 1000} s`);
    await deps.sleep(25);
  }
}

async function stopOverConnection(connection: ProjectdConnection, paths: ProjectdPaths, force: boolean, deps: Pick<StartDeps, "sleep"> & StopConnectDeps): Promise<void> {
  const reply = await connection.request({ op: "stop", force }, PROJECTD_HELLO_TIMEOUT_MS).catch((error: unknown) => {
    connection.close();
    throw error instanceof ProjectdTimeout ? new ProjectdHungError(paths.socket) : error;
  });
  if (!reply.ok) {
    connection.close();
    throw new CliError(`the project daemon refused to stop: ${String(reply.message)}`);
  }
  await waitForSocketGone(paths, deps);
  connection.close();
}

export type StopResult =
  | Readonly<{ kind: "not-running" }>
  | Readonly<{ kind: "stopped" }>
  | Readonly<{ kind: "killed"; pid: number }>;

/**
 * `runfree stop [--force]` for the daemon. A daemon that answers is asked to
 * stop (it refuses with live sessions unless forced). A daemon that holds the
 * lock but never answers `hello` is killed only with `force`, and only when it
 * is the verified holder (S9); otherwise nothing is signalled and the reason
 * is reported.
 */
export async function stopProjectd(
  paths: ProjectdPaths,
  o: Readonly<{ build: string; force: boolean; helloTimeoutMs?: number }>,
  deps: Pick<StartDeps, "sleep"> & StopConnectDeps & Readonly<{ forceStop?: (files: ProjectdPaths) => Promise<ForceStopResult> }> = DEFAULT_START_DEPS,
  forceStopDeps?: ForceStopDeps,
): Promise<StopResult> {
  let connection: ProjectdConnection | undefined;
  try {
    connection = await connectProjectd(paths, o.build, o.helloTimeoutMs);
  } catch (error) {
    if (!(error instanceof ProjectdHungError) || !o.force) throw error;
    const result = await (deps.forceStop ?? ((files) => forceStopProjectd(files, forceStopDeps)))(paths);
    if (!result.killed) throw new CliError(`the project daemon does not answer, and nothing was killed: ${result.reason}`);
    return { kind: "killed", pid: result.pid };
  }
  if (connection === undefined) return { kind: "not-running" };
  await stopOverConnection(connection, paths, o.force, deps);
  return { kind: "stopped" };
}

// ── Sync wrapper (plan D-3, S11) ────────────────────────────────────────────

export type SyncSpawn = (command: string, args: readonly string[], options: childProcess.SpawnSyncOptionsWithStringEncoding) => SpawnSyncReturns<string>;

/**
 * For sync callers: runs this CLI's hidden one-shot `runtime projectd-call`
 * and passes the request on its stdin, never in argv or env (S11). The child
 * talks to a running daemon; it never starts one.
 */
export function projectdRequestSync(
  o: Readonly<{ hash: string; self: SelfInvocation; request: Readonly<Record<string, unknown>> & { op: string } }>,
  spawnSync: SyncSpawn = childProcess.spawnSync,
): ProjectdReply {
  const input = `${JSON.stringify(o.request)}\n`;
  if (Buffer.byteLength(input) > PROJECTD_MAX_REQUEST_BYTES) throw new CliError(`refusing to send a project daemon request over ${PROJECTD_MAX_REQUEST_BYTES} bytes`);
  const result = spawnSync(o.self.command, [...o.self.args, "runtime", "projectd-call", "--project", o.hash], {
    input,
    encoding: "utf8",
    env: process.env,
    maxBuffer: PROJECTD_MAX_REPLY_BYTES + 1024,
    stdio: ["pipe", "pipe", "pipe"],
  });
  if (result.error !== undefined) throw new CliError(`cannot run the project daemon call: ${result.error.message}`);
  const line = result.stdout.split("\n")[0] ?? "";
  if (result.status !== 0 || line === "") {
    throw new CliError(`the project daemon call failed (exit ${String(result.status)}): ${result.stderr.trim().slice(0, 500)}`);
  }
  return parseProjectdReply(line);
}

/**
 * The hidden one-shot: one JSON request on stdin, one reply line on stdout.
 * Connects to the running daemon; never starts one.
 */
export async function runProjectdCall(paths: ProjectdPaths, build: string, stdin: NodeJS.ReadableStream, stdout: NodeJS.WritableStream): Promise<number> {
  const chunks: Buffer[] = [];
  let bytes = 0;
  for await (const chunk of stdin) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
    bytes += buffer.length;
    if (bytes > PROJECTD_MAX_REQUEST_BYTES + 1) throw new CliError(`refusing a project daemon request over ${PROJECTD_MAX_REQUEST_BYTES} bytes`);
    chunks.push(buffer);
  }
  let request: unknown;
  try {
    request = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new CliError("the project daemon call needs one JSON request on stdin");
  }
  if (typeof request !== "object" || request === null || Array.isArray(request) || typeof (request as { op?: unknown }).op !== "string") {
    throw new CliError("the project daemon call needs one JSON request with an op on stdin");
  }
  const connection = await connectProjectd(paths, build);
  if (connection === undefined) throw new CliError(`no project daemon runs at ${paths.socket}`);
  try {
    const { v: _v, ...body } = request as Record<string, unknown> & { op: string };
    const reply = (request as { op: string }).op === "hello" ? connection.hello : await connection.request(body);
    stdout.write(`${JSON.stringify(reply)}\n`);
    return 0;
  } finally {
    connection.close();
  }
}
