// One reused docker client per process, for the calls a runtime makes many
// times.
//
// A warm launch used to start about ninety docker clients. Each start costs
// 10-40 ms, and each `docker exec` costs 60-190 ms more, because the daemon
// builds a new process in the container and most of the sealed scripts start
// Node there. Two long-lived clients replace them:
//
//   host CLI ──fifo── docker system dial-stdio ──── daemon API     reads
//            ──fifo── docker exec -i <proxy>   ──── root runner    root execs
//
// What does not change:
//   - Every call still goes through the docker client on PATH, with the
//     caller's environment, so the context, endpoint, and credentials are the
//     ones Docker itself selects.
//   - The runner is a root `docker exec` in the proxy, as each call was. It
//     runs the caller's argv exactly, and only the host holds its pipes. It is
//     opened only in a Runfree proxy container (callers pass the id of their
//     project's), never in a session container, where the agent could reach a
//     process that stays.
//   - A command's stdin and stdout are sockets there, so a script reads and
//     writes the descriptors; opening `/dev/stdin` fails.
//   - A call answers what the one-shot client answers. A shape this file does
//     not know, a failure answer, or a link that cannot open runs the one-shot
//     client instead, so every refusal keeps Docker's own words.
//   - A request that was sent and not answered is never sent again: it reports
//     a client ended by a signal (or a timeout), and the caller fails closed.
//
// `RUNFREE_DOCKER_LINK=0` runs every call through the one-shot client.

import * as childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { dockerDialCommand, dockerRootRunnerCommand, type DockerSpawnCommand } from "./docker-client.ts";

export const DOCKER_LINK_ENV = "RUNFREE_DOCKER_LINK";

const CONTAINER_ID = /^[a-f0-9]{64}$/u;
const DEFAULT_MAX_BUFFER = 1024 * 1024;
/** Opening a link waits this long at most; then the one-shot client runs. */
const OPEN_TIMEOUT_MS = 5_000;
/** A link not used for this long closes, so a long session holds none. */
const IDLE_CLOSE_MS = 3_000;
/** Reads before the API link opens: a command that reads once gains nothing. */
const API_LINK_AFTER_READS = 1;

type SpawnResult = childProcess.SpawnSyncReturns<string>;

const waitCell = new Int32Array(new SharedArrayBuffer(4));

/** Blocks this thread briefly. Short at first: most answers take under 3 ms. */
function pause(attempt: number): void {
  Atomics.wait(waitCell, 0, 0, attempt < 20 ? 0.2 : attempt < 200 ? 1 : 5);
}

class LinkClosed extends Error {}
class LinkTimeout extends Error {}

/** A child process this thread can talk to without returning to its event loop. */
class PipedClient {
  private readonly writeFd: number;
  private readonly readFd: number;
  private readonly child: childProcess.ChildProcess;
  private open = true;

  constructor({ command, args }: DockerSpawnCommand, env: NodeJS.ProcessEnv | undefined) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-link-"));
    const toChild = path.join(dir, "in");
    const fromChild = path.join(dir, "out");
    const { O_RDONLY, O_WRONLY, O_NONBLOCK } = fs.constants;
    const opened: number[] = [];
    const openFifo = (file: string, flags: number): number => {
      const fd = fs.openSync(file, flags);
      opened.push(fd);
      return fd;
    };
    const close = (fd: number): void => {
      opened.splice(opened.indexOf(fd), 1);
      fs.closeSync(fd);
    };
    try {
      const made = childProcess.spawnSync("mkfifo", ["-m", "600", toChild, fromChild], { stdio: "ignore" });
      if (made.status !== 0) throw new LinkClosed("mkfifo failed");
      // A FIFO opens without blocking only once the other end is open. The
      // child gets ordinary blocking ends; this side polls.
      const placeholder = openFifo(toChild, O_RDONLY | O_NONBLOCK);
      const writeFd = openFifo(toChild, O_WRONLY | O_NONBLOCK);
      const childIn = openFifo(toChild, O_RDONLY);
      close(placeholder);
      const readFd = openFifo(fromChild, O_RDONLY | O_NONBLOCK);
      const childOut = openFifo(fromChild, O_WRONLY);
      this.child = childProcess.spawn(command, [...args], { env, stdio: [childIn, childOut, "ignore"] });
      this.child.on("error", () => {});
      this.child.unref();
      close(childIn);
      close(childOut);
      if (this.child.pid === undefined) throw new LinkClosed("the docker client did not start");
      this.writeFd = writeFd;
      this.readFd = readFd;
    } catch (error) {
      for (const fd of opened) fs.closeSync(fd);
      throw error;
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  get closed(): boolean {
    return !this.open;
  }

  /** The bytes available now: undefined when there are none yet. Throws at end of file. */
  poll(): Buffer | undefined {
    if (!this.open) throw new LinkClosed("closed");
    const chunk = Buffer.allocUnsafe(64 * 1024);
    let read: number;
    try {
      read = fs.readSync(this.readFd, chunk, 0, chunk.length, null);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EAGAIN") return undefined;
      this.close();
      throw new LinkClosed("read failed");
    }
    if (read === 0) {
      this.close();
      throw new LinkClosed("the docker client ended");
    }
    return chunk.subarray(0, read);
  }

  read(deadline: number): Buffer {
    for (let attempt = 0; ; attempt += 1) {
      const chunk = this.poll();
      if (chunk) return chunk;
      if (performance.now() >= deadline) throw new LinkTimeout("timed out");
      pause(attempt);
    }
  }

  /**
   * Sends everything. `received` takes what arrives meanwhile: with both pipes
   * full, neither side could go on.
   */
  write(data: Buffer, deadline: number, received: (chunk: Buffer) => void): void {
    let offset = 0;
    for (let attempt = 0; offset < data.length;) {
      if (!this.open) throw new LinkClosed("closed");
      try {
        offset += fs.writeSync(this.writeFd, data, offset, data.length - offset);
        attempt = 0;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EAGAIN") {
          this.close();
          throw new LinkClosed("write failed");
        }
        const chunk = this.poll();
        if (chunk) {
          received(chunk);
          continue;
        }
        if (performance.now() >= deadline) throw new LinkTimeout("timed out");
        pause(attempt);
        attempt += 1;
      }
    }
  }

  /** Closing the pipes ends the client, and with it whatever it runs. */
  close(): void {
    if (!this.open) return;
    this.open = false;
    fs.closeSync(this.writeFd);
    fs.closeSync(this.readFd);
    try { this.child.kill("SIGTERM"); } catch { /* already gone */ }
  }
}

// ---------------------------------------------------------------------------
// Root commands in the proxy
// ---------------------------------------------------------------------------

/**
 * Runs in the proxy container as root, on the Bun runtime the proxy binary
 * carries. One JSON request per line in, one JSON answer per line out; it ends
 * with its input. A sealed `node -e` script runs on the same Bun: Node takes
 * about 100 ms to start there, Bun about 5 ms. `runfree-link/node` is that
 * substitution for scripts inside a shell batch; `/run` is root's alone.
 */
export const PROXY_RUNNER_SCRIPT = `
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const dir = "/run/runfree-link";
const bun = "/app/proxy/runfree-proxy";
const body = '#!/bin/sh\\nBUN_BE_BUN=1 exec ' + bun + ' --no-env-file "$@"\\n';
fs.mkdirSync(dir, { recursive: true, mode: 0o755 });
const stat = fs.lstatSync(dir);
if (!stat.isDirectory() || stat.uid !== 0 || (stat.mode & 0o022) !== 0) throw new Error("unsafe link directory");
const staged = dir + "/.node-" + process.pid;
fs.writeFileSync(staged, body, { mode: 0o755, flag: "wx" });
fs.renameSync(staged, dir + "/node");
const env = { ...process.env, PATH: dir + ":" + process.env.PATH };
delete env.BUN_BE_BUN;
const send = (answer) => fs.writeSync(1, JSON.stringify(answer) + "\\n");
function run(request) {
  const out = [], err = [];
  let size = 0, over = false, done = false;
  const child = spawn(request.argv[0], request.argv.slice(1), {
    env, stdio: [request.input === undefined ? "ignore" : "pipe", "pipe", "pipe"],
  });
  const collect = (chunks) => (chunk) => {
    size += chunk.length;
    if (size > request.max) { if (!over) { over = true; child.kill("SIGKILL"); } return; }
    chunks.push(chunk);
  };
  child.stdout.on("data", collect(out));
  child.stderr.on("data", collect(err));
  child.on("error", () => { if (!done) { done = true; send({ id: request.id, unstarted: true }); } });
  child.on("close", (status, signal) => {
    if (done) return;
    done = true;
    const code = signal ? 128 + (require("node:os").constants.signals[signal] || 0) : status;
    send({ id: request.id, over, status: code, stdout: Buffer.concat(out).toString("base64"), stderr: Buffer.concat(err).toString("base64") });
  });
  if (request.input !== undefined) {
    child.stdin.on("error", () => {});
    child.stdin.end(Buffer.from(request.input, "base64"));
  }
}
let pending = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  pending += chunk;
  for (let end; (end = pending.indexOf("\\n")) >= 0;) {
    const line = pending.slice(0, end);
    pending = pending.slice(end + 1);
    run(JSON.parse(line));
  }
});
process.stdin.on("end", () => process.exit(0));
send({ id: 0 });
`;

type RunnerAnswer = Readonly<{
  id: number;
  unstarted?: boolean;
  over?: boolean;
  status?: number;
  stdout?: string;
  stderr?: string;
}>;

class ProxyRunner {
  private readonly client: PipedClient;
  private readonly answers = new Map<number, RunnerAnswer>();
  private partial: Buffer[] = [];
  private lastId = 0;
  private waiting = 0;
  /** A runner that missed a deadline takes no new request; what it still runs may answer. */
  private retired = false;

  constructor(containerId: string, env: NodeJS.ProcessEnv | undefined, deadline: number) {
    this.client = new PipedClient(dockerRootRunnerCommand(containerId, "BUN_BE_BUN=1", [
      "/app/proxy/runfree-proxy", "--no-env-file", "-e", PROXY_RUNNER_SCRIPT,
    ]), env);
    try {
      while (!this.answers.delete(0)) this.accept(this.client.read(deadline));
    } catch (error) {
      this.client.close();
      throw error;
    }
  }

  usable(): boolean {
    if (this.retired || this.client.closed) return false;
    try {
      const chunk = this.client.poll();
      if (chunk) this.accept(chunk);
      return true;
    } catch {
      return false;
    }
  }

  get busy(): boolean {
    return this.waiting > 0;
  }

  /** Takes no new request, and closes once every sent one has its answer. */
  retire(): void {
    this.retired = true;
    if (this.waiting === 0) this.client.close();
  }

  close(): void {
    this.client.close();
  }

  private accept(chunk: Buffer): void {
    let rest = chunk;
    for (let end = rest.indexOf(10); end >= 0; end = rest.indexOf(10)) {
      const line = Buffer.concat([...this.partial, rest.subarray(0, end)]).toString("utf8");
      this.partial = [];
      rest = rest.subarray(end + 1);
      const answer = JSON.parse(line) as RunnerAnswer;
      this.answers.set(answer.id, answer);
    }
    if (rest.length > 0) this.partial.push(rest);
  }

  private request(call: ExecCall, deadline: number): number {
    this.lastId += 1;
    const id = this.lastId;
    this.client.write(Buffer.from(`${JSON.stringify({
      id, argv: call.command, max: call.maxBuffer, ...(call.input === undefined ? {} : { input: call.input.toString("base64") }),
    })}\n`), deadline, (chunk) => this.accept(chunk));
    return id;
  }

  private take(id: number): RunnerAnswer | undefined {
    const answer = this.answers.get(id);
    this.answers.delete(id);
    return answer;
  }

  run(call: ExecCall): SpawnResult | undefined {
    this.waiting += 1;
    try {
      const id = this.request(call, call.deadline);
      let answer = this.take(id);
      while (!answer) {
        this.accept(this.client.read(call.deadline));
        answer = this.take(id);
      }
      return execResult(answer);
    } catch (error) {
      return this.unanswered(error);
    } finally {
      this.waiting -= 1;
      if (this.retired && this.waiting === 0) this.client.close();
    }
  }

  async runAsync(call: ExecCall): Promise<SpawnResult | undefined> {
    this.waiting += 1;
    try {
      const id = this.request(call, call.deadline);
      for (let attempt = 0; ; attempt += 1) {
        const answer = this.take(id);
        if (answer) return execResult(answer);
        const chunk = this.client.poll();
        if (chunk) {
          this.accept(chunk);
          continue;
        }
        if (performance.now() >= call.deadline) throw new LinkTimeout("timed out");
        await new Promise((resolve) => setTimeout(resolve, attempt < 100 ? 1 : 10));
      }
    } catch (error) {
      return this.unanswered(error);
    } finally {
      this.waiting -= 1;
      if (this.retired && this.waiting === 0) this.client.close();
    }
  }

  // The command may have run. Like a one-shot client that was killed, the
  // call ends with a signal, and nothing here sends it again.
  private unanswered(error: unknown): SpawnResult {
    this.retired = true;
    if (error instanceof LinkTimeout) return failed("ETIMEDOUT");
    this.client.close();
    return failed(undefined);
  }
}

type ExecCall = Readonly<{
  containerId: string;
  command: readonly string[];
  input: Buffer | undefined;
  maxBuffer: number;
  deadline: number;
}>;

function finished(status: number, stdout: string, stderr = ""): SpawnResult {
  return { pid: 0, output: [null, stdout, stderr], stdout, stderr, status, signal: null };
}

function failed(code: "ETIMEDOUT" | "ENOBUFS" | undefined): SpawnResult {
  return {
    ...finished(0, ""),
    status: null,
    signal: "SIGTERM",
    ...(code ? { error: Object.assign(new Error(`docker ${code}`), { code }) } : {}),
  };
}

function execResult(answer: RunnerAnswer): SpawnResult | undefined {
  // The command never started: the one-shot client gives Docker's own answer.
  if (answer.unstarted) return undefined;
  if (answer.over) return failed("ENOBUFS");
  return finished(
    answer.status ?? 125,
    Buffer.from(answer.stdout ?? "", "base64").toString("utf8"),
    Buffer.from(answer.stderr ?? "", "base64").toString("utf8"),
  );
}

/**
 * A root command in one exact container, or undefined for any other `exec`:
 * another user, extra environment, detached, or a TTY.
 */
export function parseRootExec(args: readonly string[]): Readonly<{ containerId: string; command: readonly string[]; interactive: boolean }> | undefined {
  if (args[0] !== "exec") return undefined;
  let interactive = false;
  let index = 1;
  for (; args[index]?.startsWith("-"); index += 1) {
    const flag = args[index];
    if (flag === "-i" || flag === "--interactive") interactive = true;
    else if ((flag === "--user" || flag === "-u") && args[index + 1] === "0:0") index += 1;
    else return undefined;
  }
  const containerId = args[index];
  const command = args.slice(index + 1);
  if (!containerId || !CONTAINER_ID.test(containerId) || command.length === 0) return undefined;
  return { containerId, command, interactive };
}

/**
 * Whether an inspected container is a Runfree proxy whose default user is
 * root. A session container always carries its own role label, which overrides
 * any label a project image sets, so an image cannot pass for the proxy.
 */
export function isProxyContainer(inspected: unknown): boolean {
  const config = (inspected as { Config?: { User?: unknown; Labels?: Record<string, unknown> | null } } | null)?.Config;
  const labels = config?.Labels;
  return Boolean(labels)
    && config?.User === ""
    && labels?.["com.docker.compose.service"] === "proxy"
    && typeof labels["io.runfree.project-id"] === "string"
    && labels["io.runfree.container-role"] === "proxy";
}

// ---------------------------------------------------------------------------
// Daemon reads
// ---------------------------------------------------------------------------

type HttpAnswer = Readonly<{ status: number; body: string }>;

class ApiLink {
  private readonly client: PipedClient;
  private buffered = Buffer.alloc(0);

  constructor(env: NodeJS.ProcessEnv | undefined, deadline: number) {
    this.client = new PipedClient(dockerDialCommand(), env);
    try {
      if (this.get("/_ping", deadline).status !== 200) throw new LinkClosed("the daemon did not answer");
    } catch (error) {
      this.client.close();
      throw error;
    }
  }

  get closed(): boolean {
    return this.client.closed;
  }

  close(): void {
    this.client.close();
  }

  /**
   * One GET, without a version: the daemon answers in its newest shape, as it
   * does for a client of its own release. Any error ends the link: a half-read answer leaves nothing to trust.
   */
  get(target: string, deadline: number): HttpAnswer {
    try {
      this.client.write(Buffer.from(`GET ${target} HTTP/1.1\r\nHost: docker\r\n\r\n`), deadline, (chunk) => { this.buffered = Buffer.concat([this.buffered, chunk]); });
      const head = this.until("\r\n\r\n", deadline).toString("latin1");
      const status = Number(/^HTTP\/1\.1 ([0-9]{3}) /u.exec(head)?.[1]);
      const header = (name: string): string | undefined =>
        new RegExp(`^${name}: *(.*?)\\r?$`, "imu").exec(head)?.[1]?.toLowerCase();
      if (!status) throw new LinkClosed("malformed answer");
      if (header("transfer-encoding") === "chunked") {
        const parts: Buffer[] = [];
        for (;;) {
          const size = Number.parseInt(this.until("\r\n", deadline).toString("latin1"), 16);
          if (!Number.isSafeInteger(size) || size < 0) throw new LinkClosed("malformed chunk");
          const part = this.take(size + 2, deadline);
          if (size === 0) return { status, body: Buffer.concat(parts).toString("utf8") };
          parts.push(part.subarray(0, size));
        }
      }
      const length = Number(header("content-length"));
      if (!Number.isSafeInteger(length) || length < 0) throw new LinkClosed("answer without a length");
      return { status, body: this.take(length, deadline).toString("utf8") };
    } catch (error) {
      this.client.close();
      throw error;
    }
  }

  private take(length: number, deadline: number): Buffer {
    while (this.buffered.length < length) this.buffered = Buffer.concat([this.buffered, this.client.read(deadline)]);
    const taken = this.buffered.subarray(0, length);
    this.buffered = this.buffered.subarray(length);
    return taken;
  }

  private until(mark: string, deadline: number): Buffer {
    for (let end = this.buffered.indexOf(mark); ; end = this.buffered.indexOf(mark)) {
      if (end >= 0) return this.take(end + mark.length, deadline);
      if (this.buffered.length > DEFAULT_MAX_BUFFER) throw new LinkClosed("oversized answer");
      this.buffered = Buffer.concat([this.buffered, this.client.read(deadline)]);
    }
  }
}

type ObjectType = "container" | "image" | "network" | "volume";
type Get = (target: string) => HttpAnswer;

/** One daemon read: its answer in the one-shot client's format, or undefined to run that client. */
export type ApiRead = (get: Get) => string | undefined;

const INSPECT_PATHS: Readonly<Record<ObjectType, (ref: string) => string>> = {
  container: (ref) => `/containers/${encodeURIComponent(ref)}/json`,
  image: (ref) => `/images/${encodeURIComponent(ref).replaceAll("%2F", "/").replaceAll("%3A", ":").replaceAll("%40", "@")}/json`,
  network: (ref) => `/networks/${encodeURIComponent(ref)}`,
  volume: (ref) => `/volumes/${encodeURIComponent(ref)}`,
};
// The order in which an untyped `docker inspect` looks a reference up.
const UNTYPED_ORDER: readonly ObjectType[] = ["container", "image", "network", "volume"];
const SAFE_REF = /^[A-Za-z0-9][A-Za-z0-9_.:/@-]*$/u;

/** The value at `.A.B` of an inspected object, or undefined when a name is not there. */
function lookup(value: unknown, dotted: string): Readonly<{ value: unknown }> | undefined {
  let current = value;
  for (const name of dotted.slice(1).split(".")) {
    if (!current || typeof current !== "object" || Array.isArray(current) || !Object.hasOwn(current, name)) return undefined;
    current = (current as Record<string, unknown>)[name];
  }
  return { value: current };
}

/** One `{{action}}` of a Go template, or undefined when Go might print something else. */
function renderAction(action: string, object: unknown, absent: string): string | undefined {
  const match = /^(?:(json) |(index) )?((?:\.[A-Za-z][A-Za-z0-9]*)+)(?: "([^"\\]+)")?$/u.exec(action);
  if (!match || Boolean(match[2]) !== (match[4] !== undefined)) return undefined;
  const found = lookup(object, match[3] as string);
  if (!found) return undefined;
  if (match[1]) return JSON.stringify(found.value);
  if (match[2]) {
    if (!found.value || typeof found.value !== "object" || Array.isArray(found.value)) return undefined;
    const key = match[4] as string;
    const entry = Object.hasOwn(found.value, key) ? (found.value as Record<string, unknown>)[key] : absent;
    return typeof entry === "string" ? entry : undefined;
  }
  const plain = found.value;
  return typeof plain === "string" || typeof plain === "boolean" || Number.isSafeInteger(plain) ? String(plain) : undefined;
}

/**
 * A Go template of plain fields (`{{.A.B}}`), label lookups
 * (`{{index .A "key"}}`), and `{{json .A}}`, with literal text between them.
 * Undefined for anything else.
 */
export function renderTemplate(template: string, object: unknown): string | undefined {
  // The client renders its own typed object first, where an absent label is
  // the empty string. That object has no field `Id` (it is `ID`), so a template
  // naming `Id` renders from the raw JSON, where Go prints `<no value>`.
  const absent = /\{\{ ?\.Id ?\}\}/u.test(template) ? "<no value>" : "";
  let output = "";
  let rest = template;
  for (let open = rest.indexOf("{{"); open >= 0; open = rest.indexOf("{{")) {
    const end = rest.indexOf("}}", open);
    const rendered = end < 0 ? undefined : renderAction(rest.slice(open + 2, end).trim(), object, absent);
    if (rendered === undefined) return undefined;
    output += rest.slice(0, open) + rendered;
    rest = rest.slice(end + 2);
  }
  return rest.includes("}}") || rest === template ? undefined : output + rest;
}

function parseInspect(args: readonly string[]): ApiRead | undefined {
  const typed = args[1] === "inspect" ? args[0] as ObjectType : undefined;
  if (typed ? !(typed in INSPECT_PATHS) : args[0] !== "inspect") return undefined;
  let index = typed ? 2 : 1;
  let format: string | undefined;
  if (args[index] === "--format" || args[index] === "-f") {
    format = args[index + 1];
    index += 2;
    if (format === undefined) return undefined;
  }
  const refs = args.slice(index);
  if (refs.length === 0 || !refs.every((ref) => SAFE_REF.test(ref))) return undefined;
  return (get) => {
    const found: string[] = [];
    for (const ref of refs) {
      let body: string | undefined;
      for (const type of typed ? [typed] : UNTYPED_ORDER) {
        const answer = get(INSPECT_PATHS[type](ref));
        if (answer.status === 200) {
          body = answer.body.trim();
          break;
        }
        if (answer.status !== 404) return undefined;
      }
      // Not found: the one-shot client prints Docker's error.
      if (body === undefined) return undefined;
      if (format !== undefined) {
        const rendered = renderTemplate(format, JSON.parse(body));
        if (rendered === undefined) return undefined;
        body = rendered;
      }
      found.push(body);
    }
    return format === undefined ? `[${found.join(",\n")}]\n` : `${found.join("\n")}\n`;
  };
}

function parseList(args: readonly string[]): ApiRead | undefined {
  const start = args[0] === "ps" ? 1 : args[0] === "container" && args[1] === "ls" ? 2 : undefined;
  if (start === undefined) return undefined;
  let all = false;
  let full = false;
  let output: "id" | "name" | undefined;
  const filters: Record<string, Record<string, true>> = {};
  for (let index = start; index < args.length; index += 1) {
    const flag = args[index];
    if (flag === "--all" || flag === "-a") all = true;
    else if (flag === "--no-trunc") full = true;
    else if (flag === "--quiet" || flag === "-q") output = "id";
    else if (flag === "-aq") { all = true; output = "id"; }
    else if (flag === "--filter") {
      index += 1;
      const match = /^(label|id|name|network|status)=(.+)$/su.exec(args[index] ?? "");
      if (!match) return undefined;
      const key = match[1] as string;
      filters[key] = { ...filters[key], [match[2] as string]: true };
    } else if (flag === "--format" && output === undefined) {
      index += 1;
      const format = args[index];
      if (format === "{{.ID}}") output = "id";
      else if (format === "{{.Names}}") output = "name";
      else return undefined;
    } else return undefined;
  }
  if (output === undefined) return undefined;
  const query = [
    ...(all ? ["all=1"] : []),
    ...(Object.keys(filters).length > 0 ? [`filters=${encodeURIComponent(JSON.stringify(filters))}`] : []),
  ].join("&");
  return (get) => {
    const answer = get(`/containers/json${query ? `?${query}` : ""}`);
    if (answer.status !== 200) return undefined;
    const listed = JSON.parse(answer.body) as readonly Readonly<{ Id: string; Names: readonly string[] }>[];
    const lines: string[] = [];
    for (const container of listed) {
      if (output === "id") {
        lines.push(full ? container.Id : container.Id.slice(0, 12));
        continue;
      }
      // Links give a container more names, which the client prints its own way.
      if (container.Names.length !== 1) return undefined;
      lines.push((container.Names[0] as string).slice(1));
    }
    return lines.map((line) => `${line}\n`).join("");
  };
}

function parseTop(args: readonly string[]): ApiRead | undefined {
  if (args[0] !== "container" || args[1] !== "top" || !CONTAINER_ID.test(args[2] ?? "") || args.length < 4) return undefined;
  return (get) => {
    const answer = get(`/containers/${args[2]}/top?ps_args=${encodeURIComponent(args.slice(3).join(" "))}`);
    if (answer.status !== 200) return undefined;
    const { Titles, Processes } = JSON.parse(answer.body) as { Titles: string[]; Processes: string[][] | null };
    const rows = [Titles, ...(Processes ?? [])];
    // The client's table: cells at least 20 wide with 3 spaces between.
    const widths = Titles.map((_, column) => Math.max(20, ...rows.map((row) => (row[column] ?? "").length + 3)));
    return rows.map((row) => `${row.map((cell, column) => (
      column === row.length - 1 ? cell : cell.padEnd(widths[column] ?? 0)
    )).join("")}\n`).join("");
  };
}

/** The daemon read a docker argv asks for, or undefined when only the one-shot client can answer it. */
export function parseApiRead(args: readonly string[]): ApiRead | undefined {
  return parseList(args) ?? parseInspect(args) ?? parseTop(args);
}

// ---------------------------------------------------------------------------
// The links of one Docker client environment
// ---------------------------------------------------------------------------

class DockerLink {
  private api: ApiLink | undefined;
  private apiRefused = false;
  private reads = 0;
  private readonly runners = new Map<string, ProxyRunner>();
  /** Containers whose execs always take the one-shot client: not a proxy, or no runner starts there. */
  private readonly excluded = new Set<string>();
  private idle: NodeJS.Timeout | undefined;

  constructor(private readonly env: NodeJS.ProcessEnv | undefined) {}

  read(read: ApiRead, deadline: number, maxBuffer: number): SpawnResult | undefined {
    this.reads += 1;
    if (this.reads <= API_LINK_AFTER_READS && !this.api) return undefined;
    try {
      const output = this.connect(deadline) && read((target) => (this.api as ApiLink).get(target, deadline));
      if (typeof output !== "string" || Buffer.byteLength(output) > maxBuffer) return undefined;
      return finished(0, output);
    } catch (error) {
      if (error instanceof LinkTimeout && performance.now() >= deadline) return failed("ETIMEDOUT");
      // A read changes nothing, so the one-shot client may repeat it.
      return undefined;
    } finally {
      this.touch();
    }
  }

  runner(containerId: string, deadline: number): ProxyRunner | undefined {
    if (this.excluded.has(containerId)) return undefined;
    const current = this.runners.get(containerId);
    if (current?.usable()) return current;
    this.runners.delete(containerId);
    current?.retire();
    const bound = Math.min(deadline, performance.now() + OPEN_TIMEOUT_MS);
    try {
      if (!this.connect(bound)) return undefined;
      const inspected = (this.api as ApiLink).get(INSPECT_PATHS.container(containerId), bound);
      // An absent container is Docker's error to report, not a verdict on the id.
      if (inspected.status !== 200) return undefined;
      const container = JSON.parse(inspected.body) as { State?: { Running?: boolean; Paused?: boolean } };
      if (!isProxyContainer(container)) {
        this.excluded.add(containerId);
        return undefined;
      }
      if (container.State?.Running !== true || container.State.Paused !== false) return undefined;
    } catch {
      return undefined;
    }
    try {
      const runner = new ProxyRunner(containerId, this.env, bound);
      this.runners.set(containerId, runner);
      return runner;
    } catch {
      // A proxy of an older build may carry no Bun binary.
      this.excluded.add(containerId);
      return undefined;
    }
  }

  /** Restarts the idle clock. It runs only while the event loop does, which is when a session is attached. */
  touch(): void {
    if (this.idle) {
      this.idle.refresh();
      return;
    }
    this.idle = setTimeout(() => {
      this.idle = undefined;
      if ([...this.runners.values()].some((runner) => runner.busy)) this.touch();
      else this.close();
    }, IDLE_CLOSE_MS);
    this.idle.unref();
  }

  close(): void {
    this.api?.close();
    this.api = undefined;
    for (const runner of this.runners.values()) runner.close();
    this.runners.clear();
  }

  private connect(deadline: number): boolean {
    if (this.api && !this.api.closed) return true;
    this.api = undefined;
    if (this.apiRefused) return false;
    try {
      this.api = new ApiLink(this.env, Math.min(deadline, performance.now() + OPEN_TIMEOUT_MS));
      return true;
    } catch {
      this.apiRefused = true;
      return false;
    }
  }
}

const links = new Map<string, DockerLink>();

/** The variables that choose which client runs and which daemon it reaches. */
function linkFor(env: NodeJS.ProcessEnv | undefined): DockerLink {
  const source = env ?? process.env;
  const key = JSON.stringify(Object.keys(source)
    .filter((name) => name === "PATH" || name === "HOME" || name.startsWith("DOCKER_") || name.startsWith("SSH_"))
    .sort()
    .map((name) => [name, source[name]]));
  const known = links.get(key);
  if (known) return known;
  const link = new DockerLink(env);
  links.set(key, link);
  return link;
}

/** Closes every link of this process; the next call opens what it needs. */
export function closeDockerLinks(): void {
  for (const link of links.values()) link.close();
}

type LinkCall = Readonly<{ link: DockerLink; deadline: number; maxBuffer: number }> & (
  | Readonly<{ kind: "read"; read: ApiRead }>
  | Readonly<{ kind: "exec"; exec: NonNullable<ReturnType<typeof parseRootExec>>; input: Buffer | undefined }>
);

function linkCall(command: string, args: readonly string[], options: childProcess.SpawnSyncOptions): LinkCall | undefined {
  if (command !== "docker" || process.env[DOCKER_LINK_ENV] === "0") return undefined;
  const { timeout, maxBuffer, input, stdio } = options;
  if (stdio !== undefined && !(Array.isArray(stdio) && stdio[1] === "pipe" && stdio[2] === "pipe")) return undefined;
  // An invalid bound is the one-shot client's to refuse.
  if (timeout !== undefined && !(Number.isFinite(timeout) && timeout >= 0)) return undefined;
  if (maxBuffer !== undefined && !(maxBuffer >= 0)) return undefined;
  const read = parseApiRead(args);
  const exec = read ? undefined : parseRootExec(args);
  if (!read && !exec) return undefined;
  const base = {
    link: linkFor(options.env),
    deadline: timeout ? performance.now() + timeout : Number.POSITIVE_INFINITY,
    maxBuffer: Math.min(maxBuffer ?? DEFAULT_MAX_BUFFER, Number.MAX_SAFE_INTEGER),
  };
  if (read) return { ...base, kind: "read", read };
  if (!exec) return undefined;
  const bytes = input === undefined || input === null
    ? Buffer.alloc(0)
    : typeof input === "string" ? Buffer.from(input) : Buffer.from(input.buffer, input.byteOffset, input.byteLength);
  return { ...base, kind: "exec", exec, input: exec.interactive ? bytes : undefined };
}

const execCall = (call: Extract<LinkCall, { kind: "exec" }>): ExecCall => ({
  containerId: call.exec.containerId,
  command: call.exec.command,
  input: call.input,
  maxBuffer: call.maxBuffer,
  deadline: call.deadline,
});

/** The caller's options with the time already spent taken off its bound. */
function withElapsed(options: childProcess.SpawnSyncOptions, startedAt: number): childProcess.SpawnSyncOptions {
  if (!options.timeout) return options;
  return { ...options, timeout: Math.max(1, Math.ceil(options.timeout - (performance.now() - startedAt))) };
}

/** `failed()` names SIGTERM; a caller that chose another signal reads that one, as from `spawnSync`. */
function withKillSignal(result: SpawnResult, { killSignal }: childProcess.SpawnSyncOptions): SpawnResult {
  return result.signal !== null && typeof killSignal === "string" ? { ...result, signal: killSignal } : result;
}

/**
 * `spawnSync` for a captured call (text output). A docker call this file
 * knows is answered by a link; every other call, and one the link gives back,
 * runs the command. The link gives a call back only when nothing with an
 * effect was sent.
 */
export function spawnSyncLinked(command: string, args: readonly string[], options: childProcess.SpawnSyncOptions = {}): SpawnResult {
  const startedAt = performance.now();
  const call = linkCall(command, args, options);
  if (call) {
    let result: SpawnResult | undefined;
    try {
      result = call.kind === "read"
        ? call.link.read(call.read, call.deadline, call.maxBuffer)
        : call.link.runner(call.exec.containerId, call.deadline)?.run(execCall(call));
    } finally {
      call.link.touch();
    }
    if (result) return withKillSignal(result, options);
  }
  return childProcess.spawnSync(command, [...args], { encoding: "utf8", ...(call ? withElapsed(options, startedAt) : options) }) as SpawnResult;
}

/**
 * The async twin, for `captureAsync`: the link's answer, or the options to run
 * the command with. A daemon read blocks for its few milliseconds; a root
 * command does not.
 */
export async function dockerLinkAsync(
  command: string,
  args: readonly string[],
  options: childProcess.SpawnSyncOptions,
): Promise<Readonly<{ result: SpawnResult }> | Readonly<{ unlinked: childProcess.SpawnSyncOptions }>> {
  const startedAt = performance.now();
  const call = linkCall(command, args, options);
  if (!call) return { unlinked: options };
  let result: SpawnResult | undefined;
  try {
    result = call.kind === "read"
      ? call.link.read(call.read, call.deadline, call.maxBuffer)
      : await call.link.runner(call.exec.containerId, call.deadline)?.runAsync(execCall(call));
  } finally {
    call.link.touch();
  }
  return result ? { result: withKillSignal(result, options) } : { unlinked: withElapsed(options, startedAt) };
}
