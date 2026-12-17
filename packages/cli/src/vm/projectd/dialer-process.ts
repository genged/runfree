// The dialer as its own process (VM runtime spec D28, VM-DL-1..4; plan WP2.5).
//
//   projectd ── stdin/stdout JSON lines (control) ──▶ dialer process
//   projectd ── dialer stream 9200 ─ connect(dialer.sock) ──▶ dialer process ─▶ host:443
//
// Only projectd controls the dialer: the allowlist and the audit window come
// over the child's stdin, which nothing in a VM can reach. The proxy VM
// reaches the dialer only through projectd's splice of its dialer stream
// (VM-MX-5). The child exits when its stdin closes, so it dies with
// projectd (VM-PD-6). It starts with an empty allowlist: projectd sends
// `setAllowed` before it pushes a policy to the proxy (VM-DL-2, review F4).
//
// The socket's folder must be a 0700 folder owned by this user: the dialer's
// own folder in `vm/`, never the proxy VM's folder (VM-CF-2; `dialerProfile`
// refuses it). The dialer unlinks only a leftover socket inode.
//
// On Linux the dialer runs under `rfconfine run --net host` (D28,
// `dialerProfile`): the host network with TCP connect to 443 and 53 only, no
// TCP bind, AF_INET TCP/UDP sockets only (no netlink), a root of only its
// runtime and socket folder, an empty environment. So it reads no
// `/etc/resolv.conf`: projectd passes the DNS servers (`--dns-server`), and
// it reads its own addresses from `/proc/net/fib_trie`, not netlink. On
// macOS it runs under `sandbox-exec` with the Seatbelt profile built from the
// same `dialerProfile` (seatbelt.ts, D41): the same ports, its own socket
// only, an empty environment; its addresses come from getifaddrs.

import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { Resolver } from "node:dns/promises";
import type { Duplex, Readable, Writable } from "node:stream";

import { MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";

import { type ConfineProfile, confineArgv } from "../confine.ts";
import type { MuxStream } from "../mux.ts";
import { DIALER_SEATBELT_CWD, dialerSeatbeltProfile, seatbeltArgv } from "../seatbelt.ts";
import { DIALER_LIMITS, Dialer, type DialerDeps, type DialerEvent } from "./dialer.ts";
import { spliceStreams } from "./relay.ts";

export const DIALER_READY_TIMEOUT_MS = 5_000;
const MAX_CONTROL_LINE = 1 << 20;

// ---------------------------------------------------------------- control protocol

export type DialerRequest =
  | Readonly<{ op: "setAllowed"; hosts: readonly string[] }>
  | Readonly<{ op: "setAudit"; remainingMs: number }>
  | Readonly<{ op: "stats" }>;

export type DialerReply =
  | Readonly<{ ok: true; cut?: number; live?: number; allowed?: number; audit?: boolean }>
  | Readonly<{ ok: false; message: string }>;

export function parseDialerRequest(line: string): DialerRequest {
  const value: unknown = JSON.parse(line);
  if (typeof value !== "object" || value === null) throw new Error("request must be an object");
  const r = value as Record<string, unknown>;
  if (r.op === "setAllowed" && Array.isArray(r.hosts) && r.hosts.every((h) => typeof h === "string")) {
    return { op: "setAllowed", hosts: r.hosts as string[] };
  }
  if (r.op === "setAudit" && typeof r.remainingMs === "number") return { op: "setAudit", remainingMs: r.remainingMs };
  if (r.op === "stats") return { op: "stats" };
  throw new Error("unknown request");
}

export function applyDialerRequest(dialer: Dialer, request: DialerRequest): DialerReply {
  switch (request.op) {
    case "setAllowed":
      return { ok: true, cut: dialer.setAllowed(request.hosts) };
    case "setAudit":
      return { ok: true, cut: dialer.setAudit(request.remainingMs) };
    case "stats":
      return { ok: true, live: dialer.live, allowed: dialer.allowed.size, audit: dialer.auditActive() };
  }
}

/** Splits a byte stream into bounded lines. */
function onLines(input: Readable, onLine: (line: string) => void, onOverflow: () => void): void {
  let buf = "";
  input.setEncoding("utf8");
  input.on("data", (chunk: string) => {
    buf += chunk;
    for (let nl = buf.indexOf("\n"); nl !== -1; nl = buf.indexOf("\n")) {
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 1);
      if (line.trim() !== "") onLine(line);
    }
    if (buf.length > MAX_CONTROL_LINE) onOverflow();
  });
}

// ---------------------------------------------------------------- real deps

/**
 * The host's own IPv4 addresses from `/proc/net/fib_trie`: each `/32 host
 * LOCAL` leaf. Linux only; needs no netlink socket, which rfconfine denies.
 * Throws on an unreadable file, so the dialer fails closed.
 */
export function parseFibTrieLocal(text: string): ReadonlySet<string> {
  const out = new Set<string>();
  let leaf: string | undefined;
  for (const line of text.split("\n")) {
    const l = /^[\s|]*\|-- ([0-9.]+)\s*$/.exec(line);
    if (l) leaf = l[1];
    else if (/^[\s|]*\+-- /.test(line)) leaf = undefined;
    else if (leaf !== undefined && /^[\s|]*\/32 host LOCAL\s*$/.test(line) && net.isIPv4(leaf)) out.add(leaf);
  }
  return out;
}

function ownIpv4Addresses(): ReadonlySet<string> {
  if (process.platform === "linux") return checkedOwnAddresses(parseFibTrieLocal(fs.readFileSync("/proc/net/fib_trie", "utf8")));
  const out = new Set<string>();
  for (const list of Object.values(os.networkInterfaces())) {
    for (const info of list ?? []) if (info.family === "IPv4") out.add(info.address);
  }
  return out;
}

/** Fails closed: a parse that missed 127.0.0.1 missed the format, and an empty set would allow the host's own addresses. */
export function checkedOwnAddresses(own: ReadonlySet<string>): ReadonlySet<string> {
  if (!own.has("127.0.0.1")) throw new Error("cannot read the host's own addresses from /proc/net/fib_trie");
  return own;
}

/** The host's DNS servers the dialer may use: plain IPv4 addresses (port 53) only. */
export function dialerDnsServers(servers: readonly string[]): string[] {
  return servers.filter((s) => net.isIPv4(s));
}

/**
 * Real side effects. `resolve4` asks `dnsServers` directly (IPv4, port 53),
 * never `/etc/resolv.conf`: the confined dialer cannot read it.
 */
export function realDialerDeps(o: Readonly<{ dnsServers: readonly string[] }>): DialerDeps {
  if (o.dnsServers.length === 0 || !o.dnsServers.every((s) => net.isIPv4(s))) throw new Error(`dialer needs one or more IPv4 DNS servers: ${JSON.stringify(o.dnsServers)}`);
  const resolver = new Resolver({ timeout: DIALER_LIMITS.dnsTimeoutMs, tries: 1 });
  resolver.setServers([...o.dnsServers]);
  return Object.freeze({
    resolve4: async (host: string) => (await resolver.resolve4(host, { ttl: true })).map((r) => ({ address: r.address, ttl: r.ttl })),
    connect: (ip: string, port: number) => net.connect({ host: ip, port, noDelay: true }),
    ownAddresses: ownIpv4Addresses,
    clock: Object.freeze({
      now: () => performance.now(),
      wallNow: () => Date.now(),
      setTimeout: (fn: () => void, ms: number) => {
        const t = setTimeout(fn, ms);
        t.unref();
        return { cancel: () => clearTimeout(t) };
      },
    }),
  });
}

// ---------------------------------------------------------------- folder check

/** The socket folder: a real 0700 folder owned by this user. */
export function assertDialerSocketFolder(socketPath: string): void {
  if (!path.isAbsolute(socketPath) || path.normalize(socketPath) !== socketPath) throw new Error(`dialer socket path must be absolute and normalized: ${socketPath}`);
  const dir = path.dirname(socketPath);
  const st = fs.lstatSync(dir);
  if (!st.isDirectory()) throw new Error(`dialer socket folder is not a folder: ${dir}`);
  if (typeof process.getuid === "function" && st.uid !== process.getuid()) throw new Error(`dialer socket folder is not owned by this user: ${dir}`);
  if ((st.mode & 0o077) !== 0) throw new Error(`dialer socket folder must be 0700: ${dir}`);
}

/** Removes a leftover socket inode only; anything else at the path is refused. */
function unlinkLeftoverSocket(socketPath: string): void {
  let st: fs.Stats;
  try {
    st = fs.lstatSync(socketPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
    throw error;
  }
  if (!st.isSocket()) throw new Error(`refusing to replace a non-socket at ${socketPath}`);
  fs.unlinkSync(socketPath);
}

// ---------------------------------------------------------------- process entry

export type DialerProcessIo = Readonly<{ stdin: Readable; stdout: Writable; stderr: Writable }>;

/**
 * The dialer process body (wire as a hidden `runfree runtime dialer --socket
 * PATH` subcommand). Resolves with the exit code once stdin closes.
 */
export async function runDialerProcess(socketPath: string, io: DialerProcessIo, deps: DialerDeps): Promise<number> {
  const log = (event: DialerEvent) => io.stderr.write(`[dialer] ${JSON.stringify(event)}\n`);
  assertDialerSocketFolder(socketPath);
  unlinkLeftoverSocket(socketPath);
  const dialer = new Dialer({ deps, onEvent: log });
  const server = net.createServer({ allowHalfOpen: true }, (socket) => dialer.handle(socket));
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(socketPath, () => {
      server.off("error", reject);
      resolve();
    });
  });
  const reply = (r: DialerReply) => io.stdout.write(`${JSON.stringify(r)}\n`);
  reply({ ok: true });
  return new Promise<number>((resolve) => {
    let done = false;
    const stop = (code: number) => {
      if (done) return;
      done = true;
      dialer.close();
      server.close();
      try {
        unlinkLeftoverSocket(socketPath);
      } catch {
        // Next start refuses a non-socket at the path; nothing to do here.
      }
      resolve(code);
    };
    onLines(
      io.stdin,
      (line) => {
        try {
          reply(applyDialerRequest(dialer, parseDialerRequest(line)));
        } catch (error) {
          reply({ ok: false, message: error instanceof Error ? error.message : String(error) });
        }
      },
      () => stop(2),
    );
    io.stdin.once("end", () => stop(0));
    io.stdin.once("close", () => stop(0));
  });
}

/** The dialer's argv after the command: `--socket PATH --dns-server IP...`. */
export function dialerArgs(socketPath: string, dnsServers: readonly string[]): string[] {
  return ["--socket", socketPath, ...dnsServers.flatMap((s) => ["--dns-server", s])];
}

export function parseDialerArgs(args: readonly string[]): { socketPath: string; dnsServers: string[] } {
  let socketPath: string | undefined;
  const dnsServers: string[] = [];
  for (let i = 0; i < args.length; i += 2) {
    const [flag, value] = [args[i], args[i + 1]];
    if (value === undefined) throw new Error(`${flag ?? ""} needs a value`);
    if (flag === "--socket" && socketPath === undefined) socketPath = value;
    else if (flag === "--dns-server" && net.isIPv4(value)) dnsServers.push(value);
    else throw new Error(`bad dialer argument ${JSON.stringify(flag)} ${JSON.stringify(value)}`);
  }
  if (socketPath === undefined) throw new Error("dialer needs --socket");
  return { socketPath, dnsServers };
}

/**
 * The process entry (wire as the hidden `runfree runtime dialer ARGS`
 * subcommand): `args` is `dialerArgs(...)`. Resolves with the exit code.
 */
export async function dialerProcessMain(
  args: readonly string[],
  io: DialerProcessIo = { stdin: process.stdin, stdout: process.stdout, stderr: process.stderr },
): Promise<number> {
  const { socketPath, dnsServers } = parseDialerArgs(args);
  return runDialerProcess(socketPath, io, realDialerDeps({ dnsServers }));
}

// ---------------------------------------------------------------- host client

/** `cwd` is set on macOS only (`DIALER_SEATBELT_CWD`); without it the child keeps projectd's working folder. */
export type DialerSpawn = (command: string, args: readonly string[], cwd?: string) => ChildProcess;

export type DialerClientOptions = Readonly<{
  /** The dialer's own argv, e.g. `[runfreeBinary, "runtime", "dialer", ...dialerArgs(path, servers)]`. */
  command: readonly string[];
  socketPath: string;
  /**
   * The dialer always runs confined with `dialerProfile` (D28): on Linux under
   * `rfconfine run` (`parentPid` defaults to this process: rfconfine kills
   * the dialer with it); on macOS under `sandbox-exec` with the Seatbelt
   * profile built from it (seatbelt.ts, D41), where the dialer ends with
   * projectd through its stdin closing.
   */
  confine:
    | Readonly<{ rfconfine: string; profile: ConfineProfile; parentPid?: number }>
    | Readonly<{ sandboxExec: string; profile: ConfineProfile }>;
  spawn?: DialerSpawn;
  readyTimeoutMs?: number;
  /** The dialer exited; projectd fails dialer streams until it restarts one. */
  onExit?(code: number | null, signal: NodeJS.Signals | null): void;
  /** One line of the dialer's event log. */
  onLog?(line: string): void;
}>;

const defaultSpawn: DialerSpawn = (command, args, cwd) =>
  // Fixed empty environment: nothing from projectd's env (tokens included) reaches the dialer.
  spawn(command, [...args], { stdio: ["pipe", "pipe", "pipe"], env: {}, detached: false, ...(cwd === undefined ? {} : { cwd }) });

/** projectd's handle on its dialer process. */
export class DialerClient {
  readonly socketPath: string;
  readonly #child: ChildProcess;
  readonly #queue: Array<{ resolve(r: DialerReply): void; reject(e: Error): void }> = [];
  #exited = false;

  private constructor(child: ChildProcess, socketPath: string) {
    this.#child = child;
    this.socketPath = socketPath;
  }

  static async start(options: DialerClientOptions): Promise<DialerClient> {
    const [dialerCmd] = options.command;
    if (dialerCmd === undefined || !path.isAbsolute(dialerCmd)) throw new Error(`dialer command must be an absolute path: ${JSON.stringify(dialerCmd ?? "")}`);
    const { profile } = options.confine;
    if (profile.helper !== "dialer" || profile.net !== "host") throw new Error("the dialer runs only under the dialer profile (dialerProfile)");
    const onMac = "sandboxExec" in options.confine;
    const [cmd, ...args] =
      "sandboxExec" in options.confine
        ? seatbeltArgv({
            sandboxExec: options.confine.sandboxExec,
            profile: dialerSeatbeltProfile({ profile, socketPath: options.socketPath, command: options.command }),
            command: options.command,
          })
        : confineArgv({ rfconfine: options.confine.rfconfine, parentPid: options.confine.parentPid ?? process.pid, profile, command: options.command });
    const child = (options.spawn ?? defaultSpawn)(cmd as string, args, onMac ? DIALER_SEATBELT_CWD : undefined);
    const client = new DialerClient(child, options.socketPath);
    const ready = new Promise<DialerReply>((resolve, reject) => client.#queue.push({ resolve, reject }));
    child.once("exit", (code, signal) => {
      client.#exited = true;
      for (const waiter of client.#queue.splice(0)) waiter.reject(new Error(`dialer exited (${code ?? signal})`));
      options.onExit?.(code, signal);
    });
    child.once("error", (error) => {
      client.#exited = true;
      for (const waiter of client.#queue.splice(0)) waiter.reject(error);
    });
    if (child.stderr) onLines(child.stderr, (line) => options.onLog?.(line), () => child.stderr?.destroy());
    if (!child.stdout || !child.stdin) throw new Error("dialer needs piped stdio");
    onLines(
      child.stdout,
      (line) => {
        const waiter = client.#queue.shift();
        if (!waiter) return;
        try {
          waiter.resolve(JSON.parse(line) as DialerReply);
        } catch (error) {
          waiter.reject(error as Error);
        }
      },
      () => child.kill("SIGKILL"),
    );
    const timeoutMs = options.readyTimeoutMs ?? DIALER_READY_TIMEOUT_MS;
    let timer: NodeJS.Timeout | undefined;
    try {
      const first = await Promise.race([
        ready,
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error(`dialer not ready within ${timeoutMs} ms`)), timeoutMs);
        }),
      ]);
      if (!first.ok) throw new Error(`dialer refused to start: ${first.message}`);
    } catch (error) {
      child.kill("SIGKILL");
      throw error;
    } finally {
      clearTimeout(timer);
    }
    return client;
  }

  get exited(): boolean {
    return this.#exited;
  }

  /** Sends one request; replies come back in order. */
  request(request: DialerRequest): Promise<DialerReply> {
    if (this.#exited || !this.#child.stdin?.writable) return Promise.reject(new Error("dialer is not running"));
    return new Promise((resolve, reject) => {
      this.#queue.push({ resolve, reject });
      this.#child.stdin?.write(`${JSON.stringify(request)}\n`);
    });
  }

  /** New allowlist; resolves with the number of cut connections once applied (VM-DL-2). */
  async setAllowed(hosts: readonly string[]): Promise<number> {
    return this.#expectOk(await this.request({ op: "setAllowed", hosts })).cut ?? 0;
  }

  /** Audit window: time left of the host's shared end time, 0 ends it (VM-DL-3). */
  async setAudit(remainingMs: number): Promise<number> {
    return this.#expectOk(await this.request({ op: "setAudit", remainingMs })).cut ?? 0;
  }

  /** Ends the dialer: closing stdin makes it cut everything and exit. */
  stop(): void {
    this.#child.stdin?.end();
  }

  kill(): void {
    this.#child.kill("SIGKILL");
  }

  #expectOk(reply: DialerReply): Extract<DialerReply, { ok: true }> {
    if (!reply.ok) throw new Error(`dialer refused: ${reply.message}`);
    return reply;
  }
}

// ---------------------------------------------------------------- stream splice

export type DialerStreamConnect = (socketPath: string) => Duplex;

/**
 * A guest-opened dialer stream (9200) from the proxy VM's rf.net mux: joined
 * to the dialer socket. Any other stream is reset with no connect.
 */
export function attachDialerStream(
  stream: Duplex & Pick<MuxStream, "service" | "opener">,
  socketPath: string,
  connect: DialerStreamConnect = (p) => net.connect({ path: p, allowHalfOpen: true }),
): boolean {
  stream.on("error", () => {});
  if (stream.opener !== "guest" || stream.service !== MUX_SERVICES.dialer) {
    stream.destroy();
    return false;
  }
  const socket = connect(socketPath);
  socket.on("error", () => {});
  spliceStreams(stream, socket, () => {});
  return true;
}
