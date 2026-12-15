#!/usr/bin/env node
// Runfree agent-side host-service relay, started once by `session-entry`
// (`packages/agent-runtime/agent/session-entry.sh`) in the background, before
// the readiness loop, and never awaited.
//
// Compiled by `pnpm build:runtime` (`tsc -b packages/agent-runtime`) into
// `dist/runtime/agent/host-service-relay.cjs`, which the agent Dockerfile
// installs as `/usr/local/libexec/runfree/host-service-relay`. The source is
// written in the repo's ESM syntax; the `.cts` extension makes `tsc` emit
// CommonJS, which is what the agent image's apt-pinned Node runs for an
// extensionless file. The entrypoint test at the bottom uses
// `require.main === module` because `import.meta` is not available in a file
// that compiles to CommonJS (see `session-ready-probe.cts`, which this file
// is modeled on).
//
// `fb-idb` and similar clients ignore proxy environment variables, so the
// sandbox needs an approved host service to look local: one `net.Server` per
// service, bound to `127.0.0.1:<port>` only, on the same port number the host
// uses (never `0.0.0.0` or `::` — SR20; binding wider would serve peer sessions
// reachable on `agent_internal`, and each session is its own container with its
// own network namespace, so loopback is per-session). Each inbound connection
// opens `CONNECT <name>.runfree.internal:<port> HTTP/1.1` to the request proxy
// at `PROXY_IP:<proxy port>` and, once the proxy answers `200`, pipes bytes in
// both directions. Any other status, or a response that never completes,
// closes both sockets before any byte crosses. The relay carries no credential
// or authority of its own (SR12): clients inside the sandbox point at
// `127.0.0.1:<port>`, never at the `.runfree.internal` name, and the proxy
// alone decides whether the pair is approved.
//
// The proxy port is `PROXY_PORT` (8080, the Docker backend's fixed proxy
// port) unless `RUNFREE_HOST_SERVICE_RELAY_PROXY_PORT` names another, read
// the same way `session-ready-probe` reads its port env. The VM backend sets
// it to the in-guest proxy shim's 61080, so the agent keeps 8080 for its own
// servers (VM runtime spec D11, VM-AG-9); the Docker session template never
// renders it.
//
// `RUNFREE_HOST_SERVICES` is the host-owned env list the session template
// renders (`name:port` pairs, sorted by name — `formatHostServicesEnv`). This
// module cannot import `@runfree/runtime-contracts`: it is a separate CJS
// build and the agent image carries no contracts package. `parseRelayServices`
// below re-implements the same parse; a unit test pins it against
// `parseHostServicesEnv` on shared vectors so the two cannot drift silently.
//
// Exit codes are not read by the entry, and nothing here may change them: a
// missing binary, a crash, or a bind failure must never change the entry's
// exit code or delay the final `exec` (`session-entry.sh`). This process
// itself never exits with anything but 0: `main()` calls `process.exit(0)`
// directly on every "nothing to do" or bad-input path, before anything has
// bound, and otherwise never calls `process.exit` at all — once a service is
// bound its `net.Server` is an active handle, and this process must keep
// running for as long as that handle does (that is the relay's entire job),
// so nothing here may tear the process down out from under it. Warnings
// about services that failed to bind go to stderr only while the servers are
// binding; once every bind has settled, every further log line goes to
// `/tmp/runfree-host-service-relay.log` only, so nothing the relay does
// writes into the agent's TUI.

import fs from "node:fs";
import net from "node:net";

export const PROXY_PORT = 8080;
export const PROXY_PORT_ENV = "RUNFREE_HOST_SERVICE_RELAY_PROXY_PORT";
export const RELAY_LOG_PATH = "/tmp/runfree-host-service-relay.log";
const RESERVED_SUFFIX = "runfree.internal";
const PROXY_HEAD_LIMIT_BYTES = 8_192;
// Covers both the upstream dial and the wait for the proxy's CONNECT
// response head. Set somewhat above the proxy's own host-service dial
// timeout (5000 ms default, `PROXY_HOST_SERVICE_DIAL_TIMEOUT_MS` in
// `packages/proxy/src/server.ts`), so a dial the proxy itself is still
// waiting on is never torn down first here.
export const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;
// After the proxy closes an established tunnel, how long the client may go
// without write progress before it is destroyed (the proxy's own host-service
// tunnel uses the same bound).
export const DRAIN_IDLE_MS = 5_000;
// The longest a drained client waits for its own end before it is destroyed.
export const DRAIN_LINGER_MAX_MS = 30_000;
// Signals a terminal in cooked mode can deliver to this process's whole
// foreground process group (Ctrl-C, Ctrl-\, Ctrl-Z) and the controlling
// terminal going away. Node resets the SIG_IGN disposition `sh` sets on a
// backgrounded `&` job for SIGINT/SIGQUIT before running this script, so
// without these no-op handlers one of those keystrokes in the agent's own
// TTY would kill or stop the relay for the rest of the session. SIGTERM is
// deliberately left at its default disposition (process termination): the
// entry's `on_term`/`on_int` traps `kill` this process on a stop signal, and
// that must still work.
const TERMINAL_SIGNALS_TO_IGNORE = ["SIGINT", "SIGQUIT", "SIGTSTP", "SIGHUP"] as const;

const IPV4_OCTET = "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";
const IPV4_LITERAL = new RegExp(`^${IPV4_OCTET}(?:\\.${IPV4_OCTET}){3}$`);

// Mirrors `parseHostServicesEnv` in `packages/runtime-contracts/src/host-services.ts`
// (`HOST_SERVICES_ENV_PAIR_RE`) exactly: this file cannot import that module
// (see header), so the parse is duplicated rather than shared. A pinned test
// proves the two stay in lockstep.
const HOST_SERVICES_ENV_PAIR_RE = /^([a-z][a-z0-9-]{0,62}):([1-9][0-9]{0,4})$/;

export function parseRelayServices(value: string): Array<{ name: string; port: number }> {
  const seenNames = new Set<string>();
  const seenPorts = new Set<number>();
  const result: Array<{ name: string; port: number }> = [];

  for (const pair of value.split(",")) {
    const match = HOST_SERVICES_ENV_PAIR_RE.exec(pair);
    if (!match) throw new Error(`invalid RUNFREE_HOST_SERVICES entry: ${JSON.stringify(pair)}`);
    const name = match[1];
    const port = Number(match[2]);
    if (port > 65_535) throw new Error(`invalid RUNFREE_HOST_SERVICES port: ${pair}`);
    if (seenNames.has(name)) throw new Error(`invalid RUNFREE_HOST_SERVICES duplicate name: ${name}`);
    if (seenPorts.has(port)) throw new Error(`invalid RUNFREE_HOST_SERVICES duplicate port: ${port}`);
    seenNames.add(name);
    seenPorts.add(port);
    result.push({ name, port });
  }

  return result;
}

/** Opens one connection, like `net.connect`; a test seam for a fake proxy. */
export type RelayConnect = (options: Readonly<{ host: string; port: number; family: 4 }>) => net.Socket;

const STATUS_LINE_RE = /^HTTP\/1\.[01] (\d{3})(?: |$)/;

/**
 * Lingering close of `socket` after the proxy closed an established tunnel
 * cleanly (the proxy's `host-service-tunnel.ts` has the same helper). It is
 * ended, so the bytes still queued for it go out, and what the client still
 * sends is read and dropped (nothing would forward it). Once the end is
 * written it waits for the client's own end, then destroys it. Destroying a
 * socket with unread bytes sends a reset, and a reset can make the client
 * drop the tail it has not read yet. Bounded: destroyed after `idleMs`
 * without progress (the queued byte count not going down while draining, no
 * byte from the client while lingering), and `lingerMaxMs` after the end is
 * written.
 */
function endThenDestroy(socket: net.Socket, idleMs: number, lingerMaxMs = DRAIN_LINGER_MAX_MS): void {
  if (socket.destroyed) return;
  let idle: NodeJS.Timeout | undefined;
  let cap: NodeJS.Timeout | undefined;
  const destroy = (): void => {
    socket.destroy();
  };
  const arm = (fn: () => void): NodeJS.Timeout => {
    const timer = setTimeout(fn, idleMs);
    timer.unref();
    return timer;
  };
  let lingering = false;
  socket.unpipe();
  socket.on("data", () => {
    if (!lingering) return;
    clearTimeout(idle);
    idle = arm(destroy);
  });
  // A client that half-closes while our tail is still queued gets the tail
  // first: `linger` sees the end once the tail is written.
  socket.once("end", () => {
    if (lingering) destroy();
  });
  socket.once("close", () => {
    clearTimeout(idle);
    clearTimeout(cap);
  });
  socket.resume();
  const linger = (): void => {
    if (socket.destroyed) return;
    lingering = true;
    clearTimeout(idle);
    if (socket.readableEnded) {
      destroy();
      return;
    }
    idle = arm(destroy);
    cap = setTimeout(destroy, lingerMaxMs);
    cap.unref();
  };
  socket.end();
  if (socket.writableFinished) {
    linger();
    return;
  }
  let queued = socket.writableLength;
  const check = (): void => {
    if (socket.destroyed || lingering) return;
    if (socket.writableLength >= queued) {
      destroy();
      return;
    }
    queued = socket.writableLength;
    idle = arm(check);
  };
  idle = arm(check);
  socket.once("finish", linger);
}

/**
 * One accepted client: opens its own `CONNECT` to the proxy, forwards the
 * client's bytes only after the proxy answers `200`, and tears both sockets
 * down together on any refusal, error, close, or handshake deadline.
 */
function relayConnection(
  clientSocket: net.Socket,
  service: Readonly<{ name: string; port: number }>,
  proxyHost: string,
  proxyPort: number,
  connect: RelayConnect,
  log: (line: string) => void,
  handshakeTimeoutMs: number,
): void {
  const authority = `${service.name}.${RESERVED_SUFFIX}:${service.port}`;
  const head = [`CONNECT ${authority} HTTP/1.1`, `Host: ${authority}`, "", ""].join("\r\n");

  const upstream = connect({ host: proxyHost, port: proxyPort, family: 4 });
  let buffered = Buffer.alloc(0);
  let established = false;
  let torn = false;

  const teardown = (reason?: string): void => {
    if (torn) return;
    torn = true;
    clearTimeout(handshakeTimer);
    if (reason !== undefined) log(`${service.name}: ${reason}`);
    clientSocket.destroy();
    upstream.destroy();
  };

  // Covers the dial and the wait for the response head together; cleared
  // only once the proxy answers 200 (`established`).
  const handshakeTimer = setTimeout(() => {
    teardown("the proxy did not complete the CONNECT handshake within the deadline");
  }, handshakeTimeoutMs);

  // Held until the proxy answers 200: nothing the client sends before then is
  // lost, only delayed (mirrors `host-service-tunnel.ts`'s own `admit()`).
  clientSocket.pause();
  clientSocket.on("error", () => teardown(established ? undefined : "client error before the proxy answered"));
  clientSocket.once("close", () => teardown());

  upstream.once("connect", () => {
    upstream.write(head, "latin1");
  });
  upstream.on("data", (chunk: Buffer) => {
    if (established) return;
    buffered = Buffer.concat([buffered, chunk]);
    const headEnd = buffered.indexOf("\r\n\r\n");
    if (headEnd === -1) {
      if (buffered.length > PROXY_HEAD_LIMIT_BYTES) teardown("the proxy's response head exceeded 8 KiB");
      return;
    }
    const headText = buffered.slice(0, headEnd).toString("latin1");
    const remainder = buffered.slice(headEnd + 4);
    const statusLine = headText.split("\r\n", 1)[0];
    const status = STATUS_LINE_RE.exec(statusLine);
    if (!status || status[1] !== "200") {
      teardown(`the proxy refused the connection (${status ? status[1] : "no status line"})`);
      return;
    }
    established = true;
    clearTimeout(handshakeTimer);
    upstream.removeAllListeners("data");
    if (remainder.length > 0) clientSocket.write(remainder);
    clientSocket.pipe(upstream);
    upstream.pipe(clientSocket);
    clientSocket.resume();
    log(`${service.name}: connected`);
  });
  upstream.on("error", () => teardown(established ? undefined : "upstream connect error"));
  upstream.once("close", () => {
    // A clean close of an established tunnel may leave piped bytes queued
    // for the client: end it and let them go out (bounded). Anything else
    // (an error, a refusal, the deadline) has already torn both down.
    if (!established || torn) {
      teardown();
      return;
    }
    endThenDestroy(clientSocket, DRAIN_IDLE_MS);
  });
}

export type StartRelayOptions = Readonly<{
  services: ReadonlyArray<{ name: string; port: number }>;
  proxyHost: string;
  proxyPort: number;
  log?: (line: string) => void;
  connect?: RelayConnect;
  /** Test seam; defaults to `DEFAULT_HANDSHAKE_TIMEOUT_MS`. */
  handshakeTimeoutMs?: number;
}>;

export type StartRelayResult = Readonly<{
  bound: ReadonlyArray<{ name: string; port: number }>;
  skipped: ReadonlyArray<{ name: string; port: number; reason: string }>;
  close(): Promise<void>;
}>;

/**
 * Binds one loopback-only `net.Server` per service. A service whose port is
 * already taken (including `EACCES` on a privileged port) is reported in
 * `skipped` rather than failing the whole call; every other service still
 * binds and the promise still resolves.
 */
export async function startRelay(options: StartRelayOptions): Promise<StartRelayResult> {
  const connect = options.connect ?? ((connectOptions) => net.connect(connectOptions));
  const log = options.log ?? (() => {});
  const handshakeTimeoutMs = options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
  const bound: Array<{ name: string; port: number }> = [];
  const skipped: Array<{ name: string; port: number; reason: string }> = [];
  const servers: net.Server[] = [];
  const activeSockets = new Set<net.Socket>();

  await Promise.all(options.services.map((service) => new Promise<void>((resolve) => {
    let settled = false;
    const server = net.createServer((clientSocket) => {
      activeSockets.add(clientSocket);
      clientSocket.once("close", () => activeSockets.delete(clientSocket));
      relayConnection(clientSocket, service, options.proxyHost, options.proxyPort, connect, log, handshakeTimeoutMs);
    });
    server.once("error", (error: NodeJS.ErrnoException) => {
      if (settled) return;
      settled = true;
      skipped.push({ name: service.name, port: service.port, reason: error.code ?? String(error) });
      resolve();
    });
    server.listen(service.port, "127.0.0.1", () => {
      if (settled) return;
      settled = true;
      servers.push(server);
      bound.push({ name: service.name, port: service.port });
      log(`${service.name}: listening on 127.0.0.1:${service.port}`);
      resolve();
    });
  })));

  return Object.freeze({
    bound,
    skipped,
    close: async (): Promise<void> => {
      for (const socket of activeSockets) socket.destroy();
      await Promise.all(servers.map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
    },
  });
}

function appendLogLine(line: string): void {
  try {
    fs.appendFileSync(RELAY_LOG_PATH, `${line}\n`);
  } catch {
    // Best effort only: a log write must never throw into the relay's own
    // control flow, and nothing here may fall back to stderr post-bind.
  }
}

/** The proxy port from `PROXY_PORT_ENV`: unset or empty → `PROXY_PORT`; anything but a plain 1..65535 → undefined. */
export function parseProxyPort(value: string | undefined): number | undefined {
  if (value === undefined || value === "") return PROXY_PORT;
  if (!/^[1-9][0-9]{0,4}$/.test(value) || Number(value) > 65_535) return undefined;
  return Number(value);
}

/** See `TERMINAL_SIGNALS_TO_IGNORE`. */
function installTerminalSignalGuards(): void {
  for (const signal of TERMINAL_SIGNALS_TO_IGNORE) {
    process.on(signal, () => {});
  }
}

/**
 * Never exits on the success path: once a service is bound, its `net.Server`
 * is an active handle that must keep the process alive indefinitely (that is
 * the relay's whole job). Only the "nothing to do" and "bad input" paths call
 * `process.exit` themselves, before anything has bound; a path that reaches
 * `startRelay` lets the event loop's own liveness decide when the process
 * ends, so a successful bind is never torn down by this function returning.
 */
async function main(): Promise<void> {
  installTerminalSignalGuards();

  const proxyHost = process.env.PROXY_IP;
  if (typeof proxyHost !== "string" || !IPV4_LITERAL.test(proxyHost)) {
    process.stderr.write(`host-service-relay: PROXY_IP must be an IPv4 literal, got: ${proxyHost === undefined ? "<unset>" : proxyHost}\n`);
    process.exit(0);
  }

  const proxyPort = parseProxyPort(process.env[PROXY_PORT_ENV]);
  if (proxyPort === undefined) {
    process.stderr.write(`host-service-relay: ${PROXY_PORT_ENV} must be a TCP port\n`);
    process.exit(0);
  }

  const raw = process.env.RUNFREE_HOST_SERVICES;
  if (typeof raw !== "string" || raw === "") {
    // The entry only starts this binary when `RUNFREE_HOST_SERVICES` is set
    // (`session-entry.sh`), but main() stays defensive: nothing to relay is
    // not a warning.
    process.exit(0);
  }

  let services: Array<{ name: string; port: number }>;
  try {
    services = parseRelayServices(raw);
  } catch (error) {
    process.stderr.write(`host-service-relay: invalid RUNFREE_HOST_SERVICES: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(0);
  }

  const result = await startRelay({
    services,
    proxyHost,
    proxyPort,
    log: appendLogLine,
  });

  for (const skip of result.skipped) {
    process.stderr.write(`host-service-relay: ${skip.name}:${skip.port} not bound: ${skip.reason}\n`);
  }

  // All binds have settled: from here on, nothing may write to the agent's
  // TUI. An exception thrown inside a socket event callback (not a rejected
  // promise, so `main().catch()` below cannot see it) would otherwise crash
  // the process with a stack trace on stderr and a non-zero exit code.
  process.on("uncaughtException", (error: unknown) => {
    appendLogLine(`uncaughtException: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(0);
  });
  // No explicit exit here, win or lose: zero bound services means nothing is
  // pending and the process ends on its own; one or more means the bound
  // servers must keep it running.
}

if (require.main === module) {
  main().catch((error: unknown) => {
    process.stderr.write(`host-service-relay: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(0);
  });
}
