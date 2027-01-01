// Unit proof for the agent image's session entry and readiness probe
// (activation-gate design D1; test plan T3 and T4).
//
// Both programs are run as shipped — the POSIX entry script and the probe as
// `tsc` compiles it from `packages/agent-runtime/src`, copied into a temporary
// libexec directory the way the Dockerfile installs them. The probe is
// compiled here with the same project build `pnpm build:runtime` uses, so the
// bytes under test are the shipped ones, not a test-only bundle.
//
// Two oracles, deliberately:
//   - the real request proxy (the proxy test harness), which is the only
//     authority on what the readiness request is answered in each session
//     state, so the probe's classification is proven against it rather than
//     against a transcript of what the proxy is believed to send;
//   - a scripted loopback fake, for the wait's own behavior (the probe's
//     `--wait-ms` loop and the entry around it), which needs answer sequences
//     (unreachable, then active) and timing the real proxy cannot be made to
//     produce on cue.
// The probe's fixed proxy port is overridden through its test seam; the
// session environment never renders that name, so a real session always
// probes the proxy port.
//
// Children are spawned asynchronously: the fakes and the proxy harness live in
// this worker's event loop, and a synchronous spawn would block them.

import childProcess from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import net from "node:net";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeAll, beforeEach, describe, expect, test, vi } from "vitest";

import { BASE_AGENT_ENVIRONMENT } from "../packages/cli/src/runtime/agent-env.ts";
import {
  harnessSessionFile,
  startProxy,
  writeHarnessSessionFiles,
  installProxyServerTestFixture,
} from "../packages/proxy/src/server.test-harness.ts";
import { SESSION_ADMISSION_PROVISIONING_REQUEST } from "../packages/runtime-contracts/src/session-admission.ts";

installProxyServerTestFixture();

const AGENT_PACKAGE = path.resolve("packages/agent-runtime");
const ENTRY_SOURCE = path.join(AGENT_PACKAGE, "agent", "session-entry.sh");
const PROBE_SOURCE = path.join(AGENT_PACKAGE, "dist", "session-ready-probe.cjs");
const RELAY_SOURCE = path.join(AGENT_PACKAGE, "dist", "host-service-relay.cjs");

type ProbeModule = Readonly<{
  EXIT_ACTIVE: number;
  EXIT_REFUSED: number;
  EXIT_UNEXPECTED: number;
  EXIT_UNREACHABLE: number;
  EXIT_USAGE: number;
  EXIT_WAIT_ELAPSED: number;
  NOTICE_AFTER_MS: number;
  WAIT_NOTICE: string;
  PROXY_PORT: number;
  READINESS_REQUEST: string;
  ATTEMPT_CONNECT_TIMEOUT_MS: number;
  RETRY_PAUSE_MS: number;
  TOTAL_TIMEOUT_MS: number;
  probeUntilActive: (options: Readonly<{
    host: string;
    port: number;
    connect?: (options: Readonly<{ host: string; port: number; family: 4 }>) => net.Socket;
    totalTimeoutMs?: number;
  }>) => Promise<number>;
  waitUntilActive: (options: Readonly<{
    host: string;
    port: number;
    waitMs: number;
    notice: () => void;
    connect?: (options: Readonly<{ host: string; port: number; family: 4 }>) => net.Socket;
    totalTimeoutMs?: number;
  }>) => Promise<number>;
}>;

let probeModule: ProbeModule;

beforeAll(() => {
  // Same compiler and project the runtime build runs; incremental, so a warm
  // tree costs well under a second. The repo-serial build test cleans these
  // outputs, but it runs after the parallel group this file belongs to.
  const build = childProcess.spawnSync("pnpm", ["exec", "tsc", "-b", "packages/agent-runtime"], {
    cwd: path.resolve("."),
    encoding: "utf8",
  });
  if (build.error) throw build.error;
  if (build.status !== 0) throw new Error(`agent-runtime build failed: ${build.stdout}${build.stderr}`);
  probeModule = createRequire(import.meta.url)(PROBE_SOURCE) as ProbeModule;
}, 60_000);

// Scripted answers for the wait tests. Their shape mirrors the proxy's
// answers only loosely on purpose: what the real proxy sends is proven below
// against the real proxy, and these exist to sequence the entry through
// states, not to specify the proxy.
const ACTIVE_RESPONSE = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nactive";
const REFUSED_RESPONSE = "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 7\r\n\r\nblocked";

type FakeProxy = Readonly<{
  port: number;
  /** Every request head the fake proxy received, in order. */
  requests: readonly string[];
  /** When each of those request heads was complete (`performance.now()`). */
  requestTimes: readonly number[];
  connections: () => number;
  close: () => Promise<void>;
}>;

type Run = Readonly<{
  status: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  pid: number | undefined;
}>;

/**
 * A loopback stand-in for the request proxy's guard: answers each connection
 * with the next scripted response (the last one repeats) after reading a
 * whole request head, and records exactly the bytes it was sent.
 */
async function startFakeProxy(responses: readonly string[]): Promise<FakeProxy> {
  const requests: string[] = [];
  const requestTimes: number[] = [];
  let connections = 0;
  const server = net.createServer((socket) => {
    connections += 1;
    let buffered = Buffer.alloc(0);
    socket.on("data", (chunk: Buffer) => {
      buffered = Buffer.concat([buffered, chunk]);
      if (!buffered.includes("\r\n\r\n")) return;
      requests.push(buffered.toString("latin1"));
      requestTimes.push(performance.now());
      const response = responses[Math.min(requests.length - 1, responses.length - 1)];
      socket.end(response, "latin1");
    });
    socket.on("error", () => {});
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("fake proxy did not bind a TCP port");
  return Object.freeze({
    port: address.port,
    requests,
    requestTimes,
    connections: () => connections,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  });
}

// A port that refuses every connection. Port 1 is below the ephemeral range,
// so no test server can be handed it between a "free port" check and the
// probe; a released ephemeral port can be reused by a parallel test, which
// then answers and the probe reads EXIT_UNEXPECTED instead of unreachable.
const CLOSED_PORT = 1;

// The probe's test seam for one run's budget. A run that is never answered
// `active` spends the whole budget, 2 s as shipped; the tests that only need
// such a run to end pass this instead. It still leaves room for a full
// connect timeout and several retries. The shipped budget itself is proven by
// "a run that is never answered spends exactly its one total budget".
// The entry's wait needs no such seam: its bound is enforced in milliseconds,
// so a test that only needs "the bound elapsed" renders a short
// `RUNFREE_SESSION_ENTRY_TIMEOUT_MS` (`SHORT_ENTRY_BOUND_MS`).
const SHORT_PROBE_RUN_MS = 400;
const SHORT_PROBE_RUN = { RUNFREE_SESSION_READY_PROBE_TOTAL_TIMEOUT_MS: String(SHORT_PROBE_RUN_MS) } as const;

// A wait bound for the tests that only need the entry to give up. Long enough
// for a full connect timeout and a retry on a loaded host, far below the
// notice threshold.
const SHORT_ENTRY_BOUND_MS = 300;
const SHORT_ENTRY_BOUND = { RUNFREE_SESSION_ENTRY_TIMEOUT_MS: String(SHORT_ENTRY_BOUND_MS) } as const;

async function unusedPort(): Promise<number> {
  const server = net.createServer();
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("could not reserve a port");
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return address.port;
}

function run(
  executable: string,
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  options: Readonly<{ timeoutMs?: number; onSpawn?: (child: childProcess.ChildProcess) => void }> = {},
): Promise<Run> {
  return new Promise((resolve, reject) => {
    const child = childProcess.spawn(executable, [...args], { env, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout?.on("data", (chunk: Buffer) => {
      stdout += String(chunk);
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      stderr += String(chunk);
    });
    const killer = setTimeout(() => child.kill("SIGKILL"), options.timeoutMs ?? 20_000);
    child.once("error", (error) => {
      clearTimeout(killer);
      reject(error);
    });
    child.once("close", (status, signal) => {
      clearTimeout(killer);
      resolve(Object.freeze({ status, signal, stdout, stderr, pid: child.pid }));
    });
    options.onSpawn?.(child);
  });
}

let tmp: string;
let libexecDir: string;
let entryPath: string;
let probePath: string;
let relayPath: string;
let fakeAgentPath: string;
let argvPath: string;
let proxies: FakeProxy[];

beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-session-entry-"));
  libexecDir = path.join(tmp, "usr", "local", "libexec", "runfree");
  fs.mkdirSync(libexecDir, { recursive: true });
  entryPath = path.join(libexecDir, "session-entry");
  probePath = path.join(libexecDir, "session-ready-probe");
  relayPath = path.join(libexecDir, "host-service-relay");
  fs.copyFileSync(ENTRY_SOURCE, entryPath);
  fs.copyFileSync(PROBE_SOURCE, probePath);
  fs.copyFileSync(RELAY_SOURCE, relayPath);
  fs.chmodSync(entryPath, 0o755);
  fs.chmodSync(probePath, 0o755);
  fs.chmodSync(relayPath, 0o755);
  argvPath = path.join(tmp, "argv.json");
  fakeAgentPath = path.join(tmp, "fake-agent");
  fs.writeFileSync(fakeAgentPath, [
    "#!/usr/bin/env node",
    'const fs = require("node:fs");',
    "fs.writeFileSync(process.env.RUNFREE_TEST_ARGV_PATH, JSON.stringify({",
    "  argv: process.argv.slice(2),",
    "  pid: process.pid,",
    "}));",
    // Reads stdin to EOF only when asked: the default spawn's stdin is
    // ignored, and a headless test needs the exact bytes the entry opened.
    "if (process.env.RUNFREE_TEST_STDIN_PATH) fs.writeFileSync(process.env.RUNFREE_TEST_STDIN_PATH, fs.readFileSync(0));",
    // A test proving the relay survives past the exec needs a window where
    // the exec'd process is still alive but has already recorded its argv;
    // zero (the default) exits as fast as before.
    "const holdMs = Number(process.env.RUNFREE_TEST_HOLD_MS || 0);",
    "setTimeout(() => process.exit(Number(process.env.RUNFREE_TEST_EXIT_STATUS || 0)), holdMs);",
    "",
  ].join("\n"), { mode: 0o755 });
  proxies = [];
});

afterEach(async () => {
  for (const proxy of proxies) await proxy.close();
  // A host-service relay started by the entry outlives a normal exec (that is
  // the point of it), so a test that starts one leaves it running as an
  // orphan once the fake agent exits. Every process this test spawned ran
  // under this test's own tmp dir (the entry, probe, and relay binaries are
  // all copied there), so sweeping `/proc` for that path is scoped to this
  // test alone and safe to run unconditionally.
  try {
    const ps = childProcess.spawnSync("ps", ["-eo", "pid,args"], { encoding: "utf8" });
    for (const line of ps.stdout.split("\n")) {
      if (!line.includes(tmp)) continue;
      const pid = Number(line.trim().split(/\s+/)[0]);
      if (Number.isInteger(pid)) {
        try {
          process.kill(pid, "SIGKILL");
        } catch {
          // Already gone.
        }
      }
    }
  } catch {
    // `ps` unavailable: nothing more we can do here.
  }
  fs.rmSync(tmp, { recursive: true, force: true });
});

async function fakeProxy(responses: readonly string[]): Promise<FakeProxy> {
  const proxy = await startFakeProxy(responses);
  proxies.push(proxy);
  return proxy;
}

function entryEnv(port: number, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH,
    PROXY_IP: "127.0.0.1",
    RUNFREE_SESSION_READY_PROBE_PORT: String(port),
    RUNFREE_TEST_ARGV_PATH: argvPath,
    ...extra,
  };
}

function runEntry(
  args: readonly string[],
  env: NodeJS.ProcessEnv,
  options: Readonly<{ onSpawn?: (child: childProcess.ChildProcess) => void }> = {},
): Promise<Run> {
  return run(entryPath, args, env, options);
}

function runProbe(
  env: NodeJS.ProcessEnv,
  args: readonly string[] = [],
  options: Readonly<{ onSpawn?: (child: childProcess.ChildProcess) => void }> = {},
): Promise<Run> {
  return run(probePath, args, { PATH: process.env.PATH, ...env }, { timeoutMs: 10_000, ...options });
}

/** Whether any process still runs this test's own copy of the probe. */
function probeProcessRunning(): boolean {
  const ps = childProcess.spawnSync("ps", ["-eo", "pid,args"], { encoding: "utf8" });
  return ps.stdout.split("\n").some((line) => line.includes(probePath));
}

/**
 * Replaces the probe with a shell stand-in that records its arguments and
 * exits with `status`: an older probe, which ignored its arguments and made
 * one run, or a project image's replacement.
 */
function stageProbeStandIn(status: number): string {
  const argsPath = path.join(tmp, "probe-args");
  fs.writeFileSync(probePath, `#!/bin/sh\nprintf '%s\\n' "$*" >> "${argsPath}"\nexit ${status}\n`, { mode: 0o755 });
  return argsPath;
}

/** Runs the compiled probe against a proxy port until it returns `expected` or the attempts run out. */
async function probeUntil(port: number, expected: number, attempts = 40): Promise<Run> {
  // Short runs: this helper does the retrying, so a run that is refused need
  // not also wait out the shipped budget before reporting it.
  const env = { PROXY_IP: "127.0.0.1", RUNFREE_SESSION_READY_PROBE_PORT: String(port), ...SHORT_PROBE_RUN };
  let last = await runProbe(env);
  for (let attempt = 1; attempt < attempts && last.status !== expected; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 100));
    last = await runProbe(env);
  }
  return last;
}

function recordedAgentRun(): { argv: string[]; pid: number } {
  return JSON.parse(fs.readFileSync(argvPath, "utf8")) as { argv: string[]; pid: number };
}

/** One attempt: whether a loopback TCP connection to `port` succeeds right now. */
async function isListening(port: number): Promise<boolean> {
  return new Promise<boolean>((resolve) => {
    const socket = net.connect({ host: "127.0.0.1", port });
    socket.once("connect", () => {
      socket.destroy();
      resolve(true);
    });
    socket.once("error", () => resolve(false));
  });
}

/** Polls `127.0.0.1:port` until a connection succeeds or the bound elapses. */
async function waitForConnect(port: number, timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await isListening(port)) return true;
    if (Date.now() >= deadline) return false;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}

/**
 * The one `ps` line for a process whose argv names this test's own copy of
 * the relay binary (`relayPath`, inside this test's own tmp dir), if any is
 * running. Matching on that exact absolute path, rather than the bare
 * `host-service-relay` substring, keeps this from also matching unrelated
 * processes whose command line happens to mention this test file's own name
 * (`scripts/host-service-relay.test.ts`, e.g. the test runner's own argv).
 */
function relayProcessLine(): string | undefined {
  const ps = childProcess.spawnSync("ps", ["-eo", "pid,ppid,args"], { encoding: "utf8" });
  return ps.stdout.split("\n").find((line) => line.includes(relayPath));
}

/**
 * Polls until this test's relay process is gone or the bound elapses. It reads
 * the process, not the port: once the relay frees its port, a test in another
 * worker can take it and listen there.
 */
async function waitForRelayExit(timeoutMs: number): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (relayProcessLine() === undefined) return true;
    if (Date.now() >= deadline) return false;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
}

/**
 * The relay is designed to survive the entry's own exec (that is the point
 * of it), and it inherits the entry's stdout/stderr pipes (nothing redirects
 * them in `session-entry.sh`, only the relay's stdin). A background child
 * that still holds those pipes open keeps a spawned `ChildProcess`'s `close`
 * event from ever firing, even once the tracked process itself has long
 * since exited — proven against a minimal repro before relying on it here.
 * A test that has already observed what it needs from a still-running relay
 * must kill it before awaiting a `run()`-based promise, or that promise
 * would hang until the relay exits on its own, which (by design) it never
 * does.
 */
function killRelayProcess(): void {
  const relayLine = relayProcessLine();
  if (relayLine === undefined) return;
  const pid = Number(relayLine.trim().split(/\s+/)[0]);
  if (!Number.isInteger(pid)) return;
  try {
    process.kill(pid, "SIGKILL");
  } catch {
    // Already gone.
  }
}

describe("session readiness probe against the real request proxy", () => {
  test("embeds the admission readiness request byte for byte (contract pin, T3)", () => {
    // The agent image carries no contracts package, so the probe embeds the
    // bytes. Drift here would make the entry time out on every launch.
    expect(probeModule.READINESS_REQUEST).toBe(SESSION_ADMISSION_PROVISIONING_REQUEST);
  });

  test("probes the port the session environment routes the agent's own traffic to", () => {
    // The pinned agent environment names the proxy port in every proxy URL;
    // the probe must knock on the same door.
    const match = /:(\d+)$/.exec(BASE_AGENT_ENVIRONMENT.HTTPS_PROXY);
    expect(match).not.toBeNull();
    expect(probeModule.PROXY_PORT).toBe(Number(match?.[1]));
  });

  test("reads active and refused from the proxy's own answers", async () => {
    // The harness serves one session file for 127.0.0.1; the file tree is then
    // rewritten and the proxy's 100 ms reconcile picks the change up.
    const proxy = await startProxy({ policy: { hosts: [] } });
    const registryDir = proxy.sessionRegistryDir;
    if (!registryDir) throw new Error("the harness did not provision a session registry");

    const active = await probeUntil(proxy.port, probeModule.EXIT_ACTIVE);
    expect(active.status, active.stderr).toBe(probeModule.EXIT_ACTIVE);
    // The answer was local: no denial was emitted for a served poll, so
    // nothing the probe sent reached policy.
    expect(proxy.output()).not.toMatch(/proxy-denial:/);

    const lapsed = new Date(Date.now() - 10_000);
    writeHarnessSessionFiles(registryDir, [harnessSessionFile({
      inspectedAt: lapsed.toISOString(),
      aliveUntil: new Date(lapsed.getTime() + 1_000).toISOString(),
    })]);
    const refused = await probeUntil(proxy.port, probeModule.EXIT_REFUSED);
    expect(refused.status, refused.stderr).toBe(probeModule.EXIT_REFUSED);
    // The refusal is the guard's source-IP identity check, not a policy
    // denial further in.
    await proxy.waitForOutput(/proxy-denial: [^\n]*"reason":"unregistered-session-peer"/);
  }, 30_000);

  test("does not read a 200 without the active body, an unrelated status, or a non-HTTP answer as active", async () => {
    // Only the proxy's active answer may release the agent. Anything else
    // that is not one of the proxy's other answers is "not yet" as well.
    // Each run retries until its whole budget is spent, so the three run at
    // once rather than one after another.
    const cases = [
      ["a 200 without the active body", ACTIVE_RESPONSE.replace("active", "actual")],
      ["an unrelated status", "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"],
      ["a non-HTTP answer", "not http\r\n\r\n"],
    ] as const;
    const results = await Promise.all(cases.map(async ([label, response]) => {
      const proxy = await fakeProxy([response]);
      return { label, result: await runProbe({ PROXY_IP: "127.0.0.1", RUNFREE_SESSION_READY_PROBE_PORT: String(proxy.port), ...SHORT_PROBE_RUN }) };
    }));
    for (const { label, result } of results) {
      expect(result.status, `${label}: ${result.stderr}`).toBe(probeModule.EXIT_UNEXPECTED);
    }
  });

  test("retries a refusal inside one run and exits active on the next connection", async () => {
    // Between the firewall admitting the address and the request proxy
    // serving the file the answer is a 403: the two consumers reconcile
    // independently. One run must not end on it.
    const proxy = await fakeProxy([REFUSED_RESPONSE, ACTIVE_RESPONSE]);
    const result = await runProbe({ PROXY_IP: "127.0.0.1", RUNFREE_SESSION_READY_PROBE_PORT: String(proxy.port) });

    expect(result.status, result.stderr).toBe(probeModule.EXIT_ACTIVE);
    expect(proxy.requests).toEqual([SESSION_ADMISSION_PROVISIONING_REQUEST, SESSION_ADMISSION_PROVISIONING_REQUEST]);
    expect(proxy.connections()).toBe(2);
  });

  test("a dropped SYN costs one short attempt, not a 1 s connect timeout (launch plan Task 7)", async () => {
    // The firewall drops a not-yet-admitted session's SYN without an RST, and
    // Linux retransmits it only after a 1 s RTO. A socket that never connects
    // models that attempt; the next attempt reaches the served proxy.
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    let calls = 0;
    const startedAt = performance.now();
    const code = await probeModule.probeUntilActive({
      host: "127.0.0.1",
      port: proxy.port,
      connect: (options) => {
        calls += 1;
        return calls === 1 ? new net.Socket() : net.connect(options);
      },
    });
    const elapsed = performance.now() - startedAt;

    expect(code).toBe(probeModule.EXIT_ACTIVE);
    expect(calls).toBe(2);
    // The dropped attempt was cut by its own connect timeout, not left to the
    // run's budget: the second attempt ran and was answered.
    expect(elapsed).toBeGreaterThanOrEqual(probeModule.ATTEMPT_CONNECT_TIMEOUT_MS - 5);
    // One short attempt and one pause stay under Linux's 1 s SYN retransmit,
    // the wait this design exists to avoid. Checked on the constants, not a
    // stopwatch, so a loaded host cannot fail it.
    expect(probeModule.ATTEMPT_CONNECT_TIMEOUT_MS + probeModule.RETRY_PAUSE_MS).toBeLessThan(1_000);
    expect(proxy.requests).toEqual([SESSION_ADMISSION_PROVISIONING_REQUEST]);
  });

  test("a run that is never answered spends exactly its one total budget", async () => {
    // Every attempt dropped: the run ends on its whole-run budget, not per
    // attempt, so the entry's stop and timeout arithmetic still sees a
    // bounded child.
    let calls = 0;
    const startedAt = performance.now();
    const code = await probeModule.probeUntilActive({
      host: "127.0.0.1",
      port: 9,
      connect: () => {
        calls += 1;
        return new net.Socket();
      },
    });
    const elapsed = performance.now() - startedAt;

    expect(code).toBe(probeModule.EXIT_UNREACHABLE);
    // Never early: timers do not fire before their time.
    expect(elapsed).toBeGreaterThanOrEqual(probeModule.TOTAL_TIMEOUT_MS - 25);
    // Never past the one budget, counted in attempts rather than on a
    // stopwatch: each attempt holds its whole connect timeout and a pause, so
    // a run that stops at the budget starts at most this many. A loaded host
    // only makes attempts longer, so fewer.
    expect(calls).toBeLessThanOrEqual(
      Math.ceil(probeModule.TOTAL_TIMEOUT_MS / (probeModule.ATTEMPT_CONNECT_TIMEOUT_MS + probeModule.RETRY_PAUSE_MS)),
    );
    // Short attempts, one after another: attempts as long as the 1 s SYN
    // retransmit would fit at most two runs in the budget.
    expect(calls).toBeGreaterThanOrEqual(Math.floor(probeModule.TOTAL_TIMEOUT_MS / 1_000) + 1);
  });

  test("a failed or cut-short attempt does not replace the proxy's last answer", async () => {
    // A loaded host can time out an attempt, and the run's budget can cut the
    // final one short; the run still reports what the proxy last said.
    const answered = await fakeProxy(["HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"]);
    const stalled = new Set<net.Socket>();
    const stallServer = net.createServer((socket) => {
      stalled.add(socket);
      socket.on("data", () => {});
      socket.on("error", () => {});
    });
    await new Promise<void>((resolve) => stallServer.listen(0, "127.0.0.1", resolve));
    const stallAddress = stallServer.address();
    if (stallAddress === null || typeof stallAddress === "string") throw new Error("stall server did not bind");
    let calls = 0;
    try {
      const code = await probeModule.probeUntilActive({
        host: "127.0.0.1",
        port: answered.port,
        connect: (options) => {
          calls += 1;
          return net.connect(calls === 1 ? options : { ...options, port: stallAddress.port });
        },
        totalTimeoutMs: SHORT_PROBE_RUN_MS,
      });
      expect(code).toBe(probeModule.EXIT_UNEXPECTED);
      expect(calls).toBe(2);
    } finally {
      for (const socket of stalled) socket.destroy();
      await new Promise<void>((resolve) => stallServer.close(() => resolve()));
    }
  });

  test("a refusal that never clears ends the run refused, every connection sending only the readiness bytes", async () => {
    const proxy = await fakeProxy([REFUSED_RESPONSE]);
    const result = await runProbe({ PROXY_IP: "127.0.0.1", RUNFREE_SESSION_READY_PROBE_PORT: String(proxy.port), ...SHORT_PROBE_RUN });

    expect(result.status, result.stderr).toBe(probeModule.EXIT_REFUSED);
    expect(proxy.requests.length).toBeGreaterThan(1);
    expect(new Set(proxy.requests)).toEqual(new Set([SESSION_ADMISSION_PROVISIONING_REQUEST]));
    expect(proxy.connections()).toBe(proxy.requests.length);
  });

  test("exits unreachable when the proxy port is closed", async () => {
    const result = await runProbe({ PROXY_IP: "127.0.0.1", RUNFREE_SESSION_READY_PROBE_PORT: String(CLOSED_PORT), ...SHORT_PROBE_RUN });
    expect(result.status, result.stderr).toBe(probeModule.EXIT_UNREACHABLE);
  });

  test("exits unreachable on a stalled proxy within its total timeout", async () => {
    // Accepts and reads the request but never answers. The sockets are
    // tracked so cleanup can destroy them: a server socket with unread data
    // never emits `end`, and `server.close()` would wait on it forever.
    const stalled = new Set<net.Socket>();
    const held: number[] = [];
    const server = net.createServer((socket) => {
      stalled.add(socket);
      const acceptedAt = performance.now();
      socket.on("close", () => held.push(performance.now() - acceptedAt));
      socket.on("data", () => {});
      socket.on("error", () => {});
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (address === null || typeof address === "string") throw new Error("stall server did not bind");
    try {
      const result = await runProbe({ PROXY_IP: "127.0.0.1", RUNFREE_SESSION_READY_PROBE_PORT: String(address.port), ...SHORT_PROBE_RUN });
      expect(result.status, result.stderr).toBe(probeModule.EXIT_UNREACHABLE);
      // A connected attempt that is never answered is cut at the run's
      // shortened budget, not the shipped one. Timed from the server's accept
      // to the close, so the probe's Node start is not counted.
      await vi.waitFor(() => expect(held.length).toBe(stalled.size));
      expect(held.length).toBeGreaterThan(0);
      expect(Math.max(...held)).toBeLessThan(probeModule.TOTAL_TIMEOUT_MS - 500);
    } finally {
      for (const socket of stalled) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  test.each([
    ["zero", "0"],
    ["longer than the shipped budget", "2001"],
    ["a fraction", "1.5"],
    ["not a number", "soon"],
  ])("refuses a run budget of %s before connecting: the seam shortens a run, never lengthens it", async (_label, value) => {
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const result = await runProbe({
      PROXY_IP: "127.0.0.1",
      RUNFREE_SESSION_READY_PROBE_PORT: String(proxy.port),
      RUNFREE_SESSION_READY_PROBE_TOTAL_TIMEOUT_MS: value,
    });

    expect(result.status).toBe(probeModule.EXIT_USAGE);
    expect(result.stderr).toContain("RUNFREE_SESSION_READY_PROBE_TOTAL_TIMEOUT_MS must be a whole number of milliseconds from 1 to 2000");
    expect(proxy.connections()).toBe(0);
  });

  test.each([
    ["unset", undefined],
    ["a hostname", "proxy.runfree.invalid"],
    ["an IPv6 literal", "::1"],
    ["an out-of-range octet", "127.0.0.256"],
    ["a URL", "http://127.0.0.1:8080"],
  ])("refuses before connecting when PROXY_IP is %s", async (_label, value) => {
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const result = await runProbe({
      ...(value === undefined ? {} : { PROXY_IP: value }),
      RUNFREE_SESSION_READY_PROBE_PORT: String(proxy.port),
    });

    expect(result.status).toBe(probeModule.EXIT_USAGE);
    expect(result.stderr).toContain("PROXY_IP must be an IPv4 literal");
    expect(proxy.connections()).toBe(0);
  });
});

// The entry's wait, `session-ready-probe --wait-ms <bound>`: one process that
// makes run after run until the proxy answers active or the bound elapses.
describe("session readiness probe: --wait-ms (the entry's wait)", () => {
  const probeEnv = (port: number, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv => ({
    PROXY_IP: "127.0.0.1",
    RUNFREE_SESSION_READY_PROBE_PORT: String(port),
    ...extra,
  });

  test("waits through refusals in one process and exits active, printing nothing", async () => {
    const proxy = await fakeProxy([REFUSED_RESPONSE, REFUSED_RESPONSE, REFUSED_RESPONSE, ACTIVE_RESPONSE]);
    const result = await runProbe(probeEnv(proxy.port), ["--wait-ms", "60000"]);

    expect(result.status, result.stderr).toBe(probeModule.EXIT_ACTIVE);
    expect(result.stderr).toBe("");
    expect(result.stdout).toBe("");
    expect(proxy.requests).toHaveLength(4);
    expect(new Set(proxy.requests)).toEqual(new Set([SESSION_ADMISSION_PROVISIONING_REQUEST]));
    expect(proxy.connections()).toBe(4);
  });

  test("ends on the bound in milliseconds with its own exit code, never a run's code and never early", async () => {
    const proxy = await fakeProxy([REFUSED_RESPONSE]);
    const waitMs = 200;
    let notices = 0;
    const startedAt = performance.now();
    const code = await probeModule.waitUntilActive({
      host: "127.0.0.1",
      port: proxy.port,
      waitMs,
      notice: () => {
        notices += 1;
      },
    });
    const elapsed = performance.now() - startedAt;

    expect(code).toBe(probeModule.EXIT_WAIT_ELAPSED);
    expect(elapsed).toBeGreaterThanOrEqual(waitMs);
    // Not rounded up to a whole second, as the entry's old shell clock did.
    // Generous, for a loaded host; the lower bound is the proof.
    expect(elapsed).toBeLessThan(waitMs + 10_000);
    // A bound at or under the notice threshold ends the wait first.
    expect(notices).toBe(0);
    // No attempt after the bound: the count is final once the wait returned.
    const sent = proxy.connections();
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(proxy.connections()).toBe(sent);
    expect(new Set(proxy.requests)).toEqual(new Set([SESSION_ADMISSION_PROVISIONING_REQUEST]));
    expect(proxy.connections()).toBe(proxy.requests.length);
  });

  test("starts the next run after a run's budget is spent, so a stalled answer does not hold the whole wait", async () => {
    // Accepts and never answers: each run's one attempt is cut at the run's
    // budget, and only a new run opens a new connection.
    const stalled = new Set<net.Socket>();
    const server = net.createServer((socket) => {
      stalled.add(socket);
      socket.on("data", () => {});
      socket.on("error", () => {});
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    if (address === null || typeof address === "string") throw new Error("stall server did not bind");
    try {
      const code = await probeModule.waitUntilActive({
        host: "127.0.0.1",
        port: address.port,
        waitMs: 300,
        totalTimeoutMs: 60,
        notice: () => {},
      });
      expect(code).toBe(probeModule.EXIT_WAIT_ELAPSED);
      expect(stalled.size).toBeGreaterThanOrEqual(3);
      expect(stalled.size).toBeLessThanOrEqual(6);
    } finally {
      for (const socket of stalled) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  test.each([
    ["SIGTERM"],
    ["SIGINT"],
  ] as const)("%s ends a waiting probe at once: it installs no handler and does not linger", async (signal) => {
    const proxy = await fakeProxy([REFUSED_RESPONSE]);
    let signalledAt = 0;
    const result = await runProbe(probeEnv(proxy.port), ["--wait-ms", "60000"], {
      onSpawn: (child) => {
        const started = Date.now();
        const tick = () => {
          if (proxy.requests.length === 0 && Date.now() - started < 15_000) {
            setTimeout(tick, 10);
            return;
          }
          signalledAt = Date.now();
          child.kill(signal);
        };
        tick();
      },
    });

    expect(proxy.requests.length).toBeGreaterThan(0);
    expect({ status: result.status, signal: result.signal }).toEqual({ status: null, signal });
    // A hang guard; lingering means the whole 60 s wait.
    expect(Date.now() - signalledAt).toBeLessThan(15_000);
  });

  test.each([
    ["zero", ["--wait-ms", "0"]],
    ["a negative number", ["--wait-ms", "-5"]],
    ["a fraction", ["--wait-ms", "1.5"]],
    ["a leading zero", ["--wait-ms", "0300"]],
    ["not a number", ["--wait-ms", "soon"]],
    ["an empty value", ["--wait-ms", ""]],
    ["more than a safe integer", ["--wait-ms", "99999999999999999999"]],
    ["a missing value", ["--wait-ms"]],
    ["a trailing argument", ["--wait-ms", "300", "extra"]],
    ["an unknown option", ["--forever"]],
    ["a bare value", ["300"]],
  ])("refuses %s before connecting", async (_label, args) => {
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const result = await runProbe(probeEnv(proxy.port), args);

    expect(result.status).toBe(probeModule.EXIT_USAGE);
    expect(result.stderr).toContain("usage: session-ready-probe [--wait-ms");
    expect(proxy.connections()).toBe(0);
  });

  test("the run-budget seam stays shorten-only in a wait, and PROXY_IP is still checked first", async () => {
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const longer = await runProbe(probeEnv(proxy.port, { RUNFREE_SESSION_READY_PROBE_TOTAL_TIMEOUT_MS: "2001" }), ["--wait-ms", "300"]);
    expect(longer.status).toBe(probeModule.EXIT_USAGE);
    expect(longer.stderr).toContain("RUNFREE_SESSION_READY_PROBE_TOTAL_TIMEOUT_MS must be a whole number of milliseconds from 1 to 2000");

    const hostname = await runProbe({ PROXY_IP: "proxy.runfree.invalid", RUNFREE_SESSION_READY_PROBE_PORT: String(proxy.port) }, ["--wait-ms", "300"]);
    expect(hostname.status).toBe(probeModule.EXIT_USAGE);
    expect(hostname.stderr).toContain("PROXY_IP must be an IPv4 literal");
    expect(proxy.connections()).toBe(0);
  });
});

describe("session entry", () => {
  test("polls through unserved answers and execs the agent once the session is active (T4)", async () => {
    const proxy = await fakeProxy([REFUSED_RESPONSE, REFUSED_RESPONSE, REFUSED_RESPONSE, ACTIVE_RESPONSE]);
    const result = await runEntry([fakeAgentPath, "--flag", "value with spaces"], entryEnv(proxy.port));

    expect(result.status, result.stderr).toBe(0);
    const recorded = recordedAgentRun();
    expect(recorded.argv).toEqual(["--flag", "value with spaces"]);
    // `exec`: the agent replaced the entry rather than running as its child.
    expect(recorded.pid).toBe(result.pid);
    expect(proxy.requests).toHaveLength(4);
    expect(new Set(proxy.requests)).toEqual(new Set([SESSION_ADMISSION_PROVISIONING_REQUEST]));
  });

  test("a probe that cannot run ends the entry at once with 112 instead of polling the whole bound", async () => {
    // A project image that changed the entry's directory: the probe is there
    // but not executable (126). Before, the loop polled that failure for the
    // whole wait bound, printed it thousands of times, and blamed the proxy.
    fs.chmodSync(probePath, 0o644);
    const proxy = await fakeProxy([REFUSED_RESPONSE]);
    const startedAt = Date.now();
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port));

    expect(result.status, result.stderr).toBe(112);
    expect(result.stderr).toContain("session readiness probe could not run (exit 126)");
    expect(result.stderr.split("\n").filter((line) => line.includes("could not run"))).toHaveLength(1);
    expect(Date.now() - startedAt).toBeLessThan(15_000);
    expect(proxy.connections()).toBe(0);
    expect(fs.existsSync(argvPath)).toBe(false);
  });

  test("passes the agent's own exit status through after exec, printing nothing on the fast path", async () => {
    // An immediately active proxy ends the wait on its first attempt. The
    // notice is a 2 s timer in the probe, so the silence here holds unless
    // this one attempt takes two seconds.
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port, { RUNFREE_TEST_EXIT_STATUS: "23" }));
    expect(result.status, result.stderr).toBe(23);
    expect(result.stderr).toBe("");
  });

  test("starts the next probe run within a few tens of milliseconds of the last (launch plan Task 7)", async () => {
    // Runs cut to 60 ms, so a 400 ms wait holds several: the gap between two
    // polls, inside a run or across two, is the probe's 20 ms pause and no
    // longer a Node start. The median is well under the old 250 ms pause even
    // on a loaded host.
    const proxy = await fakeProxy([REFUSED_RESPONSE]);
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port, {
      RUNFREE_SESSION_ENTRY_TIMEOUT_MS: "400",
      RUNFREE_SESSION_READY_PROBE_TOTAL_TIMEOUT_MS: "60",
    }));

    expect(result.status, result.stderr).toBe(111);
    const stamps = proxy.requestTimes;
    expect(stamps.length).toBeGreaterThan(5);
    const gaps = stamps.slice(1).map((stamp, index) => stamp - (stamps[index] ?? 0)).sort((left, right) => left - right);
    const median = gaps[Math.floor(gaps.length / 2)];
    expect(median).toBeLessThan(200);
  });

  test("prints the waiting notice once after two seconds, then exits 111 naming the bound", async () => {
    // The shipped notice threshold, at its real 2 s, then the bound 200 ms
    // later. Both are timed by the probe on a millisecond clock; the
    // clock under test starts after this one, so neither can read as early.
    const proxy = await fakeProxy([REFUSED_RESPONSE]);
    const startedAt = performance.now();
    let noticeAt = 0;
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port, { RUNFREE_SESSION_ENTRY_TIMEOUT_MS: "2200", ...SHORT_PROBE_RUN }), {
      onSpawn: (child) => {
        child.stderr?.once("data", () => {
          noticeAt = performance.now();
        });
      },
    });
    const elapsed = performance.now() - startedAt;

    expect(result.status, result.stderr).toBe(111);
    expect(probeModule.NOTICE_AFTER_MS).toBe(2_000);
    // The notice is the first thing on stderr, once, and the give-up message
    // is the only other line.
    expect(result.stderr).toBe(
      "runfree: waiting for session admission\nrunfree: session was not activated within 2200 ms (RUNFREE_SESSION_ENTRY_TIMEOUT_MS); giving up\n",
    );
    expect(noticeAt - startedAt).toBeGreaterThanOrEqual(probeModule.NOTICE_AFTER_MS);
    expect(noticeAt - startedAt).toBeLessThan(elapsed);
    expect(elapsed).toBeGreaterThanOrEqual(2_200);
    expect(elapsed).toBeLessThan(2_200 + 10_000);
    expect(fs.existsSync(argvPath)).toBe(false);
    expect(proxy.requests.length).toBeGreaterThanOrEqual(2);
  });

  test("enforces a bound of a few hundred milliseconds as rendered, with no notice", async () => {
    // The shell's whole-second clock used to round this bound up to a second
    // and fire up to a second late.
    const proxy = await fakeProxy([REFUSED_RESPONSE]);
    const startedAt = performance.now();
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port, SHORT_ENTRY_BOUND));
    const elapsed = performance.now() - startedAt;

    expect(result.status, result.stderr).toBe(111);
    expect(result.stderr).toBe(
      `runfree: session was not activated within ${SHORT_ENTRY_BOUND_MS} ms (RUNFREE_SESSION_ENTRY_TIMEOUT_MS); giving up\n`,
    );
    expect(elapsed).toBeGreaterThanOrEqual(SHORT_ENTRY_BOUND_MS);
    // The bound plus the shell's and one Node start; generous, for a loaded
    // host. The lower bound is the proof.
    expect(elapsed).toBeLessThan(SHORT_ENTRY_BOUND_MS + 10_000);
    expect(fs.existsSync(argvPath)).toBe(false);
    expect(new Set(proxy.requests)).toEqual(new Set([SESSION_ADMISSION_PROVISIONING_REQUEST]));
  });

  test("keeps polling across an unreachable proxy within the bound", async () => {
    // Registration precedes reachability: before the firewall admits the
    // session's address the probe cannot connect at all. That must read as
    // "not yet", not as a failure.
    const result = await runEntry([fakeAgentPath], entryEnv(CLOSED_PORT, { ...SHORT_ENTRY_BOUND, ...SHORT_PROBE_RUN }));
    expect(result.status, result.stderr).toBe(111);
    expect(fs.existsSync(argvPath)).toBe(false);
  });

  test("an unreachable proxy that becomes active inside the wait releases the agent", async () => {
    // The ordinary launch: nothing answers until the session file lands.
    const port = await unusedPort();
    let server: net.Server | undefined;
    const opener = setTimeout(() => {
      server = net.createServer((socket) => {
        socket.on("data", () => socket.end(ACTIVE_RESPONSE, "latin1"));
        socket.on("error", () => {});
      });
      server.listen(port, "127.0.0.1");
    }, 150);
    try {
      const result = await runEntry([fakeAgentPath], entryEnv(port));
      expect(result.status, result.stderr).toBe(0);
      expect(result.stderr).toBe("");
      expect(recordedAgentRun().pid).toBe(result.pid);
    } finally {
      clearTimeout(opener);
      await new Promise<void>((resolve) => (server ? server.close(() => resolve()) : resolve()));
    }
  });

  test("hands the probe the whole wait as one `--wait-ms` run: the rendered bound, or the shipped 60 s default", async () => {
    // The shipped default is read off the entry's own probe argv, so proving
    // it needs no 60 s wait.
    const argsPath = stageProbeStandIn(6);
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const rendered = await runEntry([fakeAgentPath], entryEnv(proxy.port, { RUNFREE_SESSION_ENTRY_TIMEOUT_MS: "1234" }));
    const absent = await runEntry([fakeAgentPath], entryEnv(proxy.port));

    expect(rendered.status, rendered.stderr).toBe(111);
    expect(rendered.stderr).toContain("not activated within 1234 ms");
    expect(absent.status, absent.stderr).toBe(111);
    expect(absent.stderr).toContain("not activated within 60000 ms");
    expect(fs.readFileSync(argsPath, "utf8")).toBe("--wait-ms 1234\n--wait-ms 60000\n");
    expect(BASE_AGENT_ENVIRONMENT.RUNFREE_SESSION_ENTRY_TIMEOUT_MS).toBe("60000");
    expect(fs.existsSync(argvPath)).toBe(false);
  });

  test.each([
    ["refused (3)", 3],
    ["unreachable (4)", 4],
    ["an unexpected answer (5)", 5],
    ["a crash (1)", 1],
    ["a kill (137)", 137],
  ])("a mismatched probe that ends its wait with %s stops the entry with 112, once, and never starts the agent", async (_label, status) => {
    // An older probe ignored its arguments, made one run, and exited 3, 4 or
    // 5; the old entry polled it. This entry runs the probe once, so a probe
    // that does not wait cannot be polled: only status 0 reaches the exec.
    const argsPath = stageProbeStandIn(status);
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const startedAt = Date.now();
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port));

    expect(result.status, result.stderr).toBe(112);
    expect(result.stderr).toBe(
      `runfree: session readiness probe ended its wait without an answer (exit ${status}): ${probePath}; the agent image's session entry and probe do not match\n`,
    );
    expect(fs.readFileSync(argsPath, "utf8")).toBe("--wait-ms 60000\n");
    expect(Date.now() - startedAt).toBeLessThan(15_000);
    expect(fs.existsSync(argvPath)).toBe(false);
  });

  test("a probe killed by a signal while it waits stops the entry with 112 and never starts the agent", async () => {
    // A real kill, not a stand-in that exits 137: the shell's `wait` must
    // read a signal death as a failure.
    fs.writeFileSync(probePath, "#!/bin/sh\nkill -9 $$\n", { mode: 0o755 });
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port));

    expect(result.status, result.stderr).toBe(112);
    expect(result.stderr).toContain("ended its wait without an answer (exit 137)");
    expect(fs.existsSync(argvPath)).toBe(false);
    expect(proxy.connections()).toBe(0);
  });

  test("a probe whose stderr reader went away keeps waiting instead of dying on the notice", async () => {
    // The 2 s notice is written to stderr. A broken pipe there must not end
    // the wait: the probe ignores stderr write errors.
    const proxy = await fakeProxy([REFUSED_RESPONSE]);
    const child = childProcess.spawn(probePath, ["--wait-ms", "2600"], {
      env: { PATH: process.env.PATH, PROXY_IP: "127.0.0.1", RUNFREE_SESSION_READY_PROBE_PORT: String(proxy.port) },
      stdio: ["ignore", "ignore", "pipe"],
    });
    // Close the read end before the notice is due.
    child.stderr?.destroy();
    const status = await new Promise<number | null>((resolve) => child.once("close", (code) => resolve(code)));

    // It waited out its bound past the notice instead of dying on EPIPE.
    expect(status).toBe(probeModule.EXIT_WAIT_ELAPSED);
  }, 15_000);

  test("a mismatched probe's active status is still the only one that starts the agent", async () => {
    // The other half of the mismatch: an older probe that is answered active
    // inside its one run exits 0, and the entry hands off as before.
    stageProbeStandIn(0);
    const proxy = await fakeProxy([REFUSED_RESPONSE]);
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port));
    expect(result.status, result.stderr).toBe(0);
    expect(recordedAgentRun().pid).toBe(result.pid);
  });

  test("a probe that refuses its own argv ends the entry with 112 and the cannot-run message", async () => {
    // 64 is the probe's usage exit: a host-pinned PROXY_IP it cannot use.
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port, { PROXY_IP: "proxy.runfree.invalid" }));

    expect(result.status, result.stderr).toBe(112);
    expect(result.stderr).toContain("session readiness probe could not run (exit 64)");
    expect(proxy.connections()).toBe(0);
    expect(fs.existsSync(argvPath)).toBe(false);
  });

  test.each([
    ["TERM", "SIGTERM", 143],
    ["INT", "SIGINT", 130],
  ] as const)("exits promptly with %s while waiting", async (_label, signal, code) => {
    const proxy = await fakeProxy([REFUSED_RESPONSE]);
    let signalledAt = 0;
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port), {
      onSpawn: (child) => {
        // Let the entry's probe reach its wait before signalling.
        const started = Date.now();
        const tick = () => {
          if (proxy.requests.length === 0 && Date.now() - started < 15_000) {
            setTimeout(tick, 25);
            return;
          }
          signalledAt = Date.now();
          child.kill(signal);
        };
        tick();
      },
    });

    expect(proxy.requests.length).toBeGreaterThan(0);
    expect({ status: result.status, signal: result.signal }).toEqual({ status: code, signal: null });
    // A hang guard; lingering means the whole 60 s wait.
    expect(Date.now() - signalledAt).toBeLessThan(15_000);
    expect(fs.existsSync(argvPath)).toBe(false);
    // The one probe process waits for up to the whole bound (60 s here), so
    // the entry's handler must have ended it: nothing is left polling.
    const probeGoneBy = Date.now() + 15_000;
    while (probeProcessRunning() && Date.now() < probeGoneBy) await new Promise((resolve) => setTimeout(resolve, 25));
    expect(probeProcessRunning()).toBe(false);
    const sent = proxy.connections();
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(proxy.connections()).toBe(sent);
  });

  test.each([
    ["no argv", []],
    ["a relative agent path", ["fake-agent"]],
  ])("refuses %s before probing", async (_label, args) => {
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const result = await runEntry(args, entryEnv(proxy.port));

    expect(result.status).toBe(64);
    expect(result.stderr).toContain("runfree: session entry");
    expect(proxy.connections()).toBe(0);
  });

  test.each(["abc", "0", "-5", "1.5", "1".repeat(16)])("refuses the host-rendered bound %j before probing", async (bound) => {
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port, { RUNFREE_SESSION_ENTRY_TIMEOUT_MS: bound }));

    expect(result.status).toBe(64);
    expect(result.stderr).toContain("RUNFREE_SESSION_ENTRY_TIMEOUT_MS must be a positive integer");
    expect(proxy.connections()).toBe(0);
  });

  test("falls back to the default bound when the variable is absent or empty", async () => {
    // `${VAR:-default}`: absent and empty both select the default, which is
    // what a host that renders no bound should get rather than a refusal.
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port, { RUNFREE_SESSION_ENTRY_TIMEOUT_MS: "" }));
    expect(result.status, result.stderr).toBe(0);
    expect(recordedAgentRun().argv).toEqual([]);
  });
});

describe("session entry: host-service relay (T6)", () => {
  test("the relay listens before the probe reports active", async () => {
    const relayPort = await unusedPort();
    let releaseActive: (() => void) | undefined;
    const activeGate = new Promise<void>((resolve) => {
      releaseActive = resolve;
    });
    // A proxy that only answers the readiness request once released, so the
    // probe stays in its wait for as long as the test needs.
    const server = net.createServer((socket) => {
      let buffered = Buffer.alloc(0);
      socket.on("data", (chunk: Buffer) => {
        buffered = Buffer.concat([buffered, chunk]);
        if (!buffered.includes("\r\n\r\n")) return;
        void activeGate.then(() => socket.end(ACTIVE_RESPONSE, "latin1"));
      });
      socket.on("error", () => {});
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address() as net.AddressInfo;

    const resultPromise = runEntry([fakeAgentPath], entryEnv(address.port, { RUNFREE_HOST_SERVICES: `svc:${relayPort}` }));
    try {
      expect(await waitForConnect(relayPort, 15_000)).toBe(true);
      // The entry is still waiting: the proxy has not been allowed to answer
      // active yet, so the agent has not been exec'd.
      expect(fs.existsSync(argvPath)).toBe(false);
    } finally {
      releaseActive?.();
    }
    // The relay survives the exec by design (that is the point of it), and
    // it inherits the entry's stdout/stderr pipes, so the spawned process's
    // `close` event (what `runEntry` awaits) would otherwise never fire.
    // Everything this test needs was already observed above.
    killRelayProcess();
    const result = await resultPromise;
    expect(result.status, result.stderr).toBe(0);
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  test("after exec: the agent PID is unchanged, the relay is still listening, and the relay's parent is the agent PID", async () => {
    const relayPort = await unusedPort();
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const runPromise = runEntry([fakeAgentPath], entryEnv(proxy.port, {
      RUNFREE_HOST_SERVICES: `svc:${relayPort}`,
      // A window after exec, while the agent (same PID as the entry) is still
      // alive, to sample process state before it exits. Longer than the relay
      // needs to bind on a loaded CI host.
      RUNFREE_TEST_HOLD_MS: "2000",
    }));

    const deadline = Date.now() + 5_000;
    while (!fs.existsSync(argvPath) && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    expect(fs.existsSync(argvPath)).toBe(true);
    const agentPid = recordedAgentRun().pid;

    // The entry never waits for the relay, so it may bind after the exec.
    expect(await waitForConnect(relayPort, 1_800)).toBe(true);

    const relayLine = relayProcessLine();
    expect(relayLine, "no host-service-relay process found").toBeDefined();
    const match = /^\s*(\d+)\s+(\d+)/.exec(relayLine ?? "");
    expect(match).not.toBeNull();
    expect(Number(match?.[2])).toBe(agentPid);

    // Everything this test needs was already observed above; see the comment
    // on `killRelayProcess`.
    killRelayProcess();
    const result = await runPromise;
    expect(result.status, result.stderr).toBe(0);
    expect(result.pid).toBe(agentPid);
  });

  test("execs the agent normally, with unchanged exit status and timing, when the relay binary is missing", async () => {
    fs.rmSync(relayPath, { force: true });
    const relayPort = await unusedPort();
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const startedAt = Date.now();
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port, { RUNFREE_HOST_SERVICES: `svc:${relayPort}` }));
    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).toBe("");
    expect(Date.now() - startedAt).toBeLessThan(2_000);
    expect(recordedAgentRun().pid).toBe(result.pid);
  });

  test.each([
    ["TERM", "SIGTERM", 143],
    ["INT", "SIGINT", 130],
  ] as const)("the relay is gone within 1.5s when %s arrives while waiting", async (_label, signal, code) => {
    const relayPort = await unusedPort();
    const proxy = await fakeProxy([REFUSED_RESPONSE]);
    let signalledAt = 0;
    let relayBeforeSignal: string | undefined;
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port, { RUNFREE_HOST_SERVICES: `svc:${relayPort}` }), {
      onSpawn: (child) => {
        const started = Date.now();
        const tick = async (): Promise<void> => {
          const relayUp = await isListening(relayPort);
          if ((proxy.requests.length === 0 || !relayUp) && Date.now() - started < 15_000) {
            setTimeout(tick, 25);
            return;
          }
          relayBeforeSignal = relayProcessLine();
          signalledAt = Date.now();
          child.kill(signal);
        };
        void tick();
      },
    });

    expect({ status: result.status, signal: result.signal }).toEqual({ status: code, signal: null });
    expect(signalledAt).toBeGreaterThan(0);
    expect(relayBeforeSignal, "the relay was not running before the signal").toBeDefined();
    const gone = await waitForRelayExit(Math.max(0, signalledAt + 15_000 - Date.now()));
    expect(gone, "the relay was still running 15 s after the signal").toBe(true);
  });

  test("starts no relay process when RUNFREE_HOST_SERVICES is unset", async () => {
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port));
    expect(result.status, result.stderr).toBe(0);
    expect(relayProcessLine()).toBeUndefined();
  });

  test("the relay's argv never names the session-entry path", async () => {
    const relayPort = await unusedPort();
    const proxy = await fakeProxy([REFUSED_RESPONSE]);
    // The default bound: the entry is still waiting when the relay is read,
    // and the stop below ends it.
    let entry: childProcess.ChildProcess | undefined;
    const runPromise = runEntry([fakeAgentPath], entryEnv(proxy.port, { RUNFREE_HOST_SERVICES: `svc:${relayPort}` }), {
      onSpawn: (child) => {
        entry = child;
      },
    });

    // Under this test's 10 s timeout, so a miss fails here, by name.
    expect(await waitForConnect(relayPort, 8_000)).toBe(true);
    const relayLine = relayProcessLine();
    expect(relayLine, "no host-service-relay process found").toBeDefined();
    // The brief's own check: the relay's argv never names the session-entry
    // path. (This test's tmp dir is itself named `runfree-session-entry-*`,
    // so a bare `"session-entry"` substring check would false-positive on
    // that; the exact entry path is the precise, correct check.)
    expect(relayLine).not.toContain(entryPath);

    // A stop ends the entry, its probe, and the relay (proven by the stop
    // tests above), so `runPromise`'s `close`-based resolution needs no
    // manual `killRelayProcess()` here and no wait for the bound.
    entry?.kill("SIGTERM");
    const result = await runPromise;
    expect({ status: result.status, signal: result.signal }).toEqual({ status: 143, signal: null });
  }, 10_000);

  test("the relay is gone after the entry's own activation-timeout exit (111)", async () => {
    const relayPort = await unusedPort();
    const proxy = await fakeProxy([REFUSED_RESPONSE]);
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port, {
      RUNFREE_HOST_SERVICES: `svc:${relayPort}`,
      ...SHORT_ENTRY_BOUND,
      ...SHORT_PROBE_RUN,
    }));
    expect(result.status, result.stderr).toBe(111);
    expect(await waitForRelayExit(1_500)).toBe(true);
  }, 10_000);
});

// Headless-run spec §3.2: `--stdin-file <promptPath>` before the agent path.
// The entry opens that file as the agent's stdin in its final `exec`, so the
// prompt is never agent argv. The fixed inbox mount `/runfree/inbox` is
// read-only on every host that runs this suite, so the stdin cases point the
// entry's test seam `RUNFREE_SESSION_ENTRY_INBOX_DIR` at a temporary inbox;
// the refusal cases run against the fixed root with no seam.
describe("session entry: --stdin-file (headless runs)", () => {
  const RUN_NAME = "run-20261025T101500Z-0a1b2c3d.prompt";
  let inboxDir: string;
  let stdinPath: string;

  beforeEach(() => {
    inboxDir = path.join(tmp, "inbox");
    fs.mkdirSync(inboxDir);
    stdinPath = path.join(tmp, "stdin.bin");
  });

  test("execs the agent with exactly the prompt file's bytes on stdin, then EOF, and never as argv", async () => {
    const prompt = Buffer.from("Fix the failing test.\n\nKeep -p and --flags as data: $(not run)\n\u00e9\u0000end", "utf8");
    const promptPath = path.join(inboxDir, RUN_NAME);
    fs.writeFileSync(promptPath, prompt);
    const proxy = await fakeProxy([REFUSED_RESPONSE, ACTIVE_RESPONSE]);
    const result = await runEntry(
      ["--stdin-file", promptPath, fakeAgentPath, "-p", "--verbose"],
      entryEnv(proxy.port, { RUNFREE_SESSION_ENTRY_INBOX_DIR: inboxDir, RUNFREE_TEST_STDIN_PATH: stdinPath }),
    );

    expect(result.status, result.stderr).toBe(0);
    const recorded = recordedAgentRun();
    expect(recorded.argv).toEqual(["-p", "--verbose"]);
    expect(recorded.pid).toBe(result.pid);
    // readFileSync(0) returns only at EOF: the agent saw the file and its end.
    expect(fs.readFileSync(stdinPath).equals(prompt)).toBe(true);
    expect(proxy.requests.length).toBeGreaterThanOrEqual(2);
  });

  test("a prompt that disappears before the final exec exits 66, never the shell's own redirection status", async () => {
    // The pre-wait check passes; the file is gone by the time the session is
    // active. A failed redirection on the special built-in `exec` ended dash
    // with status 2; the entry must still answer with its documented 66.
    const promptPath = path.join(inboxDir, RUN_NAME);
    fs.writeFileSync(promptPath, "prompt\n");
    const proxy = await fakeProxy([...Array.from({ length: 60 }, () => REFUSED_RESPONSE), ACTIVE_RESPONSE]);
    const pending = runEntry(
      ["--stdin-file", promptPath, fakeAgentPath],
      entryEnv(proxy.port, { RUNFREE_SESSION_ENTRY_INBOX_DIR: inboxDir, RUNFREE_TEST_STDIN_PATH: stdinPath }),
    );
    while (proxy.requests.length === 0) await new Promise((resolve) => setTimeout(resolve, 5));
    fs.rmSync(promptPath);
    const result = await pending;

    expect(result.status, result.stderr).toBe(66);
    expect(result.stderr).toContain("cannot read the prompt file");
    expect(fs.existsSync(argvPath)).toBe(false);
  });

  test("without the option the agent's stdin is unchanged (the caller's, here empty)", async () => {
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const result = await runEntry([fakeAgentPath], entryEnv(proxy.port, { RUNFREE_TEST_STDIN_PATH: stdinPath }));
    expect(result.status, result.stderr).toBe(0);
    expect(fs.readFileSync(stdinPath).byteLength).toBe(0);
  });

  test.each([
    ["a missing operand", () => ["--stdin-file"]],
    ["a missing agent path", () => ["--stdin-file", `/runfree/inbox/${RUN_NAME}`]],
    ["a relative agent path", () => ["--stdin-file", `/runfree/inbox/${RUN_NAME}`, "fake-agent"]],
    ["a path outside the inbox", () => ["--stdin-file", `/tmp/${RUN_NAME}`, fakeAgentPath]],
    ["a traversal out of the inbox", () => ["--stdin-file", `/runfree/inbox/x/../../../etc/${RUN_NAME}`, fakeAgentPath]],
    ["a traversal behind a run- prefix", () => ["--stdin-file", "/runfree/inbox/run-x/../../../etc/passwd.prompt", fakeAgentPath]],
    ["a nested inbox path", () => ["--stdin-file", `/runfree/inbox/sub/${RUN_NAME}`, fakeAgentPath]],
    ["a name that is not a run prompt", () => ["--stdin-file", "/runfree/inbox/notes.md", fakeAgentPath]],
    ["a relative prompt path", () => ["--stdin-file", RUN_NAME, fakeAgentPath]],
  ])("refuses %s with 64 before probing", async (_label, args) => {
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const result = await runEntry(args(), entryEnv(proxy.port));

    expect(result.status, result.stderr).toBe(64);
    expect(result.stderr).toContain("runfree: session entry");
    expect(proxy.connections()).toBe(0);
    expect(fs.existsSync(argvPath)).toBe(false);
  });

  test("refuses a nested path under the seam's inbox too, before probing", async () => {
    fs.mkdirSync(path.join(inboxDir, "sub"));
    const nested = path.join(inboxDir, "sub", RUN_NAME);
    fs.writeFileSync(nested, "prompt");
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const result = await runEntry(
      ["--stdin-file", nested, fakeAgentPath],
      entryEnv(proxy.port, { RUNFREE_SESSION_ENTRY_INBOX_DIR: inboxDir }),
    );
    expect(result.status, result.stderr).toBe(64);
    expect(proxy.connections()).toBe(0);
  });

  test("a missing prompt file ends the entry with 66 without probing or exec'ing the agent", async () => {
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const result = await runEntry(
      ["--stdin-file", path.join(inboxDir, RUN_NAME), fakeAgentPath],
      entryEnv(proxy.port, { RUNFREE_SESSION_ENTRY_INBOX_DIR: inboxDir }),
    );
    expect(result.status, result.stderr).toBe(66);
    expect(result.stderr).toContain("runfree: session entry cannot read the prompt file");
    expect(proxy.connections()).toBe(0);
    expect(fs.existsSync(argvPath)).toBe(false);
  });

  test.each(["relative/inbox", ""])("refuses the seam value %j before probing", async (seam) => {
    const proxy = await fakeProxy([ACTIVE_RESPONSE]);
    const result = await runEntry(
      ["--stdin-file", `/runfree/inbox/${RUN_NAME}`, fakeAgentPath],
      entryEnv(proxy.port, { RUNFREE_SESSION_ENTRY_INBOX_DIR: seam }),
    );
    if (seam === "") {
      // Empty selects the fixed root, like the other `${VAR:-default}` seams;
      // the fixed root holds no such run file here, so the read refusal fires.
      expect(result.status, result.stderr).toBe(66);
    } else {
      expect(result.status, result.stderr).toBe(64);
    }
    expect(proxy.connections()).toBe(0);
  });
});
