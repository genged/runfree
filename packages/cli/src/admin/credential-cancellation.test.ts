import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { afterEach, beforeAll, beforeEach, describe, expect, test } from "vitest";

import { CredentialCancellationError, createCredentialLifetime, spawnParentAlive, watchProviderGroup } from "./credential-cancellation.ts";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..");
const moduleUrl = new URL("./credential-cancellation.ts", import.meta.url).href;
const signalExitUrl = new URL("../signal-exit.ts", import.meta.url).href;

let tmp: string;

beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "credential-cancellation-"));
});

afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

// The watcher runs under Node in tests and under Bun in the release binary, and
// the two set up an inherited pipe differently. Every probe runs under both.
// Bun runs the .ts module URLs directly; a Bun that `./bunw` cannot provide
// fails the Bun tests, it never skips them.
type Runtime = "node" | "bun";
const RUNTIMES: readonly Runtime[] = ["node", "bun"];
const bunw = path.join(repoRoot, "bunw");

function probeCommand(runtime: Runtime, file: string): { command: string; args: string[] } {
  return runtime === "node"
    ? { command: process.execPath, args: ["--import", "tsx", file] }
    : { command: bunw, args: [file] };
}

function assertRuntimeAvailable(runtime: Runtime): void {
  if (runtime === "node") return;
  const result = childProcess.spawnSync(bunw, ["--version"], { cwd: repoRoot, encoding: "utf8", timeout: 120_000 });
  if (result.status !== 0) {
    throw new Error(`./bunw cannot provide Bun (status ${String(result.status)}): ${result.error?.message ?? result.stderr}`);
  }
}

// A probe module: reports one JSON line per step, to `PROBE_REPORT` when set
// (output that must outlive its parent) or else to stdout.
function writeProbe(name: string, body: string): string {
  const file = path.join(tmp, name);
  fs.writeFileSync(file, `
import fs from "node:fs";
import * as cancellation from ${JSON.stringify(moduleUrl)};
import { installSignalExit } from ${JSON.stringify(signalExitUrl)};
const { createCredentialLifetime, CredentialCancellationError, spawnParentAlive } = cancellation as typeof import(${JSON.stringify(moduleUrl)});
const report = (line: Record<string, unknown>) => {
  const text = JSON.stringify(line) + "\\n";
  if (process.env.PROBE_REPORT) fs.appendFileSync(process.env.PROBE_REPORT, text);
  else process.stdout.write(text);
};
const blockFor = (ms: number) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
void CredentialCancellationError; void installSignalExit; void blockFor; void spawnParentAlive;
${body}
`);
  return file;
}

function parseLines(text: string): Record<string, unknown>[] {
  return text.split("\n").filter(Boolean).map((line) => JSON.parse(line) as Record<string, unknown>);
}

// A probe in its own process, holding the read end of a lifetime pipe at fd 3
// the way the watcher does: its own signals and an inherited pipe are process
// state a test worker must not share.
function startProbe(runtime: Runtime, body: string): {
  child: childProcess.ChildProcess;
  lines: () => Record<string, unknown>[];
  stderr: () => string;
  exited: Promise<number | null>;
} {
  const { command, args } = probeCommand(runtime, writeProbe("probe.mts", body));
  const child = childProcess.spawn(command, args, {
    cwd: repoRoot,
    env: { ...process.env, RUNFREE_TOKEN_SYNC_WATCH_PARENT_PID: String(process.pid) },
    stdio: ["ignore", "pipe", "pipe", "pipe"],
  });
  let out = "";
  let err = "";
  child.stdout?.on("data", (chunk) => {
    out += String(chunk);
  });
  child.stderr?.on("data", (chunk) => {
    err += String(chunk);
  });
  child.stdio[3]?.on("error", () => {});
  const exited = new Promise<number | null>((resolve) => child.on("exit", (code) => resolve(code)));
  return { child, lines: () => parseLines(out), stderr: () => err, exited };
}

async function waitFor(predicate: () => boolean, timeoutMs = 30_000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate() && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 20));
  return predicate();
}

function raceHung<T>(work: Promise<T>, ms: number): Promise<T | "hung"> {
  return Promise.race([work, new Promise<"hung">((resolve) => setTimeout(() => resolve("hung"), ms))]);
}

// An intermediate parent of the same runtime spawns the probe the way a
// session spawns its watcher (detached, lifetime pipe at fd 3, its own PID in
// the environment), waits for the probe's "open" line, then exits. The pipe
// is the test's own, passed through the parent, so it stays open after the
// parent exits: only the parent check can see the exit, under either runtime
// (under Node, a pipe the parent owned would also stop the lifetime). The probe
// body runs with `lifetime` already created; it reports to a file, which
// outlives the parent.
async function runOrphanedProbe(runtime: Runtime, body: string): Promise<{
  lines: () => Record<string, unknown>[];
  open: () => Record<string, unknown> | undefined;
  parentExitedAt: number;
  kill: () => void;
}> {
  const reportFile = path.join(tmp, "report.jsonl");
  const probeFile = writeProbe("probe.mts", `
const lifetime = createCredentialLifetime({
  lifetimeFd: 3,
  signals: [],
  parentAlive: () => spawnParentAlive(process.env.RUNFREE_TOKEN_SYNC_WATCH_PARENT_PID),
});
${body}
`);
  const probeArgs = runtime === "node" ? ["--import", "tsx", probeFile] : [probeFile];
  const parentFile = path.join(tmp, "parent.mts");
  fs.writeFileSync(parentFile, `
import childProcess from "node:child_process";
import fs from "node:fs";
const reportFile = ${JSON.stringify(reportFile)};
const child = childProcess.spawn(process.execPath, ${JSON.stringify(probeArgs)}, {
  cwd: ${JSON.stringify(repoRoot)},
  detached: true,
  env: { ...process.env, PROBE_REPORT: reportFile, RUNFREE_TOKEN_SYNC_WATCH_PARENT_PID: String(process.pid) },
  stdio: ["ignore", "ignore", "inherit", 3],
});
child.unref();
const deadline = Date.now() + 30_000;
while (Date.now() < deadline) {
  if (fs.existsSync(reportFile) && fs.readFileSync(reportFile, "utf8").includes('"open"')) process.exit(0);
  await new Promise((resolve) => setTimeout(resolve, 20));
}
process.exit(1);
`);
  const { command, args } = probeCommand(runtime, parentFile);
  const parent = childProcess.spawn(command, args, { cwd: repoRoot, stdio: ["ignore", "ignore", "pipe", "pipe"] });
  parent.stdio[3]?.on("error", () => {});
  let parentErr = "";
  parent.stderr?.on("data", (chunk) => {
    parentErr += String(chunk);
  });
  const parentCode = await new Promise<number | null>((resolve) => parent.on("exit", (code) => resolve(code)));
  const parentExitedAt = Date.now();
  const lines = (): Record<string, unknown>[] => (fs.existsSync(reportFile) ? parseLines(fs.readFileSync(reportFile, "utf8")) : []);
  const open = (): Record<string, unknown> | undefined => lines().find((line) => line.step === "open");
  const kill = (): void => {
    parent.stdio[3]?.destroy();
    const pid = open()?.pid;
    if (typeof pid !== "number") return;
    try {
      process.kill(pid, "SIGKILL");
    } catch {
      // Already exited.
    }
  };
  if (parentCode !== 0) {
    kill();
    throw new Error(`intermediate parent exited ${String(parentCode)}: ${parentErr}`);
  }
  return { lines, open, parentExitedAt, kill };
}

describe("spawnParentAlive", () => {
  test("a watch run by hand (no parent PID) counts as alive", () => {
    expect(spawnParentAlive(undefined)).toBe(true);
    expect(spawnParentAlive("")).toBe(true);
  });

  test("a malformed parent PID counts as gone", () => {
    for (const value of ["0", "-1", "01", "1.5", " 1", "abc", "12345678901", `${String(process.ppid)}x`]) {
      expect(spawnParentAlive(value), value).toBe(false);
    }
  });

  test("only this process's own parent counts as alive, not another live PID", () => {
    expect(spawnParentAlive(String(process.ppid))).toBe(true);
    // A live PID that is not the parent: what a recycled parent PID looks like.
    expect(spawnParentAlive(String(process.pid))).toBe(false);
  });
});

describe.each(RUNTIMES)("credential lifetime under %s", (runtime) => {
  beforeAll(() => assertRuntimeAvailable(runtime));

  test("while the parent lives and holds the pipe, assertActive does not throw and never blocks", async () => {
    const probe = startProbe(runtime, `
const lifetime = createCredentialLifetime({ lifetimeFd: 3, signals: [] });
let slowest = 0;
for (let call = 0; call < 20; call += 1) {
  const started = performance.now();
  lifetime.assertActive();
  slowest = Math.max(slowest, performance.now() - started);
}
report({ slowestMs: slowest, cause: lifetime.stopCause() ?? null });
await lifetime.close();
`);
    // The test keeps its end of the pipe open throughout.
    const code = await raceHung(probe.exited, 15_000);
    if (code === "hung") probe.child.kill("SIGKILL");
    expect(code, probe.stderr()).toBe(0);
    const [line] = probe.lines();
    expect(line?.cause).toBeNull();
    expect(line?.slowestMs).toBeLessThan(50);
  }, 60_000);

  test("a parent exit is seen by a synchronous check, with no event-loop turn", async () => {
    // The probe never yields, so only the synchronous parent check can see the exit.
    const run = await runOrphanedProbe(runtime, `
lifetime.assertActive();
report({ step: "open", pid: process.pid, ppid: process.ppid, parentPid: Number(process.env.RUNFREE_TOKEN_SYNC_WATCH_PARENT_PID) });
let cause: unknown;
for (let waited = 0; waited < 20_000 && cause === undefined; waited += 20) {
  try {
    lifetime.assertActive();
    blockFor(20);
  } catch (error) {
    cause = error instanceof CredentialCancellationError ? error.stopCause : String(error);
  }
}
report({ step: "stopped", cause, aborted: lifetime.signal.aborted });
await lifetime.close();
`);
    try {
      expect(run.open()?.ppid).toBe(run.open()?.parentPid);
      expect(await waitFor(() => run.lines().some((line) => line.step === "stopped"))).toBe(true);
      expect(run.lines()).toContainEqual({ step: "stopped", cause: "parent-gone", aborted: true });
    } finally {
      run.kill();
    }
  }, 60_000);

  test("a parent exit stops a lifetime that awaits, within the parent poll", async () => {
    // The probe only awaits the abort: no assertActive call runs. Under Bun the
    // lifetime pipe sees no end of file, so only the parent poll can stop it.
    const run = await runOrphanedProbe(runtime, `
report({ step: "open", pid: process.pid, ppid: process.ppid, parentPid: Number(process.env.RUNFREE_TOKEN_SYNC_WATCH_PARENT_PID) });
const keepAlive = setInterval(() => {}, 1_000);
const cause = await new Promise<unknown>((resolve) => {
  lifetime.signal.addEventListener("abort", () => resolve(lifetime.stopCause()));
  setTimeout(() => resolve("timeout"), 20_000);
});
report({ step: "stopped", cause, at: Date.now() });
clearInterval(keepAlive);
await lifetime.close();
`);
    try {
      expect(run.open()?.ppid).toBe(run.open()?.parentPid);
      expect(await waitFor(() => run.lines().some((line) => line.step === "stopped"))).toBe(true);
      const stopped = run.lines().find((line) => line.step === "stopped");
      expect(stopped?.cause).toBe("parent-gone");
      expect(Number(stopped?.at) - run.parentExitedAt).toBeLessThan(3_000);
    } finally {
      run.kill();
    }
  }, 60_000);

  test("an active lifetime with a parent poll does not keep the process alive", async () => {
    const probe = startProbe(runtime, `
const lifetime = createCredentialLifetime({
  signals: [],
  parentAlive: () => spawnParentAlive(process.env.RUNFREE_TOKEN_SYNC_WATCH_PARENT_PID),
});
lifetime.assertActive();
report({ cause: lifetime.stopCause() ?? null });
`);
    const code = await raceHung(probe.exited, 15_000);
    if (code === "hung") probe.child.kill("SIGKILL");
    expect(code, probe.stderr()).toBe(0);
    expect(probe.lines()).toEqual([{ cause: null }]);
  }, 60_000);

  // Node only: Bun's net.Socket (still in 1.4.5) on an inherited pipe emits no end,
  // close or error when the parent closes its end, so getppid plus the parent
  // poll is the portable path (the tests above).
  test.runIf(runtime === "node")("a closed lifetime pipe stops the lifetime at the next event-loop turn", async () => {
    const probe = startProbe(runtime, `
const lifetime = createCredentialLifetime({ lifetimeFd: 3, signals: [] });
lifetime.assertActive();
report({ step: "open" });
await new Promise<void>((resolve) => {
  // Cleared on abort: a pending timer would keep this process alive for its
  // full 20 s after the lifetime had already stopped.
  const giveUp = setTimeout(resolve, 20_000);
  lifetime.signal.addEventListener("abort", () => { clearTimeout(giveUp); resolve(); });
});
let cause: unknown;
try { lifetime.assertActive(); } catch (error) { cause = (error as InstanceType<typeof CredentialCancellationError>).stopCause; }
report({ step: "stopped", cause, aborted: lifetime.signal.aborted });
await lifetime.close();
`);
    expect(await waitFor(() => probe.lines().some((line) => line.step === "open")), probe.stderr()).toBe(true);
    probe.child.stdio[3]?.destroy();
    expect(await probe.exited, probe.stderr()).toBe(0);
    expect(probe.lines()).toContainEqual({ step: "stopped", cause: "lifetime-closed", aborted: true });
  }, 60_000);

  test("a stop signal stops the lifetime instead of exiting, and close releases the signal exit", async () => {
    const probe = startProbe(runtime, `
const exits: number[] = [];
installSignalExit({ flush: () => {}, restore: () => {}, exit: (code) => exits.push(code) });
const baseline = process.listenerCount("SIGINT");
const lifetime = createCredentialLifetime({ lifetimeFd: 3 });
process.kill(process.pid, "SIGINT");
await new Promise((resolve) => setTimeout(resolve, 200));
let cause: unknown;
try { lifetime.assertActive(); } catch (error) { cause = (error as InstanceType<typeof CredentialCancellationError>).stopCause; }
await lifetime.close();
report({ cause, aborted: lifetime.signal.aborted, exits, listenersRestored: process.listenerCount("SIGINT") === baseline - 1 });
`);
    const code = await raceHung(probe.exited, 15_000);
    if (code === "hung") probe.child.kill("SIGKILL");
    expect(code, probe.stderr()).toBe(0);
    // The CLI's own one-shot handler ran (and was consumed) but did not exit.
    expect(probe.lines()).toEqual([{ cause: "SIGINT", aborted: true, exits: [], listenersRestored: true }]);
  }, 60_000);

  test("a closed lifetime lets the process exit while the parent still holds the pipe", async () => {
    const probe = startProbe(runtime, `
const lifetime = createCredentialLifetime({ lifetimeFd: 3 });
process.kill(process.pid, "SIGTERM");
await new Promise((resolve) => setTimeout(resolve, 100));
await lifetime.close();
report({ closed: lifetime.stopCause() });
`);
    // The test keeps its end of the pipe open throughout.
    const code = await raceHung(probe.exited, 15_000);
    if (code === "hung") probe.child.kill("SIGKILL");
    expect(code, probe.stderr()).toBe(0);
    expect(probe.lines()).toEqual([{ closed: "SIGTERM" }]);
  }, 60_000);
});

describe("credential lifetime", () => {
  test("a failed parent probe stops the lifetime", () => {
    let alive = true;
    const lifetime = createCredentialLifetime({ signals: [], parentAlive: () => alive });
    expect(() => lifetime.assertActive()).not.toThrow();
    alive = false;
    expect(() => lifetime.assertActive()).toThrow(CredentialCancellationError);
    expect(lifetime.stopCause()).toBe("parent-gone");
    return lifetime.close();
  });

  test("close aborts and joins owned work before it resolves, and never throws", async () => {
    const lifetime = createCredentialLifetime({ signals: [] });
    const order: string[] = [];
    void lifetime.own(new Promise<void>((resolve) => {
      lifetime.signal.addEventListener("abort", () => setTimeout(() => {
        order.push("owned work settled");
        resolve();
      }, 50));
    }));
    void lifetime.own(Promise.reject(new Error("owned work failed")));
    await lifetime.close();
    order.push("closed");
    expect(order).toEqual(["owned work settled", "closed"]);
    expect(() => lifetime.assertActive()).toThrow(CredentialCancellationError);
  });
});

// 1Password ties an app approval to the terminal session. A session's watcher
// that ran `op` in a new session would show a dialog on every read; one that
// let every provider keep the terminal would let a command source prompt in
// the attached agent's screen.
describe("watchProviderGroup", () => {
  test("keeps the terminal for 1Password app reads in a session watcher, for every provider in a watch run by hand, and never without one", () => {
    const groups = Object.fromEntries([true, false].flatMap((hasTerminal) => [true, false].map((sessionWatcher) =>
      [`${hasTerminal ? "terminal" : "no-terminal"}/${sessionWatcher ? "session" : "manual"}`, watchProviderGroup({ hasTerminal, sessionWatcher })])));
    expect(groups).toEqual({
      "terminal/session": "1password-app",
      "terminal/manual": "terminal",
      "no-terminal/session": "own",
      "no-terminal/manual": "own",
    });
  });
});
