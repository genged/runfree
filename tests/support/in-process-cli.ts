// Runs the CLI inside the test worker instead of spawning it.
//
// A spawn of the prebuilt bundle costs about 100 ms, nearly all of it Node
// start-up and bundle load, and the spawn harnesses made hundreds of them.
// `runCliInProcess` calls the same `main()` the real entry calls, and gives
// the CLI the process it would have had as a child:
//
//   process.env       exactly `env` (so a child the CLI spawns without naming
//                     an environment inherits what it inherited before)
//   process.cwd()     `cwd`
//   process.execPath  what the compiled CLI sees as its own process (the
//   process.argv      executable, and Bun's virtual entry as argv[1]), so a
//   process.execArgv  CLI that starts itself again starts the compiled CLI,
//                     not the worker; Node with tsx when it was not built
//   stdout, stderr    captured: `console`, `process.stdout.write` and
//                     `process.stderr.write`
//   stdin and TTYs    none: no stream reports a terminal
//   exit status       `process.exitCode` as `main()` left it
//   module state      fresh: the CLI's module graph is evaluated anew for each
//                     run, so nothing a run cached reaches the next run or the
//                     next test file
//
// Everything is put back when the run ends.
//
// What this cannot give, a test must keep proving with a real subprocess
// (`spawnCli`): a process exit, the bundle loading, real stdin, signals, a
// process id of its own (every in-process run has the worker's, which is
// still alive when the next run starts), and output that a child of the CLI
// writes straight to inherited stdout or stderr. The last one would be lost
// silently, so the run refuses such a child instead: route that test to
// `spawnCli`.

import childProcess from "node:child_process";
import { Console } from "node:console";
import { EventEmitter } from "node:events";
import { syncBuiltinESMExports } from "node:module";
import { Writable } from "node:stream";
import { vi } from "vitest";

import { cliCommand, cliProcessIdentity } from "./prebuilt-entry.ts";

export type CliRunResult = {
  status: number | null;
  stdout: string;
  stderr: string;
};

export type CliRunOptions = {
  cwd: string;
  env: NodeJS.ProcessEnv;
  /** Piped to the CLI's stdin. Only `spawnCli` takes it. */
  input?: string;
};

/** Spawns the CLI under test (the compiled executable) as a real process. */
export function spawnCli(args: readonly string[], options: CliRunOptions): CliRunResult {
  const cli = cliCommand();
  const result = childProcess.spawnSync(cli.command, [...cli.args, ...args], {
    cwd: options.cwd,
    encoding: "utf8",
    env: options.env,
    ...(options.input !== undefined ? { input: options.input } : {}),
  });
  return { status: result.status, stdout: result.stdout ?? "", stderr: result.stderr ?? "" };
}

const SIGNALS = ["SIGHUP", "SIGINT", "SIGTERM"] as const;
const STDIO_STREAMS = ["stdin", "stdout", "stderr"] as const;
const CHILD_STARTERS = ["spawn", "spawnSync", "execFile", "execFileSync", "exec", "execSync", "fork"] as const;
// Without a `stdio` option these hand the child the parent's stderr (or all
// three streams, for `fork`).
const INHERITS_BY_DEFAULT: ReadonlySet<string> = new Set(["execFileSync", "execSync", "fork"]);

function inheritsParentStdio(starter: string, args: readonly unknown[]): boolean {
  const options = [...args].reverse().find((arg) => typeof arg === "object" && arg !== null && !Array.isArray(arg)) as
    | { stdio?: unknown }
    | undefined;
  const stdio = options?.stdio;
  if (stdio === undefined) return INHERITS_BY_DEFAULT.has(starter);
  const inherits = (entry: unknown): boolean =>
    entry === "inherit" || entry === 0 || entry === 1 || entry === 2
    || entry === process.stdin || entry === process.stdout || entry === process.stderr;
  return Array.isArray(stdio) ? stdio.slice(0, 3).some(inherits) : inherits(stdio);
}

function captureStream(chunks: string[]): Writable {
  return new Writable({
    decodeStrings: false,
    write(chunk: string | Uint8Array, _encoding, done) {
      chunks.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
      done();
    },
  });
}

function captureWrite(chunks: string[]): typeof process.stdout.write {
  return ((chunk: string | Uint8Array, encodingOrDone?: unknown, done?: unknown): boolean => {
    chunks.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
    const callback = typeof encodingOrDone === "function" ? encodingOrDone : done;
    if (typeof callback === "function") (callback as () => void)();
    return true;
  }) as typeof process.stdout.write;
}

let running = false;

/**
 * Runs the CLI in this process as if it had been spawned with `args`, `cwd`
 * and `env`, and resolves to what `spawnSync` would have reported.
 */
export async function runCliInProcess(args: readonly string[], options: CliRunOptions): Promise<CliRunResult> {
  if (options.input !== undefined) throw new Error("runCliInProcess cannot pipe stdin; use spawnCli");
  if (running) throw new Error("runCliInProcess runs one CLI at a time: it borrows the worker's process state");
  running = true;

  const stdout: string[] = [];
  const stderr: string[] = [];
  const refused: string[] = [];
  const identity = cliProcessIdentity();

  const saved = {
    env: { ...process.env },
    cwd: process.cwd(),
    argv: process.argv,
    execArgv: process.execArgv,
    execPath: process.execPath,
    exitCode: process.exitCode,
    console: globalThis.console,
    stdoutWrite: process.stdout.write,
    stderrWrite: process.stderr.write,
    isTTY: STDIO_STREAMS.map((name) => Object.getOwnPropertyDescriptor(process[name], "isTTY")),
    starters: CHILD_STARTERS.map((name) => childProcess[name]),
    signalListeners: SIGNALS.map((signal) => process.listenerCount(signal)),
  };
  const replaceEnv = (env: NodeJS.ProcessEnv): void => {
    for (const name of Object.keys(process.env)) delete process.env[name];
    for (const [name, value] of Object.entries(env)) {
      if (value !== undefined) process.env[name] = value;
    }
  };

  try {
    replaceEnv(options.env);
    if (saved.cwd !== options.cwd) process.chdir(options.cwd);
    process.execPath = identity.execPath;
    process.argv = [identity.execPath, identity.entry, ...args];
    process.execArgv = [...identity.execArgv];
    process.exitCode = undefined;
    globalThis.console = new Console({ stdout: captureStream(stdout), stderr: captureStream(stderr) });
    process.stdout.write = captureWrite(stdout);
    process.stderr.write = captureWrite(stderr);
    for (const name of STDIO_STREAMS) {
      Object.defineProperty(process[name], "isTTY", { configurable: true, value: false });
    }
    for (const name of CHILD_STARTERS) {
      const original = childProcess[name] as (...starterArgs: unknown[]) => unknown;
      (childProcess as unknown as Record<string, unknown>)[name] = (...starterArgs: unknown[]): unknown => {
        if (inheritsParentStdio(name, starterArgs)) {
          const message = `in-process CLI run: ${name}(${JSON.stringify(starterArgs[0])}) would inherit the worker's stdio, `
            + "which this run cannot capture; run this test through spawnCli";
          refused.push(message);
          throw new Error(message);
        }
        return original(...starterArgs);
      };
    }
    syncBuiltinESMExports();

    // A new process starts with no module state; so does each run.
    vi.resetModules();
    const { main } = await import("../../packages/cli/src/cli.ts");
    await main(undefined, [...args], new EventEmitter() as unknown as Pick<NodeJS.Process, "once">);
    const exitCode = process.exitCode;
    const status = typeof exitCode === "number" ? exitCode : 0;

    // The CLI may have reported a refused child as its own failure; the test
    // must fail on the refusal itself, not on a changed message.
    if (refused.length > 0) throw new Error(refused[0]);
    const leaked = SIGNALS.filter((signal, index) => process.listenerCount(signal) !== saved.signalListeners[index]);
    if (leaked.length > 0) {
      throw new Error(`in-process CLI run left ${leaked.join(", ")} handlers on the test worker; run this test through spawnCli`);
    }
    return { status, stdout: stdout.join(""), stderr: stderr.join("") };
  } finally {
    CHILD_STARTERS.forEach((name, index) => {
      (childProcess as unknown as Record<string, unknown>)[name] = saved.starters[index];
    });
    syncBuiltinESMExports();
    STDIO_STREAMS.forEach((name, index) => {
      const descriptor = saved.isTTY[index];
      if (descriptor) Object.defineProperty(process[name], "isTTY", descriptor);
      else delete (process[name] as { isTTY?: boolean }).isTTY;
    });
    process.stdout.write = saved.stdoutWrite;
    process.stderr.write = saved.stderrWrite;
    globalThis.console = saved.console;
    process.exitCode = saved.exitCode;
    process.execArgv = saved.execArgv;
    process.argv = saved.argv;
    process.execPath = saved.execPath;
    if (process.cwd() !== saved.cwd) process.chdir(saved.cwd);
    replaceEnv(saved.env);
    running = false;
  }
}
