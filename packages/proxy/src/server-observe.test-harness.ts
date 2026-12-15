// Test-only read observer for the spawned proxy server. Never part of the
// proxy build (`*.test-harness.ts` is excluded from the proxy tsconfig and the
// runtime bundle). The compiled test build (`server.test-entry.ts`) calls
// `installReadObserver()` before it loads the server module graph, so every
// later `node:fs` read the server makes goes through the wrappers below.
//
// It used to be a `node --import data:` preload. Bun ignores Node preload
// flags, so under the compiled proxy the observer silently vanished and every
// "no secret read" test passed without observing anything (spec VM-T-7). The
// observer is now built into the test binary, and it announces itself: its
// first log line is OBSERVER_ACTIVE_MARKER, and `startProxy({ observe: true })`
// fails when that line is absent (`assertObserverActive`).
//
// What it records: content reads (readFile/readFileSync, open/openSync,
// createReadStream, readdir/readdirSync, and the fs/promises equivalents) of
// any path inside PROXY_SECRET_DIR (the proxy-only token directory) and of
// PROXY_RESOLVED_HOSTS_PATH (the resolved-hosts snapshot the DNS lookup reads
// for every hostname target). The proxy reaches fs through the default import
// (`fs.readFileSync(...)`, a property lookup at call time), so patching the
// module object intercepts it; `syncBuiltinESMExports()` also refreshes the
// named ESM exports in case a module binds `readFileSync` directly.
//
// Each read is appended synchronously, with the unpatched appendFileSync, to
// RUNFREE_TEST_OBSERVE_LOG before the read itself runs. A read that happens
// before the proxy writes its response is therefore on disk before the client
// sees the response: a negative assertion cannot pass because an event was
// still in flight on a pipe.
import fs from "node:fs";
import fsp from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

export type ObservedRead = {
  kind: "secret" | "resolved-hosts";
  op: string;
  path: string;
};

export const OBSERVE_LOG_ENV = "RUNFREE_TEST_OBSERVE_LOG";
export const OBSERVER_ACTIVE_MARKER = "observer-active";
// Read by `server.test-entry.ts`: the umask the proxy under test runs with.
export const TEST_UMASK_ENV = "RUNFREE_TEST_UMASK";
export const TEST_EXIT_WITH_STDIN_ENV = "RUNFREE_TEST_EXIT_WITH_STDIN";

type ObservedOwner = Record<string, unknown>;

/**
 * Wraps the fs read functions when OBSERVE_LOG_ENV names a log file, after
 * writing the active marker as that log's first line. A no-op otherwise.
 */
export function installReadObserver(env: NodeJS.ProcessEnv = process.env): void {
  const logPath = env[OBSERVE_LOG_ENV];
  if (!logPath) return;
  const append = fs.appendFileSync.bind(fs);
  const toPath = (value: unknown): string | undefined => {
    if (typeof value === "string") return value;
    if (value instanceof URL) return fileURLToPath(value);
    if (Buffer.isBuffer(value)) return value.toString("utf8");
    return undefined;
  };
  const classify = (absolute: string): ObservedRead["kind"] | undefined => {
    const secretDir = env.PROXY_SECRET_DIR;
    if (secretDir) {
      const root = path.resolve(secretDir);
      if (absolute === root || absolute.startsWith(root + path.sep)) return "secret";
    }
    const resolvedHosts = env.PROXY_RESOLVED_HOSTS_PATH;
    if (resolvedHosts && absolute === path.resolve(resolvedHosts)) return "resolved-hosts";
    return undefined;
  };
  const record = (op: string, target: unknown): void => {
    const raw = toPath(target);
    if (raw === undefined) return;
    const absolute = path.resolve(raw);
    const kind = classify(absolute);
    if (kind) append(logPath, `${JSON.stringify({ kind, op, path: absolute })}\n`);
  };
  const wrap = (owner: ObservedOwner, name: string, op: string): void => {
    const original = owner[name];
    if (typeof original !== "function") return;
    owner[name] = function observedRead(this: unknown, target: unknown, ...rest: unknown[]) {
      record(op, target);
      return (original as (...args: unknown[]) => unknown).call(this, target, ...rest);
    };
  };
  append(logPath, `${OBSERVER_ACTIVE_MARKER}\n`);
  for (const name of ["readFileSync", "readFile", "openSync", "open", "createReadStream", "readdirSync", "readdir"]) {
    wrap(fs as unknown as ObservedOwner, name, `fs.${name}`);
  }
  for (const name of ["readFile", "open", "readdir"]) {
    wrap(fsp as unknown as ObservedOwner, name, `fs/promises.${name}`);
  }
  syncBuiltinESMExports();
}

function readObserveLog(logPath: string): string[] {
  let raw: string;
  try {
    raw = fs.readFileSync(logPath, "utf8");
  } catch (error) {
    if (error && typeof error === "object" && "code" in error && error.code === "ENOENT") return [];
    throw error;
  }
  return raw.split("\n").filter((line) => line !== "");
}

/**
 * Throws unless the observer reported itself active in `logPath`. Called by
 * the harness once the proxy is listening, before any test can assert on
 * reads: an observing test whose observer never loaded must fail, not pass.
 */
export function assertObserverActive(logPath: string): void {
  if (readObserveLog(logPath)[0] !== OBSERVER_ACTIVE_MARKER) {
    throw new Error(
      `proxy read observer is not active (no "${OBSERVER_ACTIVE_MARKER}" line in ${logPath}); `
        + "the proxy under test was not the observing test build. Rebuild it: rerun the proxy tests "
        + "(the Vitest globalSetup compiles packages/proxy/src/server.test-entry.ts).",
    );
  }
}

export function readObservedReads(logPath: string): ObservedRead[] {
  return readObserveLog(logPath)
    .filter((line) => line !== OBSERVER_ACTIVE_MARKER)
    .map((line) => JSON.parse(line) as ObservedRead);
}
