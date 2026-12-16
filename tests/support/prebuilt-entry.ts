// Prebuilt subprocess entrypoints for the unit-test spawn harnesses.
//
// Test files spawn the CLI and the proxy server as real subprocesses. Spawning
// them through `node --import tsx <entry>.ts` costs ~1.5s per invocation
// (process boot plus transpiling and loading the full module graph), and the
// suite makes hundreds of such spawns. `tests/support/build-test-bundles.ts`
// (the Vitest globalSetup) builds each entrypoint once per run with Bun:
//
//   - the CLI as the same bytecode-compiled executable `pnpm build:bin` ships
//     (`scripts/bun-compile-flags.ts`), so the suites run the CLI users run,
//     on Bun, and a start costs ~20 ms instead of ~180 ms for a Node bundle;
//   - the proxy server and the test harnesses as bundles run under plain Node.
//
// When a build is absent (Bun not installed, or the globalSetup did not run),
// the helpers fall back to the tsx invocation the harnesses always used, so
// the suite works everywhere and is merely slower without Bun. The globalSetup
// deletes the builds when Bun is unavailable, so a stale one from an earlier
// run can never shadow current sources.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

export const CLI_ENTRY_SOURCE = path.join(repoRoot, "src", "cli.ts");
export const PROXY_SERVER_ENTRY_SOURCE = path.join(repoRoot, "packages", "proxy", "src", "server.ts");

// Bundles that import the CLI's modules must sit exactly four directories
// below the repo root: `admin/context.ts` falls back to resolving the package
// root four directories above the executing module (its depth under
// `packages/cli/src/admin/`), and after bundling the executing module is the
// bundle itself.
export const CLI_BUILD_DIR = path.join(repoRoot, "node_modules", ".cache", "runfree-tests", "cli");
/** The compiled CLI executable. */
export const CLI_BINARY_PATH = path.join(CLI_BUILD_DIR, "runfree");

// The proxy bundle must live under `packages/proxy/`: `mockttp-adapter.ts`
// loads pinned mockttp internals through `createRequire(import.meta.url)`,
// which Bun leaves as runtime requires, so bare specifiers resolve relative to
// the bundle location and must reach `packages/proxy/node_modules`.
export const PROXY_SERVER_BUNDLE_PATH = path.join(
  repoRoot,
  "packages",
  "proxy",
  "node_modules",
  ".cache",
  "runfree-tests",
  "server.mjs",
);

// The live session-admission runners (`tests/runtime/session-admission-*.ts`)
// import the CLI's runtime modules and so inherit the same depth constraint;
// they sit beside the CLI bundle.
export const SESSION_ADMISSION_CRASH_ENTRY_SOURCE = path.join(repoRoot, "tests", "runtime", "session-admission-crash.ts");
export const SESSION_ADMISSION_MATRIX_ENTRY_SOURCE = path.join(repoRoot, "tests", "runtime", "session-admission-matrix.ts");
export const SESSION_ADMISSION_CRASH_BUNDLE_PATH = path.join(CLI_BUILD_DIR, "session-admission-crash.mjs");
export const SESSION_ADMISSION_MATRIX_BUNDLE_PATH = path.join(CLI_BUILD_DIR, "session-admission-matrix.mjs");

// The credential watcher cancellation harness (scripts/credential-watch.test-harness.ts)
// imports the CLI's admin and runtime modules, so it sits beside the CLI bundle too.
export const CREDENTIAL_WATCH_HARNESS_ENTRY_SOURCE = path.join(repoRoot, "scripts", "credential-watch.test-harness.ts");
export const CREDENTIAL_WATCH_HARNESS_BUNDLE_PATH = path.join(CLI_BUILD_DIR, "credential-watch-harness.mjs");

function entryArgv(bundlePath: string, sourcePath: string): readonly string[] {
  return fs.existsSync(bundlePath)
    ? ["--enable-source-maps", bundlePath]
    : ["--import", "tsx", sourcePath];
}

/**
 * `RUNFREE_TEST_CLI=node` runs the CLI under Node with tsx even when the
 * compiled executable was built: an A/B switch for telling a Bun runtime
 * difference from a test or product fault.
 */
export const TEST_CLI_RUNTIME_ENV = "RUNFREE_TEST_CLI";

function compiledCliSelected(): boolean {
  return process.env[TEST_CLI_RUNTIME_ENV] !== "node" && fs.existsSync(CLI_BINARY_PATH);
}

/**
 * The process a spawned CLI would see as its own, for the in-process runner
 * (`in-process-cli.ts`): the compiled executable with Bun's virtual entry as
 * `argv[1]`, exactly as the shipped binary runs, or Node with tsx when it was
 * not built. The CLI starts itself again from these
 * (`resolveRunfreeSelfInvocation`), so a self-start runs the CLI under test.
 */
export function cliProcessIdentity(): Readonly<{ execPath: string; entry: string; execArgv: readonly string[] }> {
  if (compiledCliSelected()) return { execPath: CLI_BINARY_PATH, entry: "/$bunfs/root/runfree", execArgv: [] };
  return { execPath: process.execPath, entry: CLI_ENTRY_SOURCE, execArgv: ["--import", "tsx"] };
}

export type CliCommand = Readonly<{ command: string; args: readonly string[] }>;

/**
 * The command, and the arguments before the CLI's own, that run the CLI under
 * test: the compiled executable, or Node with tsx when it was not built.
 */
export function cliCommand(): CliCommand {
  if (compiledCliSelected()) return { command: CLI_BINARY_PATH, args: [] };
  return cliNodeCommand();
}

/**
 * The CLI under Node with tsx (the dev wrapper's fallback when Bun is absent).
 * Only for a case that proves Node-only behavior the compiled (Bun)
 * executable does not have, and says so; everything else uses `cliCommand()`.
 */
export function cliNodeCommand(): CliCommand {
  return { command: process.execPath, args: ["--import", "tsx", CLI_ENTRY_SOURCE] };
}

/** Node argv (before server arguments) that runs the proxy server under test. */
export function proxyServerEntryArgv(): readonly string[] {
  return entryArgv(PROXY_SERVER_BUNDLE_PATH, PROXY_SERVER_ENTRY_SOURCE);
}

/** Node argv (before harness arguments) that runs the credential watcher cancellation harness. */
export function credentialWatchHarnessEntryArgv(): readonly string[] {
  return entryArgv(CREDENTIAL_WATCH_HARNESS_BUNDLE_PATH, CREDENTIAL_WATCH_HARNESS_ENTRY_SOURCE);
}

/** Node argv (before runner arguments) that runs the live crash/launch runner. */
export function sessionAdmissionCrashEntryArgv(): readonly string[] {
  return entryArgv(SESSION_ADMISSION_CRASH_BUNDLE_PATH, SESSION_ADMISSION_CRASH_ENTRY_SOURCE);
}

/** Node argv (before runner arguments) that runs the live nominal admission matrix. */
export function sessionAdmissionMatrixEntryArgv(): readonly string[] {
  return entryArgv(SESSION_ADMISSION_MATRIX_BUNDLE_PATH, SESSION_ADMISSION_MATRIX_ENTRY_SOURCE);
}
