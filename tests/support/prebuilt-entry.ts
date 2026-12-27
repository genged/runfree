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
//   - the proxy server as a compiled Bun executable of `server.test-entry.ts`,
//     the runtime and bundle shape of the shipped `runfree-proxy`;
//   - the test harnesses as bundles run under plain Node.
//
// When a build is absent (Bun not installed, or the globalSetup did not run),
// the helpers fall back to the tsx invocation the harnesses always used, so
// the suite works everywhere and is merely slower without Bun. The globalSetup
// deletes the builds when Bun is unavailable, so a stale one from an earlier
// run can never shadow current sources.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { LIVE_RECORD_ENV } from "../../scripts/live-impact/vitest-recording.ts";

export const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

export const CLI_ENTRY_SOURCE = path.join(repoRoot, "src", "cli.ts");
// The proxy under test (spec VM-T-7): `main.ts` plus the test preloads.
export const PROXY_TEST_ENTRY_SOURCE = path.join(repoRoot, "packages", "proxy", "src", "server.test-entry.ts");

// Bundles that import the CLI's modules must sit exactly four directories
// below the repo root: `admin/context.ts` falls back to resolving the package
// root four directories above the executing module (its depth under
// `packages/cli/src/admin/`), and after bundling the executing module is the
// bundle itself.
//
// A recording run (`scripts/live-impact.ts`) has a folder of its own: another
// Vitest run in this checkout rebuilds the ordinary one, and the live tests
// after it would then record nothing.
export const CLI_BUILD_DIR = path.join(repoRoot, "node_modules", ".cache", "runfree-tests", process.env[LIVE_RECORD_ENV] ? "cli-recording" : "cli");
/** The compiled CLI executable. */
export const CLI_BINARY_PATH = path.join(CLI_BUILD_DIR, "runfree");

// The proxy under test is not a Node bundle: it is the compiled Bun build of
// `server.test-entry.ts` (`bun build --compile`), the same runtime and bundle
// shape as the shipped `runfree-proxy` binary, with the read observer and the
// umask preload compiled in (Bun ignores Node `--import` preloads).
export const PROXY_TEST_BINARY_PATH = path.join(
  repoRoot,
  "node_modules",
  ".cache",
  "runfree-tests",
  "proxy",
  "runfree-proxy-test",
);

// The live session-admission runners (`tests/runtime/session-admission-*.ts`)
// import the CLI's runtime modules and so inherit the same depth constraint;
// they sit beside the CLI bundle.
export const SESSION_ADMISSION_CRASH_ENTRY_SOURCE = path.join(repoRoot, "tests", "runtime", "session-admission-crash.ts");
export const SESSION_ADMISSION_MATRIX_ENTRY_SOURCE = path.join(repoRoot, "tests", "runtime", "session-admission-matrix.ts");
export const SESSION_ADMISSION_CRASH_BUNDLE_PATH = path.join(CLI_BUILD_DIR, "session-admission-crash");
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

export type ProxyServerCommand = Readonly<{ command: string; args: readonly string[] }>;

/**
 * The command that runs the proxy server under test: the compiled test build,
 * or, when Bun was unavailable to build it, the same entry under Node and tsx
 * (slower, and not the shipped runtime).
 */
export function proxyServerCommand(): ProxyServerCommand {
  return fs.existsSync(PROXY_TEST_BINARY_PATH)
    ? { command: PROXY_TEST_BINARY_PATH, args: ["server"] }
    : { command: process.execPath, args: ["--import", "tsx", PROXY_TEST_ENTRY_SOURCE, "server"] };
}

/** Node argv (before harness arguments) that runs the credential watcher cancellation harness. */
export function credentialWatchHarnessEntryArgv(): readonly string[] {
  return entryArgv(CREDENTIAL_WATCH_HARNESS_BUNDLE_PATH, CREDENTIAL_WATCH_HARNESS_ENTRY_SOURCE);
}

/**
 * The command, and the arguments before the runner's own, for the live
 * crash/launch runner. Compiled like the shipped CLI: a run starts it for
 * every launch and every cleanup check, 15 ms each against 117 ms for Node.
 */
export function sessionAdmissionCrashCommand(): CliCommand {
  return fs.existsSync(SESSION_ADMISSION_CRASH_BUNDLE_PATH)
    ? { command: SESSION_ADMISSION_CRASH_BUNDLE_PATH, args: [] }
    : { command: process.execPath, args: ["--import", "tsx", SESSION_ADMISSION_CRASH_ENTRY_SOURCE] };
}

/** Node argv (before runner arguments) that runs the live nominal admission matrix. */
export function sessionAdmissionMatrixEntryArgv(): readonly string[] {
  return entryArgv(SESSION_ADMISSION_MATRIX_BUNDLE_PATH, SESSION_ADMISSION_MATRIX_ENTRY_SOURCE);
}
