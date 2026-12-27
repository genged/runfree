// Vitest globalSetup: prebuild the subprocess entrypoints the spawn harnesses
// run, once per Vitest invocation. See `tests/support/prebuilt-entry.ts` for
// why, and for the constraints on where each bundle lives.
//
// Bun is the same bundler `pnpm build:bin` compiles the shipped binary with, so
// the bundles exercise the release compilation path more closely than tsx did.
// The Bun is the one `./bunw` provides (the version in `.bun-version`), never
// whatever Bun is on PATH. When `./bunw` cannot provide it (offline with an
// empty cache, say) this deletes any leftover bundles and returns: the
// harnesses fall back to tsx spawns, and correctness does not depend on Bun.

import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import type { TestProject } from "vitest/node";

import { BUN_COMPILE_FLAGS } from "../../scripts/bun-compile-flags.ts";
import {
  CLI_BINARY_PATH,
  CREDENTIAL_WATCH_HARNESS_BUNDLE_PATH,
  CREDENTIAL_WATCH_HARNESS_ENTRY_SOURCE,
  PROXY_TEST_BINARY_PATH,
  PROXY_TEST_ENTRY_SOURCE,
  repoRoot,
  SESSION_ADMISSION_CRASH_BUNDLE_PATH,
  SESSION_ADMISSION_CRASH_ENTRY_SOURCE,
  SESSION_ADMISSION_MATRIX_BUNDLE_PATH,
  SESSION_ADMISSION_MATRIX_ENTRY_SOURCE,
} from "./prebuilt-entry.ts";

// The bundle entry is the real CLI module, not the `src/cli.ts` delegate,
// mirroring `scripts/build-bin.ts`.
const CLI_BUNDLE_ENTRY = path.join(repoRoot, "packages", "cli", "src", "cli.ts");

export type BundleSpec = Readonly<{
  entry: string;
  outfile: string;
  external: readonly string[];
  /** Compile an executable with these `bun build` flags instead of a Node bundle. */
  compile?: readonly string[];
}>;

// The executable `pnpm build:bin` ships, built with the same flags: every
// spawned CLI (`cliCommand()`) is the CLI users run.
const CLI_BINARY: BundleSpec = { entry: CLI_BUNDLE_ENTRY, outfile: CLI_BINARY_PATH, external: [], compile: BUN_COMPILE_FLAGS };

// The proxy under test: the compiled Bun build (spec VM-T-7), with the flags
// `packages/proxy/Dockerfile` compiles the shipped `runfree-proxy` with (no
// bytecode) plus an inline source map for stack traces. Everything is bundled,
// mockttp included, as in the shipped binary: the adapter binds mockttp's
// internals through static imports, so there is one instance.
const PROXY_TEST_BINARY: BundleSpec = {
  entry: PROXY_TEST_ENTRY_SOURCE,
  outfile: PROXY_TEST_BINARY_PATH,
  external: [],
  compile: ["--compile", "--sourcemap=inline"],
};

/** What the ordinary (non-Docker) suite spawns. */
export const UNIT_BUNDLES: readonly BundleSpec[] = [
  CLI_BINARY,
  PROXY_TEST_BINARY,
  // Each credential watcher cancellation case boots it twice (session parent
  // and watcher); through tsx that was most of the case's time.
  { entry: CREDENTIAL_WATCH_HARNESS_ENTRY_SOURCE, outfile: CREDENTIAL_WATCH_HARNESS_BUNDLE_PATH, external: [] },
];

/**
 * What the live runtime tranches spawn: the CLI (every `fixture.runfree` call)
 * and the two session-admission runners each tranche invokes per case. A live
 * run makes well over a hundred such spawns, so the ~1.5s tsx boot per spawn
 * was minutes of pure interpreter startup per `make test-runtime`.
 */
export const LIVE_BUNDLES: readonly BundleSpec[] = [
  CLI_BINARY,
  { entry: SESSION_ADMISSION_CRASH_ENTRY_SOURCE, outfile: SESSION_ADMISSION_CRASH_BUNDLE_PATH, external: [], compile: BUN_COMPILE_FLAGS },
  { entry: SESSION_ADMISSION_MATRIX_ENTRY_SOURCE, outfile: SESSION_ADMISSION_MATRIX_BUNDLE_PATH, external: [] },
];

const BUNW_PATH = path.join(repoRoot, "bunw");

export type BunResolution = Readonly<{ bun: string }> | Readonly<{ unavailable: string }>;

/** The declared Bun, through `bunw --print-bin-dir`; never the PATH Bun. */
export function resolveDeclaredBun(bunw: string = BUNW_PATH): BunResolution {
  const probe = childProcess.spawnSync(bunw, ["--print-bin-dir"], { encoding: "utf8" });
  const binDir = probe.stdout?.trim() ?? "";
  if (!probe.error && probe.status === 0 && binDir !== "") return { bun: path.join(binDir, "bun") };
  const firstLine = probe.stderr?.split("\n").find((line) => line.trim() !== "");
  return { unavailable: firstLine?.trim() ?? String(probe.error ?? `exit ${probe.status}`) };
}

/** The side file Bun writes a bundle's source map to. */
function sourceMapPath(outfile: string): string {
  return `${outfile}.map`;
}

function compileBinary(bun: string, entry: string, outfile: string, flags: readonly string[]): void {
  fs.mkdirSync(path.dirname(outfile), { recursive: true });
  // Staged and renamed into place, like a bundle. The staged executable keeps
  // its final basename, because Bun embeds that name.
  const staging = `${outfile}.building-${process.pid}`;
  const stagedBinary = path.join(staging, path.basename(outfile));
  fs.mkdirSync(staging, { recursive: true });
  const result = childProcess.spawnSync(bun, ["build", entry, ...flags, `--outfile=${stagedBinary}`], {
    cwd: repoRoot,
    encoding: "utf8",
  });
  if (result.error || result.status !== 0 || !fs.existsSync(stagedBinary)) {
    fs.rmSync(staging, { recursive: true, force: true });
    throw new Error(
      `test bundle build failed for ${path.relative(repoRoot, entry)}:\n${result.stderr ?? String(result.error)}`,
    );
  }
  fs.renameSync(stagedBinary, outfile);
  fs.rmSync(staging, { recursive: true, force: true });
}

function buildBundle(bun: string, entry: string, outfile: string, external: readonly string[]): void {
  fs.mkdirSync(path.dirname(outfile), { recursive: true });
  // Build under temporary names and rename into place: a concurrently running
  // Vitest invocation spawning the bundle must see the previous complete file
  // or the new one, never a partial write.
  const staging = `${outfile}.building-${process.pid}`;
  const stagedBundle = path.join(staging, path.basename(outfile));
  const result = childProcess.spawnSync(
    bun,
    [
      "build",
      entry,
      "--target=node",
      "--packages=bundle",
      ...external.map((pattern) => `--external=${pattern}`),
      // A side file, not inline. Node reads and scans the whole bundle on
      // every start, and an inline map triples the CLI bundle (4 MB of code,
      // 10 MB of map): measured, 182 ms per start inline against 100 ms
      // linked. Node opens the map only when it prints a stack trace.
      "--sourcemap=linked",
      `--outdir=${staging}`,
      `--entry-naming=${path.basename(outfile)}`,
    ],
    { cwd: repoRoot, encoding: "utf8" },
  );
  if (result.error || result.status !== 0 || !fs.existsSync(stagedBundle)) {
    fs.rmSync(staging, { recursive: true, force: true });
    // The declared Bun is present but cannot bundle the entry. Fail the run
    // instead of silently falling back: the release binary is built the same
    // way, so this is a real breakage worth surfacing here.
    throw new Error(
      `test bundle build failed for ${path.relative(repoRoot, entry)}:\n${result.stderr ?? String(result.error)}`,
    );
  }
  // The map first: a start between the two renames then pairs the previous
  // bundle with the new map (a wrong line in a stack trace at worst), never a
  // bundle with no map.
  if (fs.existsSync(sourceMapPath(stagedBundle))) fs.renameSync(sourceMapPath(stagedBundle), sourceMapPath(outfile));
  fs.renameSync(stagedBundle, outfile);
  fs.rmSync(staging, { recursive: true, force: true });
}

export function buildAll(bundles: readonly BundleSpec[], bunw: string = BUNW_PATH): void {
  const resolution = resolveDeclaredBun(bunw);
  if ("unavailable" in resolution) {
    // Never leave a stale bundle behind for the harnesses to prefer over
    // current sources.
    for (const { outfile } of bundles) {
      fs.rmSync(outfile, { force: true });
      fs.rmSync(sourceMapPath(outfile), { force: true });
    }
    process.stderr.write(
      `test bundles: ./bunw could not provide the declared Bun (${resolution.unavailable}); subprocess tests will spawn through tsx (slower)\n`,
    );
    return;
  }
  for (const { entry, outfile, external, compile } of bundles) {
    if (compile) compileBinary(resolution.bun, entry, outfile, compile);
    else buildBundle(resolution.bun, entry, outfile, external);
  }
}

const builtThisInvocation = new Set<string>();

/**
 * A globalSetup that builds one bundle list once per Vitest invocation.
 *
 * More than one project may declare the same setup (the bundles are built
 * once, not once per project), and the unit and live setups share the CLI
 * bundle: a second setup in the same invocation rebuilds only what its own
 * list adds.
 */
export function createBundleSetup(bundles: readonly BundleSpec[]): (project: TestProject) => void {
  return (project: TestProject): void => {
    // The suites spawn the 10-15 MB bundles hundreds of times. Node's compile
    // cache takes about a quarter off each start; workers and the children
    // that inherit their environment pick it up from here. Keyed by file
    // content, so a rebuilt bundle never reads a stale entry.
    process.env.NODE_COMPILE_CACHE ??= path.join(os.tmpdir(), "runfree-test-compile-cache");
    buildOnce(bundles);
    // Watch mode: sources change between reruns, so rebuild before each one.
    project.onTestsRerun(async () => {
      for (const { outfile } of bundles) builtThisInvocation.delete(outfile);
      buildOnce(bundles);
    });
  };
}

function buildOnce(bundles: readonly BundleSpec[]): void {
  const pending = bundles.filter(({ outfile }) => !builtThisInvocation.has(outfile));
  if (pending.length === 0) return;
  buildAll(pending);
  for (const { outfile } of pending) builtThisInvocation.add(outfile);
}

export default createBundleSetup(UNIT_BUNDLES);
