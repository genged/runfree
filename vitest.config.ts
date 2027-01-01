import { defineConfig, type TestProjectConfiguration } from "vitest/config";

import { LIVE_RUNTIME_PROJECT, selectLiveProjects } from "./tests/runtime/live/backends.ts";
import { LIVE_RECORD_ENV, liveMarksPlugin } from "./scripts/live-impact/vitest-recording.ts";
import { moduleReplacingTestFiles } from "./tests/support/module-replacing-tests.ts";
import { CORE_LIVE_FILES, MIXED_LIVE_FILES, selectedLiveTier } from "./tests/runtime/live/tiers.ts";
import {
  describeMemoryLimit,
  LIVE_RUNTIME_WORKERS_ENV,
  liveRuntimeWorkers,
  readDockerMemoryBytes,
} from "./tests/runtime/live/workers.ts";

// These files mutate shared repo state (dist/runtime/**, runtime-inputs.lock.json,
// embedded-assets.generated.ts, packages/*/dist), so they must not run while any
// other test file is running. They live in a separate project that runs after the
// parallel group, one file at a time.
const repoMutatingTests = [
  "scripts/build-runtime.test.ts",
  "scripts/update-runtime-input-lock.test.ts",
];

// The parallel group runs its files in one module cache per worker: each
// worker loads a product module once, not once per test file. Loading the same
// modules again for every one of ~350 files took about a fifth of the run
// (measured on two cores: 52 s of imports, 10 s shared). Files still run one
// at a time inside a worker, each with its own hooks and its own tests.
//
// A file that replaces a module (`vi.mock`, `vi.doMock`) cannot share: the
// fake would stay loaded for the files after it. Those files run in a second
// project, each with a module cache of its own, as every file did before. The
// split is read from the sources (`tests/support/module-replacing-tests.ts`).
//
// `RUNFREE_TEST_ISOLATE=1` gives every file its own module cache again. CI
// sets it: a file that passes only because an earlier file left something
// loaded fails there. `make test-unit-isolated` is the same run by hand.
const moduleReplacingTests = moduleReplacingTestFiles(import.meta.dirname);
const isolateEveryFile = process.env.RUNFREE_TEST_ISOLATE === "1";

// One worker per core for the two parallel projects (they share a sequence
// group, so Vitest requires the same count; it runs groups one after another,
// never side by side, so a slower one-worker group cannot overlap them).
//
// Half the cores was the setting while subprocess spawns booted through tsx
// (~1.5 s of CPU each) and threads, not forks, ran the files: a worker per
// core then starved spawned children past their timing bounds. With prebuilt
// bundles the suite no longer fills a core per worker. Measured on two cores
// (2026-12-14): at one worker the CPU averaged 43% busy and a core sat idle in
// 63% of one-second samples, mostly while files waited on child processes
// and timers; two workers averaged 70% busy and cut the run from 291 s to
// 171 s, with no failure in four plain runs and one RUNFREE_TEST_ISOLATE=1
// run. Each worker adds about 250 MB at peak, with its proxies.
const PARALLEL_WORKERS = "100%";

// The installable-cli files run the CLI inside their worker
// (tests/support/in-process-cli.ts) and spawn the prebuilt bundle only where
// a real process is the point, so they run in the parallel group.

// The one file that spawns the real bin/runfree.js wrapper (node → the
// declared Bun running the CLI's TypeScript, or tsx without it; ~1.5s per
// spawn through tsx uncontended and far worse under 12-way CPU
// oversubscription — a single spawn was observed at 24s inside the parallel
// group, brushing the 30s hang backstop). It runs after the parallel group,
// where its handful of spawns take seconds. It does not overlap the
// repo-serial project: each groupOrder is its own sequence group, so
// bin-wrapper (1) finishes before repo-serial (2) starts.
const UNIT_ENV = {
  // The unit fakes answer one `docker` process per call; a long-lived client
  // to them never gets an answer. `docker-link.test.ts` turns the link on
  // against a fake that speaks its protocols, and the live suite runs it for real.
  RUNFREE_DOCKER_LINK: "0",
} as const;

const binWrapperTests = ["scripts/installable-cli-wrapper.test.ts"];

// Live tranches start Docker, take minutes, and must never run inside the
// ordinary suite. The project that owns them exists only when a backend is
// named or the command line selects it (`liveRuntimeSelectedByArgv`), so
// `pnpm test` cannot pick them up even by accident, and they are excluded
// from the parallel project's `**/*.test.ts` glob regardless.
const liveRuntimeTests = ["tests/runtime/**/*.live.test.ts"];

// The VM live suite (`make test-runtime-vm`, VM runtime plan WP1.6) boots
// real KVM guests. Like the live tranches, its project exists only when the
// command line names it, so `pnpm test` never runs it.
const VM_RUNTIME_PROJECT = "runtime-vm";
const vmRuntimeTests = ["tests/runtime/vm/**/*.vm.test.ts"];
// Its macOS half (plan phase M, M1; `make test-runtime-vm-mac`): on a Mac the
// same project runs these files instead, against a darwin-arm64 parts folder;
// tests/runtime/vm/mac/coverage.ts names why each Linux file is not one of them.
// One file for both hosts: the CLI-level files (cli-live.ts holds the few host differences)
// and the files written against host-fixture.ts. tests/runtime/vm/mac/coverage.ts
// SAME_FILE_ON_MAC names each one, and its test fails when the two lists differ.
const vmBothHostsTests = ["tests/runtime/vm/cli-*.vm.test.ts", "tests/runtime/vm/mux.vm.test.ts"];
const vmMacTests = ["tests/runtime/vm/mac/**/*.vm-mac.test.ts", ...vmBothHostsTests];
// RUNFREE_TEST_VM_SUITE_HOST=darwin globs the Mac files on any host: the test
// inventory (scripts/check-test-inventory.ts) checks both halves from Linux.
const vmProjectTests = (process.env.RUNFREE_TEST_VM_SUITE_HOST ?? process.platform) === "darwin" ? vmMacTests : vmRuntimeTests;
const projectSelected = (name: string): boolean => process.argv.slice(2).some((arg, index, args) => arg === `--project=${name}` || (arg === "--project" && args[index + 1] === name));
const vmRuntimeSelected = projectSelected(VM_RUNTIME_PROJECT);

// The VM measurement benches (`make bench-vm`, VM runtime plan WP7.3): they
// record numbers (spec O2, O3), not pass/fail proofs, take minutes each and
// boot real guests, so they are their own opt-in project, never part of
// `pnpm test` or `make test-runtime-vm`.
const BENCH_VM_PROJECT = "bench-vm";
const benchVmTests = ["tests/runtime/vm/bench/**/*.bench.test.ts"];
const benchVmSelected = projectSelected(BENCH_VM_PROJECT);

// Every project runs on the pinned Git, never the host's
// (tests/support/pinned-git.ts). Declared per project like the bundle setups;
// it is idempotent, so running once per project costs a version check.
const pinnedGitSetup = "tests/support/pinned-git.ts";
const cliE2eTests = ["e2e/**/*.test.ts"];
const cliE2eLiveTests = ["e2e/**/*.live.test.ts"];
// How many live files run at once, before the Docker memory cap
// (`tests/runtime/live/workers.ts`).
// Four, not the eight the daemon's networks allow (each file holds three
// Docker networks; Docker's default address pools give out about thirty).
// Memory is not the limit either; the cap handles that. The first full run at
// eight on Docker Desktop (2026-12-16) failed 9 cases, mostly because the
// 12 s MCP OAuth callback budget, the headless 30 s run timeout, and lifecycle
// lock waits ran out under Docker contention. Set TEST_RUNTIME_WORKERS to
// try more on a host that keeps up.
const DEFAULT_LIVE_RUNTIME_WORKERS = 4;

// Which live files the selected tier runs (`tests/runtime/live/tiers.ts`).
// Core: the core files plus the mixed files, whose extended cases skip.
// Extended: every live file except the core-only ones.
const liveRuntimeTier = selectedLiveTier();
const liveRuntimeInclude = liveRuntimeTier === "core"
  ? [...CORE_LIVE_FILES, ...MIXED_LIVE_FILES]
  : liveRuntimeTests;
const liveRuntimeTierExclude: string[] = liveRuntimeTier === "extended" ? [...CORE_LIVE_FILES] : [];

// The live suite runs on Docker Desktop and on native Docker Engine on Linux;
// `tests/runtime/live/backends.ts` holds the labels, the host default
// (docker-engine on Linux, docker-desktop elsewhere), and which live projects
// an invocation registers. The admission matrix checks the label against the
// daemon's own identity, so a wrong default fails, not passes.
const {
  backend: liveRuntimeBackend,
  runtimeLive: liveRuntimeEnabled,
  cliE2e: cliE2eEnabled,
  cliE2eLive: cliE2eLiveEnabled,
} = selectLiveProjects(process.env, process.argv.slice(2), process.platform);

// Only a run that registers the live project asks Docker for its memory.
function selectedLiveRuntimeWorkers(): number {
  if (!liveRuntimeEnabled) return 1;
  const selected = liveRuntimeWorkers({
    configured: process.env[LIVE_RUNTIME_WORKERS_ENV],
    tierDefault: DEFAULT_LIVE_RUNTIME_WORKERS,
    dockerMemoryBytes: readDockerMemoryBytes,
  });
  const note = describeMemoryLimit(selected);
  if (note) console.warn(note);
  // Every worker fork loads this config again; inheriting the count keeps
  // them from each asking Docker and repeating the note.
  process.env[LIVE_RUNTIME_WORKERS_ENV] = String(selected.workers);
  return selected.workers;
}

const commonExclude = [
  ...liveRuntimeTests,
  ...vmRuntimeTests,
  ...vmMacTests,
  ...benchVmTests,
  ...cliE2eTests,
  "projects/**",
  // Maintainer-only and gitignored; it has its own local/scripts/vitest.config.ts.
  "local/**",
  ".worktrees/**",
  // Stryker's sandbox (`make test-mutation`): a gitignored copy of the checkout.
  ".stryker-tmp/**",
  // Claude Code agent worktrees: full checkouts of other branches.
  ".claude/worktrees/**",
  // Gitignored Pi extensions, whose installed packages ship their own tests.
  ".pi/**",
  ".pnpm-store/**",
  "proxy/node_modules/**",
  "packages/**/node_modules/**",
  "node_modules/**",
];

// Set by `scripts/live-impact.ts`: the run also records which functions each
// live file runs. A process per file, so none hides behind another's.
const liveRecordFolder = process.env[LIVE_RECORD_ENV];

const liveRuntimeProject: TestProjectConfiguration = {
  extends: true,
  ...(liveRecordFolder ? { plugins: [liveMarksPlugin(import.meta.dirname, liveRecordFolder)] } : {}),
  test: {
    name: LIVE_RUNTIME_PROJECT,
    include: liveRuntimeInclude,
    // The tranches assert the backend themselves; hand them the defaulted one.
    env: { TEST_RUNTIME_BACKEND: liveRuntimeBackend },
    exclude: [...commonExclude.filter((pattern) => !liveRuntimeTests.includes(pattern)), ...liveRuntimeTierExclude],
    // Forks, not threads: a live tranche spawns Docker work and must be
    // killable as a process.
    //
    // Files run up to eight at a time by default. Each file owns a separate Compose
    // project with its own networks and its own project-hash-derived callback
    // port, so concurrent files do not share runtime state; what they share is
    // the daemon. The original one-at-a-time setting cited address-pool
    // exhaustion, but that hazard is *leaked* networks accumulating across runs
    // (`tests/runtime/reclaim-sandbox-runtimes.sh`), not concurrent ones —
    // eight files hold twenty-four networks against Docker's default pools.
    //
    // More than one because the first parallel run (Docker Desktop,
    // 2026-09-21) measured no contention penalty at all: `attached: peer lock
    // observation` took 35,828 ms beside two other live files, against
    // 35,627 ms in the serial run of 2026-09-11, and `preparation across lease
    // expiry` 55,159 ms against 54,074 ms. Wall clock was 606 s for 1,371 s of
    // work. Concurrency is not what these phases are waiting on. Vitest
    // starts the files that took longest in the last run first (its results
    // cache; by file size on a first run), so the wall clock tends to the
    // longest single file.
    //
    // The real limits are host memory (a 2026-09-06 run was killed by memory
    // pressure even at one worker) and the ~1-in-1000 chance that two generated
    // project roots hash to the same MCP callback port. The default is capped
    // by the Docker daemon's memory; a host loaded by other work still needs
    // `TEST_RUNTIME_WORKERS=1`, because the cap reads total memory, not free.
    pool: "forks",
    maxWorkers: selectedLiveRuntimeWorkers(),
    isolate: liveRecordFolder !== undefined,
    ...(liveRecordFolder ? { setupFiles: ["scripts/live-impact/vitest-setup.ts"] } : {}),
    // A hang backstop far above any healthy tranche, not a budget. The tranches
    // bound their own live work; this only stops a run that has already lost
    // its way from hanging forever.
    testTimeout: 20 * 60_000,
    hookTimeout: 40 * 60_000,
    // Prebuilds the CLI and session-admission runner bundles the fixture and
    // tranches spawn (tests/support/build-live-bundles.ts); without them each
    // of the run's 100+ spawns boots through tsx at ~1.5s.
    globalSetup: [pinnedGitSetup, "tests/support/build-live-bundles.ts"],
    sequence: { groupOrder: 3 },
  },
};

const vmRuntimeProject: TestProjectConfiguration = {
  extends: true,
  test: {
    name: VM_RUNTIME_PROJECT,
    include: vmProjectTests,
    // Neither host's VM globs exclude here: `include` alone picks this host's files (the two overlap on the CLI files).
    exclude: commonExclude.filter((pattern) => !vmRuntimeTests.includes(pattern) && !vmMacTests.includes(pattern)),
    // One file at a time: each file boots 2 GiB guests (VM-AG-10), and the
    // leak check after each file must not see a sibling file's helpers.
    pool: "forks",
    maxWorkers: 1,
    fileParallelism: false,
    isolate: true,
    // Hang backstops only; every wait in the fixture has its own deadline.
    testTimeout: 5 * 60_000,
    hookTimeout: 5 * 60_000,
    sequence: { groupOrder: 6 },
  },
};

const benchVmProject: TestProjectConfiguration = {
  extends: true,
  test: {
    name: BENCH_VM_PROJECT,
    include: benchVmTests,
    exclude: commonExclude.filter((pattern) => !benchVmTests.includes(pattern)),
    // One file at a time, one test at a time: a measurement beside another
    // measures the contention, not the system.
    pool: "forks",
    maxWorkers: 1,
    fileParallelism: false,
    isolate: true,
    testTimeout: 30 * 60_000,
    hookTimeout: 30 * 60_000,
    sequence: { groupOrder: 7 },
  },
};

const cliE2eProject: TestProjectConfiguration = {
  extends: true,
  test: {
    name: "cli-e2e",
    include: cliE2eTests,
    exclude: [...commonExclude.filter((pattern) => !cliE2eTests.includes(pattern)), ...cliE2eLiveTests],
    globalSetup: [pinnedGitSetup],
    setupFiles: ["e2e/support/setup.ts"],
    sequence: { groupOrder: 4 },
  },
};

const cliE2eLiveProject: TestProjectConfiguration = {
  extends: true,
  test: {
    name: "cli-e2e-live",
    include: cliE2eLiveTests,
    exclude: commonExclude.filter((pattern) => !cliE2eTests.includes(pattern)),
    env: { TEST_RUNTIME_BACKEND: liveRuntimeBackend },
    globalSetup: [pinnedGitSetup],
    setupFiles: ["e2e/support/setup.ts"],
    pool: "forks",
    maxWorkers: 1,
    isolate: false,
    testTimeout: 40 * 60_000,
    hookTimeout: 40 * 60_000,
    sequence: { groupOrder: 5 },
  },
};

export default defineConfig({
  test: {
    // Forks, not threads: threads share one process, so a fork from any other
    // file inherits a fake executable this file is still writing, and its
    // spawn fails with ETXTBSY until that child execs.
    pool: "forks",
    globals: false,
    // Subprocess-spawning tests slow down under parallel worker contention;
    // the timeout is a hang backstop, not a performance budget.
    testTimeout: 30_000,
    ...(cliE2eEnabled ? { reporters: ["default", "./e2e/support/reporter.ts"] } : {}),
    projects: [
      {
        extends: true,
        test: {
          name: "parallel", env: UNIT_ENV,
          include: ["**/*.test.ts"],
          exclude: [...commonExclude, ...repoMutatingTests, ...binWrapperTests, ...moduleReplacingTests],
          isolate: isolateEveryFile,
          // Gives each file the clean process-wide product state a module
          // cache of its own gave it.
          setupFiles: ["tests/support/shared-worker-setup.ts", "tests/support/agent-user-setup.ts"],
          // Prebuilds the CLI and proxy-server bundles the spawn harnesses run
          // (tests/support/prebuilt-entry.ts). Historically the raw tsx spawns
          // took ~1.5s each, and the installable-cli files had to run
          // single-file after the parallel group because those spawns starved
          // their worker RPC heartbeat under CPU oversubscription; prebuilt
          // spawns (~0.2s) removed that cost. The setup is declared per
          // project (not on the inherited root config, which would run it once
          // per project) and builds once per invocation, so another project
          // may declare it too.
          globalSetup: [pinnedGitSetup, "tests/support/build-test-bundles.ts"],
          // See PARALLEL_WORKERS for how many and why.
          maxWorkers: PARALLEL_WORKERS,
          sequence: { groupOrder: 0 },
        },
      },
      ...(moduleReplacingTests.length > 0
        ? [{
          extends: true as const,
          test: {
            name: "parallel-isolated", env: UNIT_ENV,
            setupFiles: ["tests/support/agent-user-setup.ts"],
            include: moduleReplacingTests,
            exclude: [...commonExclude, ...repoMutatingTests, ...binWrapperTests],
            // Same bundles and same sequence group as `parallel`: the two
            // projects share the workers, and the setup builds once.
            globalSetup: [pinnedGitSetup, "tests/support/build-test-bundles.ts"],
            maxWorkers: PARALLEL_WORKERS,
            sequence: { groupOrder: 0 },
          },
        }]
        : []),
      {
        extends: true,
        test: {
          name: "bin-wrapper", env: UNIT_ENV,
          setupFiles: ["tests/support/agent-user-setup.ts"],
          include: binWrapperTests,
          globalSetup: [pinnedGitSetup],
          sequence: { groupOrder: 1 },
        },
      },
      {
        extends: true,
        test: {
          name: "repo-serial", env: UNIT_ENV,
          setupFiles: ["tests/support/agent-user-setup.ts"],
          include: repoMutatingTests,
          globalSetup: [pinnedGitSetup],
          maxWorkers: 1,
          isolate: false,
          sequence: { groupOrder: 2 },
        },
      },
      ...(liveRuntimeEnabled ? [liveRuntimeProject] : []),
      ...(vmRuntimeSelected ? [vmRuntimeProject] : []),
      ...(benchVmSelected ? [benchVmProject] : []),
      ...(cliE2eEnabled ? [cliE2eProject] : []),
      ...(cliE2eLiveEnabled ? [cliE2eLiveProject] : []),
    ],
    coverage: {
      provider: "v8",
      reporter: ["text", "html", "lcov"],
      reportsDirectory: "coverage",
      include: ["src/**/*.ts", "packages/**/*.ts", "scripts/**/*.ts"],
      exclude: [
        "**/*.test.ts",
        "**/*.test-harness.ts",
        "packages/cli/src/embedded-assets.generated.ts",
        "projects/**",
        ".worktrees/**",
        ".claude/worktrees/**",
        ".pnpm-store/**",
        "proxy/node_modules/**",
        "packages/**/node_modules/**",
        "packages/**/dist/**",
        "node_modules/**",
      ],
    },
  },
});
