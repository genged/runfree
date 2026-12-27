#!/usr/bin/env node

// Runs only the live tests a change can affect (`make test-runtime-changed`).
//
//   scripts/live-impact.ts          run the affected live tests and record them
//   scripts/live-impact.ts --plan   print them with the reason, run nothing
//   scripts/live-impact.ts --all    run and record every live test
//
// Each passing live test leaves a record of the functions it ran, in every
// process it started, and of the other inputs it depends on. A test runs again
// when one of those changed since that pass. Contents are compared, not
// commits, so uncommitted work counts and a switch of branch needs nothing.
//
// This is for daily work. It runs a build with recording added, so it is not
// evidence for `make test-runtime-core` or `make test-runtime`.

import childProcess from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { defaultLiveRuntimeBackend, isLiveRuntimeBackend, LIVE_RUNTIME_PROJECT } from "../tests/runtime/live/backends.ts";
import { type LiveInputs, readLiveInputs } from "./live-impact/inputs.ts";
import { loadRecording, recordingPath, recordTest, type Recording, saveRecording, selectTests, type Selection } from "./live-impact/recording.ts";
import { functionsFile, LIVE_RECORD_ENV, marksFile } from "./live-impact/vitest-recording.ts";

const root = path.resolve(fileURLToPath(new URL("..", import.meta.url)));

const shortName = (test: string): string => path.basename(test, ".live.test.ts");

export function describePlan(selected: readonly Selection[], total: number): string {
  if (selected.length === 0) return `live tests: none of ${total} affected`;
  const lines = [`live tests: ${selected.length} of ${total} affected`];
  // Tests selected for the same reasons read as one line.
  const groups = new Map<string, string[]>();
  for (const { test, reasons } of selected) {
    const shown = `${reasons.slice(0, 3).join(", ")}${reasons.length > 3 ? `, and ${reasons.length - 3} more` : ""}`;
    groups.set(shown, [...groups.get(shown) ?? [], shortName(test)]);
  }
  for (const [reason, tests] of groups) lines.push(`  ${tests.length === total ? "all" : tests.join(", ")}`, `    changed: ${reason}`);
  return lines.join("\n");
}

type VitestReport = Readonly<{ testResults: ReadonlyArray<Readonly<{ name: string; status: string; assertionResults: ReadonlyArray<Readonly<{ status: string }>> }>> }>;

/** The live tests whose every case passed or was skipped by its own condition, and whether any case ran. */
export function passedTests(report: VitestReport, repo: string): ReadonlyMap<string, boolean> {
  return new Map(report.testResults
    .filter((file) => file.status === "passed" && file.assertionResults.every((result) => result.status !== "failed"))
    .map((file) => [path.relative(repo, file.name), file.assertionResults.some((result) => result.status === "passed")]));
}

// Every live test starts the CLI. One that did not record its entry ran some
// other build, and its record would skip it for changes that affect it.
const CLI_ENTRY = "packages/cli/src/cli.ts/main";

/** Why a passing test's marks cannot be trusted, or undefined. */
export function recordingGap(ran: ReadonlySet<string>, anyCaseRan: boolean): string | undefined {
  return anyCaseRan && !ran.has(CLI_ENTRY) ? "its recording does not show the CLI running" : undefined;
}

const fingerprint = (inputs: LiveInputs): string => crypto.createHash("sha256").update(JSON.stringify([
  [...inputs.units.values()].map((unit) => [unit.id, unit.hash]), [...inputs.shared], [...inputs.tests].map(([test, sources]) => [test, [...sources]]),
])).digest("hex");

// The compiler and the code units take a few hundred megabytes, which a small
// host needs for the tests. So planning and recording are processes of their
// own, and only this small one stays while the tests run.
type Plan = Readonly<{ selected: readonly string[]; fingerprint: string }>;

function plan(folder: string, store: string, all: boolean): void {
  const inputs = readLiveInputs(root);
  const selected = all
    ? [...inputs.tests.keys()].map((test): Selection => ({ test, reasons: ["--all"] }))
    : selectTests(inputs, loadRecording(store));
  console.log(describePlan(selected, inputs.tests.size));
  fs.writeFileSync(functionsFile(folder), JSON.stringify([...inputs.units.values()].filter((unit) => unit.kind === "function").map((unit) => unit.id)));
  fs.writeFileSync(path.join(folder, "plan.json"), JSON.stringify({ selected: selected.map(({ test }) => test), fingerprint: fingerprint(inputs) } satisfies Plan));
}

function record(folder: string, store: string): void {
  const planned = JSON.parse(fs.readFileSync(path.join(folder, "plan.json"), "utf8")) as Plan;
  const inputs = readLiveInputs(root);
  if (fingerprint(inputs) !== planned.fingerprint) {
    console.error("live tests: a source changed during the run, so nothing was recorded");
    return;
  }
  const functions = JSON.parse(fs.readFileSync(functionsFile(folder), "utf8")) as string[];
  const passed = passedTests(JSON.parse(fs.readFileSync(path.join(folder, "report.json"), "utf8")) as VitestReport, root);
  const now = new Date().toISOString();
  const records = [...passed].flatMap(([test, anyCaseRan]) => {
    const marks = marksFile(folder, test);
    const ran = new Set(fs.existsSync(marks) ? fs.readFileSync(marks, "utf8").split("\n").filter(Boolean).map((line) => functions[Number(line)] as string) : []);
    const gap = recordingGap(ran, anyCaseRan);
    if (gap) console.error(`live tests: ${shortName(test)} was not recorded: ${gap}`);
    return gap ? [] : [[test, recordTest(inputs, test, ran, now)] as const];
  });
  // Another worktree may have recorded other tests meanwhile.
  const latest: Recording = loadRecording(store);
  saveRecording(store, { ...latest, tests: { ...latest.tests, ...Object.fromEntries(records) } });
  console.log(`live tests: recorded ${records.length} of ${planned.selected.length} run`);
}

function main(argv: readonly string[]): number {
  const unknown = argv.filter((arg) => arg !== "--plan" && arg !== "--all");
  if (unknown.length > 0) {
    console.error(`unknown argument: ${unknown.join(" ")}\nusage: live-impact.ts [--plan | --all]`);
    return 64;
  }
  const backend = process.env.TEST_RUNTIME_BACKEND || defaultLiveRuntimeBackend(process.platform);
  if (!isLiveRuntimeBackend(backend)) {
    console.error(`TEST_RUNTIME_BACKEND must be docker-desktop or docker-engine, got ${backend}`);
    return 64;
  }
  const store = recordingPath(backend);
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-live-record-"));
  const step = (...args: string[]): number => childProcess.spawnSync(process.execPath, [...process.execArgv, fileURLToPath(import.meta.url), ...args], { cwd: root, stdio: "inherit" }).status ?? 1;
  try {
    const planned = step(PLAN_STEP, folder, store, String(argv.includes("--all")));
    if (planned !== 0) return planned;
    const { selected } = JSON.parse(fs.readFileSync(path.join(folder, "plan.json"), "utf8")) as Plan;
    if (argv.includes("--plan") || selected.length === 0) return 0;
    // A tier would skip cases and record too little.
    const { TEST_RUNTIME_TIER: _tier, ...env } = process.env;
    const run = childProcess.spawnSync("pnpm", [
      "exec", "vitest", "run", "--project", LIVE_RUNTIME_PROJECT, "--reporter=default", "--reporter=json",
      `--outputFile.json=${path.join(folder, "report.json")}`, ...selected,
    ], { cwd: root, stdio: "inherit", env: { ...env, TEST_RUNTIME_BACKEND: backend, [LIVE_RECORD_ENV]: folder } });
    if (!fs.existsSync(path.join(folder, "report.json"))) return run.status || 1;
    const recorded = step(RECORD_STEP, folder, store);
    return run.status || recorded;
  } finally {
    fs.rmSync(folder, { recursive: true, force: true });
  }
}

const PLAN_STEP = "plan-step";
const RECORD_STEP = "record-step";

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [step, ...args] = process.argv.slice(2);
  if (step === PLAN_STEP) plan(args[0] as string, args[1] as string, args[2] === "true");
  else if (step === RECORD_STEP) record(args[0] as string, args[1] as string);
  else process.exitCode = main(process.argv.slice(2));
}
