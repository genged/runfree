// The record of what each live test ran, and the choice it allows.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import type { CodeUnit } from "./code-units.ts";
import type { LiveInputs } from "./inputs.ts";

const RECORDING_VERSION = 1;

/** What one live test depended on when it last passed. */
export type TestRecord = Readonly<{
  recordedAt: string;
  /** `unit id -> hash`: the functions it ran and the bindings those name. */
  units: Readonly<Record<string, string>>;
  sources: Readonly<Record<string, string>>;
  shared: Readonly<Record<string, string>>;
}>;

export type Recording = Readonly<{ version: typeof RECORDING_VERSION; tests: Readonly<Record<string, TestRecord>> }>;

export const EMPTY_RECORDING: Recording = Object.freeze({ version: RECORDING_VERSION, tests: Object.freeze({}) });

/**
 * One file per backend in the developer cache, beside the pinned Bun and Git:
 * every worktree on the machine shares it, and it is never committed. A
 * Docker Desktop result says nothing about Docker Engine.
 */
export function recordingPath(backend: string, env: NodeJS.ProcessEnv = process.env): string {
  const cache = env.XDG_CACHE_HOME || path.join(env.HOME || os.homedir(), ".cache");
  return path.join(cache, "runfree-dev", "live-impact", `${backend}-${process.arch}.json`);
}

/** The stored recording; anything unreadable or of another version reads as empty, which selects every test. */
export function loadRecording(file: string): Recording {
  try {
    const parsed = JSON.parse(fs.readFileSync(file, "utf8")) as Recording;
    if (parsed.version === RECORDING_VERSION && parsed.tests && typeof parsed.tests === "object") return parsed;
  } catch { /* absent or damaged */ }
  return EMPTY_RECORDING;
}

export function saveRecording(file: string, recording: Recording): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const staged = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(staged, JSON.stringify(recording));
  fs.renameSync(staged, file);
}

/** The record of a test that just passed, from the functions it ran. */
export function recordTest(inputs: LiveInputs, test: string, ran: Iterable<string>, recordedAt: string): TestRecord {
  const units: Record<string, string> = {};
  const byFile = new Map<string, CodeUnit[]>();
  for (const unit of inputs.units.values()) {
    // A statement that runs on load runs for every test that starts the CLI.
    if (unit.kind === "effect") units[unit.id] = unit.hash;
    if (unit.kind === "binding") {
      const file = unit.id.slice(0, unit.id.indexOf("#"));
      byFile.set(file, [...byFile.get(file) ?? [], unit]);
    }
  }
  const queue = [...ran, ...Object.keys(units)];
  const followed = new Set<string>();
  for (let id = queue.pop(); id !== undefined; id = queue.pop()) {
    if (followed.has(id)) continue;
    followed.add(id);
    const unit = inputs.units.get(id);
    if (!unit) throw new Error(`the recording names a function this checkout does not have: ${id}`);
    units[id] = unit.hash;
    for (const { file, name } of unit.uses) {
      const bindings = byFile.get(file) ?? [];
      const declaring = bindings.filter((binding) => name === "*" || binding.declares.includes(name));
      // A local variable, a global, or a function, which counts when it runs.
      // From another module, a name that is neither function nor binding
      // comes through a form this does not follow: take all of that module.
      const missed = declaring.length === 0 && file !== `${id.split(/\.ts[/#]/u)[0]}.ts` && !inputs.units.has(`${file}/${name}`);
      queue.push(...(missed ? bindings : declaring).map((binding) => binding.id));
    }
  }
  const sources = inputs.tests.get(test);
  if (!sources) throw new Error(`not a live test of this checkout: ${test}`);
  return { recordedAt, units, sources: Object.fromEntries(sources), shared: Object.fromEntries(inputs.shared) };
}

export type Selection = Readonly<{ test: string; reasons: readonly string[] }>;

function changedKeys(before: Readonly<Record<string, string>>, now: (key: string) => string | undefined): string[] {
  return Object.keys(before).filter((key) => before[key] !== now(key));
}

/** Every live test whose last passing run no longer describes this checkout, with why. */
export function selectTests(inputs: LiveInputs, recording: Recording): readonly Selection[] {
  const effects = [...inputs.units.values()].filter((unit) => unit.kind === "effect");
  const selected: Selection[] = [];
  for (const [test, sources] of inputs.tests) {
    const record = recording.tests[test];
    if (!record) {
      selected.push({ test, reasons: ["no recorded passing run"] });
      continue;
    }
    const reasons = [
      ...changedKeys(record.shared, (file) => inputs.shared.get(file)),
      ...[...inputs.shared.keys()].filter((file) => record.shared[file] === undefined),
      ...changedKeys(record.sources, (file) => sources.get(file)),
      ...[...sources.keys()].filter((file) => record.sources[file] === undefined),
      ...changedKeys(record.units, (id) => inputs.units.get(id)?.hash),
      ...effects.filter((unit) => record.units[unit.id] === undefined).map((unit) => unit.id),
    ];
    if (reasons.length > 0) selected.push({ test, reasons: [...new Set(reasons)] });
  }
  return selected;
}
