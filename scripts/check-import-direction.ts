#!/usr/bin/env node

// Import direction gate. The CLI's code is grouped in layers, and a file may
// import only from its own layer or one below it. Imports that already point
// up are listed in import-direction-baseline.json, which may only shrink: a new
// one fails, and so does a listed one that is gone until its line is removed
// (`--update` removes those, and never adds one).
//
// Why: a change to a layer can then affect only that layer and those above
// it, so a change needs fewer live tests (docs/testing.md).
//
// A file's name or folder decides its layer. The first match wins, so a new
// file needs no entry here.

import childProcess from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import ts from "typescript";

const repoRoot = path.resolve(fileURLToPath(new URL("..", import.meta.url)));
const SOURCE = "packages/cli/src/";
export const BASELINE_FILE = "scripts/import-direction-baseline.json";

type Layer = Readonly<{ name: string; files: RegExp }>;

/** Bottom to top. */
export const LAYERS = [
  "base", "start", "traffic", "host-service", "mcp", "session", "replace", "credentials", "headless", "recovery", "commands", "vm",
] as const;

// Matched in this order: a specific name before the folder it sits in.
const RULES: readonly Layer[] = [
  { name: "vm", files: /^vm\//u },
  // What puts the parts together: commands, the start sequence, the Docker backend's adapter table.
  { name: "commands", files: /^(commands\/|cli\.ts|init-|runtime\.ts|runtime\/startup\.ts|runtime\/backend-docker\.ts|control\/workflow\.ts)/u },
  { name: "headless", files: /headless/u },
  { name: "host-service", files: /host-(service|relay|listener)/u },
  { name: "replace", files: /rebind|proxy-containment/u },
  { name: "mcp", files: /mcp|ingress|callback|oauth|vnc/u },
  { name: "recovery", files: /recovery|resume|destroy|dead-topology/u },
  { name: "session", files: /session|warm-(peer|empty)|launch|attach|heartbeat|handoff/u },
  { name: "credentials", files: /^admin\/|credential|token|keychain/u },
  { name: "traffic", files: /^control\/|policy|audit|approvals|nftables|denial/u },
  { name: "start", files: /^runtime\//u },
  { name: "base", files: /^[^/]+$/u },
];

/** The layer of a path below `packages/cli/src/`, or undefined for a folder no rule covers. */
export function layerOf(file: string): string | undefined {
  return RULES.find((rule) => rule.files.test(file))?.name;
}

/** The modules a file loads at run time: a type-only import is not one. */
export function runtimeImports(file: string, source: string): string[] {
  const javaScript = ts.transpileModule(source, {
    compilerOptions: { target: ts.ScriptTarget.ESNext, module: ts.ModuleKind.ESNext, verbatimModuleSyntax: true },
  // `import { type A }` is left as `import {}`, which nobody writes to load a module.
  }).outputText.replace(/^import \{\s*\} from .*$/gmu, "");
  return ts.preProcessFile(javaScript, true, true).importedFiles
    .filter(({ fileName }) => fileName.startsWith("."))
    .map(({ fileName }) => path.posix.normalize(path.posix.join(path.posix.dirname(file), fileName)));
}

export type DirectionReport = Readonly<{ unlayered: readonly string[]; upward: readonly string[] }>;

export function importDirections(files: ReadonlyMap<string, string>): DirectionReport {
  const rank = new Map<string, number>(LAYERS.map((name, index) => [name, index]));
  const unlayered = [...files.keys()].filter((file) => layerOf(file) === undefined);
  const upward: string[] = [];
  for (const [file, source] of files) {
    const from = rank.get(layerOf(file) ?? "");
    if (from === undefined) continue;
    for (const target of new Set(runtimeImports(file, source))) {
      const to = files.has(target) ? rank.get(layerOf(target) ?? "") : undefined;
      if (to !== undefined && to > from) upward.push(`${file} -> ${target}`);
    }
  }
  return { unlayered, upward: upward.sort() };
}

export function directionProblems(report: DirectionReport, baseline: readonly string[]): string[] {
  const known = new Set(baseline);
  const current = new Set(report.upward);
  const layers = (edge: string): string => edge.split(" -> ").map((file) => layerOf(file)).join(" may not import ");
  return [
    ...report.unlayered.map((file) => `${SOURCE}${file}: no layer covers this folder; add a rule to scripts/check-import-direction.ts`),
    ...report.upward.filter((edge) => !known.has(edge)).map((edge) => `new upward import: ${edge} (${layers(edge)}); move the shared code down, or pass it in`),
    ...baseline.filter((edge) => !current.has(edge)).map((edge) => `gone from the code: ${edge}; remove it with \`pnpm exec tsx scripts/check-import-direction.ts --update\``),
  ];
}

function main(argv: readonly string[]): void {
  const listed = childProcess.execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard", SOURCE], { cwd: repoRoot, encoding: "utf8" });
  const files = new Map(listed.split("\n")
    .filter((file) => file.endsWith(".ts") && !/\.(test|test-harness|fixture|generated)\.ts$/u.test(file) && fs.existsSync(path.join(repoRoot, file)))
    .map((file) => [file.slice(SOURCE.length), fs.readFileSync(path.join(repoRoot, file), "utf8")]));
  const report = importDirections(files);
  const baselinePath = path.join(repoRoot, BASELINE_FILE);
  let baseline = JSON.parse(fs.readFileSync(baselinePath, "utf8")) as string[];
  if (argv.includes("--update")) {
    const current = new Set(report.upward);
    baseline = baseline.filter((edge) => current.has(edge));
    fs.writeFileSync(baselinePath, `${JSON.stringify(baseline, null, 2)}\n`);
  }
  const problems = directionProblems(report, baseline);
  if (problems.length > 0) {
    console.error(problems.join("\n"));
    process.exitCode = 1;
    return;
  }
  console.log(`check-import-direction: ${files.size} files, ${report.upward.length} known upward imports, none new`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main(process.argv.slice(2));
