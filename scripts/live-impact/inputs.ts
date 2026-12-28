// What each file of the checkout means to the live suite.

import childProcess from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import ts from "typescript";

import { canonicalJavaScript, codeUnits, type CodeUnit, resolveProductImport } from "./code-units.ts";

export const LIVE_TEST_SUFFIX = ".live.test.ts";
const LIVE_DIR = "tests/runtime/live/";

const isTestCode = (file: string): boolean => /\.(test|property\.test|test-harness|fixture)\.tsx?$/u.test(file);

/** Code that runs in the CLI, the live runners, or a live test's own process: tracked function by function. */
export function isUnitFile(file: string): boolean {
  return file.endsWith(".ts") && !isTestCode(file) && !file.endsWith(".generated.ts")
    && (file === "src/cli.ts" || file.startsWith("packages/cli/src/") || file.startsWith("packages/runtime-contracts/src/")
      || /^tests\/runtime\/[^/]+\.ts$/u.test(file));
}

// Files the live suite never reads. Everything not named here, not tracked
// as code, and not a live test's own source counts for the whole suite.
const IGNORED = [
  /\.md$/u, /^(docs|e2e|\.github|\.agents|\.claude|\.runfree)\//u, /^packages\/vm-runtime\//u,
  /^tests\/(git-matrix|fixtures|runtime\/vm|support)\//u, /^tests\/runtime\/[^/]+\.sh$/u, /^scripts\//u,
  /^(LICENSE|NOTICE|Makefile|\.gitignore|\.dockerignore|biome\.json|stryker\.config\.mjs|vitest\.mutation\.config\.ts)$/u,
  // Fixtures of the VM runtime's unit tests.
  /^packages\/runtime-contracts\/fixtures\//u,
];

// Roots whose own code, with what it imports, decides every live result: the
// suite's setup, and the programs built into the proxy and agent images.
const SHARED_ROOTS = [
  "vitest.config.ts", "tests/support/build-live-bundles.ts", "tests/support/pinned-git.ts",
  "packages/proxy/src/main.ts", "packages/proxy/src/host-relay.ts",
];

export type LiveInputs = Readonly<{
  units: ReadonlyMap<string, CodeUnit>;
  /** `path -> hash` of what counts for every live test. */
  shared: ReadonlyMap<string, string>;
  /** Live test file -> `path -> hash` of its own source and the test code it imports. */
  tests: ReadonlyMap<string, ReadonlyMap<string, string>>;
}>;

const sha = (value: string | Buffer): string => crypto.createHash("sha256").update(value).digest("hex").slice(0, 16);

export function listCheckoutFiles(root: string): string[] {
  const listed = childProcess.execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return [...new Set(listed.split("\0").filter(Boolean))].filter((file) => fs.existsSync(path.join(root, file))).sort();
}

export function readLiveInputs(root: string, files: readonly string[] = listCheckoutFiles(root)): LiveInputs {
  const known = new Set(files);
  const text = (file: string): string => fs.readFileSync(path.join(root, file), "utf8");
  const importsOf = (file: string): string[] => ts.preProcessFile(text(file), true, true).importedFiles.flatMap(({ fileName: target }) => {
    const wanted = resolveProductImport(file, target);
    if (wanted === undefined) return [];
    // The proxy names its own TypeScript by its built `.js` name.
    const found = [wanted, wanted.replace(/\.([cm]?)js$/u, ".$1ts")].find((candidate) => known.has(candidate));
    // A missed import would silently skip tests; a build output is the one exception.
    if (!found && !/^(dist|node_modules)\//u.test(wanted)) throw new Error(`cannot follow the import of ${target} in ${file}`);
    return found ? [found] : [];
  });
  const closure = (roots: readonly string[], into: (file: string) => boolean = () => true): Set<string> => {
    const seen = new Set<string>();
    const visit = (file: string): void => {
      if (seen.has(file) || !known.has(file) || !into(file)) return;
      seen.add(file);
      if (/\.[cm]?ts$/u.test(file)) importsOf(file).forEach(visit);
    };
    roots.forEach(visit);
    return seen;
  };
  // Comments and types in code change nothing; any byte of another file might.
  const contentHash = (file: string): string => sha(
    /\.[cm]?ts$/u.test(file) && !file.endsWith(".generated.ts") ? canonicalJavaScript(text(file)) : fs.readFileSync(path.join(root, file)),
  );

  // The setup's own imports of product code are tracked as units, like any other.
  const image = closure(SHARED_ROOTS.filter((file) => file.startsWith("packages/")));
  const setup = closure(SHARED_ROOTS.filter((file) => !file.startsWith("packages/")), (file) => !file.startsWith("packages/") && !isUnitFile(file));
  const shared = new Map<string, string>();
  const tests = new Map<string, ReadonlyMap<string, string>>();
  const units = new Map<string, CodeUnit>();
  for (const file of files) {
    if (isUnitFile(file)) for (const unit of codeUnits(file, text(file))) units.set(unit.id, unit);
    if (image.has(file) || setup.has(file)) {
      shared.set(file, contentHash(file));
      continue;
    }
    if (isUnitFile(file) || isTestCode(file) || file.startsWith(LIVE_DIR) || IGNORED.some((pattern) => pattern.test(file))) continue;
    shared.set(file, contentHash(file));
  }
  for (const file of files) {
    if (!file.startsWith(LIVE_DIR) || !file.endsWith(LIVE_TEST_SUFFIX)) continue;
    const own = closure([file], (target) => target.startsWith("tests/") && !isUnitFile(target));
    tests.set(file, new Map([...own].sort().map((source) => [source, contentHash(source)])));
  }
  return { units, shared, tests };
}
