// Which unit-test files replace a module with a fake (`vi.mock`, `vi.doMock`).
//
// The ordinary suite runs its files in one module cache per worker
// (`vitest.config.ts`, project `parallel`): loading the same product modules
// again for each of ~350 files was about a fifth of the whole run. A replaced
// module does not fit that. The fake would stay in the cache for the files
// that run after it, and a module another file already loaded would keep the
// real dependency the fake was meant to replace. So a file that replaces a
// module runs in the `parallel-isolated` project, with a module cache of its
// own, as every file did before.
//
// The split is read from the sources each time the config loads, never from a
// list: a new file that replaces a module is isolated without anyone
// remembering to say so.

import fs from "node:fs";
import path from "node:path";

/** Top-level directories the unit suite never collects from (`commonExclude` in `vitest.config.ts`). */
const SKIPPED_AT_ROOT = new Set(["projects", "local", "dist", "coverage"]);

// A call, not a mention: the name, then an opening parenthesis.
const MODULE_REPLACEMENT = /\bvi\s*\.\s*(?:mock|doMock)\s*\(/;

/** Whether this test source replaces a module. */
export function replacesModules(source: string): boolean {
  return MODULE_REPLACEMENT.test(source);
}

function testFilesUnder(directory: string, atRoot: boolean, found: string[]): void {
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      // Dot directories are worktrees, caches and tool state; installed
      // packages ship their own tests.
      if (entry.name.startsWith(".") || entry.name === "node_modules") continue;
      if (atRoot && SKIPPED_AT_ROOT.has(entry.name)) continue;
      testFilesUnder(path.join(directory, entry.name), false, found);
    } else if (entry.isFile() && entry.name.endsWith(".test.ts")) {
      found.push(path.join(directory, entry.name));
    }
  }
}

/** Repo-relative paths (POSIX separators) of the test files under `root` that replace a module, sorted. */
export function moduleReplacingTestFiles(root: string): string[] {
  const files: string[] = [];
  testFilesUnder(root, true, files);
  return files
    .filter((file) => replacesModules(fs.readFileSync(file, "utf8")))
    .map((file) => path.relative(root, file).split(path.sep).join("/"))
    .sort();
}
