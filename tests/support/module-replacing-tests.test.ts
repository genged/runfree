import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, test } from "vitest";

import { moduleReplacingTestFiles, replacesModules } from "./module-replacing-tests.ts";

let root: string;

function write(relative: string, source: string): void {
  const file = path.join(root, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, source);
}

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-module-replacing-")));
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

describe("which test files replace a module", () => {
  // Built at run time so this file's own source holds no call for the scan to find.
  const call = (name: string): string => `vi.${name}("./dependency.ts", () => ({}));\n`;

  test.each([
    ["a hoisted replacement", call("mock")],
    ["a replacement made inside a test", `test("x", () => {\n  ${call("doMock")}});\n`],
    ["a call split across lines", 'vi\n  .mock(\n    "./dependency.ts",\n  );\n'],
  ])("%s isolates the file", (_label, source) => {
    expect(replacesModules(source)).toBe(true);
  });

  test.each([
    ["a spy", 'vi.spyOn(fs, "readFileSync");\n'],
    ["a mock function", "const fn = vi.fn();\n"],
    ["restoring replaced modules", "vi.unmock;\nvi.resetModules();\n"],
    ["a mention in prose", "// no vi.mock here\n"],
    ["a longer name", "vi.mocked(fn);\n"],
  ])("%s does not", (_label, source) => {
    expect(replacesModules(source)).toBe(false);
  });

  test("lists only test files that replace a module, by repo-relative path, and skips other checkouts and packages", () => {
    write("packages/a/src/replaces.test.ts", call("mock"));
    write("packages/a/src/plain.test.ts", "expect(1).toBe(1);\n");
    write("scripts/also.test.ts", call("doMock"));
    // Not a test file: a harness that replaces a module isolates nothing by itself.
    write("scripts/helper.test-harness.ts", call("mock"));
    write("node_modules/dependency/its.test.ts", call("mock"));
    write("packages/a/node_modules/dependency/its.test.ts", call("mock"));
    write(".claude/worktrees/other/scripts/theirs.test.ts", call("mock"));
    write("projects/sample/theirs.test.ts", call("mock"));
    // Only the top-level `projects` is another checkout's tree.
    write("packages/a/src/projects/nested.test.ts", call("mock"));

    expect(moduleReplacingTestFiles(root)).toEqual([
      "packages/a/src/projects/nested.test.ts",
      "packages/a/src/replaces.test.ts",
      "scripts/also.test.ts",
    ]);
  });
});
