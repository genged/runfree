import { expect, test } from "vitest";

import { directionProblems, importDirections, layerOf } from "./check-import-direction.ts";

const files = (entries: Record<string, string>) => new Map(Object.entries(entries));

test("an import may point down or sideways, and a type-only import may point anywhere", () => {
  expect(importDirections(files({
    "runtime/headless-run.ts": 'import { a } from "./session-files.ts"; a();',
    "runtime/session-files.ts": 'import type { T } from "./headless-run.ts"; import { type U } from "./headless-run.ts"; export const a = (): T | U => 1 as never;',
  })).upward).toEqual([]);
});

test("static, re-exported, and dynamic imports all count when they point up", () => {
  const { upward } = importDirections(files({
    "runtime/session-files.ts": 'export { a } from "./headless-run.ts";',
    "runtime/docker.ts": 'export const load = () => import("./session-files.ts");',
    "runtime/headless-run.ts": "export const a = 1;",
  }));
  expect(upward).toEqual(["runtime/docker.ts -> runtime/session-files.ts", "runtime/session-files.ts -> runtime/headless-run.ts"]);
});

test("a new upward import fails, a known one passes, and a fixed one must leave the list", () => {
  const report = { unlayered: [], upward: ["runtime/docker.ts -> runtime/headless-run.ts"] };
  expect(directionProblems(report, [])[0]).toContain("new upward import: runtime/docker.ts -> runtime/headless-run.ts (start may not import headless)");
  expect(directionProblems(report, report.upward)).toEqual([]);
  expect(directionProblems({ unlayered: [], upward: [] }, report.upward)[0]).toContain("gone from the code");
});

test("a file in a folder no rule covers fails instead of joining a layer by accident", () => {
  expect(layerOf("runtime/anything-new.ts")).toBe("start");
  expect(layerOf("new-area/file.ts")).toBeUndefined();
  expect(directionProblems(importDirections(files({ "new-area/file.ts": "" })), [])[0]).toContain("no layer covers this folder");
});
