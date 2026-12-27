import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, expect, test } from "vitest";

import { describePlan, passedTests, recordingGap } from "./live-impact.ts";
import { codeUnits, markFunctions } from "./live-impact/code-units.ts";
import { readLiveInputs } from "./live-impact/inputs.ts";
import { EMPTY_RECORDING, loadRecording, recordTest, saveRecording, selectTests } from "./live-impact/recording.ts";

const LAUNCH = "tests/runtime/live/launch.live.test.ts";
const POLICY = "tests/runtime/live/policy.live.test.ts";
const CLI = "packages/cli/src/";

const CHECKOUT: Readonly<Record<string, string>> = {
  [LAUNCH]: 'import { wait } from "./support.ts"; import { launch } from "../../../packages/cli/src/launch.ts"; wait(launch);',
  [POLICY]: 'import { wait } from "./support.ts"; wait(1);',
  "tests/runtime/live/support.ts": "export const wait = (value: unknown) => value;",
  "tests/runtime/live/launch-support.ts": "export const unused = 1;",
  "vitest.config.ts": "export default {};",
  "tests/support/build-live-bundles.ts": "export default () => {};",
  "tests/support/pinned-git.ts": "export default () => {};",
  "packages/proxy/src/main.ts": 'import { serve } from "./server.js"; serve();',
  "packages/proxy/src/server.ts": 'import { limit } from "@runfree/runtime-contracts/limits"; export function serve() { return limit; }',
  "packages/proxy/src/host-relay.ts": "export {};",
  "packages/runtime-contracts/src/limits.ts": "export const limit = 1;",
  "packages/agent-runtime/agent/Dockerfile": "FROM base\n",
  [`${CLI}launch.ts`]: 'import { TIMEOUT as bound } from "./limits.ts"; import { stop } from "./stop.ts";\nexport function launch() { const inner = () => bound; return inner() || stop(); }\nexport function help() { return "help"; }',
  [`${CLI}limits.ts`]: "const SECOND = 1000;\nexport const TIMEOUT = 5 * SECOND;\nexport const OTHER = 1;",
  [`${CLI}stop.ts`]: "export function stop() { return 0; }",
  [`${CLI}stop-now.ts`]: "export function stop() { return 1; }",
  [`${CLI}policy.ts`]: "export class Policy { limit = 1; check() { return this.limit; } }\nexport const policy = () => new Policy().check();",
};

let root: string;
beforeEach(() => { root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-live-impact-")); });
afterEach(() => fs.rmSync(root, { recursive: true, force: true }));

function inputsOf(files: Readonly<Record<string, string>>) {
  fs.rmSync(root, { recursive: true, force: true });
  for (const [file, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
  return readLiveInputs(root, Object.keys(files));
}

/** Records both tests on the original checkout, then asks what the edited one needs. */
function affectedBy(edit: Readonly<Record<string, string | undefined>>): string[] {
  const before = inputsOf(CHECKOUT);
  const recording = {
    ...EMPTY_RECORDING,
    tests: {
      [LAUNCH]: recordTest(before, LAUNCH, [`${CLI}launch.ts/launch`, `${CLI}launch.ts/launch/inner`], "2026-12-27T00:00:00.000Z"),
      [POLICY]: recordTest(before, POLICY, [`${CLI}policy.ts/policy`, `${CLI}policy.ts/Policy/check`], "2026-12-27T00:00:00.000Z"),
    },
  };
  expect(selectTests(before, recording)).toEqual([]);
  const edited = Object.fromEntries(Object.entries({ ...CHECKOUT, ...edit }).filter((entry): entry is [string, string] => entry[1] !== undefined));
  return selectTests(inputsOf(edited), recording).map(({ test: name }) => path.basename(name, ".live.test.ts"));
}
const edited = (file: string, from: string, to: string) => {
  expect(CHECKOUT[file]).toContain(from);
  return { [file]: (CHECKOUT[file] as string).replace(from, to) };
};

test("a change to a function selects only the tests that ran it", () => {
  expect(affectedBy(edited(`${CLI}launch.ts`, "|| stop()", "&& stop()"))).toEqual(["launch"]);
  expect(affectedBy(edited(`${CLI}launch.ts`, "() => bound", "() => bound + 1"))).toEqual(["launch"]);
  expect(affectedBy(edited(`${CLI}launch.ts`, '"help"', '"more help"'))).toEqual([]);
  expect(affectedBy(edited(`${CLI}stop.ts`, "return 0", "return 2"))).toEqual([]);
});

test("comments, types, and formatting select nothing", () => {
  expect(affectedBy(edited(`${CLI}launch.ts`, "export function launch()", "// Starts it.\nexport function launch(): number"))).toEqual([]);
  expect(affectedBy(edited("packages/proxy/src/server.ts", "return limit", "/* same */ return limit"))).toEqual([]);
});

test("a constant selects the tests that ran code naming it, through an alias and another constant", () => {
  expect(affectedBy(edited(`${CLI}limits.ts`, "5 * SECOND", "6 * SECOND"))).toEqual(["launch"]);
  expect(affectedBy(edited(`${CLI}limits.ts`, "SECOND = 1000", "SECOND = 1"))).toEqual(["launch"]);
  expect(affectedBy(edited(`${CLI}limits.ts`, "OTHER = 1", "OTHER = 2"))).toEqual([]);
});

test("a constant with the same name in another module selects nothing", () => {
  const other = { [`${CLI}other.ts`]: "export const TIMEOUT = 1; export const bound = 2;" };
  const before = inputsOf({ ...CHECKOUT, ...other });
  const record = recordTest(before, LAUNCH, [`${CLI}launch.ts/launch`, `${CLI}launch.ts/launch/inner`], "now");
  expect(Object.keys(record.units).filter((id) => id.includes("#"))).toEqual([`${CLI}limits.ts#TIMEOUT`, `${CLI}limits.ts#SECOND`]);
});

test("a constant reached through a re-export, a namespace, or a dynamic import is followed", () => {
  const user = `${CLI}user.ts`;
  const uses = (source: string, extra: Record<string, string> = {}) => {
    const inputs = inputsOf({ ...CHECKOUT, [user]: source, ...extra });
    return Object.keys(recordTest(inputs, LAUNCH, [`${user}/run`], "now").units);
  };
  const limit = `${CLI}limits.ts#OTHER`;
  expect(uses('import { renamed } from "./barrel.ts"; export function run() { return renamed; }', { [`${CLI}barrel.ts`]: 'export { OTHER as renamed } from "./limits.ts";' })).toContain(limit);
  expect(uses('import * as limits from "./limits.ts"; export function run() { return limits.OTHER; }')).toContain(limit);
  expect(uses('export async function run() { const { OTHER } = await import("./limits.ts"); return OTHER; }')).toContain(limit);
  expect(uses('import { OTHER } from "./star.ts"; export function run() { return OTHER; }', { [`${CLI}star.ts`]: 'export * from "./limits.ts";' })).toContain(limit);
});

test("a class field selects the tests that ran code naming the class", () => {
  expect(affectedBy(edited(`${CLI}policy.ts`, "limit = 1", "limit = 2"))).toEqual(["policy"]);
});

test("importing the same name from another module selects the tests that ran its user", () => {
  expect(affectedBy(edited(`${CLI}launch.ts`, "./stop.ts", "./stop-now.ts"))).toEqual(["launch"]);
});

test("a deleted function selects the tests that ran it", () => {
  expect(affectedBy({ [`${CLI}policy.ts`]: "export class Policy { limit = 1; check() { return this.limit; } }" })).toEqual(["policy"]);
  expect(affectedBy({ [`${CLI}policy.ts`]: undefined })).toEqual(["policy"]);
});

test("a statement added to run on load selects every test", () => {
  expect(affectedBy(edited(`${CLI}stop.ts`, "export function", "process.exitCode = 3;\nexport function"))).toEqual(["launch", "policy"]);
});

test("test code selects the tests that import it", () => {
  expect(affectedBy(edited(LAUNCH, "wait(launch)", "wait(launch())"))).toEqual(["launch"]);
  expect(affectedBy(edited("tests/runtime/live/support.ts", "=> value", "=> [value]"))).toEqual(["launch", "policy"]);
  expect(affectedBy(edited("tests/runtime/live/launch-support.ts", "1", "2"))).toEqual([]);
});

test.each([
  ["the proxy, reached through its built .js name", edited("packages/proxy/src/server.ts", "return limit", "return limit + 1")],
  ["a contract the proxy is built from", edited("packages/runtime-contracts/src/limits.ts", "= 1", "= 2")],
  ["an image file", edited("packages/agent-runtime/agent/Dockerfile", "FROM base", "FROM other")],
  ["the suite's setup", edited("vitest.config.ts", "{}", "{ a: 1 }")],
  ["a new file nobody classified", { "something-new.json": "{}" }],
])("%s selects every test", (_label, edit) => {
  expect(affectedBy(edit)).toEqual(["launch", "policy"]);
});

test("documentation, scripts, and unit tests select nothing", () => {
  expect(affectedBy({ "docs/cli.md": "# CLI", "scripts/tool.ts": "export {};", [`${CLI}launch.test.ts`]: "export {};" })).toEqual([]);
});

test("an import that cannot be followed is an error, not a gap", () => {
  expect(() => inputsOf({ ...CHECKOUT, ...edited("packages/proxy/src/main.ts", "./server.js", "./serve.js") })).toThrow("cannot follow the import of ./serve.js");
});

test("a test without a passing record, or a recording that cannot be read, is selected", () => {
  const inputs = inputsOf(CHECKOUT);
  expect(selectTests(inputs, EMPTY_RECORDING).map(({ reasons }) => reasons)).toEqual([["no recorded passing run"], ["no recorded passing run"]]);
  const file = path.join(root, "cache", "recording.json");
  saveRecording(file, { ...EMPTY_RECORDING, tests: { [LAUNCH]: recordTest(inputs, LAUNCH, [], "now") } });
  expect(selectTests(inputs, loadRecording(file))).toHaveLength(1);
  fs.writeFileSync(file, "{ torn");
  expect(selectTests(inputs, loadRecording(file))).toHaveLength(2);
});

test("only a file whose cases all passed leaves a record", () => {
  const result = (name: string, status: string, ...cases: string[]) => ({ name: `/repo/${name}`, status, assertionResults: cases.map((one) => ({ status: one })) });
  expect(passedTests({ testResults: [result("a", "passed", "passed", "skipped"), result("b", "failed", "passed", "failed"), result("c", "passed", "failed"), result("d", "failed")] }, "/repo")).toEqual(new Map([["a", true]]));
});

test("a passing test whose recording never shows the CLI is refused, so it runs again", () => {
  expect(recordingGap(new Set(["packages/cli/src/runtime.ts/capture"]), true)).toContain("does not show the CLI running");
  expect(recordingGap(new Set(["packages/cli/src/cli.ts/main"]), true)).toBeUndefined();
  // Every case skipped by its own condition: nothing was meant to run.
  expect(recordingGap(new Set(), false)).toBeUndefined();
});

test("a recorded function this checkout does not have is an error", () => {
  expect(() => recordTest(inputsOf(CHECKOUT), LAUNCH, ["packages/cli/src/gone.ts/gone"], "now")).toThrow("does not have");
});

test("the plan groups tests by what changed", () => {
  expect(describePlan([{ test: LAUNCH, reasons: ["a", "b", "c", "d"] }], 2)).toBe("live tests: 1 of 2 affected\n  launch\n    changed: a, b, c, and 1 more");
  expect(describePlan([], 2)).toBe("live tests: none of 2 affected");
});

test("marking keeps behavior, and marks each function on its first line of work", () => {
  const source = `#!/usr/bin/env node
    "use strict";
    class Base { value; constructor(value) { this.value = value; } }
    class Next extends Base { constructor() { super(2); } get double() { return this.value * 2; } static of = () => new Next(); }
    const object = () => ({ a: 1 });
    const nested = (n) => (m) => n + m;
    function* count() { yield 1; }
    async function later() { "use strict"; return 5; }
    globalThis.result = [Next.of().double, object().a, nested(1)(2), [...count()], typeof later().then];`;
  const ids = codeUnits("x.ts", source).filter((unit) => unit.kind === "function").map((unit) => unit.id);
  const marked = markFunctions("x.ts", source, "mark", (id) => ids.indexOf(id)).replace(/^import .*\n/u, "").replace("globalThis.result =", "return");
  const ran = new Set<number>();
  const result = new Function("__liveMark", marked)((number: number) => ran.add(number));
  expect(result).toEqual([4, 1, 3, [1], "function"]);
  expect([...ran].map((number) => ids[number]).sort()).toEqual([...ids].sort());
});
