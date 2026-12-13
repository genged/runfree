import fs from "node:fs";
import path from "node:path";

import { describe, expect, test } from "vitest";

import {
  CORE_LIVE_FILES,
  LIVE_TIER_ENV,
  MIXED_LIVE_FILES,
  liveTierSelected,
  selectedLiveTier,
} from "./tiers.ts";
import { partOfTitle } from "./parts.ts";

const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "..", "..");
const CASE = /^\s{2}(test|coreTest|extendedTest)(\.skip)?\(/gmu;

// A part file of a split suite (`parts.ts`): one import of the suite and one
// call with its 0-based part number.
const PART_FILE = /from "\.\/([a-z-]+\.live-suite\.ts)";\s+define[A-Za-z]+\(([0-9]+)\);/u;
const TITLED_CASE = /^\s{2}(test|coreTest|extendedTest)(\.skip)?\("((?:[^"\\]|\\.)*)"/gmu;

/** The titles a suite lists for parts 2 and up, read from its `LATER_PARTS` literal. */
function laterParts(suiteSource: string): string[][] {
  const literal = /^const LATER_PARTS: LaterParts = \[\n([\s\S]*?)\n\];$/mu.exec(suiteSource)?.[1];
  if (literal === undefined) throw new Error("a live suite has no LATER_PARTS literal");
  return literal.split(/^ {2}\],?$/mu).filter((group) => group.trim() !== "")
    .map((group) => [...group.matchAll(/^ {4}"((?:[^"\\]|\\.)*)",$/gmu)].map((match) => match[1] as string));
}

function isPartFile(file: string): boolean {
  return PART_FILE.test(fs.readFileSync(path.join(repoRoot, file), "utf8"));
}

function caseKinds(file: string): string[] {
  const source = fs.readFileSync(path.join(repoRoot, file), "utf8");
  const part = PART_FILE.exec(source);
  if (!part) return [...source.matchAll(CASE)].filter((match) => match[2] === undefined).map((match) => match[1]);
  // The part's own cases, by the same rule `partOfTitle` applies at run time.
  const suite = fs.readFileSync(path.join(repoRoot, path.dirname(file), part[1] as string), "utf8");
  const later = laterParts(suite);
  return [...suite.matchAll(TITLED_CASE)]
    .filter((match) => match[2] === undefined && partOfTitle(later, match[3] as string) === Number(part[2]))
    .map((match) => match[1] as string);
}

describe("live runtime tiers", () => {
  test("the tier defaults to all and refuses an unknown value", () => {
    expect(selectedLiveTier({})).toBe("all");
    expect(selectedLiveTier({ [LIVE_TIER_ENV]: "" })).toBe("all");
    expect(selectedLiveTier({ [LIVE_TIER_ENV]: "core" })).toBe("core");
    expect(() => selectedLiveTier({ [LIVE_TIER_ENV]: "Core" })).toThrow(/must be one of core, extended, all/u);
  });

  test.each([
    ["all", true, true],
    ["core", true, false],
    ["extended", false, true],
  ] as const)("tier %s runs core cases: %s, extended cases: %s", (tier, core, extended) => {
    const env = { [LIVE_TIER_ENV]: tier };
    expect(liveTierSelected("core", env)).toBe(core);
    expect(liveTierSelected("extended", env)).toBe(extended);
  });

  test("every listed file exists and is listed once", () => {
    const listed = [...CORE_LIVE_FILES, ...MIXED_LIVE_FILES];
    expect(new Set(listed).size).toBe(listed.length);
    for (const file of listed) expect(fs.existsSync(path.join(repoRoot, file)), file).toBe(true);
  });

  test("a mixed file tags every active case with a tier, and a core file tags none", () => {
    for (const file of MIXED_LIVE_FILES) {
      const kinds = caseKinds(file);
      expect(kinds.length, file).toBeGreaterThan(0);
      expect(kinds.filter((kind) => kind === "test"), `${file} has an untiered case`).toEqual([]);
      expect(kinds, `${file} has no core case`).toContain("coreTest");
      expect(kinds, `${file} has no extended case`).toContain("extendedTest");
    }
    for (const file of CORE_LIVE_FILES) {
      // A whole file that is core tags nothing; a core part of a split suite
      // shares its module with other tiers, so its cases are tagged core.
      const untagged = isPartFile(file) ? "coreTest" : "test";
      if (isPartFile(file)) expect(caseKinds(file).length, file).toBeGreaterThan(0);
      expect(caseKinds(file).filter((kind) => kind !== untagged), `${file} is core-only but has a case of another tier`).toEqual([]);
    }
  });
});
