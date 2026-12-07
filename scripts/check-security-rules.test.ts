import { describe, expect, test } from "vitest";

import { findRuleProblems, parseRules, scanRepository } from "./check-security-rules.ts";

const SOURCES: Record<string, string> = {
  "packages/proxy/src/policy.ts": "export function beforeAllowedRequest() {}\nconst limits = { maxBody: 1 };",
};
const read = (repoPath: string) => SOURCES[repoPath];

function rule(id: string, enforced?: string): string {
  return `### ${id}. A guarantee.\n\n- A fact.\n\nWhy: an attack.\n\n${enforced ? `${enforced}  \n` : ""}Tests: [a.test.ts](../a.test.ts).\n`;
}

describe("security-rules enforcement gate", () => {
  test("accepts a rule whose Enforced names exist in the linked file", () => {
    const doc = rule("NET-1", "Enforced: [policy.ts](../packages/proxy/src/policy.ts) `beforeAllowedRequest`, `limits.maxBody`");
    expect(findRuleProblems(doc, read, new Set())).toEqual([]);
  });

  test("rejects a renamed function, a moved file, and a line with no link", () => {
    expect(findRuleProblems(rule("NET-1", "Enforced: [policy.ts](../packages/proxy/src/policy.ts) `beforeAllowed`"), read, new Set())).toEqual([
      "NET-1: Enforced: names `beforeAllowed`, which no linked file defines or uses",
    ]);
    expect(findRuleProblems(rule("NET-1", "Enforced: [gone.ts](../packages/proxy/src/gone.ts)"), read, new Set())).toEqual([
      "NET-1: Enforced: links packages/proxy/src/gone.ts, which does not exist",
      "NET-1: Enforced: line links no source file",
    ]);
  });

  test("a new rule needs an Enforced line; the exemption list may only shrink", () => {
    expect(findRuleProblems(rule("NET-9"), read, new Set())).toEqual([
      "NET-9 (line 1): no Enforced: line; name the function that keeps the rule",
    ]);
    expect(findRuleProblems(rule("NET-9"), read, new Set(["NET-9"]))).toEqual([]);
    const enforced = rule("NET-9", "Enforced: [policy.ts](../packages/proxy/src/policy.ts) `beforeAllowedRequest`");
    expect(findRuleProblems(enforced, read, new Set(["NET-9"]))).toEqual([
      "NET-9: has an Enforced: line now; remove it from RULES_WITHOUT_ENFORCED",
    ]);
    expect(findRuleProblems(enforced, read, new Set(["NET-77"]))).toContain("NET-77: listed in RULES_WITHOUT_ENFORCED but no such rule exists");
  });

  test("ignores fenced examples, ends a rule at the next heading, and rejects duplicate IDs", () => {
    const example = "```text\n### GIT-5. Example.\nEnforced: the function.\n```\n";
    expect(parseRules(example)).toEqual([]);
    expect(parseRules(`${rule("NET-1")}\n### Network risks\n\nEnforced: [x](../x.ts)\n`)[0].enforced).toBeUndefined();
    expect(findRuleProblems(`${rule("NET-1")}\n${rule("NET-1")}`, read, new Set(["NET-1"]))).toContain("NET-1 (line 9): duplicate rule ID");
  });

  test("the repository is clean", () => {
    expect(scanRepository()).toEqual([]);
  });
});
