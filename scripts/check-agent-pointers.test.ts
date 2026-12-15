import { describe, expect, test } from "vitest";

import { agentDocs, expandBraces, findPointerProblems, findSkillParityProblems, scanRepository } from "./check-agent-pointers.ts";
import type { Repo } from "./check-agent-pointers.ts";

const repo: Repo = {
  files: [
    "AGENTS.md",
    "docs/security.md",
    "packages/cli/src/safe-fs.ts",
    "packages/cli/src/admin/domain-policy.ts",
    "packages/cli/src/admin/source-policy.ts",
    "packages/cli/src/runtime/recovery.ts",
    ".agents/skills/review/SKILL.md",
    ".agents/skills/review/references/method.md",
  ],
  makeTargets: new Set(["test-static", "test-runtime-core"]),
  pnpmScripts: new Set(["test", "check", "build:runtime"]),
};

function texts(markdown: string, doc = "AGENTS.md"): string[] {
  return findPointerProblems(markdown, doc, repo).map((problem) => `${problem.text}: ${problem.reason}`);
}

describe("agent-instruction pointer gate", () => {
  test("accepts tracked paths, shorthand suffixes, globs, and known commands", () => {
    expect(texts("Use `packages/cli/src/safe-fs.ts` and `runtime/recovery.ts`.")).toEqual([]);
    expect(texts("See `packages/cli/src/admin/{domain,source}-policy.ts` under `packages/cli/src/`.")).toEqual([]);
    expect(texts("Run `make test-static`, `pnpm test`, `pnpm run build:runtime`, `pnpm install --frozen-lockfile`.")).toEqual([]);
    expect(texts("Read [security](docs/security.md#model) and `dist/runtime/**`, `.worktrees/`, `./bunw`.")).toEqual([
      "./bunw: path not tracked",
    ]);
  });

  test("resolves paths and links relative to the skill that names them", () => {
    expect(texts("Read `references/method.md` and [it](references/method.md).", ".agents/skills/review/SKILL.md")).toEqual([]);
  });

  test("rejects moved files, missing targets, missing scripts, and broken links", () => {
    expect(texts("See `packages/cli/src/admin/{domain,token}-policy.ts`.")).toEqual([
      "packages/cli/src/admin/token-policy.ts: path not tracked",
    ]);
    expect(texts("Run `make test-runtime-fast` then `pnpm run build:assets`.")).toEqual([
      "make test-runtime-fast: no such Makefile target",
      "pnpm build:assets: no such package.json script",
    ]);
    expect(texts("Read [old](docs/old.md).")).toEqual(["docs/old.md: link target not tracked"]);
  });

  test("ignores prose spans that are not paths", () => {
    expect(texts("Say `effective policy generation` and/or use `RUNFREE_*` and `https://x.dev/a`.")).toEqual([]);
  });

  test("expands nested brace groups", () => {
    expect(expandBraces("a/{b,c}-{d,e}.ts")).toEqual(["a/b-d.ts", "a/b-e.ts", "a/c-d.ts", "a/c-e.ts"]);
  });

  test("scans AGENTS.md, shared skills, and agent definitions only", () => {
    expect(agentDocs(["AGENTS.md", "README.md", ".agents/skills/x/SKILL.md", ".claude/agents/r.md", "docs/a.md"])).toEqual([
      "AGENTS.md",
      ".agents/skills/x/SKILL.md",
      ".claude/agents/r.md",
    ]);
  });

  test("every shared skill has a matching Claude symlink, and no extra ones", () => {
    const ok = new Map([["review", "../../.agents/skills/review"]]);
    expect(findSkillParityProblems(["review"], ok)).toEqual([]);
    expect(findSkillParityProblems(["review", "git"], ok)).toEqual([
      ".claude/skills/git: missing; Claude agents cannot load .agents/skills/git",
    ]);
    expect(findSkillParityProblems(["review"], new Map([["review", ""]]))).toEqual([
      ".claude/skills/review: must be a symlink to ../../.agents/skills/review",
    ]);
    expect(findSkillParityProblems([], ok)).toEqual([".claude/skills/review: no matching .agents/skills/review"]);
  });

  test("the repository is clean", () => {
    expect(scanRepository()).toEqual([]);
  });
});
