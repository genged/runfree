#!/usr/bin/env node

// Agent-instruction pointer gate.
//
// AGENTS.md, the project skills, and the agent definitions point agents at
// paths, `make` targets, and `pnpm` scripts. A pointer that no longer resolves
// sends every later agent to a file that moved or a command that fails, and
// nothing else notices: prose is not compiled. This gate resolves each pointer
// against the tracked tree, the Makefile, and package.json. It also keeps the
// Claude skill directory in step with the shared one, so both agents see the
// same skills.

import childProcess from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(fileURLToPath(new URL("..", import.meta.url)));

export const SHARED_SKILLS_DIR = ".agents/skills";
export const CLAUDE_SKILLS_DIR = ".claude/skills";

// Pointers into paths that exist only after a build or install, inside a user
// project, or in ignored local directories.
const UNTRACKED_PREFIXES = ["dist/", ".runfree/", "local/", ".worktrees/", "node_modules/"];

// pnpm commands that are built in rather than package.json scripts.
const PNPM_BUILTINS = new Set(["install", "exec", "add", "remove", "update", "run", "dlx"]);

export type Repo = { files: string[]; makeTargets: Set<string>; pnpmScripts: Set<string> };
export type Problem = { line: number; text: string; reason: string };

export function expandBraces(token: string): string[] {
  const match = /\{([^{}]*)\}/.exec(token);
  if (!match) return [token];
  return match[1]
    .split(",")
    .flatMap((part) => expandBraces(token.slice(0, match.index) + part + token.slice(match.index + match[0].length)));
}

function looksLikePath(token: string): boolean {
  if (/[\s<>]|^-|:\/\//.test(token)) return false;
  return token.includes("/") && /^[\w.@{}*,/-]+$/.test(token);
}

function resolvesPath(token: string, docDir: string, files: string[]): boolean {
  const concrete = token.replace(/^\.\//, "").replace(/\/?[^/]*\*.*$/, "").replace(/\/$/, "");
  if (concrete === "" || UNTRACKED_PREFIXES.some((prefix) => `${concrete}/`.startsWith(prefix))) return true;
  const candidates = [concrete, path.posix.normalize(path.posix.join(docDir, concrete))];
  return files.some(
    (file) =>
      candidates.some((candidate) => file === candidate || file.startsWith(`${candidate}/`)) ||
      file.endsWith(`/${concrete}`) ||
      file.includes(`/${concrete}/`),
  );
}

export function findPointerProblems(markdown: string, docPath: string, repo: Repo): Problem[] {
  const problems: Problem[] = [];
  const docDir = path.posix.dirname(docPath);
  markdown.split("\n").forEach((line, index) => {
    for (const [, span] of line.matchAll(/`([^`]+)`/g)) {
      for (const make of span.matchAll(/(?:^|\s)make ([\w-]+)/g)) {
        if (!repo.makeTargets.has(make[1])) problems.push({ line: index + 1, text: `make ${make[1]}`, reason: "no such Makefile target" });
      }
      for (const pnpm of span.matchAll(/(?:^|\s)pnpm (?:run )?([\w:-]+)/g)) {
        if (!PNPM_BUILTINS.has(pnpm[1]) && !repo.pnpmScripts.has(pnpm[1])) {
          problems.push({ line: index + 1, text: `pnpm ${pnpm[1]}`, reason: "no such package.json script" });
        }
      }
      const token = span.split(/\s/)[0];
      if (span === token && looksLikePath(token)) {
        for (const expanded of expandBraces(token)) {
          if (!resolvesPath(expanded, docDir, repo.files)) problems.push({ line: index + 1, text: expanded, reason: "path not tracked" });
        }
      }
    }
    for (const [, target] of line.matchAll(/\]\(([^)#\s]+)(?:#[^)]*)?\)/g)) {
      if (/^[a-z]+:/.test(target)) continue;
      const resolved = path.posix.normalize(path.posix.join(docDir, target));
      if (!repo.files.some((file) => file === resolved || file.startsWith(`${resolved}/`))) {
        problems.push({ line: index + 1, text: target, reason: "link target not tracked" });
      }
    }
  });
  return problems;
}

export function findSkillParityProblems(sharedSkills: string[], claudeLinks: Map<string, string>): string[] {
  const problems: string[] = [];
  for (const skill of sharedSkills) {
    const target = claudeLinks.get(skill);
    if (target === undefined) problems.push(`${CLAUDE_SKILLS_DIR}/${skill}: missing; Claude agents cannot load ${SHARED_SKILLS_DIR}/${skill}`);
    else if (target !== `../../${SHARED_SKILLS_DIR}/${skill}`) problems.push(`${CLAUDE_SKILLS_DIR}/${skill}: must be a symlink to ../../${SHARED_SKILLS_DIR}/${skill}`);
  }
  for (const link of claudeLinks.keys()) {
    if (!sharedSkills.includes(link)) problems.push(`${CLAUDE_SKILLS_DIR}/${link}: no matching ${SHARED_SKILLS_DIR}/${link}`);
  }
  return problems;
}

function loadRepo(): Repo {
  const files = childProcess.execFileSync("git", ["ls-files"], { cwd: repoRoot, encoding: "utf8" }).split("\n").filter(Boolean);
  const makefile = fs.readFileSync(path.join(repoRoot, "Makefile"), "utf8");
  const makeTargets = new Set([...makefile.matchAll(/^([\w-]+):/gm)].map((match) => match[1]));
  const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, "package.json"), "utf8")) as { scripts?: Record<string, string> };
  return { files, makeTargets, pnpmScripts: new Set(Object.keys(pkg.scripts ?? {})) };
}

export function agentDocs(files: string[]): string[] {
  return files.filter(
    (file) => file === "AGENTS.md" || (file.endsWith(".md") && (file.startsWith(`${SHARED_SKILLS_DIR}/`) || file.startsWith(".claude/agents/"))),
  );
}

export function scanRepository(): string[] {
  const repo = loadRepo();
  const docs = agentDocs(repo.files);
  if (docs.length === 0) return ["check-agent-pointers: found no agent instruction files; the gate would pass vacuously"];
  const problems = docs.flatMap((doc) =>
    findPointerProblems(fs.readFileSync(path.join(repoRoot, doc), "utf8"), doc, repo).map(
      (problem) => `${doc}:${problem.line}: ${problem.text} — ${problem.reason}`,
    ),
  );
  const sharedSkills = fs
    .readdirSync(path.join(repoRoot, SHARED_SKILLS_DIR), { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name);
  const claudeDir = path.join(repoRoot, CLAUDE_SKILLS_DIR);
  const claudeLinks = new Map<string, string>();
  for (const entry of fs.existsSync(claudeDir) ? fs.readdirSync(claudeDir, { withFileTypes: true }) : []) {
    claudeLinks.set(entry.name, entry.isSymbolicLink() ? fs.readlinkSync(path.join(claudeDir, entry.name)) : "");
  }
  return [...problems, ...findSkillParityProblems(sharedSkills, claudeLinks)];
}

const entryPath = process.argv[1] ? path.resolve(process.argv[1]) : "";
if (entryPath === fileURLToPath(import.meta.url)) {
  const problems = scanRepository();
  if (problems.length > 0) {
    console.error("check-agent-pointers: agent instructions point at things that do not exist:");
    for (const problem of problems) console.error(`  ${problem}`);
    process.exit(1);
  }
  console.log("check-agent-pointers: ok");
}
