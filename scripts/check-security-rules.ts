#!/usr/bin/env node

// Security-rules enforcement gate.
//
// Each rule in docs/security-rules.md names the code that keeps it on its
// `Enforced:` line. A reviewer follows that line to the check; if the function
// was renamed or moved, the line points at nothing and the rule reads as
// enforced when no one can find where. This gate checks that every name on an
// `Enforced:` line appears in a file that the same line links, and that a new
// rule cannot ship without an `Enforced:` line. The rules that have none today
// are listed below; the list may only shrink.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = path.resolve(fileURLToPath(new URL("..", import.meta.url)));

export const SECURITY_RULES_DOC = "docs/security-rules.md";

export const RULES_WITHOUT_ENFORCED = new Set([
  "R-1", "R-2", "R-3",
  "POL-2", "POL-4", "POL-5", "POL-6", "POL-7",
  "CRED-1", "CRED-2", "CRED-5",
  "GIT-1", "GIT-4", "GIT-6", "GIT-7", "GIT-8",
  "OLD-3", "OLD-4",
  "WRITE-1", "WRITE-2", "WRITE-3", "WRITE-4", "WRITE-5",
  "MCP-1", "MCP-2", "MCP-3", "MCP-4", "MCP-5",
  "AGENT-2", "FILE-2",
  "LIFE-1", "LIFE-2", "LIFE-6", "LIFE-10",
]);

export type Rule = { id: string; line: number; enforced: string | undefined };

export function parseRules(markdown: string): Rule[] {
  const rules: Rule[] = [];
  const lines = markdown.split("\n");
  let fenced = false;
  lines.forEach((line, index) => {
    if (/^\s*(```|~~~)/.test(line)) fenced = !fenced;
    if (fenced) return;
    const heading = /^### ([A-Z]+-\d+)\./.exec(line);
    if (heading) {
      rules.push({ id: heading[1], line: index + 1, enforced: undefined });
      return;
    }
    const current = rules.at(-1);
    if (/^#{1,3} /.test(line) && current) {
      // A later non-rule heading ends the rule; mark it with a sentinel id.
      rules.push({ id: "", line: index + 1, enforced: undefined });
      return;
    }
    if (current?.id && line.startsWith("Enforced:")) {
      const block = [line];
      for (let next = index + 1; next < lines.length && lines[next].trim() !== "" && !/^\w+:/.test(lines[next]); next++) {
        block.push(lines[next]);
      }
      current.enforced = block.join("\n");
    }
  });
  return rules.filter((rule) => rule.id !== "");
}

export type ReadSource = (repoPath: string) => string | undefined;

export function findRuleProblems(markdown: string, readSource: ReadSource, exempt = RULES_WITHOUT_ENFORCED): string[] {
  const problems: string[] = [];
  const rules = parseRules(markdown);
  const docDir = path.posix.dirname(SECURITY_RULES_DOC);
  for (const rule of rules) {
    if (rule.enforced === undefined) {
      if (!exempt.has(rule.id)) problems.push(`${rule.id} (line ${rule.line}): no Enforced: line; name the function that keeps the rule`);
      continue;
    }
    if (exempt.has(rule.id)) problems.push(`${rule.id}: has an Enforced: line now; remove it from RULES_WITHOUT_ENFORCED`);
    const sources: string[] = [];
    for (const [, target] of rule.enforced.matchAll(/\]\(([^)#\s]+)\)/g)) {
      const repoPath = path.posix.normalize(path.posix.join(docDir, target));
      const text = readSource(repoPath);
      if (text === undefined) problems.push(`${rule.id}: Enforced: links ${repoPath}, which does not exist`);
      else sources.push(text);
    }
    if (sources.length === 0) problems.push(`${rule.id}: Enforced: line links no source file`);
    for (const [, name] of rule.enforced.matchAll(/`([A-Za-z_$][\w$.]*)`/g)) {
      const identifier = name.split(".").at(-1) ?? name;
      const pattern = new RegExp(`\\b${identifier.replace(/\$/g, "\\$")}\\b`);
      if (!sources.some((text) => pattern.test(text))) {
        problems.push(`${rule.id}: Enforced: names \`${name}\`, which no linked file defines or uses`);
      }
    }
  }
  const ids = new Set<string>();
  for (const rule of rules) {
    if (ids.has(rule.id)) problems.push(`${rule.id} (line ${rule.line}): duplicate rule ID`);
    ids.add(rule.id);
  }
  for (const id of exempt) {
    if (!ids.has(id)) problems.push(`${id}: listed in RULES_WITHOUT_ENFORCED but no such rule exists`);
  }
  if (rules.length === 0) problems.push(`${SECURITY_RULES_DOC}: found no rules; the gate would pass vacuously`);
  return problems;
}

export function scanRepository(): string[] {
  const file = path.join(repoRoot, SECURITY_RULES_DOC);
  if (!fs.existsSync(file)) return [`check-security-rules: ${SECURITY_RULES_DOC} is missing; the gate would pass vacuously`];
  const readSource: ReadSource = (repoPath) => {
    const absolute = path.join(repoRoot, repoPath);
    return fs.existsSync(absolute) && fs.statSync(absolute).isFile() ? fs.readFileSync(absolute, "utf8") : undefined;
  };
  return findRuleProblems(fs.readFileSync(file, "utf8"), readSource);
}

const entryPath = process.argv[1] ? path.resolve(process.argv[1]) : "";
if (entryPath === fileURLToPath(import.meta.url)) {
  const problems = scanRepository();
  if (problems.length > 0) {
    console.error("check-security-rules: security-rules.md must name code that exists:");
    for (const problem of problems) console.error(`  ${problem}`);
    process.exit(1);
  }
  console.log("check-security-rules: ok");
}
