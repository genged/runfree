// The `runfree` skill in the agent image (packages/agent-runtime/agent/skills)
// is hand-written text about what the proxy and the CLI do. These tests fail
// when it stops being true. That its commands parse is checked with the public
// docs in emitted-commands.test.ts; that each agent CLI finds it is a live
// proof (tests/runtime/live/runtime-topology.live.test.ts).

import fs from "node:fs";
import path from "node:path";

import { describe, expect, test } from "vitest";

import { syntheticDenialBody } from "../packages/proxy/src/denial.ts";
import { service } from "./services.ts";

const repoRoot = path.resolve(new URL("..", import.meta.url).pathname);
const skill = fs.readFileSync(path.join(repoRoot, "packages/agent-runtime/agent/skills/runfree/SKILL.md"), "utf8");
const [, frontmatter = "", body = ""] = /^---\n([\s\S]*?)\n---\n([\s\S]*)$/.exec(skill) ?? [];

describe("the agent image's runfree skill", () => {
  test("shows the refusal exactly as the proxy sends it", () => {
    const sample = /```text\n([\s\S]*?)```/.exec(body)?.[1] ?? "";
    const host = /^ {2}host: +(\S+)$/m.exec(sample)?.[1] ?? "";
    expect(host).toBe("registry.npmjs.org");
    expect(sample).toContain("reason:");
    expect(syntheticDenialBody(host, "host-not-allowlisted").startsWith(sample)).toBe(true);
    // The line that tells a proxy refusal from a service's own 403.
    expect(body).toContain(`without the line \`${sample.split("\n")[0]}\``);
    // Most tools stop at the certificate of the refusal and never show its body.
    const proxy = fs.readFileSync(path.join(repoRoot, "packages/proxy/src/server.ts"), "utf8");
    const certificateName = /"([a-z]+\.invalid)"/.exec(proxy)?.[1];
    expect(body).toContain(`\`${certificateName}\``);
  });

  test("names only services that exist, and node covers the sample host", () => {
    const list = /ecosystem: ([\s\S]*?)\. For installs/.exec(body)?.[1] ?? "";
    const ids = [...list.matchAll(/`([a-z-]+)`/g)].map((match) => match[1] ?? "");
    expect(ids).toContain("node");
    expect(ids).toContain("python");
    expect(ids.filter((id) => service(id) === undefined)).toEqual([]);
    expect(service("node")?.hosts.map((entry) => entry.host)).toContain("registry.npmjs.org");
  });

  // Every session loads the description, and an agent CLI refuses a skill
  // whose name or description it cannot read.
  test("has the folder's name and a short one-line description", () => {
    const fields = new Map(frontmatter.split("\n").map((line) => {
      const colon = line.indexOf(": ");
      return [line.slice(0, colon), line.slice(colon + 2)] as const;
    }));
    expect([...fields.keys()]).toEqual(["name", "description"]);
    expect(fields.get("name")).toBe("runfree");
    expect(fields.get("description")).not.toMatch(/: /);
    expect(fields.get("description")?.length).toBeLessThanOrEqual(400);
  });

  // Information only: nothing about one machine, project, or account.
  test("holds no host path and no token-like string", () => {
    const hostPaths = (text: string) => text.match(/(?<![\w.:<>/~$}-])(?:~[\w.-]*|\$\{?\w+\}?)?\/[\w.-]+[\w./-]*/g) ?? [];
    for (const sample of ["see (/secrets)", "`/Users/alice/project`", "~/.ssh/id_ed25519", "$HOME/.config/runfree"]) {
      expect(hostPaths(sample), sample).not.toEqual([]);
    }
    expect(hostPaths(skill)).toEqual([]);
    expect(skill).not.toMatch(/\b(?:sk-|gh[pousr]_|github_pat_|xox[a-z]-|eyJ)[\w-]{8,}|[A-Za-z0-9+_-]{40,}/);
  });
});
