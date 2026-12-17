// VM runtime spec VM-SEL-1: a release-built binary refuses RUNFREE_BACKEND
// before any side effect, and runs once it is unset (the reclaim). Builds
// packages/cli/src/cli.ts with the exact `--define` the release packaging
// script passes (read from the script, so the two cannot drift), using the
// Bun that `bunw` pins.
import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

const repoRoot = path.resolve(new URL("..", import.meta.url).pathname);

function releaseDefine(): string[] {
  const script = fs.readFileSync(path.join(repoRoot, "scripts/package-homebrew-artifacts.sh"), "utf8");
  const match = /--define (RUNFREE_DEV_SWITCHES=false)\b/.exec(script);
  if (!match) throw new Error("package-homebrew-artifacts.sh does not build with --define RUNFREE_DEV_SWITCHES=false");
  return ["--define", match[1] as string];
}

function listTree(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    out.push(path.relative(dir, full));
    if (entry.isDirectory()) out.push(...listTree(full).map((child) => path.join(entry.name, child)));
  }
  return out.sort();
}

describe("release-built binary and RUNFREE_BACKEND (VM-SEL-1)", () => {
  let work: string;
  let binary: string;

  beforeAll(() => {
    work = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-release-switches-"));
    binary = path.join(work, "bin", "runfree");
    const buildCwd = path.join(work, "build");
    fs.mkdirSync(buildCwd, { recursive: true });
    const result = childProcess.spawnSync(
      path.join(repoRoot, "bunw"),
      ["build", path.join(repoRoot, "packages/cli/src/cli.ts"), "--compile", ...releaseDefine(), "--outfile", binary],
      { cwd: buildCwd, encoding: "utf8" },
    );
    if (result.status !== 0) throw new Error(`bun build failed: ${result.stderr}`);
    fs.rmSync(buildCwd, { recursive: true, force: true });
  }, 120_000);

  afterAll(() => {
    fs.rmSync(work, { recursive: true, force: true });
  });

  function run(args: string[], extraEnv: Record<string, string>): { status: number | null; stderr: string; created: string[] } {
    const home = fs.mkdtempSync(path.join(work, "home-"));
    const project = fs.mkdtempSync(path.join(work, "project-"));
    const result = childProcess.spawnSync(binary, ["--workspace", project, ...args], {
      cwd: project,
      encoding: "utf8",
      timeout: 60_000,
      env: {
        PATH: process.env.PATH ?? "/usr/bin:/bin",
        HOME: home,
        XDG_STATE_HOME: path.join(home, "state"),
        XDG_CONFIG_HOME: path.join(home, "config"),
        XDG_CACHE_HOME: path.join(home, "cache"),
        ...extraEnv,
      },
    });
    return { status: result.status, stderr: result.stderr, created: [...listTree(home), ...listTree(project)] };
  }

  test.each(["vm", "docker", ""])("RUNFREE_BACKEND=%j refuses before creating anything", (value) => {
    const result = run(["status"], { RUNFREE_BACKEND: value });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("RUNFREE_BACKEND is set, but it is a developer switch and this release build of runfree does not read it");
    expect(result.stderr).toContain("Unset RUNFREE_BACKEND");
    expect(result.created).toEqual([]);
  });

  test("reclaim: with RUNFREE_BACKEND unset the same binary runs", () => {
    const result = run(["version"], {});
    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).not.toContain("RUNFREE_BACKEND");
  });
});
