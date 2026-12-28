import childProcess from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

const repoRoot = path.resolve(fileURLToPath(new URL("..", import.meta.url)));

function make(...args: string[]) {
  // A make that started this suite must not pass its own flags on.
  const { MAKEFLAGS: _flags, MAKELEVEL: _level, MFLAGS: _mflags, ...env } = process.env;
  return childProcess.spawnSync("make", args, { cwd: repoRoot, encoding: "utf8", env });
}

describe("make test-live-<name>", () => {
  it("refuses a name with no live file before starting Vitest, and lists the names", () => {
    const result = make("test-live-no-such-file");
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain("no live test file named 'no-such-file'");
    const names = fs.readdirSync(path.join(repoRoot, "tests/runtime/live"))
      .filter((file) => file.endsWith(".live.test.ts"))
      .map((file) => file.replace(".live.test.ts", ""));
    expect(names.length).toBeGreaterThan(0);
    for (const name of names) expect(result.stderr).toContain(`  ${name}\n`);
    expect(result.stdout).not.toContain("vitest");
  });

  it("selects the exact file, not others that share its prefix", () => {
    const result = make("-n", "test-live-launch-latency");
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('--project runtime-live "tests/runtime/live/launch-latency.live.test.ts"');
  });
});
