import fs from "node:fs";
import path from "node:path";
import { describe, expect, test } from "vitest";

import type { CliRunResult } from "../tests/support/in-process-cli.ts";
import {
  installCliTestFixture,
  runCliInProject,
  runTsCli,
  selectCurrentDesiredControlsForTsCliProject,
  spawnCliInProject,
  spawnTsCli,
  tmp,
  tmpBase,
} from "./installable-cli.test-harness.ts";

installCliTestFixture();

// The other installable-cli files run the CLI inside the test worker
// (tests/support/in-process-cli.ts). This file keeps the real process under
// coverage: it spawns the prebuilt bundle and requires the in-process run of
// the same invocation to report the same exit status, stdout and stderr, and
// to leave the same files with the same modes. A difference here means the
// in-process runner no longer stands for the real CLI.

const ISO_TIMESTAMP = /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z/g;

function withoutTimestamps(result: CliRunResult): CliRunResult {
  return {
    status: result.status,
    stdout: result.stdout.replace(ISO_TIMESTAMP, "<ts>"),
    stderr: result.stderr.replace(ISO_TIMESTAMP, "<ts>"),
  };
}

/** Every path under the test's temp root, with its type and permission bits. */
function tree(root: string): string[] {
  const entries: string[] = [];
  const walk = (dir: string): void => {
    for (const name of fs.readdirSync(dir).sort()) {
      const file = path.join(dir, name);
      const stat = fs.lstatSync(file);
      const kind = stat.isDirectory() ? "dir" : stat.isSymbolicLink() ? "link" : "file";
      entries.push(`${path.relative(root, file)} ${kind} ${(stat.mode & 0o7777).toString(8)}`);
      if (stat.isDirectory()) walk(file);
    }
  };
  walk(root);
  return entries;
}

describe("installable runfree CLI: real process", () => {
  test("init as a spawned bundle exits 0 and writes the same files and modes as the in-process run", async () => {
    const spawned = spawnCliInProject(["init"]);
    expect(spawned.status, spawned.stderr).toBe(0);
    expect(spawned.stdout).toContain(`project: ${tmp}`);
    const spawnedTree = tree(tmpBase);
    expect(spawnedTree.some((entry) => entry.startsWith("project/.runfree/network-policy.json file "))).toBe(true);

    for (const name of ["project", "xdg-config", "xdg-data", "xdg-state"]) {
      fs.rmSync(path.join(tmpBase, name), { recursive: true, force: true });
    }
    fs.mkdirSync(tmp);

    const inProcess = await runCliInProject(["init"]);
    expect(withoutTimestamps(inProcess)).toEqual(withoutTimestamps(spawned));
    expect(tree(tmpBase)).toEqual(spawnedTree);
  });

  test.each([
    { name: "help", args: ["help"], status: 0 },
    { name: "version", args: ["version"], status: 0 },
    { name: "an unknown command", args: ["bogus-command"], status: 1 },
    { name: "an unknown flag before a mutation", args: ["host", "add", "flag.example", "--bogus"], status: 1 },
    { name: "a refused policy read", args: ["host", "list"], status: 1 },
    { name: "credential status", args: ["credential", "status"], status: undefined },
  ])("a spawned bundle and the in-process run agree on $name", async ({ args, status }) => {
    expect((await runCliInProject(["init"])).status).toBe(0);

    const spawned = spawnCliInProject(args);
    const inProcess = await runCliInProject(args);

    if (status !== undefined) expect(spawned.status, spawned.stderr).toBe(status);
    expect(withoutTimestamps(inProcess)).toEqual(withoutTimestamps(spawned));
  });

  test("a spawned bundle and the in-process run derive the same runtime plan from the same environment", async () => {
    expect((await runTsCli(["init"])).status).toBe(0);
    selectCurrentDesiredControlsForTsCliProject();
    const env = { RUNFREE_RUNTIME_DRY_RUN: "1", RUNFREE_TEST_ONLY_MARKER: "from-the-test" };

    const spawned = spawnTsCli(["status"], env);
    const inProcess = await runTsCli(["status"], env);

    expect(spawned.status, spawned.stderr).toBe(0);
    expect(JSON.parse(spawned.stdout)).toMatchObject({ projectRoot: tmp });
    expect(withoutTimestamps(inProcess)).toEqual(withoutTimestamps(spawned));
    // The run gave the worker its own environment and exit status back.
    expect(process.env.RUNFREE_RUNTIME_DRY_RUN).toBeUndefined();
    expect(process.env.RUNFREE_TEST_ONLY_MARKER).toBeUndefined();
    expect(process.exitCode).toBeUndefined();
  });
});
