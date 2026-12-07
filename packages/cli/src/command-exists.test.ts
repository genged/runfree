import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, test } from "vitest";

import { commandExistsArgv, commandExistsTarget } from "./command-exists.ts";

function exists(name: string): boolean {
  const [command, args] = commandExistsArgv(name);
  return childProcess.spawnSync(command, args, { stdio: "ignore" }).status === 0;
}

describe("commandExistsArgv", () => {
  test("finds a command on PATH and misses an absent one", () => {
    expect(exists("sh")).toBe(true);
    expect(exists("runfree-no-such-command")).toBe(false);
  });

  test("passes the name as data, never as shell code", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "command-exists-"));
    const marker = path.join(dir, "ran");
    expect(exists(`runfree-no-such-command; touch ${marker}`)).toBe(false);
    expect(exists(`$(touch ${marker})`)).toBe(false);
    expect(fs.existsSync(marker)).toBe(false);
  });

  test("does not depend on the caller's PATH holding a shell", () => {
    const [command, args] = commandExistsArgv("runfree-no-such-command");
    const result = childProcess.spawnSync(command, args, { stdio: "ignore", env: { PATH: "/nonexistent" } });
    expect(result.error).toBeUndefined();
    expect(result.status).not.toBe(0);
  });

  test("commandExistsTarget recognizes only its own argv", () => {
    const [command, args] = commandExistsArgv("docker");
    expect(commandExistsTarget(command, args)).toBe("docker");
    expect(commandExistsTarget("/bin/sh", ["-c", "docker ps"])).toBeUndefined();
    expect(commandExistsTarget("docker", ["-v"])).toBeUndefined();
  });
});
