// Revocation against a Docker client that cannot reach the daemon. With
// `--format`, `docker info` exits 0 although the daemon answered with an
// error, so a check that trusts that exit code reads a running proxy as
// absent, and `credential remove` says "removed" while the proxy still
// injects the value.

import type childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, expect, test, vi } from "vitest";

import { runAdminAction } from "./admin-core.ts";
import { createAdminState } from "./context.ts";
import { revokeDesiredCredentialState } from "./credential-policy.ts";

let root: string;
beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-revoke-docker-"));
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(root, { recursive: true, force: true });
});

/** The Docker client's own exit codes when the daemon answers every call with an error. */
function daemonError(command: string, args: readonly string[]): childProcess.SpawnSyncReturns<string> {
  const result = (status: number, stdout = "") => ({ pid: 1, status, signal: null, stdout, stderr: status ? "Error response from daemon" : "", output: [null, stdout, ""] });
  if (command !== "docker") return result(0, "/usr/bin/docker\n");
  return args[0] === "info" && args.includes("--format") ? result(0, "\n") : result(1);
}

test("a daemon that answers with an error refuses revocation and leaves the binding", async () => {
  const projectRoot = path.join(root, "project");
  fs.mkdirSync(projectRoot);
  const tokenConfigPath = path.join(root, "tokens.json");
  fs.writeFileSync(tokenConfigPath, JSON.stringify({ acme: { source: "env", env: "ACME_TOKEN" } }));
  let refusal = "";
  const status = await runAdminAction(createAdminState({
    projectRoot, packageRoot: "/workspace", tokenConfigPath, stateDir: path.join(root, "state"),
    env: { RUNFREE_PROJECT_ID: "revoke-test" }, processRunner: daemonError,
  }), () => {
    try {
      revokeDesiredCredentialState("acme");
    } catch (error) {
      refusal = error instanceof Error ? error.message : String(error);
      throw error;
    }
  });
  expect(status).not.toBe(0);
  expect(refusal).toContain("cannot verify credential revocation while proxy state is docker-unavailable");
  expect(JSON.parse(fs.readFileSync(tokenConfigPath, "utf8"))).toHaveProperty("acme");
});
