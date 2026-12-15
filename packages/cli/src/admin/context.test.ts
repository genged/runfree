import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { expect, test, vi } from "vitest";

import { loadPolicy, runAdminAction } from "./admin-core.ts";
import { createAdminState } from "./context.ts";
import { resolveDeclaredBun } from "../../../../tests/support/build-test-bundles.ts";

test("createAdminState resolves host-owned token config outside project", () => {
  const projectRoot = "/workspace/project";
  const state = createAdminState({
    projectRoot,
    packageRoot: "/workspace",
    env: {
      HOME: "/home/user",
      XDG_CONFIG_HOME: "/home/user/.config",
      RUNFREE_PROJECT_ID: "project-id",
    },
  });

  expect(state.projectRoot).toBe(projectRoot);
  expect(state.tokenConfigPath).toContain(path.join(".config", "runfree", "projects", "project-id", "tokens.json"));
  expect(state.tokenConfigPath.startsWith(projectRoot)).toBe(false);
});

test("createAdminState keeps docker env sanitized", () => {
  const state = createAdminState({
    projectRoot: "/workspace/project",
    packageRoot: "/workspace",
    env: { PATH: "/bin", SECRET: "hidden", DOCKER_HOST: "unix:///docker.sock" },
  });

  expect(state.env.dockerClient.DOCKER_HOST).toBe("unix:///docker.sock");
  expect(state.env.dockerClient.SECRET).toBeUndefined();
});

test("effective policy inspection fails explicitly when no generation is selected", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-admin-no-effective-"));
  const stateRoot = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-admin-no-effective-state-"));
  const desiredPath = path.join(root, ".runfree", "network-policy.json");
  fs.mkdirSync(path.dirname(desiredPath), { recursive: true });
  fs.writeFileSync(desiredPath, '{"version":2,"hosts":["agent-controlled.example.com"]}\n');
  const error = vi.spyOn(console, "error").mockImplementation(() => {});
  try {
    const status = await runAdminAction(createAdminState({
      projectRoot: root,
      packageRoot: "/workspace",
      policyPath: desiredPath,
      policyAccess: "effective-read-only",
      effectiveControlSelected: false,
      stateDir: stateRoot,
      env: { XDG_CONFIG_HOME: path.join(stateRoot, "config") },
    }), () => {
      loadPolicy();
    });

    expect(status).toBe(1);
    const rendered = error.mock.calls.flat().join("\n");
    expect(rendered).toContain("no effective policy generation is selected for this project yet");
    expect(rendered).toContain("runfree up");
    expect(rendered).toContain("runfree policy status");
  } finally {
    // Files share a worker's console: a spy left in place would swallow every
    // later file's errors.
    error.mockRestore();
    fs.rmSync(root, { recursive: true });
    fs.rmSync(stateRoot, { recursive: true });
  }
});

// Under Bun (the compiled CLI) assigning `undefined` to `process.exitCode`
// keeps the previous value; Node clears it. Node cannot emulate that
// (`exitCode` is not redefinable), so this runs real Bun: the declared one,
// through `bunw`, on these sources. A deferred sync (75) followed by a
// successful one must report 0, or a cold launch's fallback exits 75.
test("under Bun an admin action's status is its own, not the previous action's", (context) => {
  const resolution = resolveDeclaredBun();
  if ("unavailable" in resolution) context.skip();
  const bun = (resolution as { bun: string }).bun;
  const adminCore = path.join(import.meta.dirname, "admin-core.ts");
  const adminContext = path.join(import.meta.dirname, "context.ts");
  const script = [
    `const { runAdminAction } = await import(${JSON.stringify(adminCore)});`,
    `const { createAdminState } = await import(${JSON.stringify(adminContext)});`,
    "const state = () => createAdminState({ projectRoot: \"/workspace/project\", packageRoot: \"/workspace\", env: {} });",
    "const statuses = [];",
    "statuses.push(await runAdminAction(state(), () => { process.exitCode = 75; }));",
    "statuses.push(await runAdminAction(state(), () => {}));",
    "statuses.push(await runAdminAction(state(), () => { process.exitCode = 3; }));",
    "console.log(JSON.stringify({ statuses, after: process.exitCode ?? 0 }));",
  ].join("\n");
  const result = childProcess.spawnSync(bun, ["-e", script], { encoding: "utf8", env: { PATH: process.env.PATH ?? "" } });
  expect(result.status, result.stderr).toBe(0);
  expect(JSON.parse(result.stdout.trim().split("\n").at(-1) ?? "")).toEqual({ statuses: [75, 0, 3], after: 0 });
});
