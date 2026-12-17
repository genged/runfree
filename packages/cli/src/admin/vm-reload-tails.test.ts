import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, expect, test, vi } from "vitest";

// reloadProxy and convergeProxyPolicy on the VM backend (plan WP6.4): they
// run the backend's own operations, never the Docker probe that reported a
// running proxy VM as "proxy not running".
const seams = vi.hoisted(() => ({
  calls: [] as string[],
  dockerCalls: [] as string[],
  activation: { kind: "waiting", reason: "the running proxy is from another Runfree build" } as Record<string, unknown>,
}));

vi.mock("../runtime/backend.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../runtime/backend.ts")>();
  return {
    ...actual,
    runtimeBackendName: () => "vm",
    runtimeBackend: () => ({
      restart: async (options: { force: boolean }, context: () => { projectRoot: string }) => {
        seams.calls.push(`restart:${options.force}:${path.basename(context().projectRoot)}`);
      },
      setPolicy: async (context: { projectRoot: string }) => {
        seams.calls.push(`setPolicy:${path.basename(context.projectRoot)}`);
        return seams.activation;
      },
    }),
  };
});
vi.mock("../runtime/docker-client.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../runtime/docker-client.ts")>();
  return {
    ...actual,
    createDockerClient: () => {
      seams.dockerCalls.push("createDockerClient");
      throw new Error("test: no Docker on the VM backend");
    },
  };
});

import { createAdminState } from "./context.ts";
import { convergeProxyPolicy, reloadProxy, runAdminAction } from "./options.ts";

let root: string;
let errors: string[];

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "rf-vm-tails-"));
  seams.calls.length = 0;
  seams.dockerCalls.length = 0;
  errors = [];
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation((line: string) => errors.push(String(line)));
});
afterEach(() => {
  vi.restoreAllMocks();
  expect(seams.dockerCalls).toEqual([]);
  fs.rmSync(root, { recursive: true, force: true });
});

function state() {
  const projectRoot = path.join(root, "project");
  const stateDir = path.join(root, "state");
  fs.mkdirSync(path.join(projectRoot, ".runfree"), { recursive: true });
  fs.mkdirSync(stateDir, { recursive: true });
  const policyPath = path.join(projectRoot, ".runfree", "network-policy.json");
  fs.writeFileSync(policyPath, JSON.stringify({ hosts: [] }));
  return createAdminState({
    env: { HOME: root, PATH: "/nonexistent", XDG_STATE_HOME: path.join(root, "xdg") },
    policyPath,
    projectRoot,
    stateDir,
    tokenConfigPath: path.join(stateDir, "tokens.json"),
  });
}

test("reload-policy on VM is the backend's restart, with --force passed through and the admin project as context", async () => {
  expect(await runAdminAction(state(), () => reloadProxy({ force: true }))).toBe(0);
  expect(await runAdminAction(state(), () => reloadProxy())).toBe(0);
  expect(seams.calls).toEqual(["restart:true:project", "restart:false:project"]);
});

test("policy convergence on VM is setPolicy; a change that is saved, not applied, fails the command (as policy use-approved does), never \"proxy not running\"", async () => {
  for (const activation of [
    { kind: "waiting", reason: "the running proxy is from another Runfree build" },
    { kind: "deferred", reason: "the desired policy is not approved" },
  ]) {
    seams.activation = activation;
    errors.length = 0;
    const status = await runAdminAction(state(), () => convergeProxyPolicy()).catch(() => 1);
    expect(status).toBe(1);
    expect(errors.join("\n")).toContain(activation.reason);
    expect(errors.join("\n")).not.toMatch(/proxy not running/);
  }
  expect(seams.calls).toEqual(["setPolicy:project", "setPolicy:project"]);
});
