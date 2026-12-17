// `revokeDesiredCredentialState` removes a credential's host binding, proxy
// value, receipts, and status. When the proxy cannot be inspected it must
// refuse before touching any of them: a half-removed credential would look
// revoked while the proxy still injects the value.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, expect, test, vi } from "vitest";

import type { ProxyRuntime } from "./admin-core.ts";

const proxy = vi.hoisted(() => ({
  runtime: { state: "not-running" } as ProxyRuntime,
  removed: [] as Array<[string, string]>,
}));

vi.mock("./admin-core.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./admin-core.ts")>();
  return {
    ...actual,
    proxyRuntime: vi.fn(() => proxy.runtime),
  };
});

// The proxy side of a removal, at the runtime backend seam the revocation
// calls (the Docker backend's `removeToken` is `removeProxyRuntimeToken`).
vi.mock("../runtime/backend.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../runtime/backend.ts")>();
  return {
    ...actual,
    runtimeBackend: () => ({
      ...actual.runtimeBackend(),
      removeToken: (runtime: { id: string }, name: string) => {
        proxy.removed.push([runtime.id, name]);
      },
    }),
  };
});

// credential-policy first: the real admin-core reaches it again through the
// runtime backend modules while its mock is being built, and a module first
// evaluated there would bind to the unmocked admin-core.
const { revokeDesiredCredentialState } = await import("./credential-policy.ts");
const { createAdminState } = await import("./context.ts");
const { runAdminAction } = await import("./admin-core.ts");

const PROJECT_ID = "revoke-test";
let root: string;
let configRoot: string;
let stateDir: string;
let tokenConfigPath: string;
let statusPath: string;
let receiptsPath: string;

function seed(): Record<string, string> {
  fs.writeFileSync(tokenConfigPath, `${JSON.stringify({ acme: { source: "env", env: "ACME_TOKEN" } }, null, 2)}\n`);
  fs.writeFileSync(statusPath, `${JSON.stringify({ acme: { ok: true, message: "synced to proxy tmpfs" } }, null, 2)}\n`);
  fs.writeFileSync(receiptsPath, `${JSON.stringify({
    schemaVersion: 1,
    receipts: [{ tokenName: "acme", sourceFingerprint: "fp", proxyStoreGeneration: "gen", resolvedAt: 1 }],
  }, null, 2)}\n`);
  return snapshot();
}

function snapshot(): Record<string, string> {
  return Object.fromEntries([tokenConfigPath, statusPath, receiptsPath].map((file) => [file, fs.readFileSync(file, "utf8")]));
}

async function revoke(): Promise<{ status: number; result?: string; refusal: string }> {
  let result: string | undefined;
  let refusal = "";
  const status = await runAdminAction(createAdminState({
    projectRoot: root,
    packageRoot: "/workspace",
    tokenConfigPath,
    stateDir,
    env: { RUNFREE_TEST_FAKE_DOCKER: "1", RUNFREE_PROJECT_ID: PROJECT_ID },
  }), () => {
    try {
      result = revokeDesiredCredentialState("acme");
    } catch (error) {
      refusal = error instanceof Error ? error.message : String(error);
      throw error;
    }
  });
  return { status, result, refusal };
}

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-revoke-"));
  configRoot = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-revoke-config-"));
  stateDir = path.join(configRoot, "state");
  fs.mkdirSync(stateDir);
  tokenConfigPath = path.join(configRoot, "tokens.json");
  statusPath = path.join(stateDir, "token-sync-status.json");
  receiptsPath = path.join(stateDir, `token-resolution-receipts-${PROJECT_ID}.json`);
  proxy.removed = [];
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(root, { recursive: true, force: true });
  fs.rmSync(configRoot, { recursive: true, force: true });
});

test.each(["docker-unavailable", "proxy-unreachable"] as const)(
  "refuses revocation while proxy state is %s and leaves every record unchanged",
  async (state) => {
    proxy.runtime = { state };
    const before = seed();

    const { status, refusal } = await revoke();

    expect(status).not.toBe(0);
    expect(refusal).toContain(`acme was not removed: cannot verify credential revocation while proxy state is ${state}`);
    expect(proxy.removed).toEqual([]);
    expect(snapshot()).toEqual(before);
  },
);

test("a running proxy loses the value, and the binding, receipt, and status are removed", async () => {
  proxy.runtime = { state: "ready", id: "proxy-1" };
  seed();

  const { status, result } = await revoke();

  expect(status).toBe(0);
  expect(result).toBe("removed");
  expect(proxy.removed).toEqual([["proxy-1", "acme"]]);
  expect(JSON.parse(fs.readFileSync(tokenConfigPath, "utf8"))).not.toHaveProperty("acme");
  expect(JSON.parse(fs.readFileSync(statusPath, "utf8"))).not.toHaveProperty("acme");
  expect(JSON.parse(fs.readFileSync(receiptsPath, "utf8")).receipts).toEqual([]);
});
