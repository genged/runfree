import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, test, vi } from "vitest";

import { DEFAULT_WRITE_ACTION } from "@runfree/runtime-contracts/network-policy";
import { runAdminAction } from "./admin-core.ts";
import { createAdminState } from "./context.ts";
import { describeWritePosture, domainExplainIntent, domainList } from "./domain-policy.ts";

// `runfree host list` / `host explain` are the operator's view of egress
// policy. These tests drive the real policy loader against a temp project and
// pin the printed lines and exit status.

const roots: string[] = [];
const spies: Array<{ mockRestore(): void }> = [];

afterEach(() => {
  for (const spy of spies.splice(0)) spy.mockRestore();
  for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
});

type Run = { status: number; out: string[]; err: string };

async function runWithPolicy(policy: unknown, action: () => void): Promise<Run> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-domain-policy-"));
  roots.push(root);
  const projectRoot = path.join(root, "project");
  const home = path.join(root, "home");
  const policyPath = path.join(projectRoot, ".runfree", "network-policy.json");
  fs.mkdirSync(path.dirname(policyPath), { recursive: true });
  fs.writeFileSync(policyPath, `${JSON.stringify(policy, null, 2)}\n`);
  const state = createAdminState({
    env: {
      HOME: home,
      PATH: process.env.PATH,
      XDG_CONFIG_HOME: path.join(home, ".config"),
      XDG_STATE_HOME: path.join(home, ".local", "state"),
    },
    policyPath,
    projectRoot,
    stateDir: path.join(root, "state"),
  });
  const out: string[] = [];
  const err: string[] = [];
  spies.push(vi.spyOn(console, "log").mockImplementation((message) => { out.push(String(message)); }));
  spies.push(vi.spyOn(console, "error").mockImplementation((message) => { err.push(String(message)); }));
  const status = await runAdminAction(state, action);
  return { status, out, err: err.join("\n") };
}

const bearer = (host: string, extra: Record<string, unknown> = {}) => ({ host, header: "Authorization", scheme: "bearer", ...extra });

describe("domainList (host list)", () => {
  test.each([
    { name: "sorts hosts, one per line", hosts: ["zeta.example.com", "api.example.com", "mid.example.com"], expected: ["api.example.com", "mid.example.com", "zeta.example.com"] },
    { name: "prints nothing for an empty allowlist", hosts: [], expected: [] },
  ])("$name", async ({ hosts, expected }) => {
    const run = await runWithPolicy({ hosts, tokens: {} }, () => domainList());
    expect(run.status).toBe(0);
    expect(run.out).toEqual(expected);
  });
});

describe("domainExplainIntent (host explain)", () => {
  test("a host not in the allowlist prints the add hint and no credential or rule lines", async () => {
    const run = await runWithPolicy(
      { hosts: ["api.example.com"], tokens: { gh: { description: "gh", credentials: [bearer("api.example.com")] } } },
      () => domainExplainIntent({ host: "other.example.com" }),
    );
    expect(run.status).toBe(0);
    expect(run.out).toEqual([
      "other.example.com is not allowlisted",
      "add it with: runfree host add other.example.com",
    ]);
  });

  test.each([
    { input: "API.Example.COM" },
    { input: "  api.example.com  " },
  ])("normalizes input $input to the allowlisted host", async ({ input }) => {
    const run = await runWithPolicy({ hosts: ["api.example.com"], tokens: {} }, () => domainExplainIntent({ host: input }));
    expect(run.status).toBe(0);
    expect(run.out[0]).toBe("api.example.com is allowlisted");
  });

  test.each([
    { input: "", message: "expected hostname, got empty value" },
    { input: "https://api.example.com/x", message: "expected hostname, got URL" },
  ])("rejects invalid input $input with a non-zero status and the normalizer message", async ({ input, message }) => {
    const run = await runWithPolicy({ hosts: ["api.example.com"], tokens: {} }, () => domainExplainIntent({ host: input }));
    expect(run.status).not.toBe(0);
    expect(run.out).toEqual([]);
    expect(run.err).toContain(message);
    expect(run.err).not.toMatch(/\n\s+at /);
  });

  test("an allowlisted host with no credentials prints credential: none and the default posture", async () => {
    const run = await runWithPolicy({ hosts: ["api.example.com"], tokens: {} }, () => domainExplainIntent({ host: "api.example.com" }));
    expect(run.status).toBe(0);
    expect(run.out).toEqual([
      "api.example.com is allowlisted",
      "credential: none",
      "request rules: none (all methods, all paths, git push allowed)",
      `write action: ${DEFAULT_WRITE_ACTION} (built-in default ${DEFAULT_WRITE_ACTION})`,
    ]);
  });

  test("prints one credential line per credential for that host only, with scope", async () => {
    const run = await runWithPolicy(
      {
        hosts: ["api.example.com", "other.example.com"],
        tokens: {
          alpha: { description: "alpha", credentials: [bearer("api.example.com"), bearer("other.example.com")] },
          beta: { description: "beta", credentials: [{ host: "api.example.com", header: "X-Api-Key", scheme: "raw", pathPrefix: "/v1/" }] },
          gamma: { description: "gamma", credentials: [{ host: "other.example.com", header: "X-Gamma", scheme: "raw" }] },
        },
      },
      () => domainExplainIntent({ host: "api.example.com" }),
    );
    expect(run.err).toBe("");
    expect(run.status).toBe(0);
    const credentialLines = run.out.filter((line) => line.startsWith("credential:"));
    expect(credentialLines).toEqual([
      "credential: alpha -> Authorization (bearer)",
      "credential: beta -> X-Api-Key (raw, path /v1/)",
    ]);
    expect(run.out.join("\n")).not.toContain("gamma");
  });

  test.each([
    { name: "no rule", rule: undefined, expected: "request rules: none (all methods, all paths, git push allowed)" },
    { name: "read-only methods", rule: { methods: ["GET", "HEAD", "OPTIONS"] }, expected: "request rules: methods=GET,HEAD,OPTIONS pathPrefixes=all gitPush=allow" },
    { name: "path prefixes", rule: { pathPrefixes: ["/repos/a/", "/repos/b/"] }, expected: "request rules: methods=all pathPrefixes=/repos/a/,/repos/b/ gitPush=allow" },
    { name: "git push deny", rule: { gitPush: "deny" }, expected: "request rules: methods=all pathPrefixes=all gitPush=deny" },
  ])("request rules line: $name", async ({ rule, expected }) => {
    const policy = { hosts: ["api.example.com"], tokens: {}, ...(rule ? { requests: { "api.example.com": rule } } : {}) };
    const run = await runWithPolicy(policy, () => domainExplainIntent({ host: "api.example.com" }));
    expect(run.status).toBe(0);
    expect(run.out[2]).toBe(expected);
  });

  test.each([
    { name: "per-host rule beats project writeApproval", extra: { writeApproval: "allow", requests: { "api.example.com": { writeAction: "deny" } } }, expected: "write action: deny (per-host rule)" },
    { name: "project writeApproval beats the built-in default", extra: { writeApproval: "allow" }, expected: "write action: allow (project writeApproval)" },
    { name: "a rule on another host does not leak", extra: { requests: { "other.example.com": { writeAction: "allow" } } }, expected: `write action: ${DEFAULT_WRITE_ACTION} (built-in default ${DEFAULT_WRITE_ACTION})` },
  ])("write action line: $name", async ({ extra, expected }) => {
    const policy = { hosts: ["api.example.com", "other.example.com"], tokens: {}, ...extra };
    const run = await runWithPolicy(policy, () => domainExplainIntent({ host: "api.example.com" }));
    expect(run.status).toBe(0);
    expect(run.out.at(-1)).toBe(expected);
  });
});

describe("describeWritePosture precedence", () => {
  test.each<{ name: string; policy: Parameters<typeof describeWritePosture>[0]; expected: string }>([
    { name: "per-host rule wins over writeApproval", policy: { requests: { "a.example.com": { writeAction: "deny" } }, writeApproval: "allow" }, expected: "deny (per-host rule)" },
    { name: "writeApproval wins over the default", policy: { requests: {}, writeApproval: "deny" }, expected: "deny (project writeApproval)" },
    { name: "built-in default when nothing is set", policy: { requests: {}, writeApproval: undefined }, expected: `${DEFAULT_WRITE_ACTION} (built-in default ${DEFAULT_WRITE_ACTION})` },
    { name: "another host's rule does not leak", policy: { requests: { "b.example.com": { writeAction: "allow" } }, writeApproval: "deny" }, expected: "deny (project writeApproval)" },
  ])("$name", ({ policy, expected }) => {
    expect(describeWritePosture(policy, "a.example.com")).toBe(expected);
  });
});
