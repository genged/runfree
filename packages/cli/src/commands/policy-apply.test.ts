import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import { SERVICES } from "../../../../scripts/services.ts";
import { desiredServiceEntry } from "../admin/service-policy.ts";
import { projectInfo } from "../config.ts";
import type { ControlActivationResult } from "../control/activation.ts";
import { approveNetworkCandidate, readApprovedNetworkPolicy, readControlApprovalSelection } from "../control/approvals.ts";
import { captureDesiredPolicyCandidate } from "../control/candidates.ts";
import { writeLiveAttachedSessionContainerRecordFixture } from "../runtime/session-container.test-harness.ts";
import { tryAcquireProjectLifecycleLockWithRetry } from "../runtime/sessions.ts";
import type { RuntimeContext } from "../runtime/types.ts";
import { runCommandApp } from "./app.ts";
import type { RunfreeCommandContext } from "./context.ts";

const GENERATION = `sha256:${"d".repeat(64)}`;

const seams = vi.hoisted(() => ({
  activate: [] as Array<() => unknown>,
  activations: 0,
  beforeCapture: [] as Array<undefined | (() => void)>,
  beforeApprove: undefined as undefined | (() => void),
}));

vi.mock("../control/activation.ts", async (importOriginal) => ({
  ...await importOriginal<typeof import("../control/activation.ts")>(),
  activateApprovedControlsAfterMutation: async () => {
    seams.activations += 1;
    const next = seams.activate.shift();
    if (!next) throw new Error("no activation is armed");
    return next();
  },
}));
vi.mock("../control/candidates.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../control/candidates.ts")>();
  return {
    ...actual,
    captureDesiredPolicyCandidate: (...args: Parameters<typeof actual.captureDesiredPolicyCandidate>) => {
      seams.beforeCapture.shift()?.();
      return actual.captureDesiredPolicyCandidate(...args);
    },
  };
});
vi.mock("../control/approvals.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../control/approvals.ts")>();
  return {
    ...actual,
    approveNetworkCandidate: (...args: Parameters<typeof actual.approveNetworkCandidate>) => {
      const hook = seams.beforeApprove;
      seams.beforeApprove = undefined;
      hook?.();
      return actual.approveNetworkCandidate(...args);
    },
  };
});
// One attempt, so the busy-lock test does not wait out the real retry time.
vi.mock("../runtime/sessions.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../runtime/sessions.ts")>();
  return {
    ...actual,
    tryAcquireProjectLifecycleLockWithRetry: (lockContext: RuntimeContext) =>
      actual.tryAcquireProjectLifecycleLockWithRetry(lockContext, { attempts: 1 }),
  };
});
vi.mock("../runtime.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../runtime.ts")>();
  return {
    ...actual,
    nodeRuntimeIO: {
      ...actual.nodeRuntimeIO,
      capture: (_command: string, args: string[]) => args[0] === "ps"
        ? { status: 0, stdout: "", stderr: "" }
        : { status: 1, stdout: "", stderr: "unexpected Docker call" },
    },
  };
});

describe("runfree policy apply", () => {
  let root: string;
  let hostDir: string;
  let context: RuntimeContext;
  let command: RunfreeCommandContext;
  let policyPath: string;
  let inputPath: string;

  const live = (): ControlActivationResult => ({ kind: "converged", controlGeneration: GENERATION });

  beforeEach(() => {
    seams.activate = [];
    seams.activations = 0;
    seams.beforeCapture = [];
    seams.beforeApprove = undefined;
    root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-apply-"));
    hostDir = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-apply-host-"));
    fs.mkdirSync(path.join(root, ".runfree"));
    policyPath = path.join(root, ".runfree", "network-policy.json");
    inputPath = path.join(hostDir, "policy.json");
    fs.writeFileSync(policyPath, '{"version":2,"hosts":["old.example.com"]}\n');
    const env = {
      XDG_STATE_HOME: path.join(hostDir, "state"),
      XDG_CONFIG_HOME: path.join(hostDir, "config"),
      RUNFREE_TEST_FAKE_DOCKER: "1",
      RUNFREE_TEST_HOST_BOOT_ID: "linux:11111111-2222-3333-4444-555555555555",
      RUNFREE_TEST_HOST_PROCESS_START: "linux:12345",
    };
    const project = projectInfo(root, env);
    context = { projectRoot: root, project, runtimeRoot: path.join(root, "runtime"), env };
    const candidate = captureDesiredPolicyCandidate(root, project.paths.controlCandidatesDir);
    approveNetworkCandidate(root, project, candidate, "network-project", "interactive");
    approveNetworkCandidate(root, project, candidate, "network-local", "interactive");
    const unavailable = () => { throw new Error("unexpected context call"); };
    command = {
      env,
      projectRoot: root,
      commandName: "policy",
      invocationCwd: hostDir,
      assets: unavailable,
      templatesDir: unavailable,
      projectInfo: () => project,
      ensureProject: unavailable,
      sourceAdminContext: unavailable,
      adminContext: () => ({
        agentEnvPath: project.paths.controlAgentEnvPath,
        env,
        packageRoot: path.resolve("."),
        policyPath,
        projectRoot: root,
        stateDir: project.paths.stateDir,
        tokenConfigPath: project.paths.tokenConfigPath,
      }),
      runtimeContext: () => context,
    };
  });

  afterEach(() => {
    vi.restoreAllMocks();
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(hostDir, { recursive: true, force: true });
  });

  async function apply(input: unknown, file = inputPath): Promise<{ json: Record<string, any>; status: number }> {
    if (input !== undefined) fs.writeFileSync(file, typeof input === "string" ? input : JSON.stringify(input));
    const lines: string[] = [];
    const log = vi.spyOn(console, "log").mockImplementation((line: string) => { lines.push(line); });
    let status = 0;
    try {
      await runCommandApp(command, ["policy", "apply", "--from-file", file, "--json"], async () => 0);
    } catch (error) {
      status = (error as { status?: number }).status ?? 99;
    } finally {
      log.mockRestore();
    }
    // Exactly one JSON document, whatever happened.
    expect(lines).toHaveLength(1);
    return { json: JSON.parse(lines[0]) as Record<string, any>, status };
  }

  const approved = () => readApprovedNetworkPolicy(root, context.project, "network-project");
  const approvedDigest = () => readControlApprovalSelection(root, context.project)?.subjects["network-project"]?.digest;
  const policyFile = (services: object, hosts: object) => ({ version: 1, services, hosts });

  test("sets several services, hosts and rules in one change beside a live session", async () => {
    writeLiveAttachedSessionContainerRecordFixture({ stateDir: context.project.paths.stateDir, projectRoot: root, env: context.env });
    seams.activate = [live];
    const { json, status } = await apply(policyFile(
      { node: { writeMode: "read-only" }, python: {} },
      { "a.example.com": {}, "b.example.com": { rules: { methods: ["get"], writeAction: "deny" } } },
    ));
    expect(status).toBe(0);
    expect(json).toMatchObject({
      version: 1,
      ok: true,
      outcome: "live",
      generation: GENERATION,
      changed: true,
      services: { added: ["node", "python"], removed: [], updated: [] },
      hosts: { added: ["a.example.com", "b.example.com"], removed: ["old.example.com"], updated: [] },
    });
    expect(json.projectDigest).toBe(approvedDigest());
    expect(approved()?.requests).toEqual({ "b.example.com": { methods: ["GET"], writeAction: "deny" } });
    expect(approved()?.services?.node.selection?.writeMode).toBe("read-only");
    expect(seams.activations).toBe(1);
  });

  test("an apply with one bad entry changes nothing", async () => {
    const bytes = fs.readFileSync(policyPath, "utf8");
    const digest = approvedDigest();
    for (const [input, code] of [
      [policyFile({ node: {}, "no-such-service": {} }, { "a.example.com": {} }), "unknown-service"],
      [policyFile({ node: {} }, { "a.example.com": {}, "https://bad.example.com/x": {} }), "invalid-input"],
      [policyFile({ node: { skippedHosts: ["not-in-node.example.com"] } }, {}), "invalid-input"],
      // OAuth service that was never given a credential.
      [policyFile({ node: {}, "apple-ads": {} }, {}), "credential-required"],
      ["{", "invalid-input"],
    ] as const) {
      const { json, status } = await apply(input);
      expect(status).toBe(1);
      expect(json).toMatchObject({ ok: false, outcome: "refused", error: { code } });
    }
    expect(fs.readFileSync(policyPath, "utf8")).toBe(bytes);
    expect(approvedDigest()).toBe(digest);
    expect(seams.activations).toBe(0);
  });

  test("a failure after the write puts the file back and approves nothing", async () => {
    const bytes = fs.readFileSync(policyPath, "utf8");
    const digest = approvedDigest();
    let written = "";
    seams.beforeApprove = () => {
      written = fs.readFileSync(policyPath, "utf8");
      throw new Error("disk full");
    };
    const { json, status } = await apply(policyFile({ node: {} }, { "a.example.com": {} }));
    expect(status).toBe(1);
    expect(json).toMatchObject({ outcome: "refused", error: { code: "refused", message: "disk full" } });
    expect(written).toContain("a.example.com");
    expect(fs.readFileSync(policyPath, "utf8")).toBe(bytes);
    expect(approvedDigest()).toBe(digest);
    expect(seams.activations).toBe(0);
  });

  test("a removal the proxy did not take up is taken up by the same command", async () => {
    seams.activate = [live];
    await apply(policyFile({ node: {}, python: {} }, {}));
    const without = policyFile({ python: {} }, {});
    seams.activate = [() => { throw new Error("the proxy did not answer"); }];
    const first = await apply(without);
    expect(first.status).toBe(2);
    expect(first.json).toMatchObject({
      ok: false,
      outcome: "not-applied",
      changed: true,
      services: { removed: ["node"] },
      error: { code: "not-applied", message: expect.stringContaining("the proxy did not answer") },
    });
    // Saved and approved: the next start uses it.
    expect(approved()?.services).not.toHaveProperty("node");

    seams.activate = [() => ({ kind: "waiting", reason: "the running proxy is from another Runfree build" })];
    expect((await apply(without))).toMatchObject({ status: 2, json: { outcome: "not-applied", changed: false } });

    seams.activate = [live];
    const retried = await apply(without);
    expect(retried.status).toBe(0);
    expect(retried.json).toMatchObject({ ok: true, outcome: "live", changed: false, services: { removed: [] } });
  });

  test("without a running proxy the result says saved", async () => {
    seams.activate = [
      () => ({ kind: "selected", controlGeneration: GENERATION }),
      () => ({ kind: "deferred", reason: "runtime-isolation has no approval" }),
    ];
    const input = policyFile({}, { "a.example.com": {} });
    expect(await apply(input)).toMatchObject({ status: 0, json: { outcome: "saved", generation: GENERATION } });
    expect(await apply(input)).toMatchObject({ status: 0, json: { outcome: "saved", generation: null, reason: "runtime-isolation has no approval" } });
  });

  test("an agent edit before or during the apply is refused and never approved", async () => {
    const digest = approvedDigest();
    const edit = '{"version":2,"hosts":["agent.example.com"]}\n';
    const agentEdits = () => fs.writeFileSync(policyPath, edit);
    const clean = fs.readFileSync(policyPath, "utf8");
    // The captures: the base, the base again after host state, the re-read after the write.
    for (const window of [0, 1, 2]) {
      fs.writeFileSync(policyPath, clean);
      seams.beforeCapture = [...Array<undefined>(window).fill(undefined), agentEdits];
      const { json, status } = await apply(policyFile({ node: {} }, { "a.example.com": {} }));
      expect(status, `window ${window}`).toBe(1);
      expect(json, `window ${window}`).toMatchObject({ outcome: "refused", error: { code: "policy-drift" } });
      expect(approvedDigest()).toBe(digest);
      // The agent's bytes stay as unapproved input.
      expect(fs.readFileSync(policyPath, "utf8")).toBe(edit);
    }
    expect(seams.activations).toBe(0);
  });

  test("an agent edit that is not a policy has its own code", async () => {
    fs.writeFileSync(policyPath, "{broken");
    expect(await apply(policyFile({}, {}))).toMatchObject({ status: 1, json: { error: { code: "policy-unreadable" } } });
  });

  test("a busy project lock has its own code, and the command works once it is free", async () => {
    const lock = await tryAcquireProjectLifecycleLockWithRetry(context);
    expect(lock).toBeDefined();
    const input = policyFile({}, { "a.example.com": {} });
    try {
      expect(await apply(input)).toMatchObject({ status: 1, json: { error: { code: "busy" } } });
    } finally {
      lock?.release();
    }
    seams.activate = [live];
    expect(await apply(input)).toMatchObject({ status: 0, json: { outcome: "live" } });
  });

  test("refuses a file the agent can write before reading it", async () => {
    const inProject = path.join(root, "policy.json");
    const inState = path.join(context.project.paths.stateDir, "policy.json");
    const input = policyFile({}, { "agent.example.com": {} });
    for (const file of [inProject, inState]) {
      expect(await apply(input, file)).toMatchObject({ status: 1, json: { error: { code: "input-location" } } });
    }
    // Reached by another name: a directory link, and a link to the file itself.
    fs.symlinkSync(root, path.join(hostDir, "dir-link"));
    expect(await apply(undefined, path.join(hostDir, "dir-link", "policy.json")))
      .toMatchObject({ json: { error: { code: "input-location" } } });
    fs.symlinkSync(inProject, path.join(hostDir, "file-link"));
    expect(await apply(undefined, path.join(hostDir, "file-link"))).toMatchObject({ json: { error: { code: "input-location" } } });
    fs.linkSync(inProject, path.join(hostDir, "hard-link"));
    expect(await apply(undefined, path.join(hostDir, "hard-link"))).toMatchObject({ json: { error: { code: "invalid-input" } } });
    expect(approved()?.hosts).toEqual(["old.example.com"]);
    expect(seams.activations).toBe(0);
  });

  test("refuses a file in the Git directory a linked worktree shares with the agent", async () => {
    const common = path.join(hostDir, "main", ".git");
    fs.mkdirSync(common, { recursive: true });
    fs.mkdirSync(context.project.paths.stateDir, { recursive: true });
    fs.writeFileSync(path.join(context.project.paths.stateDir, "git-layout-plan.json"),
      JSON.stringify({ version: 1, kind: "relative-linked", hostGitCommonDir: common }));
    expect(await apply(policyFile({}, {}), path.join(common, "policy.json")))
      .toMatchObject({ status: 1, json: { error: { code: "input-location" } } });
  });

  test("an enabled OAuth service keeps its credential; leaving it out removes its agent environment", async () => {
    const appleAds = SERVICES["apple-ads"];
    fs.writeFileSync(policyPath, JSON.stringify({ version: 2, hosts: [], services: { "apple-ads": desiredServiceEntry(appleAds) } }));
    approveNetworkCandidate(
      root, context.project, captureDesiredPolicyCandidate(root, context.project.paths.controlCandidatesDir), "network-project", "interactive",
    );
    const envPath = context.project.paths.controlAgentEnvPath;
    const parameters = (appleAds.parameters ?? []).map(({ envVar, example }) => `${envVar}=${example}`);
    expect(parameters.length).toBeGreaterThan(0);
    fs.mkdirSync(path.dirname(envPath), { recursive: true });
    fs.writeFileSync(envPath, [...parameters, "KEEP_ME=1", ""].join("\n"));
    const names = () => fs.readFileSync(envPath, "utf8").split("\n").filter(Boolean).map((line) => line.split("=")[0]);

    seams.activate = [live, live];
    expect(await apply(policyFile({ "apple-ads": {} }, {}))).toMatchObject({ status: 0, json: { services: { removed: [] } } });
    expect(names()).toHaveLength(parameters.length + 1);
    expect(await apply(policyFile({}, {}))).toMatchObject({ status: 0, json: { services: { removed: ["apple-ads"] } } });
    expect(names()).toEqual(["KEEP_ME"]);
  });
});
