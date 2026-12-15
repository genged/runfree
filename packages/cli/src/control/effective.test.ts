import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import { projectInfo } from "../config.ts";
import {
  approveNetworkCandidate,
  approveRuntimeIsolationControl,
  readApprovedNetworkPolicy,
} from "./approvals.ts";
import { captureDesiredPolicyCandidate } from "./candidates.ts";
import type { CompiledDesiredPolicy } from "./compiler.ts";
import { validateNetworkPolicy } from "@runfree/runtime-contracts/network-policy";
import { validateOAuthMediationPolicy } from "@runfree/runtime-contracts/oauth-mediation-policy";
import { flushWarnings, pendingWarningsForTest } from "../warnings.ts";
import { compileDesiredPolicies } from "./compiler.ts";
import {
  clearConvergedPolicyReceipt,
  cleanupEffectivePolicyGenerations,
  convergeEffectivePolicyGeneration,
  publishEffectivePolicyGeneration,
  readActiveControlSelection,
  readConvergedPolicyReceipt,
  readEffectiveControlProvenance,
  reconcileMcpOAuthProvidersForTest,
  selectEffectivePolicyGeneration,
  verifyEffectivePolicyGeneration,
  compiledPolicyBase,
  EffectivePolicyBaseChangedError,
} from "./effective.ts";

// A reboot renumbers the volume. Nothing else about the checkout changes, so
// this seam moves exactly the observation that used to enter the generation.
const seams = vi.hoisted(() => ({ checkoutFingerprintSuffix: "" }));

vi.mock("./subjects.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./subjects.ts")>();
  return {
    ...actual,
    checkoutFingerprint: (...args: Parameters<typeof actual.checkoutFingerprint>) =>
      `${actual.checkoutFingerprint(...args)}${seams.checkoutFingerprintSuffix}`,
  };
});


// Records which paths `fsyncSync` was called on, by mapping each descriptor
// back to the path `openSync` opened it from, so a test can require the
// parent-directory fsync rather than any fsync.
function fsyncedPaths(run: () => void): string[] {
  const opened = new Map<number, string>();
  const synced: string[] = [];
  const originalOpen = fs.openSync.bind(fs);
  const originalFsync = fs.fsyncSync.bind(fs);
  const openSpy = vi.spyOn(fs, "openSync").mockImplementation(((target: fs.PathLike, ...rest: unknown[]) => {
    const descriptor = (originalOpen as (...args: unknown[]) => number)(target, ...rest);
    opened.set(descriptor, String(target));
    return descriptor;
  }) as typeof fs.openSync);
  const fsyncSpy = vi.spyOn(fs, "fsyncSync").mockImplementation((descriptor: number) => {
    synced.push(opened.get(descriptor) ?? `fd:${descriptor}`);
    originalFsync(descriptor);
  });
  try {
    run();
  } finally {
    fsyncSpy.mockRestore();
    openSpy.mockRestore();
  }
  return synced;
}

describe("effective control generations", () => {
  let root: string;
  let stateHome: string;
  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-effective-project-"));
    stateHome = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-effective-state-"));
    fs.mkdirSync(path.join(root, ".runfree"));
    fs.writeFileSync(path.join(root, ".runfree", "network-policy.json"), `{"version":2,"hosts":["example.com"]}`);
  });
  afterEach(() => {
    seams.checkoutFingerprintSuffix = "";
    fs.rmSync(root, { recursive: true });
    fs.rmSync(stateHome, { recursive: true });
  });

  function approvedProject() {
    const project = projectInfo(root, { XDG_STATE_HOME: stateHome, XDG_CONFIG_HOME: path.join(stateHome, "config") });
    const candidate = captureDesiredPolicyCandidate(root, project.paths.controlCandidatesDir);
    approveNetworkCandidate(root, project, candidate, "network-project", "interactive");
    approveNetworkCandidate(root, project, candidate, "network-local", "interactive");
    approveRuntimeIsolationControl(root, project, "interactive");
    return project;
  }

  test("publishes paired host/proxy manifests before selecting one generation", () => {
    const project = approvedProject();
    const generation = publishEffectivePolicyGeneration(root, project, {
      runtimeNetwork: { subnet: "172.30.1.0/24" },
    });
    expect(readActiveControlSelection(project)).toEqual(generation.active);
    expect(fs.readFileSync(generation.networkPolicyPath, "utf8")).toContain("example.com");
    expect(generation.hostManifest.controlGeneration).toBe(generation.proxyManifest.controlGeneration);
    expect(fs.statSync(generation.oauthPolicyPath).mode & 0o777).toBe(0o444);
    expect(readEffectiveControlProvenance(project, generation.controlGeneration).provenance.sources.hosts)
      .toEqual({ "example.com": ["project:direct"] });
  });

  test("publication refuses a projection prepared over a desired policy that has since changed", () => {
    // The MCP projection and seed handles are derived outside the publish
    // lock; a mutation landing before the lock used to publish a generation
    // whose body was that projection while its manifest named the new policy.
    const project = approvedProject();
    expect(() => publishEffectivePolicyGeneration(root, project, { compiledBase: "a stale compiled policy" }))
      .toThrow(EffectivePolicyBaseChangedError);
    expect(readActiveControlSelection(project)).toBeUndefined();

    const projectPolicy = readApprovedNetworkPolicy(root, project, "network-project");
    const localPolicy = readApprovedNetworkPolicy(root, project, "network-local");
    if (!projectPolicy || !localPolicy) throw new Error("approved policies");
    const generation = publishEffectivePolicyGeneration(root, project, {
      compiledBase: compiledPolicyBase(compileDesiredPolicies({ project: projectPolicy, local: localPolicy })),
    });
    expect(readActiveControlSelection(project)).toEqual(generation.active);
  });

  test("a generation written by an older release (stored provenance payload) still verifies and explains", () => {
    const project = approvedProject();
    const generation = publishEffectivePolicyGeneration(root, project);
    // Recreate the pre-slim on-disk format: older releases stored a
    // runtime/provenance.json payload and listed it in the host manifest.
    const provenance = readEffectiveControlProvenance(project, generation.controlGeneration);
    const provenanceContents = `${JSON.stringify(provenance, null, 2)}\n`;
    const provenancePath = path.join(generation.hostDirectory, "runtime", "provenance.json");
    fs.writeFileSync(provenancePath, provenanceContents, { mode: 0o400 });
    const manifestPath = path.join(generation.hostDirectory, "manifest.json");
    fs.chmodSync(manifestPath, 0o600);
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as { files: Record<string, string> };
    const digest = `sha256:${crypto.createHash("sha256").update(provenanceContents).digest("hex")}`;
    manifest.files["runtime/provenance.json"] = digest;
    fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
    fs.chmodSync(manifestPath, 0o444);
    // Re-select so the active pointer matches the old-format manifest bytes.
    selectEffectivePolicyGeneration(project, generation.controlGeneration);

    expect(verifyEffectivePolicyGeneration(project, generation.controlGeneration).hostManifest.files["runtime/provenance.json"]).toBe(digest);
    expect(readEffectiveControlProvenance(project, generation.controlGeneration)).toEqual(provenance);
  });

  test("carries an MCP provider's state epoch and protocol-read endpoints into the proxy payload, and a new epoch is a new generation", () => {
    const project = approvedProject();
    const provider = (stateEpoch: string) => ({
      providers: {
        "mcp:claude-linear": {
          kind: "mcp" as const,
          resourceHost: "mcp.example.com",
          stateEpoch,
          tokenEndpoints: [{ host: "auth.example.com", path: "/oauth/token" }],
          protocolReadEndpoints: [{ host: "auth.example.com", path: "/oauth/token" }],
        },
      },
    });
    const first = publishEffectivePolicyGeneration(root, project, { baseOAuthPolicy: provider("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") });
    const payload = JSON.parse(fs.readFileSync(first.oauthPolicyPath, "utf8")) as {
      providers: Record<string, { protocolReadEndpoints?: unknown; stateEpoch?: string }>;
    };
    expect(payload.providers["mcp:claude-linear"]).toMatchObject({
      stateEpoch: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      protocolReadEndpoints: [{ host: "auth.example.com", path: "/oauth/token" }],
    });
    const second = publishEffectivePolicyGeneration(root, project, { baseOAuthPolicy: provider("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") });
    expect(second.controlGeneration).not.toBe(first.controlGeneration);
  });

  test("carries the cross-host contract fields into the proxy payload, and a changed field is a new generation", () => {
    const project = approvedProject();
    const policy = (recordOnlyHosts: string[]) => ({
      blockedEndpoints: [{ host: "blocked.example.com", path: "/oauth/token" }],
      recordOnlyHosts,
      refusedHosts: ["github.com"],
      providers: {
        "mcp:claude-ahrefs": {
          kind: "mcp" as const,
          resourceHost: "api.ahrefs.com",
          bindingHosts: ["ahrefs.com"],
          captureOwner: false as const,
          tokenEndpoints: [{ host: "ahrefs.com", path: "/oauth/token" }],
          registrationEndpoints: [{ host: "ahrefs.com", path: "/oauth/register", exact: true as const }],
        },
      },
    });
    const first = publishEffectivePolicyGeneration(root, project, { baseOAuthPolicy: policy(["ahrefs.com"]) });
    const payload = JSON.parse(fs.readFileSync(first.oauthPolicyPath, "utf8")) as Record<string, unknown> & {
      providers: Record<string, Record<string, unknown>>;
    };
    expect(payload).toMatchObject({
      blockedEndpoints: [{ host: "blocked.example.com", path: "/oauth/token" }],
      recordOnlyHosts: ["ahrefs.com"],
      refusedHosts: ["github.com"],
    });
    expect(payload.providers["mcp:claude-ahrefs"]).toMatchObject({
      bindingHosts: ["ahrefs.com"],
      captureOwner: false,
      registrationEndpoints: [{ exact: true, host: "ahrefs.com", path: "/oauth/register" }],
    });
    const second = publishEffectivePolicyGeneration(root, project, { baseOAuthPolicy: policy(["ahrefs.com", "other.example.com"]) });
    expect(second.controlGeneration).not.toBe(first.controlGeneration);
  });

  test("X5, R5: a protocol-read endpoint on a credential destination is dropped with a warning, and the generation still publishes", () => {
    const project = approvedProject();
    const generation = publishEffectivePolicyGeneration(root, project, {
      baseOAuthPolicy: {
        providers: {
          "mcp:claude-linear": {
            kind: "mcp",
            resourceHost: "mcp.example.com",
            tokenEndpoints: [{ host: "auth.example.com", path: "/oauth/token" }, { host: "mcp.example.com", path: "/token" }],
            protocolReadEndpoints: [{ host: "auth.example.com", path: "/oauth/token" }, { host: "mcp.example.com", path: "/token" }],
          },
        },
      },
      effectiveNetworkPolicy: {
        hosts: ["auth.example.com", "example.com", "mcp.example.com"],
        tokens: { auth: { description: "auth", credentials: [{ host: "auth.example.com", header: "Authorization", scheme: "bearer" }] } },
      },
    });
    const warnings = pendingWarningsForTest().map((event) => event.message);
    flushWarnings();
    const payload = JSON.parse(fs.readFileSync(generation.oauthPolicyPath, "utf8")) as { providers: Record<string, Record<string, unknown>> };
    // The endpoint stays mediated; only its protocol-read status goes.
    expect(payload.providers["mcp:claude-linear"]?.tokenEndpoints).toEqual([{ host: "auth.example.com", path: "/oauth/token" }, { host: "mcp.example.com", path: "/token" }]);
    expect(payload.providers["mcp:claude-linear"]?.protocolReadEndpoints).toEqual([{ host: "mcp.example.com", path: "/token" }]);
    expect(JSON.stringify(warnings)).toContain("is on a credential destination host");
  });

  test("X4: an MCP endpoint that overlaps a service provider's endpoint is dropped in either direction, never thrown", () => {
    const compiledWith = (oauth: CompiledDesiredPolicy["oauth"]) => ({ oauth } as CompiledDesiredPolicy);
    const network = validateNetworkPolicy({ hosts: ["auth.example.com"], tokens: {} });
    const mcp = (registration: { exact?: true; host: string; path: string }) => validateOAuthMediationPolicy({
      blockedEndpoints: [{ host: "auth.example.com", path: "/oauth/token" }],
      providers: {
        "mcp:claude-linear": {
          kind: "mcp",
          resourceHost: "mcp.example.com",
          tokenEndpoints: [{ host: "auth.example.com", path: "/oauth/token" }],
          registrationEndpoints: [registration],
          protocolReadEndpoints: [{ host: "auth.example.com", path: "/oauth/token" }, { host: registration.host, path: registration.path }],
        },
      },
    });
    // The service mediates the exact token endpoint; a prefix registration
    // endpoint of the MCP server covers the service's token path.
    const service = compiledWith({ svc: { resourceHost: "api.example.com", tokenEndpoints: [{ host: "auth.example.com", path: "/oauth/token" }] } });
    const first = reconcileMcpOAuthProvidersForTest(mcp({ host: "auth.example.com", path: "/oauth" }), service, network);
    expect(first.providers["mcp:claude-linear"]).toMatchObject({ tokenEndpoints: [], registrationEndpoints: [] });
    expect(first.providers["mcp:claude-linear"]?.protocolReadEndpoints).toBeUndefined();
    // The service mediates /oauth/token, so it is not blocked; the MCP-only
    // registration prefix is.
    expect(first.blockedEndpoints).toEqual([{ host: "auth.example.com", path: "/oauth" }]);

    // The other direction: a service registration prefix covers the MCP endpoint.
    const prefixService = compiledWith({ svc: { resourceHost: "api.example.com", tokenEndpoints: [], registrationEndpoints: [{ host: "auth.example.com", path: "/register" }] } });
    const second = reconcileMcpOAuthProvidersForTest(mcp({ exact: true, host: "auth.example.com", path: "/register/client" }), prefixService, network);
    expect(second.providers["mcp:claude-linear"]?.registrationEndpoints).toEqual([]);
    expect(second.providers["mcp:claude-linear"]?.tokenEndpoints).toEqual([{ host: "auth.example.com", path: "/oauth/token" }]);
    expect(second.blockedEndpoints).toContainEqual({ host: "auth.example.com", path: "/register/client" });
    expect(pendingWarningsForTest().map((event) => event.message).join("\n")).toContain("overlaps service OAuth provider svc's registration endpoint");
    flushWarnings();

    // No overlap, no change.
    const clear = reconcileMcpOAuthProvidersForTest(mcp({ host: "auth.example.com", path: "/register" }), compiledWith({ svc: { resourceHost: "api.example.com", tokenEndpoints: [{ host: "other.example.com", path: "/token" }] } }), network);
    expect(clear.providers["mcp:claude-linear"]?.registrationEndpoints).toEqual([{ host: "auth.example.com", path: "/register" }]);
  });

  test("publishes the prepared MCP operation policy as a digest-verified proxy payload, and a rule change is a new generation", () => {
    const project = approvedProject();
    const policy = (writeAction: "allow" | "ask") => ({
      schemaVersion: 1 as const,
      servers: [{
        id: "claude:project:ahrefs",
        agent: "claude" as const,
        name: "ahrefs",
        source: "project" as const,
        host: "api.ahrefs.com",
        path: "/mcp/mcp",
        defaultToolWriteAction: writeAction,
      }],
    });
    const first = publishEffectivePolicyGeneration(root, project, { mcpOperationPolicy: policy("ask") });
    const payloadPath = path.join(first.proxyDirectory, "mcp-operation-policy.json");
    expect(JSON.parse(fs.readFileSync(payloadPath, "utf8"))).toEqual(policy("ask"));
    expect(first.proxyManifest.files["mcp-operation-policy.json"]).toMatch(/^sha256:/);
    expect(fs.statSync(payloadPath).mode & 0o777).toBe(0o444);
    const second = publishEffectivePolicyGeneration(root, project, { mcpOperationPolicy: policy("allow") });
    expect(second.controlGeneration).not.toBe(first.controlGeneration);
    expect(second.policyGeneration).toBe(first.policyGeneration);
  });

  test("an MCP operation policy with no servers adds no payload and keeps the generation", () => {
    const project = approvedProject();
    const without = publishEffectivePolicyGeneration(root, project);
    const empty = publishEffectivePolicyGeneration(root, project, { mcpOperationPolicy: { schemaVersion: 1, servers: [] } });
    expect(empty.controlGeneration).toBe(without.controlGeneration);
    expect(empty.proxyManifest.files).not.toHaveProperty("mcp-operation-policy.json");
    expect(fs.existsSync(path.join(empty.proxyDirectory, "mcp-operation-policy.json"))).toBe(false);
  });

  test("refuses an invalid MCP operation policy before publishing anything", () => {
    const project = approvedProject();
    const before = readActiveControlSelection(project);
    expect(() => publishEffectivePolicyGeneration(root, project, {
      mcpOperationPolicy: { schemaVersion: 1, servers: [{ id: "x" }] } as never,
    })).toThrow("invalid MCP operation policy");
    expect(readActiveControlSelection(project)).toEqual(before);
  });

  test("changes generation when a host-only runtime payload changes", () => {
    const project = approvedProject();
    const first = publishEffectivePolicyGeneration(root, project, { runtimeNetwork: { subnet: "172.30.1.0/24" } });
    const second = publishEffectivePolicyGeneration(root, project, { runtimeNetwork: { subnet: "172.30.2.0/24" } });
    expect(second.controlGeneration).not.toBe(first.controlGeneration);
    expect(second.policyGeneration).toBe(first.policyGeneration);
  });

  test("rejects generation corruption without changing the active pointer", () => {
    const project = approvedProject();
    const generation = publishEffectivePolicyGeneration(root, project);
    const activeBefore = fs.readFileSync(project.paths.controlProxyActivePath, "utf8");
    fs.chmodSync(generation.networkPolicyPath, 0o600);
    fs.writeFileSync(generation.networkPolicyPath, `{"hosts":[]}\n`);
    expect(() => verifyEffectivePolicyGeneration(project, generation.controlGeneration)).toThrow("corrupt");
    expect(fs.readFileSync(project.paths.controlProxyActivePath, "utf8")).toBe(activeBefore);
  });

  test("records convergence only when request proxy and verified firewall acknowledge the selected pair", async () => {
    const project = approvedProject();
    const generation = publishEffectivePolicyGeneration(root, project);

    const receipt = await convergeEffectivePolicyGeneration(project, {
      probe: async () => ({
        requestProxy: {
          generation: generation.policyGeneration,
          controlGeneration: generation.controlGeneration,
          policyGeneration: generation.policyGeneration,
        },
        firewall: {
          generation: generation.policyGeneration,
          controlGeneration: generation.controlGeneration,
          policyGeneration: generation.policyGeneration,
          rulesetVerified: true,
        },
      }),
      stopRuntime: async () => {
        throw new Error("must not stop a converged runtime");
      },
      timeoutMs: 0,
    });

    expect(receipt.controlGeneration).toBe(generation.controlGeneration);
    expect(readConvergedPolicyReceipt(project)).toEqual(receipt);
  });

  test("retries the parent fsync when a removed receipt is already absent", async () => {
    const project = approvedProject();
    const generation = publishEffectivePolicyGeneration(root, project);
    await convergeEffectivePolicyGeneration(project, {
      probe: async () => ({
        requestProxy: {
          generation: generation.policyGeneration,
          controlGeneration: generation.controlGeneration,
          policyGeneration: generation.policyGeneration,
        },
        firewall: {
          generation: generation.policyGeneration,
          controlGeneration: generation.controlGeneration,
          policyGeneration: generation.policyGeneration,
          rulesetVerified: true,
        },
      }),
      stopRuntime: async () => {},
      timeoutMs: 0,
    });

    const firstFsync = vi.spyOn(fs, "fsyncSync").mockImplementationOnce(() => {
      throw new Error("simulated receipt directory fsync failure");
    });
    try {
      expect(() => clearConvergedPolicyReceipt(project)).toThrow("simulated receipt directory fsync failure");
    } finally {
      firstFsync.mockRestore();
    }
    expect(readConvergedPolicyReceipt(project)).toBeUndefined();

    expect(fsyncedPaths(() => clearConvergedPolicyReceipt(project)))
      .toEqual([path.dirname(project.paths.controlConvergedPath)]);
  });

  test("failed convergence selects and proves the previous generation before reporting rollback", async () => {
    const project = approvedProject();
    const previous = publishEffectivePolicyGeneration(root, project, { runtimeNetwork: { subnet: "172.30.1.0/24" } });
    const selected = publishEffectivePolicyGeneration(root, project, { runtimeNetwork: { subnet: "172.30.2.0/24" } });
    let stopped = false;

    await expect(convergeEffectivePolicyGeneration(project, {
      previous: previous.active,
      probe: async () => {
        const active = readActiveControlSelection(project);
        if (active?.controlGeneration !== previous.controlGeneration) return {};
        return {
          requestProxy: {
            generation: previous.policyGeneration,
            controlGeneration: previous.controlGeneration,
            policyGeneration: previous.policyGeneration,
          },
          firewall: {
            generation: previous.policyGeneration,
            controlGeneration: previous.controlGeneration,
            policyGeneration: previous.policyGeneration,
            rulesetVerified: true,
          },
        };
      },
      stopRuntime: async () => {
        stopped = true;
      },
      timeoutMs: 0,
    })).rejects.toThrow(`rolled back to ${previous.controlGeneration}`);

    expect(selected.controlGeneration).not.toBe(previous.controlGeneration);
    expect(readActiveControlSelection(project)?.controlGeneration).toBe(previous.controlGeneration);
    expect(readConvergedPolicyReceipt(project)?.controlGeneration).toBe(previous.controlGeneration);
    expect(stopped).toBe(false);
  });

  test("failed rollback clears stale convergence and stops the runtime", async () => {
    const project = approvedProject();
    const previous = publishEffectivePolicyGeneration(root, project, { runtimeNetwork: { subnet: "172.30.1.0/24" } });
    const selected = publishEffectivePolicyGeneration(root, project, { runtimeNetwork: { subnet: "172.30.2.0/24" } });
    let stopped = false;

    await expect(convergeEffectivePolicyGeneration(project, {
      previous: previous.active,
      probe: async () => ({
        requestProxy: {
          generation: selected.policyGeneration,
          controlGeneration: selected.controlGeneration,
          policyGeneration: selected.policyGeneration,
        },
      }),
      stopRuntime: async () => {
        stopped = true;
      },
      timeoutMs: 0,
    })).rejects.toThrow("proxy stopped");

    expect(readConvergedPolicyReceipt(project)).toBeUndefined();
    expect(stopped).toBe(true);
  });

  test("bounded cleanup preserves selected, converged, rollback, approved, and live generations", async () => {
    const project = approvedProject();
    const generations = [1, 2, 3, 4, 5, 6].map((value) => publishEffectivePolicyGeneration(root, project, {
      runtimeNetwork: { subnet: `172.30.${value}.0/24` },
    }));
    const selected = generations[5];
    await convergeEffectivePolicyGeneration(project, {
      probe: async () => ({
        requestProxy: {
          generation: selected.policyGeneration,
          controlGeneration: selected.controlGeneration,
          policyGeneration: selected.policyGeneration,
        },
        firewall: {
          generation: selected.policyGeneration,
          controlGeneration: selected.controlGeneration,
          policyGeneration: selected.policyGeneration,
          rulesetVerified: true,
        },
      }),
      stopRuntime: async () => {},
      timeoutMs: 0,
    });

    const removed = cleanupEffectivePolicyGenerations(project, {
      approvedControlGenerations: [generations[1].controlGeneration],
      liveControlGenerations: [generations[2].controlGeneration],
      rollbackControlGeneration: generations[3].controlGeneration,
      retainUnprotected: 1,
    });
    expect(removed).toHaveLength(1);
    for (const generation of [generations[1], generations[2], generations[3], selected]) {
      expect(fs.existsSync(generation.hostDirectory)).toBe(true);
      expect(fs.existsSync(generation.proxyDirectory)).toBe(true);
    }

    fs.writeFileSync(path.join(project.paths.controlEffectiveDir, "generations", "unexpected"), "unsafe");
    expect(() => cleanupEffectivePolicyGenerations(project, { retainUnprotected: 0 })).toThrow("unexpected effective policy generation entry");
  });

  test("a changed checkout observation does not change the effective policy generation", () => {
    const project = approvedProject();
    const generations: string[] = [];

    generations.push(publishEffectivePolicyGeneration(root, project).controlGeneration);
    // The reboot: the observation moves, the approvals and the policy do not.
    seams.checkoutFingerprintSuffix = "-renumbered";
    generations.push(publishEffectivePolicyGeneration(root, project).controlGeneration);
    generations.push(publishEffectivePolicyGeneration(root, project).controlGeneration);

    // Assert the change COUNT, not equality at one point. Equality at a single
    // point can pass without ever exercising the field removal.
    expect(new Set(generations).size).toBe(1);
  });

  test("an unchanged publish rewrites no approval state", () => {
    const project = approvedProject();
    const before = fs.readFileSync(project.paths.controlApprovalsPath);

    publishEffectivePolicyGeneration(root, project);
    publishEffectivePolicyGeneration(root, project);

    expect(fs.readFileSync(project.paths.controlApprovalsPath)).toEqual(before);
  });

  /** Rewrite a published host manifest in place and re-point the selection. */
  function rewriteHostManifest(
    project: ReturnType<typeof approvedProject>,
    generation: ReturnType<typeof publishEffectivePolicyGeneration>,
    mutate: (manifest: Record<string, unknown>) => void,
    options: { reselect?: boolean } = {},
  ): void {
    const manifestPath = path.join(generation.hostDirectory, "manifest.json");
    fs.chmodSync(manifestPath, 0o600);
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as Record<string, unknown>;
    mutate(manifest);
    fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
    fs.chmodSync(manifestPath, 0o444);
    // Re-point the active selection at the rewritten bytes, unless the rewrite
    // is the one being proved unreadable — selection verifies the manifest too.
    if (options.reselect !== false) selectEffectivePolicyGeneration(project, generation.controlGeneration);
  }

  test("a host manifest from an older approval schema still parses and keeps its own version", () => {
    const project = approvedProject();
    const generation = publishEffectivePolicyGeneration(root, project);
    expect(generation.hostManifest.approvalSchemaVersion).toBe(2);

    rewriteHostManifest(project, generation, (manifest) => { manifest.approvalSchemaVersion = 1; });

    // Pinning to the current constant would make every manifest published
    // before the bump unparseable, and substituting the constant back would
    // report a version that was never written.
    const parsed = verifyEffectivePolicyGeneration(project, generation.controlGeneration);
    expect(parsed.hostManifest.approvalSchemaVersion).toBe(1);
  });

  test("an unsupported approval schema version in a host manifest is refused explicitly", () => {
    const project = approvedProject();
    const generation = publishEffectivePolicyGeneration(root, project);

    rewriteHostManifest(project, generation, (manifest) => { manifest.approvalSchemaVersion = 99; }, { reselect: false });

    expect(() => verifyEffectivePolicyGeneration(project, generation.controlGeneration))
      .toThrow("host manifest identity is malformed");
  });
});
