import childProcess from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parse as parseToml } from "smol-toml";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import { SESSION_ELIGIBILITY_PATH } from "@runfree/runtime-contracts/session-file";

// Lets a test make the next N reads of the effective host services fail, as
// an unreadable effective policy generation would; every other call is real.
const effectiveHostServicesFault = vi.hoisted(() => ({ failNext: 0, calls: 0 }));
vi.mock("./control/effective.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./control/effective.ts")>();
  return {
    ...actual,
    readEffectiveHostServices: (...args: Parameters<typeof actual.readEffectiveHostServices>) => {
      effectiveHostServicesFault.calls += 1;
      if (effectiveHostServicesFault.failNext > 0) {
        effectiveHostServicesFault.failNext -= 1;
        throw new Error("effective host-service generation payload is corrupt (injected)");
      }
      return actual.readEffectiveHostServices(...args);
    },
  };
});

// Records "probe" when the host-service launch-time re-check runs (F29: one
// batched listener observation, host-listener-snapshot.ts) and "lock" when
// the project lifecycle lock is acquired, so a test can prove the probe never
// runs under the lock (design "Policy shape", Re-check, SR13). Every wrapper
// below delegates to the real implementation, so every other test's behavior
// is unaffected.
const hostServiceRecheckEvents = vi.hoisted(() => ({ events: [] as string[] }));
// Lets a Linux test answer the /proc listener check (status and launch) from a
// fixture /proc instead of this host's; unset, the real /proc is read.
const hostListenerProc = vi.hoisted(() => ({ procFs: undefined as undefined | import("./host-listener-proc.ts").ProcFs }));
// Lets a launch test report another live session in the project, and records
// (or fails) the post-mutation activation a launch-time service enable needs
// beside it. Both default to the real behavior.
const liveSessionSeam = vi.hoisted(() => ({
  active: undefined as undefined | Array<{ command: string; containerTty: string; name: string; processCount: number }>,
}));
const activationSeam = vi.hoisted(() => ({
  calls: 0,
  fail: undefined as undefined | Error,
  enabled: false,
  options: [] as unknown[],
  result: undefined as undefined | { kind: "waiting"; reason: string },
}));
vi.mock("./control/activation.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./control/activation.ts")>();
  return {
    ...actual,
    activateApprovedControlsAfterMutation: async (...args: Parameters<typeof actual.activateApprovedControlsAfterMutation>) => {
      if (!activationSeam.enabled) return actual.activateApprovedControlsAfterMutation(...args);
      activationSeam.calls += 1;
      activationSeam.options.push(args[2]);
      if (activationSeam.fail) throw activationSeam.fail;
      return activationSeam.result ?? { kind: "converged" as const, controlGeneration: "sha256:seam" };
    },
  };
});
vi.mock("./host-service-port-owner.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./host-service-port-owner.ts")>();
  return {
    ...actual,
    // `runfree status` only; the launch-time path below is what a plain
    // launch actually goes through since F29.
    hostServiceOwnerWarnings: (...args: Parameters<typeof actual.hostServiceOwnerWarnings>) => {
      hostServiceRecheckEvents.events.push("probe");
      const [context, io, services, recorded, platform, procFs] = args;
      return actual.hostServiceOwnerWarnings(context, io, services, recorded, platform, hostListenerProc.procFs ?? procFs);
    },
  };
});
vi.mock("./host-listener-snapshot.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./host-listener-snapshot.ts")>();
  return {
    ...actual,
    probeHostListeners: (...args: Parameters<typeof actual.probeHostListeners>) => {
      hostServiceRecheckEvents.events.push("probe");
      const [context, io, platform, procFs] = args;
      return actual.probeHostListeners(context, io, platform, hostListenerProc.procFs ?? procFs);
    },
  };
});
// Counts Docker backend detections (Linux commit 4, C5): one runtime start
// resolves the backend once and passes the answer to Compose `up`, the full
// topology proof, and the warm proof. Delegates to the real detection.
const backendDetections = vi.hoisted(() => ({ count: 0 }));
vi.mock("./docker-backend.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./docker-backend.ts")>();
  return {
    ...actual,
    detectDockerBackend: (...args: Parameters<typeof actual.detectDockerBackend>) => {
      backendDetections.count += 1;
      return actual.detectDockerBackend(...args);
    },
  };
});
// Runs before each per-session running proof (restore's, and the warm peer
// judgement's), so a test can fail one or act at that exact point. Unset by
// default: every proof is the real one.
const sessionProofSeam = vi.hoisted(() => ({ beforeValidate: undefined as undefined | (() => void) }));
vi.mock("./runtime/session-container-proof.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./runtime/session-container-proof.ts")>();
  return {
    ...actual,
    validateSessionContainerInspect: (...args: Parameters<typeof actual.validateSessionContainerInspect>) => {
      sessionProofSeam.beforeValidate?.();
      return actual.validateSessionContainerInspect(...args);
    },
  };
});
// Lets a test park a proxy replacement journal whose retained plan cannot be
// rebuilt (its candidate image is gone).
const retainedRebindSeam = vi.hoisted(() => ({ journal: undefined as unknown, failure: undefined as Error | undefined }));
vi.mock("./runtime/control-plane-rebind.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./runtime/control-plane-rebind.ts")>();
  return {
    ...actual,
    readControlPlaneRebindTransaction: (...args: Parameters<typeof actual.readControlPlaneRebindTransaction>) =>
      (retainedRebindSeam.journal ?? actual.readControlPlaneRebindTransaction(...args)) as ReturnType<typeof actual.readControlPlaneRebindTransaction>,
  };
});
vi.mock("./runtime/images.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./runtime/images.ts")>();
  return {
    ...actual,
    materializeRetainedRebindRuntimePlan: (...args: Parameters<typeof actual.materializeRetainedRebindRuntimePlan>) => {
      if (retainedRebindSeam.failure) throw retainedRebindSeam.failure;
      return actual.materializeRetainedRebindRuntimePlan(...args);
    },
  };
});
vi.mock("./runtime/sessions.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("./runtime/sessions.ts")>();
  return {
    ...actual,
    tryAcquireProjectLifecycleLockWithRetry: async (...args: Parameters<typeof actual.tryAcquireProjectLifecycleLockWithRetry>) => {
      hostServiceRecheckEvents.events.push("lock");
      return actual.tryAcquireProjectLifecycleLockWithRetry(...args);
    },
    activeLifecycleSessions: (...args: Parameters<typeof actual.activeLifecycleSessions>) =>
      liveSessionSeam.active ?? actual.activeLifecycleSessions(...args),
  };
});

import { defaultConfig, projectControlPaths, type RunfreeConfig, type ProjectInfo } from "./config.ts";
import { service, serviceHostNames } from "../../../scripts/services.ts";
import { agentRuntimeImageTag, effectiveRuntimeDigest, proxyRuntimeImageTag } from "./agent-image.ts";
import { desiredServiceEntry } from "./admin/service-policy.ts";
import { currentRuntimeValidationTarget } from "./admin/admin-core.ts";
import { createAdminState } from "./admin/context.ts";
import { runAdminAction } from "./admin/options.ts";
import {
  approveNetworkCandidate,
  approveRuntimeIsolationControl,
} from "./control/approvals.ts";
import { captureDesiredPolicyCandidate } from "./control/candidates.ts";
import { clearActiveControlSelection, publishEffectivePolicyGeneration, readActiveEffectiveControl, } from "./control/effective.ts";
import { RUNFREE_RUNTIME_DIGEST, RUNFREE_VERSION } from "./embedded-assets.generated.ts";
import {
  mcpApprovalPath,
  mcpInventory,
  prepareMcpRuntime,
  setMcpLogContext,
  saveMcpApproval,
} from "./runtime/mcp.ts";
import type { RuntimeNetwork } from "./network.ts";
import type { PiProviderChoice, PiProviderOption } from "./runtime/types.ts";
import type { ProcFs } from "./host-listener-proc.ts";
import { composeProjectName, projectHash } from "./project-identity.ts";
import { helperMarkerPath, legacyHelperRunsRoot, markHelperRunPending, readHelperMarker } from "./runtime/ephemeral-helper-residue.ts";
import { proxyHostServiceSetJson, proxyNftablesTableFixture, proxyNftablesTableJson } from "./proxy-nftables-proof.fixture.ts";
import {
  createDependencyOverlayPlan,
  dependencyOverlayRuntimeSignature,
  depsRuntime,
  serializeDependencyOverlayPlan,
  serializeDependencyOverlayRuntimeSignature,
} from "./runtime/dependency-overlays.ts";
import { runtimeEnvironment } from "./runtime/env.ts";
import {
  CONTROL_PLANE_PROOF_SCHEMA_VERSION,
  createControlPlaneGenerationV2,
  createControlPlaneMaterializationManifestV2,
  controlPlaneEffectiveSelectionPathV2,
  controlPlaneMaterializationManifestPathV2,
  publishControlPlaneMaterializationV2,
  readDesiredSessionAgentV2,
  readEffectiveControlPlaneV2,
  readSessionAgentTemplateArtifactV2,
  selectEffectiveControlPlaneV2,
  sessionAgentMaterializationsRootV2,
} from "./runtime/component-state-v2.ts";
import {
  createRuntimeComponentState,
  readEffectiveRuntimeGeneration,
  runtimeMaterializationRoot,
  selectEffectiveRuntimeGeneration,
  serializeRuntimeGenerationManifest,
  sha256Digest,
  type RuntimeComponentState,
} from "./runtime/component-state.ts";
import { activeRuntimePlanFromContext, createRuntimePlan, runtimeContextFromActivePlan } from "./runtime/plan.ts";
import { NON_RESOLVING_CONNECT_PROBE_HOST } from "./runtime/probes.ts";
import {
  bindAllocatedSessionContainerIdV2,
  createAllocatedSessionContainerRecordV2,
  transitionBoundAllocatedSessionContainerToProvisioningRunningV2,
  transitionProvisioningRunningSessionContainerToAttachedV2,
  sessionContainerRecordPath,
  writeSessionContainerRecordV2,
  type SessionContainerRecordV2,
} from "./runtime/session-containers.ts";
import { sessionContainerInspectJsonFixture, sessionContainerRecordFixture } from "./runtime/session-container.test-harness.ts";
import { createRetainedSessionRebindProofPlan } from "./runtime/session-admission-driver-preflight.ts";
import { boundCallbackForwarder } from "./runtime/session-callback-ingress.test-harness.ts";
import { selectEffectiveRuntimeGenerationForTest } from "./runtime/effective-generation.test-harness.ts";
import { INGRESS_FORWARDER_IMAGE } from "./runtime/ingress-forwarder.ts";
import { hostBootId, hostProcessStart } from "./runtime/host-identity.ts";
import { createSessionLaunchTarget } from "./runtime/session-launch.ts";
import { createRuntimeDocker, hostServiceRelayMode } from "./runtime/docker.ts";
import { createHeadlessRuntimeIO } from "./terminal-mode.ts";
import { buildTokenAutoRefreshSpawnPlan, containerMissingNetwork, resolveRunfreeSelfInvocation } from "./runtime.ts";
import {
  destroyRuntime,
  formatSessionFileStatusLine,
  logsRuntime,
  nodeRuntimeIO,
  resolveRuntimeAdminEnvironment,
  resourcesRuntime,
  runAgentCommand,
  runHeadlessAgentRuntime,
  sessionsRuntime,
  statusRuntime,
  stopRuntime,
  integerSpawnTimeout,
  type CaptureResult,
  type RuntimeAdminIntent,
  type RuntimeContext,
  type RuntimeIO,
} from "./runtime.ts";
import { createRuntimeAdapters } from "./runtime/adapters.ts";
import {
  AGENT_PROJECT_IMAGE_ROLE,
  AGENT_RUNTIME_IMAGE_ROLE,
  PROJECT_ID_LABEL,
  PROXY_RUNTIME_IMAGE_ROLE,
  RUNFREE_DIGEST_SCHEMA_LABEL,
  RUNFREE_DIGEST_SCHEMA_VERSION,
  RUNFREE_IMAGE_INPUT_DIGEST_LABEL,
  RUNFREE_IMAGE_ROLE_LABEL,
  RUNFREE_MANAGED_IMAGE_LABEL,
} from "./runtime/constants.ts";
import { runtimeDryRun } from "./runtime/front.ts";
import { repairWorktreeLinks } from "./runtime/git-layout.ts";
import { subprocessCategory } from "./runtime/operation-histogram.ts";
import { COMPOSE_UP_FAILURE_REMEDY, restoreSameProxySessionAdmission, startRuntime, up } from "./runtime/startup.ts";
import { TOKEN_SYNC_DEFERRED_STATUS, TOKEN_SYNC_REPREPARE_STATUS } from "./runtime/constants.ts";
import { disposeLaunchHandoff, mintPreparedRuntime, preparedRuntimeProxyId, takeLaunchHandoff, takeLaunchHandoffDeclined } from "./runtime/prepared-runtime.ts";
import { generatedRuntimeContextIfAvailable } from "./runtime/images.ts";
import { createRuntimeSecurityContract } from "./runtime/security-contract.ts";
import { runtimeValidationMarkerStatus } from "./runtime/state.ts";
import { LAUNCH_HANDOFF_STARTUP_SPAN_MAX_MS } from "./runtime/launch-lock-hold.ts";
import { SESSION_CONTAINER_ABSENCE_FORMAT } from "./runtime/session-container-reconciliation.ts";
import { flushWarnings, pendingWarningsForTest } from "./warnings.ts";
import { credentialWatchHarnessEntryArgv, repoRoot as harnessRepoRoot } from "../../../tests/support/prebuilt-entry.ts";
import { readHostServicePortRegistry, recordProjectHostServicePorts } from "./host-service-registry.ts";
import { projectLifecycleLockPath, tryAcquireProjectLifecycleLock, tryAcquireProjectLifecycleLockWithRetry } from "./runtime/sessions.ts";

// Real `docker ps -q`/`-aq` prints 12-character short IDs unless `--no-trunc`
// is passed, while `docker inspect` resolves a prefix but always reports the
// full 64-hex `.Id`. Modelling that here is load-bearing: a double that lists
// full IDs from a truncating command hides every short-vs-exact identity
// defect, and those defects only surface against a live daemon.
function fakeListedContainerIds(args: string[], ids: string[]): string {
  const listed = args.includes("--no-trunc") ? ids : ids.map((id) => id.slice(0, 12));
  return `${listed.join("\n")}\n`;
}

const FAKE_AGENT_CONTAINER_ID = "1".repeat(64);
const FAKE_PROXY_CONTAINER_ID = "2".repeat(64);
const FAKE_AGENT_INTERNAL_NETWORK_ID = "3".repeat(64);
const FAKE_PROXY_EGRESS_NETWORK_ID = "4".repeat(64);
const FAKE_PROXY_CA_PEM = "-----BEGIN CERTIFICATE-----\nfake-proxy-ca\n-----END CERTIFICATE-----\n";
const FAKE_SYSTEM_ROOTS_PEM = "-----BEGIN CERTIFICATE-----\nfake-system-roots\n-----END CERTIFICATE-----\n";

let tmp: string;
let previousPath: string | undefined;

function projectInfo(projectRoot: string, config: RunfreeConfig = defaultConfig()): ProjectInfo {
  const runfreeDir = path.join(projectRoot, ".runfree");
  const stateDir = path.join(path.dirname(projectRoot), "state");
  return {
    config,
    paths: {
      runfreeDir,
      agentEnvPath: path.join(runfreeDir, "config", "agent.env"),
      claudeConfigPath: path.join(stateDir, "claude.json"),
      claudeMcpConfigPath: path.join(stateDir, "mounts", "claude-mcp.json"),
      claudeDir: path.join(stateDir, "claude"),
      codexDir: path.join(stateDir, "codex"),
      configPath: path.join(runfreeDir, "runfree.json"),
      ...projectControlPaths(stateDir),
      gitConfigPath: path.join(stateDir, "gitconfig"),
      inboxDir: path.join(stateDir, "inbox"),
      projectCodexDirMaskPath: path.join(stateDir, "mounts", "project-codex-mask"),
      mcpOperationPolicyPath: path.join(stateDir, "mcp-operation-policy.json"),
      mcpOAuthPolicyPath: path.join(stateDir, "oauth-mediation-policy.json"),
      proxyCaCertDir: path.join(stateDir, "proxy-ca", "public"),
      proxyCaKeyDir: path.join(stateDir, "proxy-ca", "private"),
      policyPath: path.join(runfreeDir, "network-policy.json"),
      sessionsDir: path.join(stateDir, "sessions"),
      stateDir,
      tokenConfigPath: path.join(path.dirname(projectRoot), "config", "runfree", "projects", projectHash(projectRoot), "tokens.json"),
    },
  };
}

function writeExecutable(filePath: string, source: string): void {
  fs.writeFileSync(filePath, source, { mode: 0o755 });
}

function readJsonLines(filePath: string): Array<Record<string, unknown>> {
  return fs.readFileSync(filePath, "utf8").trim().split(/\n+/).filter(Boolean)
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

function onlyMaterializedRuntimeRoot(project: ProjectInfo): string {
  const root = path.join(project.paths.stateDir, "runtime", "materializations");
  const entries = fs.readdirSync(root).filter((entry) => entry.startsWith("sha256-"));
  expect(entries).toHaveLength(1);
  return path.join(root, entries[0]);
}

function publishMaterializedRuntimeGenerationV1(
  context: RuntimeContext,
  overrides: Partial<Pick<RuntimeComponentState,
    "selectedAgentImageInputDigest" | "proxyImageInputDigest" | "topologyDigest" | "hostHelperDigest">>,
): RuntimeComponentState {
  const desired = createRuntimePlan(context, { dockerSubnets: [], persistNetwork: false });
  const components = createRuntimeComponentState({ ...desired.components, ...overrides });
  const root = runtimeMaterializationRoot(context.project.paths.stateDir, components.materializationDigest);
  writeRuntimeAssets(root);
  fs.writeFileSync(path.join(root, "agent", "compose.yaml"), desired.renderedCompose);
  const manifest = {
    schemaVersion: 1 as const,
    projectId: desired.projectId,
    composeProject: desired.composeProjectName,
    components,
    images: {
      agent: desired.agentImage?.projectImage ?? agentRuntimeImageTag(components.selectedAgentImageInputDigest),
      proxy: proxyRuntimeImageTag(components.proxyImageInputDigest),
    },
    renderedComposeSha256: sha256Digest(desired.renderedCompose),
  };
  fs.writeFileSync(path.join(root, "generation.json"), serializeRuntimeGenerationManifest(manifest), { mode: 0o600 });
  selectEffectiveRuntimeGeneration(context.project.paths.stateDir, components.materializationDigest);
  return components;
}

function runtimeContainerLabelRows(
  components: RuntimeComponentState,
  identity: { composeProject: string; projectId: string },
  services: readonly ("agent" | "proxy")[],
): string {
  return `${services.map((service) => [
    `${service}-id`,
    service,
    "1",
    service === "agent" ? components.selectedAgentImageInputDigest : "<no value>",
    service === "proxy" ? components.proxyImageInputDigest : "<no value>",
    components.topologyDigest,
    "<no value>",
    service === "agent"
      ? agentRuntimeImageTag(components.selectedAgentImageInputDigest)
      : proxyRuntimeImageTag(components.proxyImageInputDigest),
    "true",
    identity.projectId,
    identity.composeProject,
  ].join("\t")).join("\n")}\n`;
}

function installFakeRuntimeCommands(fakeBin: string): { fakeBin: string; dockerLog: string; markerLog: string } {
  fs.mkdirSync(fakeBin, { recursive: true });
  const dockerLog = path.join(tmp, "docker.jsonl");
  const markerLog = path.join(tmp, "markers.jsonl");

  writeExecutable(path.join(fakeBin, "docker"), `#!/usr/bin/env node
const fs = require("node:fs");
const crypto = require("node:crypto");
const args = process.argv.slice(2);
const logPath = process.env.FAKE_DOCKER_LOG;
if (logPath) fs.appendFileSync(logPath, JSON.stringify({
  args,
  env: {
    RUNFREE_AGENT_ENV_FILE: process.env.RUNFREE_AGENT_ENV_FILE,
    RUNFREE_EFFECTIVE_PROXY_DIR: process.env.RUNFREE_EFFECTIVE_PROXY_DIR,
    RUNFREE_CLAUDE_DIR: process.env.RUNFREE_CLAUDE_DIR,
    RUNFREE_CLAUDE_JSON: process.env.RUNFREE_CLAUDE_JSON,
    RUNFREE_CODEX_HOME: process.env.RUNFREE_CODEX_HOME,
    RUNFREE_GIT_CONFIG: process.env.RUNFREE_GIT_CONFIG,
    RUNFREE_PROJECT_RUNFREE_DIR: process.env.RUNFREE_PROJECT_RUNFREE_DIR,
    RUNFREE_INBOX_DIR: process.env.RUNFREE_INBOX_DIR,
    RUNFREE_INBOX_CONTAINER_DIR: process.env.RUNFREE_INBOX_CONTAINER_DIR,
    RUNFREE_GIT_LAYOUT_KIND: process.env.RUNFREE_GIT_LAYOUT_KIND,
    RUNFREE_GIT_COMMON_DIR: process.env.RUNFREE_GIT_COMMON_DIR,
    RUNFREE_AGENT_STATE_CLAUDE_CONFIG_DIR: process.env.RUNFREE_AGENT_STATE_CLAUDE_CONFIG_DIR,
    RUNFREE_AGENT_STATE_CLAUDE_CONFIG_JSON: process.env.RUNFREE_AGENT_STATE_CLAUDE_CONFIG_JSON,
    RUNFREE_AGENT_STATE_CODEX_HOME: process.env.RUNFREE_AGENT_STATE_CODEX_HOME,
    RUNFREE_AGENT_STATE_PI_AGENT_DIR: process.env.RUNFREE_AGENT_STATE_PI_AGENT_DIR,
    RUNFREE_MCP_OAUTH_CALLBACK_PORT: process.env.RUNFREE_MCP_OAUTH_CALLBACK_PORT,
    RUNFREE_MCP_OAUTH_CALLBACK_URL: process.env.RUNFREE_MCP_OAUTH_CALLBACK_URL,
    RUNFREE_MCP_OPERATION_POLICY_HOST_PATH: process.env.RUNFREE_MCP_OPERATION_POLICY_HOST_PATH,
    RUNFREE_OAUTH_POLICY_HOST_PATH: process.env.RUNFREE_OAUTH_POLICY_HOST_PATH,
    RUNFREE_AGENT_IMAGE: process.env.RUNFREE_AGENT_IMAGE,
    RUNFREE_PROXY_IMAGE: process.env.RUNFREE_PROXY_IMAGE,
    RUNFREE_AGENT_BASE_IMAGE: process.env.RUNFREE_AGENT_BASE_IMAGE,
    RUNFREE_UV_IMAGE: process.env.RUNFREE_UV_IMAGE,
    RUNFREE_PROXY_BASE_IMAGE: process.env.RUNFREE_PROXY_BASE_IMAGE,
    RUNFREE_APT_SOURCE_UBUNTU_URL: process.env.RUNFREE_APT_SOURCE_UBUNTU_URL,
    RUNFREE_APT_SOURCE_UBUNTU_SECURITY_URL: process.env.RUNFREE_APT_SOURCE_UBUNTU_SECURITY_URL,
    RUNFREE_APT_SIGNED_BY: process.env.RUNFREE_APT_SIGNED_BY,
    RUNFREE_APT_PACKAGE_GIT: process.env.RUNFREE_APT_PACKAGE_GIT,
    RUNFREE_APT_PACKAGE_NODEJS: process.env.RUNFREE_APT_PACKAGE_NODEJS,
    RUNFREE_APT_PACKAGE_NPM: process.env.RUNFREE_APT_PACKAGE_NPM,
    RUNFREE_GH_VERSION: process.env.RUNFREE_GH_VERSION,
    RUNFREE_PNPM_VERSION: process.env.RUNFREE_PNPM_VERSION,
    RUNFREE_POLICY_DIR: process.env.RUNFREE_POLICY_DIR,
    RUNFREE_POLICY_FILE: process.env.RUNFREE_POLICY_FILE,
    RUNFREE_PROXY_CA_CERT_DIR: process.env.RUNFREE_PROXY_CA_CERT_DIR,
    RUNFREE_PROXY_CA_KEY_DIR: process.env.RUNFREE_PROXY_CA_KEY_DIR,
    RUNFREE_SUBNET: process.env.RUNFREE_SUBNET,
    RUNFREE_PROXY_IP: process.env.RUNFREE_PROXY_IP,
    RUNFREE_CONTAINER_IP: process.env.RUNFREE_CONTAINER_IP,
    RUNFREE_CALLBACK_RELAY_IP: process.env.RUNFREE_CALLBACK_RELAY_IP,
    RUNFREE_PROXY_EGRESS_SUBNET: process.env.RUNFREE_PROXY_EGRESS_SUBNET,
    RUNFREE_PROXY_EGRESS_GATEWAY: process.env.RUNFREE_PROXY_EGRESS_GATEWAY,
    RUNFREE_PROXY_EGRESS_IP: process.env.RUNFREE_PROXY_EGRESS_IP,
    RUNFREE_RUNTIME_DIGEST: process.env.RUNFREE_RUNTIME_DIGEST,
    RUNFREE_PROJECT_COMPAT_ROOT: process.env.RUNFREE_PROJECT_COMPAT_ROOT,
    RUNFREE_PROJECT_PHYSICAL_ROOT: process.env.RUNFREE_PROJECT_PHYSICAL_ROOT,
    RUNFREE_VERSION: process.env.RUNFREE_VERSION,
    DOCKER_CLI_HINTS: process.env.DOCKER_CLI_HINTS,
  },
}) + "\\n");
function out(value) { if (value !== undefined) process.stdout.write(String(value)); }
function projectName() { return process.env.FAKE_COMPOSE_PROJECT || "fake-project"; }
function agentIp() { return process.env.FAKE_AGENT_IP || "172.31.90.11"; }
function proxyIp() { return process.env.FAKE_PROXY_IP || "172.31.90.10"; }
function proxyEgressIp() { return process.env.FAKE_PROXY_EGRESS_IP || "172.31.91.10"; }
const agentContainerId = ${JSON.stringify(FAKE_AGENT_CONTAINER_ID)};
const proxyContainerId = ${JSON.stringify(FAKE_PROXY_CONTAINER_ID)};
const agentInternalNetworkId = ${JSON.stringify(FAKE_AGENT_INTERNAL_NETWORK_ID)};
const proxyEgressNetworkId = ${JSON.stringify(FAKE_PROXY_EGRESS_NETWORK_ID)};
function imageId(reference) {
  return "sha256:" + crypto.createHash("sha256").update(reference).digest("hex");
}
function builtImageTags() {
  if (!logPath || !fs.existsSync(logPath)) return [];
  const tags = [];
  for (const line of fs.readFileSync(logPath, "utf8").trim().split(/\\n+/)) {
    if (!line) continue;
    const entry = JSON.parse(line);
    if (!Array.isArray(entry.args) || entry.args[0] !== "build") continue;
    for (let index = 0; index < entry.args.length; index += 1) {
      if (entry.args[index] === "--tag" && entry.args[index + 1]) tags.push(entry.args[index + 1]);
    }
  }
  return tags;
}
const quiescedAgentId = "a".repeat(64);
const quiescedAgentPausedPath = logPath ? logPath + ".agent-paused" : undefined;
function mount(destination, mode = "rw") {
  if (mode === "tmpfs") return { Destination: destination, RW: true, Type: "tmpfs" };
  return { Destination: destination, Mode: mode, RW: mode === "rw", Type: "bind" };
}
const text = args.join(" ");
if (args[0] === "info") process.exit(0);
// The trust-bundle ephemeral helper reads the agent image's system roots.
if (args[0] === "run" && args.includes("io.runfree.helper-purpose=trust-bundle")) {
  out("-----BEGIN CERTIFICATE-----\\nfake-system-roots\\n-----END CERTIFICATE-----\\n");
  process.exit(0);
}
// L3: the batched deny probes exit 0 with one denied (nonzero) record per probe.
if (args[0] === "run" && args.includes("io.runfree.helper-purpose=deny-probe") && text.includes("RUNFREE_DENY_PROBE")) {
  const probes = (text.match(/runfree_pid_\\d+=\\$!/g) || []).length;
  const records = [];
  for (let index = 0; index < probes; index += 1) records.push("RUNFREE_DENY_PROBE " + index + " exit=1");
  out(records.join("\\n") + "\\n");
  process.exit(0);
}
// L2: the two batched dependency-prep helpers answer with indexed records.
if (args[0] === "run" && args.includes("io.runfree.helper-purpose=dependency-prep")) {
  const volumes = args.filter((arg) => arg === "-v").length;
  const records = [];
  for (let index = 0; index < volumes; index += 1) {
    records.push(args.includes("--cap-add")
      ? "RUNFREE_DEP_PREP " + index + " owner=1000:1000 fixed=0"
      : "RUNFREE_DEP_PREP " + index + " probe=ok");
  }
  out(records.join("\\n") + "\\n");
  process.exit(0);
}
if (args[0] === "image" && args[1] === "inspect" && args[2]) {
  const reference = args[2];
  const tags = builtImageTags();
  const tag = tags.find((candidate) => candidate === reference
    || "sha256:" + crypto.createHash("sha256").update(candidate).digest("hex") === reference);
  if (!tag) process.exit(1);
  const taggedDigest = /sha256-([a-f0-9]{64})$/.exec(tag)?.[1];
  const projectTagId = /^runfree\\/agent-project:([a-f0-9]+)-sha256-/.exec(tag)?.[1];
  const role = tag.startsWith("runfree/agent-project:")
    ? "agent-project"
    : tag.startsWith("runfree/agent-base:")
      ? "agent-base"
      : tag.startsWith("runfree/proxy-runtime:") ? "proxy-runtime" : "agent-runtime";
  out(JSON.stringify([{
    Architecture: process.arch === "arm64" ? "arm64" : "amd64",
    Id: "sha256:" + crypto.createHash("sha256").update(tag).digest("hex"),
    Os: "linux",
    Config: { Labels: {
      "io.runfree.managed": "true",
      "io.runfree.digest-schema": "1",
      "io.runfree.image-input-digest": taggedDigest ? "sha256:" + taggedDigest : "",
      "io.runfree.image-role": role,
      ...(projectTagId ? { "io.runfree.project-id": projectTagId } : {})
    } }
  }]));
  process.exit(0);
}
if (args[0] === "network" && args[1] === "ls") process.exit(0);
if (args[0] === "network" && args[1] === "inspect") {
  const project = projectName();
  const networks = [];
  if (args.includes(project + "_agent_internal")) {
    networks.push({
      Id: agentInternalNetworkId,
      Name: project + "_agent_internal",
      Internal: true,
      EnableIPv6: false,
      Options: { "com.docker.network.bridge.inhibit_ipv4": "true" },
      IPAM: { Config: [{ Subnet: process.env.FAKE_RUNTIME_SUBNET || "172.31.90.0/24" }] },
      Containers: {
        [proxyContainerId]: { Name: project + "-proxy-1" },
        ...(process.env.FAKE_PREEXISTING_AGENT_ID ? { [agentContainerId]: { Name: project + "-agent-1" } } : {})
      }
    });
  }
  if (args.includes(project + "_proxy_egress")) {
    networks.push({
      Id: proxyEgressNetworkId,
      Name: project + "_proxy_egress",
      Internal: false,
      EnableIPv6: false,
      IPAM: { Config: [{ Subnet: process.env.FAKE_PROXY_EGRESS_SUBNET || "172.31.91.0/24", Gateway: process.env.FAKE_PROXY_EGRESS_GATEWAY || "172.31.91.1" }] },
      Containers: {
        [proxyContainerId]: { Name: project + "-proxy-1" }
      }
    });
  }
  if (networks.length === 0) {
    const target = args.at(-1);
    process.stderr.write("Error response from daemon: network " + target + " not found\\n");
    process.exit(1);
  }
  out(JSON.stringify(networks));
  process.exit(0);
}
  if (args[0] === "rm") process.exit(0);
if (args[0] === "compose") {
  if (args.includes("up") && logPath) {
    fs.writeFileSync(logPath + ".components", JSON.stringify({
      agentImageInputDigest: process.env.RUNFREE_AGENT_IMAGE_INPUT_DIGEST,
      agentImage: process.env.RUNFREE_AGENT_IMAGE,
      proxyImageInputDigest: process.env.RUNFREE_PROXY_IMAGE_INPUT_DIGEST,
      proxyImage: process.env.RUNFREE_PROXY_IMAGE,
      topologyDigest: process.env.RUNFREE_TOPOLOGY_DIGEST,
      projectId: process.env.RUNFREE_PROJECT_ID,
      composeProject: process.env.RUNFREE_COMPOSE_PROJECT_NAME
    }));
  }
  process.exit(Number(process.env.FAKE_DOCKER_COMPOSE_STATUS ?? "0"));
}
if (args[0] === "ps") {
  // Per-session runtime: \`docker compose up\` creates no shared agent. Only a
  // leftover pre-flip agent (FAKE_PREEXISTING_AGENT_ID) is ever listed.
  if (text.includes("io.runfree.project-id=") && text.includes("com.docker.compose.service=agent")) {
    if (process.env.FAKE_PREEXISTING_AGENT_ID) out(quiescedAgentId + "\\n");
  }
  else if (text.includes("com.docker.compose.service=proxy")) out(proxyContainerId + "\\n");
  else if (text.includes("com.docker.compose.service=agent")) {
    if (process.env.FAKE_PREEXISTING_AGENT_ID) out(agentContainerId + "\\n");
  }
  else if (text.includes("com.docker.compose.project=")) {
    const startedByCompose = logPath && fs.existsSync(logPath) && fs.readFileSync(logPath, "utf8").includes('"up"');
    const startedContainers = startedByCompose
      ? [proxyContainerId, ...(process.env.FAKE_PREEXISTING_AGENT_ID ? [agentContainerId] : [])].join("\\n") + "\\n"
      : "";
    out(process.env.FAKE_COMPOSE_CONTAINERS ?? startedContainers);
  }
  process.exit(0);
}
if (args[0] === "pause" && args.includes(quiescedAgentId)) {
  if (quiescedAgentPausedPath) fs.writeFileSync(quiescedAgentPausedPath, "1");
  process.exit(0);
}
if (args[0] === "unpause" && args.includes(quiescedAgentId)) {
  if (quiescedAgentPausedPath) fs.rmSync(quiescedAgentPausedPath, { force: true });
  process.exit(0);
}
if (args[0] === "container" && args[1] === "inspect") {
  const project = projectName();
  const composed = logPath && fs.existsSync(logPath + ".components")
    ? JSON.parse(fs.readFileSync(logPath + ".components", "utf8"))
    : {};
  const proxyImage = imageId(composed.proxyImage || process.env.RUNFREE_PROXY_IMAGE || "runfree/proxy-runtime:unknown");
  const requested = args.slice(2);
  const containers = [];
  if (requested.includes(proxyContainerId)) {
    containers.push({
      Id: proxyContainerId,
      Image: proxyImage,
      State: { Running: true, StartedAt: "2026-06-13T00:00:00.000Z" },
      NetworkSettings: { Networks: {
        [project + "_agent_internal"]: { NetworkID: agentInternalNetworkId },
        [project + "_proxy_egress"]: { NetworkID: proxyEgressNetworkId }
      } }
    });
  }
  out(JSON.stringify(containers));
  process.exit(0);
}
if (args[0] === "inspect") {
  if (args.length === 2 && args[1] === quiescedAgentId) {
    out(JSON.stringify([{
      Id: quiescedAgentId,
      Config: { Labels: {
        "io.runfree.project-id": process.env.RUNFREE_PROJECT_ID,
        "com.docker.compose.project": process.env.RUNFREE_COMPOSE_PROJECT_NAME,
        "com.docker.compose.service": "agent"
      } },
      State: { Running: true, Paused: Boolean(quiescedAgentPausedPath && fs.existsSync(quiescedAgentPausedPath)) }
    }]));
    process.exit(0);
  }
  if (args.includes(proxyContainerId) && !text.includes("--format")) {
    const project = projectName();
    // Post-cutover the security/topology probes inspect only the proxy (and an
    // optional pre-flip agent). Return exactly the requested containers.
    const securityEntries = [
      {
        Id: agentContainerId,
        Config: { User: "1000:1000", Env: [] },
        Mounts: [
          mount("/workspace", "rw"),
          mount("/runfree/inbox", "ro"),
          mount("/runfree/mcp/claude.json", "ro"),
          mount("/workspace/.codex", "ro"),
          mount("/etc/proxy-ca", "ro")
        ],
        HostConfig: { CapAdd: null, CapDrop: ["CAP_NET_ADMIN", "CAP_NET_RAW"], NetworkMode: project + "_agent_internal", PortBindings: {}, SecurityOpt: ["no-new-privileges:true"] },
        NetworkSettings: { Ports: {}, Networks: { [project + "_agent_internal"]: { IPAddress: agentIp() } } }
      },
      {
        Id: proxyContainerId,
        Mounts: [
          mount("/ca/private", "rw"),
          mount("/ca/public", "rw"),
          mount("/app/runfree-effective", "ro"),
          mount("/app/proxy/mcp-operation-policy.json", "ro")
        ],
        HostConfig: {
          CapAdd: ["NET_ADMIN"],
          CapDrop: ["NET_RAW"],
          ExtraHosts: ["gateway.runfree.internal:host-gateway"],
          NetworkMode: project + "_agent_internal",
          PortBindings: {},
          SecurityOpt: ["no-new-privileges:true"],
          Tmpfs: {
            "/run/runfree-proxy-secrets": "",
            "/run/runfree-proxy-audit": "",
            "/run/runfree-proxy-audit-spool": "",
            "/run/runfree-proxy-status": "",
            "/run/runfree-sessions": "",
            "/run/runfree-approvals/pending": "",
            "/run/runfree-approvals/decisions": ""
          }
        },
        NetworkSettings: {
          Ports: { "8080/tcp": null },
          Networks: {
            [project + "_agent_internal"]: { IPAddress: proxyIp() },
            [project + "_proxy_egress"]: { IPAddress: proxyEgressIp() }
          }
        }
      }
    ];
    out(JSON.stringify(securityEntries.filter((entry) => args.includes(entry.Id))));
    process.exit(0);
  }
  if (args.includes(agentContainerId) && !text.includes("--format")) {
    out(JSON.stringify([{ Id: agentContainerId, Config: { Env: [] }, Mounts: [
      mount("/workspace", "rw"),
      mount("/runfree/inbox", "ro"),
      mount("/runfree/mcp/claude.json", "ro"),
      mount("/workspace/.codex", "ro"),
      mount("/etc/proxy-ca", "ro")
    ] }]));
    process.exit(0);
  }
  if (text.includes("io.runfree.runtime-digest")) {
    const digest = process.env.FAKE_RUNTIME_DIGEST ?? "sha256:missing";
    let components = {};
    if (logPath && fs.existsSync(logPath + ".components")) {
      components = JSON.parse(fs.readFileSync(logPath + ".components", "utf8"));
    }
    const ids = args.slice(3);
    for (const id of ids) {
      const service = id === proxyContainerId ? "proxy" : "agent";
      const agentDigest = service === "agent" ? (components.agentImageInputDigest || process.env.RUNFREE_AGENT_IMAGE_INPUT_DIGEST || "<no value>") : "<no value>";
      const proxyDigest = service === "proxy" ? (components.proxyImageInputDigest || process.env.RUNFREE_PROXY_IMAGE_INPUT_DIGEST || "<no value>") : "<no value>";
      out([
        id,
        service,
        "1",
        agentDigest,
        proxyDigest,
        components.topologyDigest || process.env.RUNFREE_TOPOLOGY_DIGEST || "<no value>",
        digest,
        service === "agent"
          ? (components.agentImage || process.env.RUNFREE_AGENT_IMAGE || "<no value>")
          : (components.proxyImage || process.env.RUNFREE_PROXY_IMAGE || "<no value>"),
        "true",
        components.projectId || process.env.RUNFREE_PROJECT_ID || projectName().replace(/^runfree-/, ""),
        components.composeProject || process.env.RUNFREE_COMPOSE_PROJECT_NAME || projectName()
      ].join("\\t") + "\\n");
    }
    process.exit(0);
  }
  if (text.includes(".State.Running")) { out("true\\n"); process.exit(0); }
  if (text.includes("com.docker.compose.project")) { out(projectName() + "\\n"); process.exit(0); }
  if (text.includes("NetworkSettings.Networks")) {
    const expected = process.env.FAKE_EXPECTED_NETWORK ?? "fake-project_agent_net";
    const ids = args.slice(3);
    for (const id of ids) {
      out(id + "\\t" + (id === "stale-id" ? "wrong_default" : expected) + "\\n");
    }
    process.exit(0);
  }
  const id = args[args.length - 1];
  const expected = process.env.FAKE_EXPECTED_NETWORK ?? "fake-project_agent_net";
  out(id === "stale-id" ? "wrong_default\\n" : expected + "\\n");
  process.exit(0);
}
if (args[0] === "exec") {
  if (args.includes(proxyContainerId) && text.includes("existsSync")) {
    out(JSON.stringify([false]));
    process.exit(0);
  }
  if (args.includes(proxyContainerId) && text.includes("nft -j list set inet runfree_proxy session_ipv4")) {
    out(JSON.stringify({ nftables: [{ set: {
      family: "inet",
      table: "runfree_proxy",
      name: "session_ipv4",
      type: "ipv4_addr"
    } }] }));
    process.exit(0);
  }
  if (text.includes("/run/runfree-proxy-status/firewall.json")) {
    const effectiveRoot = process.env.RUNFREE_EFFECTIVE_PROXY_DIR
      || (logPath ? require("node:path").join(require("node:path").dirname(logPath), "state", "control", "effective", "proxy") : undefined);
    if (effectiveRoot) {
      const active = JSON.parse(fs.readFileSync(effectiveRoot + "/active.json", "utf8"));
      const manifest = JSON.parse(fs.readFileSync(effectiveRoot + "/generations/" + active.controlGeneration.slice("sha256:".length) + "/manifest.json", "utf8"));
      const identity = {
        generation: manifest.policyGeneration,
        controlGeneration: active.controlGeneration,
        policyGeneration: manifest.policyGeneration,
        appliedAt: "2026-06-14T00:00:00.000Z"
      };
      out(JSON.stringify({ ...identity, rulesetVerified: true }) + (text.includes("/run/runfree-proxy-status/request-proxy/request-proxy.json") ? "\\n" + JSON.stringify(identity) + "\\n" : ""));
      process.exit(0);
    }
  }
  if (text.includes("runfree_security_contract_probe")) {
    const fs = require("node:fs");
    const crypto = require("node:crypto");
    const mcpDigest = crypto.createHash("sha256")
      .update(fs.readFileSync(process.env.FAKE_CLAUDE_MCP_CONFIG_HOST_PATH))
      .digest("hex");
    if (args.includes(agentContainerId)) {
      out([
        "mount\\t/workspace\\t0\\t/workspace\\text4\\trw,relatime",
        "mount\\t/runfree/inbox\\t0\\t/runfree/inbox\\text4\\tro,relatime",
        "mount\\t/runfree/mcp/claude.json\\t0\\t/runfree/mcp/claude.json\\text4\\tro,relatime",
        "mount\\t/workspace/.codex\\t0\\t/workspace/.codex\\text4\\tro,relatime",
        "mount\\t/etc/proxy-ca\\t0\\t/etc/proxy-ca\\text4\\tro,relatime",
        "content\\t/runfree/mcp/claude.json\\t0\\t" + mcpDigest,
        "directory\\t/workspace/.codex\\t0\\t1",
        "absence\\t/ca/private/proxy-ca.key\\t0"
      ].join("\\n") + "\\n");
      process.exit(0);
    }
    if (args.includes(proxyContainerId)) {
      out([
        "mount\\t/ca/private\\t0\\t/ca/private\\text4\\trw,relatime",
        "mount\\t/ca/public\\t0\\t/ca/public\\text4\\trw,relatime",
        "mount\\t/app/runfree-effective\\t0\\t/app/runfree-effective\\text4\\tro,relatime",
        "mount\\t/app/proxy/mcp-operation-policy.json\\t0\\t/app/proxy/mcp-operation-policy.json\\text4\\tro,relatime",
        "mount\\t/run/runfree-proxy-secrets\\t0\\t/run/runfree-proxy-secrets\\ttmpfs\\trw,nosuid,nodev,noexec,relatime",
        "mount\\t/run/runfree-proxy-audit\\t0\\t/run/runfree-proxy-audit\\ttmpfs\\trw,nosuid,nodev,noexec,relatime",
        "mount\\t/run/runfree-proxy-audit-spool\\t0\\t/run/runfree-proxy-audit-spool\\ttmpfs\\trw,nosuid,nodev,noexec,relatime",
        "mount\\t/run/runfree-proxy-status\\t0\\t/run/runfree-proxy-status\\ttmpfs\\trw,nosuid,nodev,noexec,relatime",
        "mount\\t/run/runfree-sessions\\t0\\t/run/runfree-sessions\\ttmpfs\\trw,nosuid,nodev,noexec,relatime",
        "mount\\t/run/runfree-approvals/pending\\t0\\t/run/runfree-approvals/pending\\ttmpfs\\trw,nosuid,nodev,noexec,relatime",
        "mount\\t/run/runfree-approvals/decisions\\t0\\t/run/runfree-approvals/decisions\\ttmpfs\\trw,nosuid,nodev,noexec,relatime",
        "stat\\t/run/runfree-proxy-secrets\\t0\\t1001:1001:700",
        "stat\\t/run/runfree-proxy-audit\\t0\\t0:0:755",
        "stat\\t/run/runfree-proxy-audit-spool\\t0\\t1001:1001:755",
        "stat\\t/run/runfree-proxy-status\\t0\\t0:0:755",
        "stat\\t/run/runfree-proxy-status/request-proxy\\t0\\t1001:1001:755",
        "stat\\t/run/runfree-sessions\\t0\\t0:0:755",
        "stat\\t/run/runfree-sessions/sessions\\t0\\t0:0:755",
        "stat\\t/run/runfree-approvals/pending\\t0\\t1001:1001:700",
        "stat\\t/run/runfree-approvals/decisions\\t0\\t0:0:755"
      ].join("\\n") + "\\n");
      process.exit(0);
    }
  }
  if (text.includes("rev-parse --path-format=absolute --git-dir")) {
    out("gitDir=" + process.env.FAKE_GIT_CONTAINER_DIR + "\\ncommonDir=" + process.env.FAKE_GIT_CONTAINER_COMMON_DIR + "\\ntopLevel=" + process.env.FAKE_GIT_CONTAINER_TOP_LEVEL + "\\n");
    process.exit(0);
  }
  if (text.includes("CapBnd")) {
    out(args.includes(proxyContainerId) ? "0000000000001000\\n" : "0000000000000000\\n");
    process.exit(0);
  }
  if (text.includes("/proc/1/status") && text.includes("NoNewPrivs")) {
    out("Uid:\\t1000\\t1000\\t1000\\t1000\\nGid:\\t1000\\t1000\\t1000\\t1000\\nNoNewPrivs:\\t1\\n");
    process.exit(0);
  }
  if (text.includes("/proc/self/status") && text.includes("NoNewPrivs")) {
    out("uid=1000 gid=1000\\nNoNewPrivs:\\t1\\n");
    process.exit(0);
  }
  // L5b: firewall probes arrive merged per exec identity group with
  // RUNFREE_FIREWALL_SECTION framing; answer each embedded command with the
  // same per-probe semantics the individual handlers below encode.
  if (text.includes("RUNFREE_FIREWALL_SECTION")) {
    const commands = [];
    const commandPattern = /runfree_out_(\\d+)=\\$\\(\\{ (.*?); \\} 2>&1\\); runfree_status_\\1=\\$\\?/g;
    let embeddedMatch;
    while ((embeddedMatch = commandPattern.exec(text)) !== null) commands.push(embeddedMatch[2]);
    const sections = [];
    for (let index = 0; index < commands.length; index += 1) {
      const embedded = commands[index];
      let exitCode = 1;
      let body = "unexpected batched firewall command";
      if (embedded.includes("ip -o route get 1.1.1.1")) {
        exitCode = 0;
        body = "1.1.1.1 via 172.31.91.1 dev eth1 src " + proxyEgressIp() + " uid 1001";
      } else if (embedded.includes("ip -o route get")) {
        exitCode = 0;
        body = agentIp() + " dev eth0 src " + proxyIp() + " uid 1001";
      } else if (embedded.includes("nft list set inet runfree_proxy allowed_ipv4")) {
        exitCode = 0;
        body = "table inet runfree_proxy {\\n  set allowed_ipv4 { type ipv4_addr; elements = { 140.82.112.5 } }\\n}";
      } else if (embedded.includes("@127.0.0.11 example.com")) {
        exitCode = 0;
        body = "";
      } else if (embedded.includes("nft -j list set inet runfree_proxy host_service")) {
        exitCode = 0;
        body = JSON.stringify({ nftables: [{ set: { family: "inet", name: "host_service", table: "runfree_proxy", type: ["ipv4_addr", "inet_service"] } }] });
      } else if (embedded.includes("/run/runfree-proxy-status/host-service-gateway.json")) {
        // The pinned gateway for the effective network policy generation;
        // the effective policy approves no host services, so the set is empty.
        const effectiveRoot = process.env.RUNFREE_EFFECTIVE_PROXY_DIR
          || (logPath ? require("node:path").join(require("node:path").dirname(logPath), "state", "control", "effective", "proxy") : undefined);
        if (effectiveRoot) {
          const active = JSON.parse(fs.readFileSync(effectiveRoot + "/active.json", "utf8"));
          const manifest = JSON.parse(fs.readFileSync(effectiveRoot + "/generations/" + active.controlGeneration.slice("sha256:".length) + "/manifest.json", "utf8"));
          exitCode = 0;
          body = JSON.stringify({ schemaVersion: 1, policyGeneration: manifest.policyGeneration, gatewayIp: "192.168.65.254", writtenAt: "2026-06-14T00:00:00.000Z" });
        }
      } else if (embedded.includes("/etc/hosts")) {
        exitCode = 0;
        body = "0 81a4";
      }
      sections.push("RUNFREE_FIREWALL_SECTION " + index + " exit=" + exitCode + "\\n" + body + "\\nRUNFREE_FIREWALL_SECTION_END " + index);
    }
    out(sections.join("\\n") + "\\n");
    process.exit(0);
  }
  // The root host gateway probes: every SYN is dropped (timeout, exit 124).
  if (args[0] === "exec" && args.includes(proxyContainerId) && text.includes("RUNFREE_DENY_PROBE")) {
    const probes = (text.match(/runfree_pid_\\d+=\\$!/g) || []).length;
    const records = [];
    for (let index = 0; index < probes; index += 1) records.push("RUNFREE_DENY_PROBE " + index + " exit=124");
    out(records.join("\\n") + "\\n");
    process.exit(0);
  }
  // L5b: the five server-UID denial probes arrive as one batch that exits 0
  // with one denied (nonzero) record per probe; a sixth record, the uid-1001
  // host gateway probe, times out (dropped SYN, exit 124).
  if (args.includes("1001:1001") && text.includes("RUNFREE_FIREWALL_PROBE")) {
    const records = [];
    const probes = (text.match(/runfree_pid_\\d+=\\$!/g) || []).length;
    for (let index = 0; index < probes; index += 1) records.push("RUNFREE_FIREWALL_PROBE " + index + " exit=" + (index === 5 ? 124 : 1));
    out(records.join("\\n") + "\\n");
    process.exit(0);
  }
  if (text.includes("ip -o route get " + agentIp())) {
    out(agentIp() + " dev eth0 src " + proxyIp() + " uid 1001\\n");
    process.exit(0);
  }
  if (args.includes("1001:1001") && text.includes("nft list ruleset")) {
    process.stderr.write("Operation not permitted\\n");
    process.exit(1);
  }
  if (args.includes("1001:1001") && text.includes("nft list set inet runfree_proxy allowed_ipv4")) {
    process.stderr.write("Operation not permitted\\n");
    process.exit(1);
  }
  if (args.includes("1001:1001") && text.includes("ip route add blackhole 203.0.113.254/32")) {
    process.stderr.write("Operation not permitted\\n");
    process.exit(1);
  }
  if (text.includes("ip -4 route show default")) process.exit(1);
  if (text.includes("nft -j list table inet runfree_proxy")) {
    const table = ${JSON.stringify(proxyNftablesTableFixture())};
    out(JSON.stringify(table));
    process.exit(0);
  }
  if (text.includes("nft list ruleset")) {
    process.stderr.write("unexpected root nft ruleset inspection\\n");
    process.exit(1);
  }
  if (text.includes("nft list set inet runfree_proxy allowed_ipv4")) {
    out("table inet runfree_proxy {\\n  set allowed_ipv4 { type ipv4_addr; elements = { 140.82.112.5 } }\\n}\\n");
    process.exit(0);
  }
  if (text.includes("/dev/tcp/" + proxyIp() + "/8080")) process.exit(0);
  if (text.includes("/dev/tcp/1.1.1.1/443")) process.exit(1);
  if (text.includes("@1.1.1.1 example.com")) process.exit(1);
  if (text.includes("@127.0.0.11 example.com")) process.exit(args.includes("0:0") ? 0 : 1);
  if (text.includes("host.docker.internal")) process.exit(1);
  if (text.includes("CONNECT disallowed.example:443")) { out("HTTP/1.1 200 Connection Established\\r\\n\\r\\n"); process.exit(0); }
  if (text.includes("https://disallowed.example/")) { out("HTTP/1.1 403 Forbidden\\r\\nx-runfree-blocked: host-not-allowlisted\\r\\n\\r\\n"); process.exit(0); }
  if (text.includes("CONNECT deny-all.runfree.invalid:22")) { out("HTTP/1.1 403 Forbidden\\r\\ncontent-type: text/plain\\r\\nconnection: close\\r\\n\\r\\nblocked by agent proxy policy\\nreason: blocked unregistered session peer (no admitted session holds this address)\\nhost: deny-all.runfree.invalid\\n"); process.exit(0); }
  const command = args[args.length - 1] ?? "";
  if (command.includes("/run/runfree-proxy-verbose")) {
    if (args[1] !== "--user" || args[2] !== "0:0") {
      process.stderr.write("permission denied\\n");
      process.exit(1);
    }
    if (command.startsWith("mkdir -p")) {
      fs.appendFileSync(process.env.FAKE_MARKER_LOG, JSON.stringify({ action: "set" }) + "\\n");
      process.exit(0);
    }
    if (command.startsWith("rm -f")) {
      fs.appendFileSync(process.env.FAKE_MARKER_LOG, JSON.stringify({ action: "clear" }) + "\\n");
      process.exit(0);
    }
  }
  process.exit(0);
}
process.exit(0);
`);

  writeExecutable(path.join(fakeBin, "git"), `#!/usr/bin/env node
const args = process.argv.slice(2);
const key = args[args.length - 1];
if (args[0] === "worktree" && key === "-h") {
  process.stdout.write("--relative-paths\\n");
  process.exit(129);
}
if (args[0] === "-C" && args[2] === "config" && args[3] === "--get") {
  if (key === "user.name" && process.env.FAKE_GIT_USER_NAME) {
    process.stdout.write(process.env.FAKE_GIT_USER_NAME + "\\n");
    process.exit(0);
  }
  if (key === "user.email" && process.env.FAKE_GIT_USER_EMAIL) {
    process.stdout.write(process.env.FAKE_GIT_USER_EMAIL + "\\n");
    process.exit(0);
  }
}
if (args[0] === "-C" && args[2] === "config" && args[3] === "--local" && args[4] === "--get") {
  if (key === "user.name" && process.env.FAKE_GIT_LOCAL_USER_NAME) {
    process.stdout.write(process.env.FAKE_GIT_LOCAL_USER_NAME + "\\n");
    process.exit(0);
  }
  if (key === "user.email" && process.env.FAKE_GIT_LOCAL_USER_EMAIL) {
    process.stdout.write(process.env.FAKE_GIT_LOCAL_USER_EMAIL + "\\n");
    process.exit(0);
  }
}
process.exit(1);
`);

  return { fakeBin, dockerLog, markerLog };
}

function approveAndPublishEffectiveControlsForTest(projectRoot: string, project: ProjectInfo): void {
  if (project.config.version >= 4) {
    const candidate = captureDesiredPolicyCandidate(projectRoot, project.paths.controlCandidatesDir);
    approveNetworkCandidate(projectRoot, project, candidate, "network-project", "interactive");
    approveNetworkCandidate(projectRoot, project, candidate, "network-local", "interactive");
    approveRuntimeIsolationControl(projectRoot, project, "interactive");
    publishEffectivePolicyGeneration(projectRoot, project);
  }
}

function prepareProject(projectRoot: string, config: RunfreeConfig = defaultConfig()): ProjectInfo {
  const project = projectInfo(projectRoot, config);
  fs.mkdirSync(path.dirname(project.paths.policyPath), { recursive: true });
  fs.writeFileSync(project.paths.policyPath, `${JSON.stringify({ version: 2, hosts: ["api.github.com"] }, null, 2)}\n`);
  // The proxy publishes its CA into this host directory at first boot; the
  // fixture seeds it so the host-side CA bundle render has its input, the
  // same way the fake trust-setup exec already stood in for the wait.
  fs.mkdirSync(project.paths.proxyCaCertDir, { recursive: true });
  fs.writeFileSync(path.join(project.paths.proxyCaCertDir, "proxy-ca.crt"), FAKE_PROXY_CA_PEM);
  approveAndPublishEffectiveControlsForTest(projectRoot, project);
  return project;
}

// Same as `prepareProject`, but the approved and published effective policy
// generation also carries `hostServices` (design "Policy shape"), so
// `readActiveEffectiveControl`/`readEffectiveHostServices` see them.
function prepareProjectWithHostServices(
  projectRoot: string,
  hostServices: Record<string, { target: "host-loopback"; port: number }>,
): ProjectInfo {
  const project = projectInfo(projectRoot, defaultConfig());
  fs.mkdirSync(path.dirname(project.paths.policyPath), { recursive: true });
  fs.writeFileSync(project.paths.policyPath, `${JSON.stringify({
    version: 2,
    hosts: ["api.github.com"],
    hostServices,
  }, null, 2)}\n`);
  fs.mkdirSync(project.paths.proxyCaCertDir, { recursive: true });
  fs.writeFileSync(path.join(project.paths.proxyCaCertDir, "proxy-ca.crt"), FAKE_PROXY_CA_PEM);
  approveAndPublishEffectiveControlsForTest(projectRoot, project);
  return project;
}

function prepareRelativeLinkedWorktree(projectRoot: string): { gitCommonDir: string; gitDir: string } {
  const repoRoot = path.dirname(path.dirname(projectRoot));
  const gitCommonDir = path.join(repoRoot, ".git");
  const gitDir = path.join(gitCommonDir, "worktrees", path.basename(projectRoot));
  fs.mkdirSync(projectRoot, { recursive: true });
  fs.mkdirSync(path.join(gitCommonDir, "objects", "info"), { recursive: true });
  fs.mkdirSync(gitDir, { recursive: true });
  fs.writeFileSync(path.join(projectRoot, ".git"), `gitdir: ../../.git/worktrees/${path.basename(projectRoot)}\n`);
  fs.writeFileSync(path.join(gitDir, "commondir"), "../..\n");
  fs.writeFileSync(path.join(gitDir, "gitdir"), `../../../.worktrees/${path.basename(projectRoot)}/.git\n`);
  fs.writeFileSync(path.join(gitCommonDir, "config"), [
    "[extensions]",
    "\trelativeWorktrees = true",
    "[worktree]",
    "\tuseRelativePaths = true",
    "",
  ].join("\n"));
  return { gitCommonDir, gitDir };
}

function persistRuntimeNetwork(project: ProjectInfo, network: RuntimeNetwork): void {
  fs.mkdirSync(project.paths.stateDir, { recursive: true });
  fs.writeFileSync(path.join(project.paths.stateDir, "runtime-network.json"), `${JSON.stringify(network, null, 2)}\n`);
}

function writeRuntimeInputLock(runtimeRoot: string): void {
  fs.mkdirSync(path.join(runtimeRoot, "agent", "agent-tools"), { recursive: true });
  fs.mkdirSync(path.join(runtimeRoot, "proxy"), { recursive: true });
  fs.writeFileSync(path.join(runtimeRoot, "agent", "agent-tools", "package-lock.json"), `${JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "": {
        dependencies: {
          pnpm: "10.28.0",
        },
      },
      "node_modules/pnpm": {
        version: "10.28.0",
        resolved: "https://registry.npmjs.org/pnpm/-/pnpm-10.28.0.tgz",
        integrity: "sha512-test",
      },
    },
  }, null, 2)}\n`);
  fs.writeFileSync(path.join(runtimeRoot, "proxy", "package-lock.json"), "{\"lockfileVersion\":3}\n");
  fs.writeFileSync(path.join(runtimeRoot, "runtime-inputs.lock.json"), `${JSON.stringify({
    schemaVersion: 1,
    images: {
      agentBase: { ref: "ubuntu:26.04@sha256:f3d28607ddd78734bb7f71f117f3c6706c666b8b76cbff7c9ff6e5718d46ff64" },
      uv: { ref: "ghcr.io/astral-sh/uv:0.5.27@sha256:5adf09a5a526f380237408032a9308000d14d5947eafa687ad6c6a2476787b4f" },
      proxyBase: { ref: "ubuntu:26.04@sha256:f3d28607ddd78734bb7f71f117f3c6706c666b8b76cbff7c9ff6e5718d46ff64" },
    },
    apt: {
      family: "ubuntu",
      sources: {
        ubuntu: {
          url: "http://archive.ubuntu.com/ubuntu",
          suites: ["resolute", "resolute-updates"],
          components: ["main", "universe"],
          signedBy: "/usr/share/keyrings/ubuntu-archive-keyring.gpg",
        },
        ubuntuSecurity: {
          url: "http://security.ubuntu.com/ubuntu",
          suites: ["resolute-security"],
          components: ["main", "universe"],
          signedBy: "/usr/share/keyrings/ubuntu-archive-keyring.gpg",
        },
      },
      packages: {
        "ca-certificates": "20260816ubuntu0.26.04.1",
        curl: "8.18.0-1ubuntu2.8",
        sudo: "1.9.17p2-1ubuntu3.2",
        git: "1:2.53.0-1ubuntu1.1",
        jq: "1.8.1-4ubuntu2",
        ripgrep: "15.1.0-1ubuntu1",
        zsh: "5.9-8ubuntu3",
        iproute2: "6.19.0-1ubuntu1.1",
        "netcat-openbsd": "1.234-1",
        "bind9-dnsutils": "1:9.20.24-1ubuntu0.4",
        "dumb-init": "1.2.5-3build1",
        nftables: "1.1.6-1",
        bash: "5.3-2ubuntu1",
        "util-linux": "2.41.3-3ubuntu2.2",
        nodejs: "22.22.1+dfsg+~cs22.19.15-1ubuntu1",
        npm: "9.2.0~ds3-1",
      },
    },
    releaseArtifacts: {
      githubCli: {
        version: "2.83.1",
        linuxAmd64Deb: {
          url: "https://github.com/cli/cli/releases/download/v2.83.1/gh_2.83.1_linux_amd64.deb",
          sha256: "835afbb0404889c5595929117eccb2681547c387f6a711b50b08288436de7b22",
        },
        linuxArm64Deb: {
          url: "https://github.com/cli/cli/releases/download/v2.83.1/gh_2.83.1_linux_arm64.deb",
          sha256: "cc21469d749a88fdd53f9242dc3005bd4f8fe4dcd2a2d2a9adf1681c97827ef8",
        },
      },
      antigravityCli: {
        version: "1.5.27",
        linuxAmd64Tarball: {
          url: "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.27-6126849739325440/linux-x64/cli_linux_x64.tar.gz",
          sha512: "10e4b681c388e020d56f25e07c1838d5dee2a23a57b2cd36bc354c02a58d212b6cbc3b0b7e713c8acd697ac1e74317abbd60aeebb6351ae21c3a158c7ecef8be",
        },
        linuxArm64Tarball: {
          url: "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.27-6126849739325440/linux-arm/cli_linux_arm64.tar.gz",
          sha512: "a3fd0c0844122e9c49471dca97064a34767291243466465be87ade0a258c2f3f36b206b3d0b3c4d281464a8541f56f8675c179952bb258b75d018b95e4d2bf23",
        },
      },
    },
    npm: {
      agentToolsPackageLock: "agent/agent-tools/package-lock.json",
      proxyPackageLock: "proxy/package-lock.json",
      pnpmVersion: "10.28.0",
    },
  }, null, 2)}\n`);
}

function writeRuntimeAssets(runtimeRoot: string): void {
  fs.mkdirSync(path.join(runtimeRoot, "agent"), { recursive: true });
  fs.mkdirSync(path.join(runtimeRoot, "proxy"), { recursive: true });
  writeRuntimeInputLock(runtimeRoot);
  fs.writeFileSync(path.join(runtimeRoot, "agent", "Dockerfile"), "FROM ubuntu:24.04\n");
  fs.copyFileSync(
    path.resolve("packages/agent-runtime/agent/inspect-active-sessions.sh"),
    path.join(runtimeRoot, "agent", "inspect-active-sessions.sh"),
  );
  fs.copyFileSync(
    path.resolve("packages/agent-runtime/agent/compose.yaml"),
    path.join(runtimeRoot, "agent", "compose.yaml"),
  );
  fs.writeFileSync(path.join(runtimeRoot, "proxy", "Dockerfile"), "FROM node:22-alpine\n");
}

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-runtime-tests-")));
  previousPath = process.env.PATH;
  writeRuntimeAssets(path.join(tmp, "runtime"));
  // Durable state publishes fsync every file and directory; against a temp
  // dir that is pure disk latency (~1 s per test). No test here asserts
  // durability; component-state-v2.test.ts proves it.
  vi.spyOn(fs, "fsyncSync").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.spyOn(console, "log").mockImplementation(() => {});
});

afterEach(() => {
  flushWarnings();
  vi.restoreAllMocks();
  fakeLivePeers.length = 0;
  fakeCallbackForwarders.length = 0;
  sessionProofSeam.beforeValidate = undefined;
  liveSessionSeam.active = undefined;
  activationSeam.calls = 0;
  activationSeam.fail = undefined;
  activationSeam.enabled = false;
  activationSeam.options = [];
  activationSeam.result = undefined;
  if (previousPath === undefined) {
    delete process.env.PATH;
  } else {
    process.env.PATH = previousPath;
  }
  delete process.env.FAKE_COMPOSE_CONTAINERS;
  delete process.env.FAKE_DOCKER_COMPOSE_STATUS;
  delete process.env.FAKE_DOCKER_LOG;
  delete process.env.FAKE_EXPECTED_NETWORK;
  delete process.env.FAKE_MARKER_LOG;
  delete process.env.FAKE_PREEXISTING_AGENT_ID;
  delete process.env.FAKE_RUNTIME_DIGEST;
  delete process.env.RUNFREE_TEST_SESSION_RANDOM;
  fs.rmSync(tmp, { recursive: true, force: true });
});

function useFakeRuntime(logs: { fakeBin: string; dockerLog: string; markerLog: string }, extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    ...process.env,
    // Isolate the host home so MCP import never reads the developer's real
    // ~/.claude.json / ~/.codex (hostHome() falls back to os.homedir() in
    // process). Without this, a host that configures MCP servers (e.g. a
    // posthog entry) leaks into the "isolated Claude state" assertions.
    HOME: path.join(tmp, "host-home"),
    CODEX_HOME: path.join(tmp, "host-home", ".codex"),
    PATH: `${logs.fakeBin}${path.delimiter}${previousPath ?? ""}`,
    RUNFREE_TEST_FAKE_DOCKER: "1",
    FAKE_DOCKER_LOG: logs.dockerLog,
    FAKE_MARKER_LOG: logs.markerLog,
    FAKE_RUNTIME_DIGEST: RUNFREE_RUNTIME_DIGEST,
    ...extra,
  };
}

const fixedNetwork: RuntimeNetwork = {
  subnet: "172.31.90.0/24",
  proxyIp: "172.31.90.10",
  agentIp: "172.31.90.11",
  callbackSidecarIp: "172.31.90.12",
  proxyEgressSubnet: "172.31.91.0/24",
  proxyEgressGateway: "172.31.91.1",
  proxyEgressIp: "172.31.91.10",
};

type RuntimeIoCall = {
  method: "admin" | "capture" | "choosePiProvider" | "commandExists" | "confirm" | "run";
  command?: string;
  args: string[];
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  input?: string;
};

function captureResult(status: number, stdout = "", stderr = ""): CaptureResult {
  return { status, stdout, stderr };
}

/**
 * A fixture Linux /proc with one TCP listener on port 10882 (inode 11, pid
 * 4242): `hidden` is a socket owned by uid 0 on 0.0.0.0 whose process this
 * user cannot read (root's `docker-proxy`); `visible` is a process this user
 * can see listening on 127.0.0.1.
 */
function linuxListenerProc(shape: "hidden" | "visible"): ProcFs {
  const errno = (code: string): Error => Object.assign(new Error(code), { code });
  const tcpHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
  const local = shape === "hidden" ? "00000000:2A82" : "0100007F:2A82";
  const uid = shape === "hidden" ? 0 : 1000;
  const row = `   0: ${local} 00000000:0000 0A 00000000:00000000 00:00000000 00000000 ${uid} 0 11 1 0000000000000000 100 0 0 10 0`;
  return {
    readText(filePath) {
      if (filePath === "/proc/net/tcp") return `${tcpHeader}\n${row}\n`;
      if (filePath === "/proc/net/tcp6") return `${tcpHeader}\n`;
      throw errno("ENOENT");
    },
    listDir(dirPath) {
      if (dirPath === "/proc") return ["self", "net", "4242"];
      if (dirPath === "/proc/4242/fd") {
        if (shape === "hidden") throw errno("EACCES");
        return ["0", "7"];
      }
      throw errno("ENOENT");
    },
    readLink(linkPath) {
      if (linkPath === "/proc/4242/fd/0") return "/dev/null";
      if (linkPath === "/proc/4242/fd/7") return "socket:[11]";
      if (linkPath === "/proc/4242/exe") return "/usr/local/bin/idb_companion";
      throw errno("ENOENT");
    },
  };
}

/** The proxy's served-set read: its session-file listing, not the firewall's section read. */
const servedSetRead = (args: readonly string[]): boolean => args[0] === "exec"
  && args.includes(FAKE_PROXY_CONTAINER_ID)
  && args.join(" ").includes("fs.readdirSync(sessionsDir)")
  && !args.join(" ").includes("RUNFREE_FIREWALL_SECTION");

/** The host-wide session-container absence listing a warm handoff launch takes. */
const absenceListing = (args: readonly string[]): boolean => args[0] === "ps"
  && args.includes(SESSION_CONTAINER_ABSENCE_FORMAT);

/** The warm proof's one root batch inside the proxy. */
const warmProofBatch = (args: readonly string[]): boolean => args[0] === "exec"
  && args.join(" ").includes("RUNFREE_FIREWALL_SECTION") && args.join(" ").includes("/proc/sys/kernel/random/boot_id");

/** The warm proof's one type-less inspect of the proxy, both networks, the agent image, and the volumes. */
const warmProofInspect = (args: readonly string[]): boolean => args[0] === "inspect"
  && args[1] === FAKE_PROXY_CONTAINER_ID && args.includes(FAKE_AGENT_INTERNAL_NETWORK_ID);

/**
 * The Docker calls after a launch's warm-proof batch. Image cleanup, which
 * runs before it, reads the same session-file listing and container inventory
 * as the session reconcile, which runs after it.
 */
function dockerCallsAfterWarmProof(calls: readonly RuntimeIoCall[]): RuntimeIoCall[] {
  const docker = calls.filter((call) => call.command === "docker");
  const batch = docker.findIndex((call) => warmProofBatch(call.args));
  if (batch < 0) throw new Error("the launch took no warm proof");
  return docker.slice(batch + 1);
}

/** The reconcile's orphan inventory: every container id, running or not. */
const orphanInventoryListing = (args: readonly string[]): boolean => args[0] === "ps"
  && (args.includes("--all") || args.includes("-a"))
  && args.includes("{{.ID}}");

/**
 * A container on the internal network beside the proxy, present while
 * `FAKE_INTERNAL_PARTICIPANT_ROLE` names its `io.runfree.container-role`.
 * Topology tolerates a project's session agents and ephemeral helpers there.
 */
const FAKE_EXTRA_PARTICIPANT_ID = "5".repeat(64);
function fakeExtraParticipant(composeProject: string): Record<string, unknown> | undefined {
  const role = process.env.FAKE_INTERNAL_PARTICIPANT_ROLE;
  if (!role) return undefined;
  return {
    Id: FAKE_EXTRA_PARTICIPANT_ID,
    Name: `/${composeProject}-participant`,
    State: { Status: "running", Running: true },
    Config: { Labels: { "io.runfree.project-id": composeProject.slice("runfree-".length), "io.runfree.container-role": role } },
    HostConfig: {},
    NetworkSettings: { Networks: { [`${composeProject}_agent_internal`]: { NetworkID: FAKE_AGENT_INTERNAL_NETWORK_ID } } },
  };
}

/**
 * Live peer sessions the fake daemon reports: each one's running container
 * (rendered from the exact proof plan restore and the warm peer judgement
 * rebuild), its internal-network endpoint, its proxy session file, its kernel
 * `@session_ipv4` member, and its ready IP assignment. Empty by default.
 */
type FakeLivePeer = Readonly<{ record: SessionContainerRecordV2; inspect: Record<string, unknown>; endpointId: string }>;
const fakeLivePeers: FakeLivePeer[] = [];
/**
 * MCP OAuth callback forwarders the fake daemon reports on the internal
 * network (each a full forwarder inspect, carrying its own endpoint). Empty by
 * default; removed by an exact `rm`.
 */
const fakeCallbackForwarders: Array<Record<string, unknown>> = [];

function fakeCallbackForwarder(id: string): Record<string, unknown> | undefined {
  return fakeCallbackForwarders.find((forwarder) => forwarder.Id === id);
}

function fakeForwarderEndpoint(forwarder: Record<string, unknown>): Readonly<{ IPv4Address: string; EndpointID: string }> {
  const networks = (forwarder.NetworkSettings as { Networks: Record<string, { IPAddress?: string; EndpointID?: string }> }).Networks;
  const internal = Object.entries(networks).find(([name]) => name.endsWith("_agent_internal"))?.[1] ?? {};
  return { IPv4Address: `${internal.IPAddress ?? ""}/24`, EndpointID: internal.EndpointID ?? "" };
}

function fakeLivePeer(id: string): FakeLivePeer | undefined {
  return fakeLivePeers.find((peer) => peer.inspect.Id === id);
}

function fakePeerSessionFiles(): unknown[] {
  return fakeLivePeers.map(({ record }) => ({
    sessionKey: record.sessionPrincipal,
    name: `${record.sessionPrincipal}.json`,
    sourceIp: record.sourceIp,
    malformed: false,
    aliveUntil: new Date(Date.now() + 60_000).toISOString(),
    eligible: true,
    wallActive: true,
  }));
}

function fakePeerIpAssignments(): string {
  return JSON.stringify(Object.fromEntries(fakeLivePeers.map(({ record }) => [record.sourceIp, {
    digest: crypto.createHash("sha256").update(record.sourceIp).digest("hex"),
    sessionKey: record.sessionPrincipal,
    state: "ready",
  }])));
}

/** The proxy's nft table with the live peers' addresses in `@session_ipv4`. */
function fakeNftTableWithPeers(): string {
  const raw = proxyNftablesTableJson();
  if (fakeLivePeers.length === 0) return raw;
  const parsed = JSON.parse(raw) as { nftables: Array<Record<string, unknown>> };
  return JSON.stringify({
    nftables: parsed.nftables.map((statement) => {
      const set = statement.set as Record<string, unknown> | undefined;
      return set && set.name === "session_ipv4" ? { set: { ...set, elem: fakeLivePeers.map(({ record }) => record.sourceIp) } } : statement;
    }),
  });
}

function inspectMount(destination: string, mode: "ro" | "rw" | "tmpfs" = "rw"): {
  Destination: string;
  Mode?: string;
  RW: boolean;
  Type: string;
} {
  if (mode === "tmpfs") return { Destination: destination, RW: true, Type: "tmpfs" };
  return {
    Destination: destination,
    Mode: mode,
    RW: mode === "rw",
    Type: "bind",
  };
}

function securityContractInspectPair(options: {
  containerProjectRoot?: string;
  inboxMode?: "ro" | "rw";
  projectName?: string;
  runfreeMode?: "ro" | "rw";
} = {}): [Record<string, unknown>, Record<string, unknown>] {
  const containerProjectRoot = options.containerProjectRoot ?? "/workspace";
  const projectName = options.projectName ?? "runfree-test";
  const agent = {
    Id: FAKE_AGENT_CONTAINER_ID,
    Config: { User: "1000:1000" },
    HostConfig: {
      CapAdd: null,
      CapDrop: ["CAP_NET_ADMIN", "CAP_NET_RAW"],
      NetworkMode: "agent_internal",
      PortBindings: {},
      SecurityOpt: ["no-new-privileges:true"],
    },
    Mounts: [
      inspectMount(containerProjectRoot, "rw"),
      ...(options.runfreeMode ? [inspectMount(`${containerProjectRoot}/.runfree`, options.runfreeMode)] : []),
      inspectMount("/runfree/mcp/claude.json", "ro"),
      inspectMount("/runfree/inbox", options.inboxMode ?? "ro"),
      inspectMount(`${containerProjectRoot}/.codex`, "ro"),
      inspectMount("/etc/proxy-ca", "ro"),
    ],
    NetworkSettings: { Ports: {}, Networks: { [`${projectName}_agent_internal`]: { IPAddress: fixedNetwork.agentIp } } },
  };
  const proxy = {
    Id: FAKE_PROXY_CONTAINER_ID,
    HostConfig: {
      CapAdd: ["NET_ADMIN"],
      CapDrop: ["NET_RAW"],
      ExtraHosts: ["gateway.runfree.internal:host-gateway"],
      NetworkMode: "agent_internal",
      PortBindings: {},
      SecurityOpt: ["no-new-privileges:true"],
      Tmpfs: {
        "/run/runfree-proxy-secrets": "",
        "/run/runfree-proxy-audit": "",
        "/run/runfree-proxy-audit-spool": "",
        "/run/runfree-proxy-status": "",
        "/run/runfree-sessions": "",
        "/run/runfree-approvals/pending": "",
        "/run/runfree-approvals/decisions": "",
      },
    },
    Mounts: [
      inspectMount("/ca/private", "rw"),
      inspectMount("/ca/public", "rw"),
      inspectMount("/app/runfree-effective", "ro"),
      inspectMount("/app/proxy/mcp-operation-policy.json", "ro"),
    ],
    NetworkSettings: {
      Ports: { "8080/tcp": null },
      Networks: {
        [`${projectName}_agent_internal`]: { IPAddress: fixedNetwork.proxyIp },
        [`${projectName}_proxy_egress`]: { IPAddress: fixedNetwork.proxyEgressIp },
      },
    },
  };
  return [agent, proxy];
}

function securityContractProbeOutput(container: "agent" | "proxy", containerProjectRoot = "/workspace"): string {
  if (container === "agent") {
    const claudeMcpConfigPath = path.join(tmp, "state", "mounts", "claude-mcp.json");
    const claudeMcpConfig = fs.existsSync(claudeMcpConfigPath)
      ? fs.readFileSync(claudeMcpConfigPath)
      : Buffer.from(`${JSON.stringify({ mcpServers: {} }, null, 2)}\n`);
    const claudeMcpDigest = crypto.createHash("sha256").update(claudeMcpConfig).digest("hex");
    return [
      `mount\t${containerProjectRoot}\t0\t${containerProjectRoot}\text4\trw,relatime`,
      "mount\t/runfree/mcp/claude.json\t0\t/runfree/mcp/claude.json\text4\tro,relatime",
      "mount\t/runfree/inbox\t0\t/runfree/inbox\text4\tro,relatime",
      `mount\t${containerProjectRoot}/.codex\t0\t${containerProjectRoot}/.codex\text4\tro,relatime`,
      "mount\t/etc/proxy-ca\t0\t/etc/proxy-ca\text4\tro,relatime",
      `content\t/runfree/mcp/claude.json\t0\t${claudeMcpDigest}`,
      `directory\t${containerProjectRoot}/.codex\t0\t1`,
      "absence\t/ca/private/proxy-ca.key\t0",
      "",
    ].join("\n");
  }
  return [
    "mount\t/ca/private\t0\t/ca/private\text4\trw,relatime",
    "mount\t/ca/public\t0\t/ca/public\text4\trw,relatime",
    "mount\t/app/runfree-effective\t0\t/app/runfree-effective\text4\tro,relatime",
    "mount\t/app/proxy/mcp-operation-policy.json\t0\t/app/proxy/mcp-operation-policy.json\text4\tro,relatime",
    "mount\t/run/runfree-proxy-secrets\t0\t/run/runfree-proxy-secrets\ttmpfs\trw,nosuid,nodev,noexec,relatime",
    "mount\t/run/runfree-proxy-audit\t0\t/run/runfree-proxy-audit\ttmpfs\trw,nosuid,nodev,noexec,relatime",
    "mount\t/run/runfree-proxy-audit-spool\t0\t/run/runfree-proxy-audit-spool\ttmpfs\trw,nosuid,nodev,noexec,relatime",
    "mount\t/run/runfree-proxy-status\t0\t/run/runfree-proxy-status\ttmpfs\trw,nosuid,nodev,noexec,relatime",
    "mount\t/run/runfree-sessions\t0\t/run/runfree-sessions\ttmpfs\trw,nosuid,nodev,noexec,relatime",
    "mount\t/run/runfree-approvals/pending\t0\t/run/runfree-approvals/pending\ttmpfs\trw,nosuid,nodev,noexec,relatime",
    "mount\t/run/runfree-approvals/decisions\t0\t/run/runfree-approvals/decisions\ttmpfs\trw,nosuid,nodev,noexec,relatime",
    "stat\t/run/runfree-proxy-secrets\t0\t1001:1001:700",
    "stat\t/run/runfree-proxy-audit\t0\t0:0:755",
    "stat\t/run/runfree-proxy-audit-spool\t0\t1001:1001:755",
    "stat\t/run/runfree-proxy-status\t0\t0:0:755",
    "stat\t/run/runfree-proxy-status/request-proxy\t0\t1001:1001:755",
    "stat\t/run/runfree-sessions\t0\t0:0:755",
    "stat\t/run/runfree-sessions/sessions\t0\t0:0:755",
    "stat\t/run/runfree-approvals/pending\t0\t1001:1001:700",
    "stat\t/run/runfree-approvals/decisions\t0\t0:0:755",
    "",
  ].join("\n");
}

function gitIdentityCapture(values: {
  email?: string;
  name?: string;
}): (command: string, args: string[]) => CaptureResult | undefined {
  return (command, args) => {
    if (command !== "git" || args[0] !== "-C" || args[2] !== "config" || args[3] !== "--get") return undefined;
    if (args[4] === "user.name" && values.name) return captureResult(0, `${values.name}\n`);
    if (args[4] === "user.email" && values.email) return captureResult(0, `${values.email}\n`);
    return captureResult(1);
  };
}

// The production RuntimeIO.admin seam takes a typed RuntimeAdminIntent. The test
// harness records and asserts admin calls as compact string arrays (and the
// `overrides.admin` mocks are written against them), so the mock derives that
// form from the intent. This keeps the call-recording assertions a stable surface.
function applyAgentServiceIntentForTest(intent: Extract<RuntimeAdminIntent, { kind: "ensure-agent-service" }>, context: RuntimeContext): number {
  const svc = service(intent.id);
  if (!svc) return 1;
  const policyPath = context.project.paths.policyPath;
  const policy = JSON.parse(fs.readFileSync(policyPath, "utf8")) as {
    domains?: unknown;
    hosts: string[];
    requests?: Record<string, { writeAction?: "allow" | "ask" | "deny" }>;
    services?: Record<string, ReturnType<typeof desiredServiceEntry>>;
    tokens?: Record<string, unknown>;
    version?: number;
  };
  if (policy.domains !== undefined) return 1;
  if (context.project.config.version >= 4) {
    policy.services = {
      ...(policy.services ?? {}),
      [svc.id]: desiredServiceEntry(svc, { writeMode: svc.defaultWriteMode }),
    };
    fs.writeFileSync(policyPath, `${JSON.stringify(policy, null, 2)}\n`);
    const candidate = captureDesiredPolicyCandidate(context.projectRoot, context.project.paths.controlCandidatesDir);
    approveNetworkCandidate(context.projectRoot, context.project, candidate, "network-project", "typed-host-command");
    return 0;
  }
  policy.hosts = Array.from(new Set([...policy.hosts, ...serviceHostNames(svc)])).sort();
  if (svc.defaultWriteMode) {
    policy.requests ??= {};
    const writeAction = svc.defaultWriteMode === "allow-write" ? "allow" : "deny";
    for (const host of serviceHostNames(svc)) {
      const rule = policy.requests[host] ?? {};
      if (rule.writeAction === undefined) rule.writeAction = writeAction;
      policy.requests[host] = rule;
    }
  }
  fs.writeFileSync(policyPath, `${JSON.stringify(policy, null, 2)}\n`);
  return 0;
}

function runtimeIntentToArgs(intent: RuntimeAdminIntent): string[] {
  switch (intent.kind) {
    case "ensure-agent-service":
      return ["service", "ensure", intent.id, ...(intent.quiet ? ["--quiet"] : [])];
    case "token-sync":
      return [
        "token",
        "sync",
        ...(intent.verbose ? ["--verbose"] : []),
        ...(intent.mode ? [`--${intent.mode}`] : []),
        ...(intent.mode === "prepared-source-truth" ? [`--hold-deadline-ms=${intent.holdDeadlineMonotonicMs}`] : []),
      ];
    case "prepare-token-sources":
      return intent.mode ? ["prepare-token-sources", `--${intent.mode}`] : ["prepare-token-sources"];
    case "unattended-credential-check":
      return ["unattended-credential-check"];
    case "prepare":
      return ["prepare"];
  }
}

function dockerOperationProfile(calls: readonly RuntimeIoCall[]): Record<string, number> {
  const profile: Record<string, number> = {};
  for (const call of calls) {
    if ((call.method !== "capture" && call.method !== "run") || call.command !== "docker") continue;
    const category = subprocessCategory(call.command, call.args);
    profile[category] = (profile[category] ?? 0) + 1;
  }
  return Object.fromEntries(Object.entries(profile).sort(([left], [right]) => left.localeCompare(right)));
}

function createRuntimeIO(overrides: {
  admin?: (args: string[], context: RuntimeContext) => Promise<number>;
  /** `fallback` answers the call as the default fake would. */
  capture?: (command: string, args: string[], fallback: () => CaptureResult) => CaptureResult | undefined;
  choosePiProvider?: (options: readonly PiProviderOption[]) => PiProviderChoice | undefined;
  commandExists?: (command: string) => boolean;
  confirm?: (question: string) => boolean;
  /** More containers of the started Compose set (beyond the proxy), by exact id and Compose service. */
  extraComposeContainers?: () => ReadonlyArray<Readonly<{ id: string; service: string }>>;
  /** The firewall's live `host_service` kernel set, for a project whose effective policy approves host services. Empty by default. */
  hostServiceSet?: ReadonlyArray<{ ip: string; port: number }>;
  isInteractive?: () => boolean;
  run?: (command: string, args: string[]) => number;
  startTokenAutoRefresh?: RuntimeIO["startTokenAutoRefresh"];
  takeTokenResolutionReceipts?: RuntimeIO["takeTokenResolutionReceipts"];
} = {}): RuntimeIO & { calls: RuntimeIoCall[] } {
  const calls: RuntimeIoCall[] = [];
  let observedProject = "runfree-test";
  let observedContainerProjectRoot = "/workspace";
  let observedComposeEnv: NodeJS.ProcessEnv = {};
  let composeStarted = false;
  const inspectedImagesById = new Map<string, Record<string, unknown>>();
  const builtImageReferences = new Set<string>();
  const quiescedAgentId = "a".repeat(64);
  let quiescedAgentPaused = false;
  // The runtime validation marker the code writes (via docker exec stdin) is
  // replayed verbatim on read, so its exact contract hash / component digests
  // match what the per-session launch recomputes. Falls back to the fixed
  // marker below when nothing has been written yet.
  let capturedValidationMarker: string | undefined;
  const rememberProject = (args: string[]): void => {
    const filter = args.find((arg) => arg.startsWith("label=com.docker.compose.project="));
    if (filter) observedProject = filter.slice("label=com.docker.compose.project=".length);
  };
  const defaultCapture = (command: string, args: string[], env?: NodeJS.ProcessEnv): CaptureResult => {
    if (command === "git" && args[0] === "worktree" && args.at(-1) === "-h") return captureResult(129, "--relative-paths");
    if (command !== "docker") return captureResult(0);
    rememberProject(args);
    // The availability check reads the daemon identity the warm proof binds.
    if (args[0] === "info" && args.includes("{{json .}}")) {
      return captureResult(0, JSON.stringify({
        ID: process.env.FAKE_DOCKER_DAEMON_ID ?? "fake-daemon-id",
        ServerVersion: "29.0.0",
        KernelVersion: "6.10.14-linuxkit",
        LiveRestoreEnabled: process.env.FAKE_DOCKER_LIVE_RESTORE === "1",
      }));
    }
    // The host-wide session-container inventory (unfiltered `ps --all
    // --no-trunc --format {{.ID}}`): the live peers' containers.
    if (args[0] === "ps" && args.includes("--all") && args.includes("--no-trunc") && args.includes("{{.ID}}")
      && !args.includes("--filter")) {
      return captureResult(0, [...fakeLivePeers.map((peer) => peer.inspect), ...fakeCallbackForwarders]
        .map((container) => `${container.Id as string}\n`).join(""));
    }
    // The callback-forwarder reclaim's listings: forwarders by purpose, and running session agents.
    if (args[0] === "ps" && args.includes("label=io.runfree.ingress-purpose=mcp-callback")) {
      return captureResult(0, fakeCallbackForwarders.map((forwarder) => `${forwarder.Id as string}\n`).join(""));
    }
    if (args[0] === "ps" && args.includes("label=io.runfree.container-role=session-agent") && fakeLivePeers.length > 0) {
      return captureResult(0, fakeLivePeers.map((peer) => `${peer.inspect.Id as string}\n`).join(""));
    }
    if ((args[0] === "rm" || (args[0] === "container" && args[1] === "rm")) && fakeCallbackForwarder(args.at(-1) ?? "")) {
      fakeCallbackForwarders.splice(fakeCallbackForwarders.findIndex((forwarder) => forwarder.Id === args.at(-1)), 1);
      return captureResult(0, `${args.at(-1)}\n`);
    }
    // The trust-setup exec's contract is that it returns 0 only after the
    // proxy published its CA into the shared host directory (the script waits
    // for it in-container). The double mirrors that side effect, because the
    // CA bundle render that follows reads the file host-side.
    if (args[0] === "exec" && args.includes("0:0") && args.includes("sh") && args.includes("-s")) {
      const certDir = path.join(tmp, "state", "proxy-ca", "public");
      fs.mkdirSync(certDir, { recursive: true });
      fs.writeFileSync(path.join(certDir, "proxy-ca.crt"), FAKE_PROXY_CA_PEM);
      return captureResult(0);
    }
    // The trust-bundle helper runs the agent image to read its system roots.
    if (args[0] === "run" && args.includes("io.runfree.helper-purpose=trust-bundle")) {
      return captureResult(0, FAKE_SYSTEM_ROOTS_PEM);
    }
    if (args[0] === "run" && args.includes("io.runfree.helper-purpose=deny-probe")) {
      // Per-session agent-position confinement runs in an ephemeral helper. The
      // deny-by-default probe proves the unregistered-peer rejection; every
      // direct-egress probe is denied (non-zero) in that position.
      if (args.join(" ").includes("CONNECT deny-all.runfree.invalid:22")) {
        return captureResult(0, [
          "HTTP/1.1 403 Forbidden",
          "reason: blocked unregistered session peer (no admitted session holds this address)",
          "",
        ].join("\r\n"));
      }
      // L3: the direct-egress probes arrive as ONE batch whose contract is
      // exit 0 with one indexed record per probe; a denied probe is a nonzero
      // per-record exit, never a nonzero batch exit.
      if (args.join(" ").includes("RUNFREE_DENY_PROBE")) {
        const probes = [...args.join(" ").matchAll(/runfree_pid_(\d+)=\$!/g)].length;
        return captureResult(0, `${Array.from({ length: probes }, (_, index) => `RUNFREE_DENY_PROBE ${index} exit=1`).join("\n")}\n`);
      }
      return captureResult(1, "", "denied");
    }
    // L2: dependency-volume prep arrives as two batched helper runs mounting
    // every volume; answer each with its strict indexed records.
    if (args[0] === "run" && args.includes("io.runfree.helper-purpose=dependency-prep")) {
      const volumes = args.filter((arg) => arg === "-v").length;
      const record = args.includes("--cap-add")
        ? (index: number) => `RUNFREE_DEP_PREP ${index} owner=1000:1000 fixed=0`
        : (index: number) => `RUNFREE_DEP_PREP ${index} probe=ok`;
      return captureResult(0, `${Array.from({ length: volumes }, (_, index) => record(index)).join("\n")}\n`);
    }
    // Startup creates the Compose-managed session named volumes the removed
    // shared `agent` service used to make `compose up` create, then re-inspects
    // each one; the per-session launch proof inspects the whole expected set in
    // one call. A blank success is not a neutral answer to either inspection —
    // it is malformed JSON — so answer with the shape Docker reports for a
    // plain, Compose-labelled local volume named `<project>_<logical>`.
    if (args[0] === "volume" && args[1] === "create") return captureResult(0);
    if (args[0] === "volume" && args[1] === "inspect") {
      const names = args.slice(2).filter((arg) => !arg.startsWith("-"));
      return captureResult(0, `${JSON.stringify(names.map((name) => {
        const separator = name.indexOf("_");
        return {
          Name: name,
          Driver: "local",
          Scope: "local",
          Mountpoint: `/var/lib/docker/volumes/${name}/_data`,
          Labels: {
            "com.docker.compose.project": name.slice(0, separator),
            "com.docker.compose.volume": name.slice(separator + 1),
          },
          Options: {},
        };
      }), null, 2)}\n`);
    }
    const runningOnly = args.includes("--quiet") && !args.includes("--all");
    const projectId = observedProject.replace(/^runfree-/, "");
    const callbackPort = /^[0-9a-f]{6}/.test(projectId)
      ? String(47100 + (Number.parseInt(projectId.slice(0, 6), 16) % 1000))
      : "47123";
    // The fake daemon's inventory is keyed on the selected generation; a
    // pointer a test has deliberately torn reads as no selection here, the
    // way a real daemon knows nothing of host state at all.
    const effectiveManifest = (() => {
      try {
        return readEffectiveRuntimeGeneration(path.join(tmp, "state"));
      } catch {
        return undefined;
      }
    })();
    const desiredManifest = (() => {
      const root = path.join(tmp, "state", "runtime", "materializations");
      if (!fs.existsSync(root)) return undefined;
      for (const entry of fs.readdirSync(root).sort().reverse()) {
        const manifestPath = path.join(root, entry, "generation.json");
        if (!fs.existsSync(manifestPath)) continue;
        const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as {
          composeProject?: string;
          components?: RuntimeComponentState;
          images?: { agent?: string; proxy?: string };
        };
        if (manifest.composeProject === observedProject && manifest.components) return manifest;
      }
      return undefined;
    })();
    const selectedManifest = effectiveManifest ?? desiredManifest;
    const selectedComponents = selectedManifest?.components;
    const componentEnv = {
      RUNFREE_AGENT_IMAGE_INPUT_DIGEST: observedComposeEnv.RUNFREE_AGENT_IMAGE_INPUT_DIGEST
        ?? selectedComponents?.selectedAgentImageInputDigest,
      RUNFREE_PROXY_IMAGE_INPUT_DIGEST: observedComposeEnv.RUNFREE_PROXY_IMAGE_INPUT_DIGEST
        ?? selectedComponents?.proxyImageInputDigest,
      RUNFREE_TOPOLOGY_DIGEST: observedComposeEnv.RUNFREE_TOPOLOGY_DIGEST ?? selectedComponents?.topologyDigest,
      RUNFREE_RUNTIME_GENERATION_DIGEST: observedComposeEnv.RUNFREE_RUNTIME_GENERATION_DIGEST
        ?? selectedComponents?.runtimeGenerationDigest,
    };
    if (args[0] === "ps"
      && args.includes("-q")
      && args.some((arg) => arg.startsWith(`label=${PROJECT_ID_LABEL}=`))
      && args.includes("label=com.docker.compose.service=agent")) {
      return captureResult(0, process.env.FAKE_PREEXISTING_AGENT_ID
        ? fakeListedContainerIds(args, [quiescedAgentId])
        : "");
    }
    if (args[0] === "inspect" && args.length === 2 && quiescedAgentId.startsWith(args[1])) {
      return captureResult(0, JSON.stringify([{
        Id: quiescedAgentId,
        Config: {
          Labels: {
            [PROJECT_ID_LABEL]: projectId,
            "com.docker.compose.project": observedProject,
            "com.docker.compose.service": "agent",
          },
        },
        State: { Running: true, Paused: quiescedAgentPaused },
      }]));
    }
    if ((args[0] === "pause" || args[0] === "unpause")
      && args.slice(1).some((id) => quiescedAgentId.startsWith(id))) {
      quiescedAgentPaused = args[0] === "pause";
      return captureResult(0);
    }
    if (args[0] === "ps"
      && args.includes("--all") && args.includes("--quiet")
      && args.some((arg) => arg.startsWith("label=com.docker.compose.project="))
      && !args.some((arg) => arg.includes("com.docker.compose.service="))
      && (composeStarted || Boolean(process.env.FAKE_PREEXISTING_AGENT_ID))) {
      // Not truncated: these ids are only ever handed back to `docker inspect`,
      // and production reads identity from the inspection's `.Id`. Modelling
      // truncation here would require every inspect branch below to resolve
      // prefixes without exposing any additional short-vs-exact defect.
      return captureResult(0, [
        ...(process.env.FAKE_PREEXISTING_AGENT_ID ? [FAKE_AGENT_CONTAINER_ID] : []),
        FAKE_PROXY_CONTAINER_ID,
        ...(overrides.extraComposeContainers?.() ?? []).map((container) => container.id),
      ].join("\n"));
    }
    if (args[0] === "inspect" && args.includes("--format") && args.some((arg) => arg.includes("io.runfree.runtime-digest"))) {
      const ids = args.slice(args.indexOf("--format") + 2);
      const hasComponentEvidence = Boolean(
        componentEnv.RUNFREE_AGENT_IMAGE_INPUT_DIGEST
          && componentEnv.RUNFREE_PROXY_IMAGE_INPUT_DIGEST
          && componentEnv.RUNFREE_TOPOLOGY_DIGEST,
      );
      return captureResult(0, ids.map((id) => {
        const extra = overrides.extraComposeContainers?.().find((container) => container.id === id);
        const service = id === FAKE_PROXY_CONTAINER_ID ? "proxy" : extra?.service ?? "agent";
        return [
          id,
          service,
          hasComponentEvidence ? "1" : "<no value>",
          service === "agent" ? componentEnv.RUNFREE_AGENT_IMAGE_INPUT_DIGEST ?? "<no value>" : "<no value>",
          service !== "agent" ? componentEnv.RUNFREE_PROXY_IMAGE_INPUT_DIGEST ?? "<no value>" : "<no value>",
          componentEnv.RUNFREE_TOPOLOGY_DIGEST ?? "<no value>",
          env?.RUNFREE_RUNTIME_DIGEST ?? "<no value>",
          service === "agent"
            ? observedComposeEnv.RUNFREE_AGENT_IMAGE
              ?? selectedManifest?.images?.agent
              ?? (componentEnv.RUNFREE_AGENT_IMAGE_INPUT_DIGEST
                ? agentRuntimeImageTag(componentEnv.RUNFREE_AGENT_IMAGE_INPUT_DIGEST)
                : "<no value>")
            : observedComposeEnv.RUNFREE_PROXY_IMAGE
              ?? selectedManifest?.images?.proxy
              ?? (componentEnv.RUNFREE_PROXY_IMAGE_INPUT_DIGEST
                ? proxyRuntimeImageTag(componentEnv.RUNFREE_PROXY_IMAGE_INPUT_DIGEST)
                : "<no value>"),
          "true",
          projectId,
          observedProject,
        ].join("\t");
      }).join("\n"));
    }
    // The callback reclaim resolves the pinned ingress image to its id.
    if (args[0] === "image" && args[1] === "inspect" && args.includes("{{.Id}}") && args.at(-1) === INGRESS_FORWARDER_IMAGE) {
      return captureResult(0, `sha256:${crypto.createHash("sha256").update(INGRESS_FORWARDER_IMAGE).digest("hex")}\n`);
    }
    if (args[0] === "image" && args[1] === "inspect" && args[2]) {
      const tag = args[2];
      const exactImage = inspectedImagesById.get(tag);
      if (exactImage) return captureResult(0, JSON.stringify([exactImage]));
      const projectImage = tag.startsWith("runfree/agent-project:");
      const proxyImage = tag.startsWith("runfree/proxy-runtime:");
      const taggedDigest = /sha256-([a-f0-9]{64})$/.exec(tag)?.[1];
      const inputDigest = taggedDigest ? `sha256:${taggedDigest}` : "";
      const projectTagId = /^runfree\/agent-project:([a-f0-9]+)-sha256-/.exec(tag)?.[1];
      const inspectedImage = {
        Architecture: process.arch === "arm64" ? "arm64" : "amd64",
        Id: `sha256:${crypto.createHash("sha256").update(tag).digest("hex")}`,
        Os: "linux",
        Config: {
          Labels: {
            [RUNFREE_MANAGED_IMAGE_LABEL]: "true",
            [RUNFREE_DIGEST_SCHEMA_LABEL]: RUNFREE_DIGEST_SCHEMA_VERSION,
            [RUNFREE_IMAGE_INPUT_DIGEST_LABEL]: inputDigest,
            [RUNFREE_IMAGE_ROLE_LABEL]: projectImage
              ? AGENT_PROJECT_IMAGE_ROLE
              : proxyImage ? PROXY_RUNTIME_IMAGE_ROLE : AGENT_RUNTIME_IMAGE_ROLE,
            ...(projectTagId ? { [PROJECT_ID_LABEL]: projectTagId } : {}),
          },
        },
      };
      inspectedImagesById.set(inspectedImage.Id, inspectedImage);
      return captureResult(0, JSON.stringify([inspectedImage]));
    }
    if (args[0] === "container" && args[1] === "inspect") {
      const proxyImageRef = observedComposeEnv.RUNFREE_PROXY_IMAGE
        ?? selectedManifest?.images?.proxy
        ?? proxyRuntimeImageTag(componentEnv.RUNFREE_PROXY_IMAGE_INPUT_DIGEST);
      const proxyImageId = sha256Digest(proxyImageRef);
      const requested = new Set(args.slice(2));
      return captureResult(0, JSON.stringify([
        ...fakeLivePeers.filter((peer) => requested.has(peer.inspect.Id as string)).map((peer) => peer.inspect),
        ...fakeCallbackForwarders.filter((forwarder) => requested.has(forwarder.Id as string)),
        ...(requested.has(FAKE_PROXY_CONTAINER_ID) ? [{
          Id: FAKE_PROXY_CONTAINER_ID,
          Image: proxyImageId,
          State: { Running: true, StartedAt: process.env.FAKE_PROXY_STARTED_AT ?? "2026-06-13T00:00:00.000Z" },
          NetworkSettings: { Networks: {
            [`${observedProject}_agent_internal`]: { NetworkID: FAKE_AGENT_INTERNAL_NETWORK_ID },
            [`${observedProject}_proxy_egress`]: { NetworkID: FAKE_PROXY_EGRESS_NETWORK_ID },
          } },
        }] : []),
      ]));
    }
    // These are the `serviceContainerId` lookups. Their results become the
    // runtime validation marker's agent/proxy identity, the deny-by-default
    // base observation, and the control-plane participant authority, all of
    // which compare against exact 64-hex inspect identities — so the double
    // truncates unless production asks for `--no-trunc`.
    if (args[0] === "ps" && args.some((arg) => arg.includes("com.docker.compose.service=agent"))) {
      // Per-session runtime: `docker compose up` no longer creates a shared
      // agent. Only a leftover pre-flip agent (FAKE_PREEXISTING_AGENT_ID) is
      // ever listed — which the marker-status check then flags as forbidden.
      if (!process.env.FAKE_PREEXISTING_AGENT_ID) return captureResult(0);
      return captureResult(0, fakeListedContainerIds(args, [FAKE_AGENT_CONTAINER_ID]));
    }
    if (args[0] === "ps" && args.some((arg) => arg.includes("com.docker.compose.service=proxy"))) {
      if (runningOnly && !process.env.FAKE_PREEXISTING_AGENT_ID && !composeStarted) return captureResult(0);
      return captureResult(0, fakeListedContainerIds(args, [FAKE_PROXY_CONTAINER_ID]));
    }
    // The Compose `mcp_callback` relay is retired; it is never present.
    if (args[0] === "ps" && args.some((arg) => arg.includes("com.docker.compose.service=mcp_callback"))) {
      return captureResult(0);
    }
    // The warm proof's one type-less inspect: proxy, both networks, the agent
    // image, and the session volumes, by id or exact name, in request order.
    if (args[0] === "inspect" && args[1] === FAKE_PROXY_CONTAINER_ID && args.includes(FAKE_AGENT_INTERNAL_NETWORK_ID)) {
      const single = (request: string[]): Record<string, unknown> | undefined => {
        const answer = defaultCapture("docker", request, env);
        if (answer.status !== 0) return undefined;
        const parsed = JSON.parse(answer.stdout) as Array<Record<string, unknown>>;
        return parsed[0];
      };
      const containerView = single(["container", "inspect", FAKE_PROXY_CONTAINER_ID]) ?? {};
      const objects = args.slice(1).map((target) => {
        if (target === FAKE_PROXY_CONTAINER_ID) {
          const proxy = single(["inspect", FAKE_PROXY_CONTAINER_ID]) ?? {};
          return {
            ...proxy,
            Image: containerView.Image,
            Config: { ...(proxy.Config as Record<string, unknown> | undefined) },
            State: {
              Status: "running",
              Running: true,
              Paused: false,
              Restarting: false,
              Pid: Number(process.env.FAKE_PROXY_PID ?? "4242"),
              StartedAt: process.env.FAKE_PROXY_STARTED_AT ?? "2026-06-13T00:00:00.000Z",
            },
          };
        }
        const withEndpoints = (network: Record<string, unknown> | undefined) => network && {
          ...network,
          Containers: Object.fromEntries(Object.entries((network.Containers ?? {}) as Record<string, Record<string, unknown>>)
            .map(([id, endpoint]) => [id, {
              ...endpoint,
              EndpointID: endpoint.EndpointID ?? `endpoint-${id.slice(0, 12)}`,
              IPv4Address: endpoint.IPv4Address ?? `${fixedNetwork.proxyIp}/24`,
            }])),
        };
        if (target === FAKE_AGENT_INTERNAL_NETWORK_ID) return withEndpoints(single(["network", "inspect", `${observedProject}_agent_internal`]));
        if (target === FAKE_PROXY_EGRESS_NETWORK_ID) return withEndpoints(single(["network", "inspect", `${observedProject}_proxy_egress`]));
        if (target.includes("_")) {
          const volume = single(["volume", "inspect", target]);
          return volume && { ...volume, CreatedAt: process.env.FAKE_VOLUME_CREATED_AT ?? "2026-06-12T00:00:00Z" };
        }
        const image = single(["image", "inspect", target]);
        return image && { ...image, RootFS: { Type: "layers" } };
      });
      if (objects.some((object) => object === undefined)) {
        return captureResult(1, JSON.stringify(objects.filter(Boolean)), "Error: No such object");
      }
      return captureResult(0, JSON.stringify(objects));
    }
    if (args[0] === "inspect" && args.includes(FAKE_PROXY_CONTAINER_ID) && !args.includes("--format")) {
      const [agentInspect, proxyInspect] = securityContractInspectPair({
        containerProjectRoot: observedContainerProjectRoot,
        projectName: observedProject,
      });
      // Post-cutover the topology/security probes inspect only the proxy (and an
      // optional callback); pre-cutover they also inspect the shared agent.
      // Return exactly the requested containers so both shapes work.
      // The proxy carries its image and the generation labels Compose stamps
      // from the up environment (the Engine host relay must match both).
      const proxyView = JSON.parse(defaultCapture("docker", ["container", "inspect", FAKE_PROXY_CONTAINER_ID], env).stdout || "[]") as Array<Record<string, unknown>>;
      const generationLabelEntries: Array<[string, string | undefined]> = [
        ["io.runfree.proxy-image-input-digest", observedComposeEnv.RUNFREE_PROXY_IMAGE_INPUT_DIGEST],
        ["io.runfree.topology-digest", observedComposeEnv.RUNFREE_TOPOLOGY_DIGEST],
        ["io.runfree.version", observedComposeEnv.RUNFREE_VERSION],
      ];
      const proxyGenerationLabels = Object.fromEntries(generationLabelEntries
        .filter((entry): entry is [string, string] => typeof entry[1] === "string"));
      const entries = [
        {
          ...agentInspect,
          Id: FAKE_AGENT_CONTAINER_ID,
          Config: { User: "1000:1000" },
          HostConfig: {
            ...(agentInspect.HostConfig as Record<string, unknown>),
            CapAdd: null,
            CapDrop: ["CAP_NET_ADMIN", "CAP_NET_RAW"],
            NetworkMode: `${observedProject}_agent_internal`,
            PortBindings: {},
            SecurityOpt: ["no-new-privileges:true"],
          },
          NetworkSettings: { Ports: {}, Networks: { [`${observedProject}_agent_internal`]: { IPAddress: fixedNetwork.agentIp } } },
        },
        {
          ...proxyInspect,
          Id: FAKE_PROXY_CONTAINER_ID,
          ...(proxyView[0]?.Image ? { Image: proxyView[0].Image } : {}),
          Config: { Entrypoint: ["dumb-init", "--"], Labels: proxyGenerationLabels },
          HostConfig: {
            ...(proxyInspect.HostConfig as Record<string, unknown>),
            CapAdd: ["NET_ADMIN"],
            CapDrop: ["NET_RAW"],
            ExtraHosts: ["gateway.runfree.internal:host-gateway"],
            NetworkMode: `${observedProject}_agent_internal`,
            PortBindings: {},
            SecurityOpt: ["no-new-privileges:true"],
          },
          NetworkSettings: {
            Ports: { "8080/tcp": null },
            Networks: {
              [`${observedProject}_agent_internal`]: { IPAddress: fixedNetwork.proxyIp },
              [`${observedProject}_proxy_egress`]: { IPAddress: fixedNetwork.proxyEgressIp },
            },
          },
        },
      ];
      const extra = fakeExtraParticipant(observedProject);
      return captureResult(0, JSON.stringify([
        ...entries, ...(extra ? [extra] : []), ...fakeLivePeers.map((peer) => peer.inspect), ...fakeCallbackForwarders,
      ].filter((entry) => args.includes(entry.Id as string))));
    }
    // The warm proof inspects the internal network's other participants alone.
    if (args[0] === "inspect" && args.length > 1 && args.slice(1).every((id) => fakeLivePeer(id) !== undefined
      || fakeCallbackForwarder(id) !== undefined
      || (id === FAKE_EXTRA_PARTICIPANT_ID && fakeExtraParticipant(observedProject)))) {
      return captureResult(0, JSON.stringify(args.slice(1).map((id) => fakeLivePeer(id)?.inspect
        ?? fakeCallbackForwarder(id) ?? fakeExtraParticipant(observedProject))));
    }
    // The warm proof inspects the internal network's other participants alone.
    if (args[0] === "inspect" && args.includes(FAKE_EXTRA_PARTICIPANT_ID) && fakeExtraParticipant(observedProject)) {
      return captureResult(0, JSON.stringify([fakeExtraParticipant(observedProject)]));
    }
    if (args[0] === "inspect" && args.includes(FAKE_AGENT_CONTAINER_ID)) {
      return captureResult(0, JSON.stringify([{
        Id: FAKE_AGENT_CONTAINER_ID,
        HostConfig: { PortBindings: {} },
        NetworkSettings: { Ports: {} },
      }]));
    }
    // A live peer's container removal: the fake daemon forgets it.
    if (args[0] === "container" && args[1] === "rm" && fakeLivePeer(args.at(-1) ?? "")) {
      fakeLivePeers.splice(fakeLivePeers.findIndex((peer) => peer.inspect.Id === args.at(-1)), 1);
      return captureResult(0, `${args.at(-1)}\n`);
    }
    if (args[0] === "network" && args[1] === "inspect") {
      const networks: Array<Record<string, unknown>> = [];
      // By exact name, or by id as session teardown's absence proof asks.
      if (args.includes(`${observedProject}_agent_internal`) || args.includes(FAKE_AGENT_INTERNAL_NETWORK_ID)) networks.push({
        Id: FAKE_AGENT_INTERNAL_NETWORK_ID,
        Name: `${observedProject}_agent_internal`,
        Internal: true,
        EnableIPv6: false,
        Options: { "com.docker.network.bridge.inhibit_ipv4": "true" },
        IPAM: { Config: [{ Subnet: fixedNetwork.subnet }] },
        // Per-session runtime: only the proxy is a fixed participant on
        // agent_internal; session agents attach transiently at admission.
        Containers: {
          [FAKE_PROXY_CONTAINER_ID]: { Name: `${observedProject}-proxy-1` },
          ...(fakeExtraParticipant(observedProject)
            ? { [FAKE_EXTRA_PARTICIPANT_ID]: { Name: `${observedProject}-participant` } }
            : {}),
          ...Object.fromEntries(fakeLivePeers.map((peer) => [peer.inspect.Id as string, {
            Name: peer.record.containerName,
            IPv4Address: `${peer.record.sourceIp}/24`,
            EndpointID: peer.endpointId,
          }])),
          ...Object.fromEntries(fakeCallbackForwarders.map((forwarder) => [forwarder.Id as string, {
            Name: String(forwarder.Name).replace(/^\//, ""),
            ...fakeForwarderEndpoint(forwarder),
          }])),
        },
      });
      if (args.includes(`${observedProject}_proxy_egress`)) networks.push({
        Id: FAKE_PROXY_EGRESS_NETWORK_ID,
        Name: `${observedProject}_proxy_egress`,
        Internal: false,
        EnableIPv6: false,
        IPAM: { Config: [{ Subnet: fixedNetwork.proxyEgressSubnet, Gateway: fixedNetwork.proxyEgressGateway }] },
        Containers: {
          [FAKE_PROXY_CONTAINER_ID]: { Name: `${observedProject}-proxy-1` },
        },
      });
      return networks.length > 0
        ? captureResult(0, JSON.stringify(networks))
        : captureResult(1, "", `Error response from daemon: network ${args.at(-1)} not found`);
    }
    const text = args.join(" ");
    // The proxy's host-service gateway status: pinned, for the effective
    // network policy generation. The effective policy approves no host
    // services, so `@host_service` is empty.
    const hostServiceGatewayStatus = (): string | undefined => {
      const effectiveRoot = observedComposeEnv.RUNFREE_EFFECTIVE_PROXY_DIR
        ?? path.join(tmp, "state", "control", "effective", "proxy");
      const activePath = path.join(effectiveRoot, "active.json");
      if (!fs.existsSync(activePath)) return undefined;
      const active = JSON.parse(fs.readFileSync(activePath, "utf8")) as { controlGeneration: string };
      const manifest = JSON.parse(fs.readFileSync(path.join(
        effectiveRoot, "generations", active.controlGeneration.slice("sha256:".length), "manifest.json",
      ), "utf8")) as { policyGeneration: string };
      // A test may withhold the gateway with the supervisor's sticky reason.
      const withheld = process.env.FAKE_HOST_SERVICE_GATEWAY_UNAVAILABLE;
      return JSON.stringify({
        schemaVersion: 1,
        policyGeneration: manifest.policyGeneration,
        ...(withheld ? { unavailableReason: withheld } : { gatewayIp: "192.168.65.254" }),
        writtenAt: "2026-06-14T00:00:00.000Z",
      });
    };
    const hostServiceSetJson = proxyHostServiceSetJson(overrides.hostServiceSet ?? []);
    // The warm proof's one root batch: sixteen framed sections, answered with
    // the same bytes the individual handlers give the full validation.
    if (args[0] === "exec" && args.includes(FAKE_PROXY_CONTAINER_ID) && args.includes("0:0")
      && text.includes("RUNFREE_FIREWALL_SECTION") && text.includes("/proc/sys/kernel/random/boot_id")) {
      const body = (request: string[]): string => defaultCapture("docker", request, env).stdout.replace(/\n$/, "");
      const allowedSet = [
        "table inet runfree_proxy {",
        "  set allowed_ipv4 {",
        "    type ipv4_addr",
        "    elements = { 140.82.112.5 }",
        "  }",
        "}",
      ].join("\n");
      const sections = [
        { exit: 0, body: process.env.FAKE_WARM_BATCH_UID ?? "0" },
        { exit: 0, body: `${fixedNetwork.agentIp} dev eth0 src ${fixedNetwork.proxyIp} uid 1001` },
        { exit: 0, body: `1.1.1.1 via ${fixedNetwork.proxyEgressGateway} dev eth1 src ${fixedNetwork.proxyEgressIp} uid 1001` },
        { exit: 0, body: process.env.FAKE_WARM_CAPBND ?? "0000000000001000" },
        { exit: 0, body: process.env.FAKE_WARM_NFT_TABLE ?? fakeNftTableWithPeers() },
        { exit: 0, body: allowedSet },
        { exit: 0, body: body(["exec", "--user", "0:0", FAKE_PROXY_CONTAINER_ID, "cat", "/run/runfree-runtime-validation.json"]) },
        { exit: 0, body: body(["exec", "--user", "0:0", FAKE_PROXY_CONTAINER_ID, "cat", "/run/runfree-proxy-status/firewall.json"]) },
        { exit: 0, body: securityContractProbeOutput("proxy").replace(/\n$/, "") },
        { exit: 0, body: process.env.FAKE_WARM_BOOT_ID ?? "11111111-2222-3333-4444-555555555555" },
        { exit: 0, body: process.env.FAKE_WARM_IP_ASSIGNMENTS ?? fakePeerIpAssignments() },
        { exit: 0, body: process.env.FAKE_WARM_HOST_SERVICE_SET ?? hostServiceSetJson },
        { exit: 0, body: hostServiceGatewayStatus() ?? "" },
        { exit: 0, body: "0 81a4" },
        { exit: Number(process.env.FAKE_WARM_SESSION_FILES_EXIT ?? "0"), body: process.env.FAKE_WARM_SESSION_FILES ?? JSON.stringify(fakePeerSessionFiles()) },
        // The request proxy's status: the same receipt the convergence read reports.
        { exit: 0, body: body(["exec", "--user", "0:0", FAKE_PROXY_CONTAINER_ID, "sh", "-c",
          "cat /run/runfree-proxy-status/firewall.json /run/runfree-proxy-status/request-proxy/request-proxy.json"]).split("\n")[1] ?? "" },
      ];
      return captureResult(0, `${sections.map((section, index) => [
        `RUNFREE_FIREWALL_SECTION ${index} exit=${section.exit}`,
        section.body,
        `RUNFREE_FIREWALL_SECTION_END ${index}`,
      ].join("\n")).join("\n")}\n`);
    }
    if (args[0] === "exec"
      && args.includes(FAKE_PROXY_CONTAINER_ID)
      && args.includes(SESSION_ELIGIBILITY_PATH)
      && text.includes("existsSync")) {
      return captureResult(0, JSON.stringify([false]));
    }
    if (args[0] === "exec"
      && args.includes(FAKE_PROXY_CONTAINER_ID)
      && text.includes("fs.readdirSync(sessionsDir)")) {
      return captureResult(0, `${JSON.stringify(fakePeerSessionFiles())}\n`);
    }
    if (args[0] === "exec"
      && args.includes(FAKE_PROXY_CONTAINER_ID)
      && text.includes("nft -j list set inet runfree_proxy session_ipv4")) {
      return captureResult(0, JSON.stringify({
        nftables: [{ set: { family: "inet", table: "runfree_proxy", name: "session_ipv4", type: "ipv4_addr" } }],
      }));
    }
    if (args[0] === "exec"
      && args.includes(FAKE_PROXY_CONTAINER_ID)
      && text.includes("/run/runfree-proxy-status/firewall.json")) {
      const effectiveRoot = observedComposeEnv.RUNFREE_EFFECTIVE_PROXY_DIR
        ?? path.join(tmp, "state", "control", "effective", "proxy");
      const activePath = path.join(effectiveRoot, "active.json");
      if (fs.existsSync(activePath)) {
        const active = JSON.parse(fs.readFileSync(activePath, "utf8")) as { controlGeneration: string };
        const manifestPath = path.join(
          effectiveRoot,
          "generations",
          active.controlGeneration.slice("sha256:".length),
          "manifest.json",
        );
        const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as { policyGeneration: string };
        const identity = {
          generation: manifest.policyGeneration,
          controlGeneration: active.controlGeneration,
          policyGeneration: manifest.policyGeneration,
          appliedAt: "2026-06-14T00:00:00.000Z",
        };
        if (!text.includes("/run/runfree-proxy-status/request-proxy/request-proxy.json")) {
          return captureResult(0, JSON.stringify({ ...identity, rulesetVerified: true }));
        }
        return captureResult(0, [
          JSON.stringify({ ...identity, rulesetVerified: true }),
          JSON.stringify(identity),
          "",
        ].join("\n"));
      }
    }
    if (args[0] === "exec" && args.includes(FAKE_PROXY_CONTAINER_ID) && args.includes("cat") && args.includes("/run/runfree-runtime-validation.json")) {
      if (capturedValidationMarker !== undefined) return captureResult(0, capturedValidationMarker);
      return captureResult(0, JSON.stringify({
        components: {
          digestSchemaVersion: 1,
          selectedAgentImageInputDigest: componentEnv.RUNFREE_AGENT_IMAGE_INPUT_DIGEST,
          proxyImageInputDigest: componentEnv.RUNFREE_PROXY_IMAGE_INPUT_DIGEST,
          topologyDigest: componentEnv.RUNFREE_TOPOLOGY_DIGEST,
          runtimeGenerationDigest: componentEnv.RUNFREE_RUNTIME_GENERATION_DIGEST,
        },
        mcpOAuthCallbackPort: Number(callbackPort),
        mcpOAuthCallbackTopologyVersion: 2,
        proofVersion: 4,
        projectId,
        proxyId: FAKE_PROXY_CONTAINER_ID,
        validatedAt: "2026-06-14T00:00:00.000Z",
      }));
    }
    if (args[0] === "exec" && args.includes(FAKE_AGENT_CONTAINER_ID) && text.includes("test -e /ca/private/proxy-ca.key")) {
      return captureResult(0);
    }
    if (args[0] === "exec" && args.includes(FAKE_AGENT_CONTAINER_ID) && text.includes("runfree_security_contract_probe")) {
      return captureResult(0, securityContractProbeOutput("agent", observedContainerProjectRoot));
    }
    if (args[0] === "exec" && args.includes(FAKE_PROXY_CONTAINER_ID) && text.includes("runfree_security_contract_probe")) {
      return captureResult(0, securityContractProbeOutput("proxy"));
    }
    // L5b: firewall probes arrive merged per exec identity group, framed with
    // RUNFREE_FIREWALL_SECTION markers. Answer each embedded command with the
    // same per-probe semantics the individual handlers below encode.
    if (args[0] === "exec" && args.includes(FAKE_PROXY_CONTAINER_ID) && text.includes("RUNFREE_FIREWALL_SECTION")) {
      const commands = [...text.matchAll(/runfree_out_(\d+)=\$\(\{ (.*?); \} 2>&1\); runfree_status_\1=\$\?/g)]
        .map((match) => match[2]);
      const sections = commands.map((embedded) => {
        if (embedded.includes("ip -o route get 1.1.1.1")) {
          return { exit: 0, body: `1.1.1.1 via ${fixedNetwork.proxyEgressGateway} dev eth1 src ${fixedNetwork.proxyEgressIp} uid 1001` };
        }
        const target = /ip -o route get ([^\s]+)/.exec(embedded)?.[1];
        if (target) return { exit: 0, body: `${target} dev eth0 src ${fixedNetwork.proxyIp} uid 1001` };
        if (embedded.includes("nft list set inet runfree_proxy allowed_ipv4")) {
          return {
            exit: 0,
            body: [
              "table inet runfree_proxy {",
              "  set allowed_ipv4 {",
              "    type ipv4_addr",
              "    elements = { 140.82.112.5 }",
              "  }",
              "}",
            ].join("\n"),
          };
        }
        if (embedded.includes("@127.0.0.11 example.com")) return { exit: 0, body: "" };
        if (embedded.includes("nft -j list set inet runfree_proxy host_service")) return { exit: 0, body: hostServiceSetJson };
        if (embedded.includes("/run/runfree-proxy-status/host-service-gateway.json")) {
          const status = hostServiceGatewayStatus();
          return status ? { exit: 0, body: status } : { exit: 1, body: "cat: no such file" };
        }
        if (embedded.includes("/etc/hosts")) return { exit: 0, body: "0 81a4" };
        return { exit: 1, body: "unexpected batched firewall command" };
      });
      return captureResult(0, `${sections.map((section, index) => [
        `RUNFREE_FIREWALL_SECTION ${index} exit=${section.exit}`,
        section.body,
        `RUNFREE_FIREWALL_SECTION_END ${index}`,
      ].join("\n")).join("\n")}\n`);
    }
    // L5b: the five server-UID denial probes arrive as one batch under the
    // server identity; every probe is denied (nonzero record) and the batch
    // itself exits 0. A sixth record, the uid-1001 host gateway probe, times
    // out: the firewall dropped its SYN (exit 124).
    if (args[0] === "exec" && args.includes(FAKE_PROXY_CONTAINER_ID) && args.includes("1001:1001") && text.includes("RUNFREE_FIREWALL_PROBE")) {
      const probes = [...text.matchAll(/runfree_pid_(\d+)=\$!/g)].length;
      return captureResult(0, `${Array.from({ length: probes }, (_, index) =>
        `RUNFREE_FIREWALL_PROBE ${index} exit=${index === 5 ? 124 : 1}`).join("\n")}\n`);
    }
    // The root host gateway probes: every SYN is dropped (exit 124).
    if (args[0] === "exec" && args.includes(FAKE_PROXY_CONTAINER_ID) && text.includes("RUNFREE_DENY_PROBE")) {
      const probes = [...text.matchAll(/runfree_pid_(\d+)=\$!/g)].length;
      return captureResult(0, `${Array.from({ length: probes }, (_, index) => `RUNFREE_DENY_PROBE ${index} exit=124`).join("\n")}\n`);
    }
    const routeTarget = /ip -o route get ([^\s]+)/.exec(text)?.[1];
    if (args[0] === "exec" && args.includes(FAKE_PROXY_CONTAINER_ID) && routeTarget && routeTarget !== "1.1.1.1") {
      return captureResult(0, `${routeTarget} dev eth0 src ${fixedNetwork.proxyIp} uid 1001\n`);
    }
    if (args[0] === "exec" && args.includes(FAKE_PROXY_CONTAINER_ID) && args.includes("1001:1001") && text.includes("nft list ruleset")) {
      return captureResult(1, "", "Operation not permitted\n");
    }
    if (args[0] === "exec" && args.includes(FAKE_PROXY_CONTAINER_ID) && args.includes("1001:1001") && text.includes("nft list set inet runfree_proxy allowed_ipv4")) {
      return captureResult(1, "", "Operation not permitted\n");
    }
    if (args[0] === "exec" && args.includes(FAKE_PROXY_CONTAINER_ID) && args.includes("1001:1001") && text.includes("ip route add blackhole 203.0.113.254/32")) {
      return captureResult(1, "", "Operation not permitted\n");
    }
    if (args[0] === "exec" && args.includes(FAKE_PROXY_CONTAINER_ID) && text.includes("nft -j list table inet runfree_proxy")) {
      return captureResult(0, fakeNftTableWithPeers());
    }
    if (args[0] === "exec" && args.includes(FAKE_PROXY_CONTAINER_ID) && text.includes("nft list ruleset")) {
      return captureResult(1, "", "unexpected root nft ruleset inspection\n");
    }
    if (args[0] === "exec" && args.includes(FAKE_PROXY_CONTAINER_ID) && text.includes("nft list set inet runfree_proxy allowed_ipv4")) {
      return captureResult(0, [
        "table inet runfree_proxy {",
        "  set allowed_ipv4 {",
        "    type ipv4_addr",
        "    elements = { 140.82.112.5 }",
        "  }",
        "}",
      ].join("\n"));
    }
    if (args[0] === "exec" && text.includes("CapBnd")) {
      return captureResult(0, args.includes(FAKE_PROXY_CONTAINER_ID) ? "0000000000001000\n" : "0000000000000000\n");
    }
    if (args[0] === "exec" && text.includes("/proc/1/status") && text.includes("NoNewPrivs")) {
      return captureResult(0, "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nNoNewPrivs:\t1\n");
    }
    if (args[0] === "exec" && text.includes("/proc/self/status") && text.includes("NoNewPrivs")) {
      return captureResult(0, "uid=1000 gid=1000\nNoNewPrivs:\t1\n");
    }
    if (args[0] === "exec" && text.includes(`/dev/tcp/${fixedNetwork.proxyIp}/8080`)) return captureResult(0);
    if (args[0] === "exec" && text.includes("/dev/tcp/1.1.1.1/443")) return captureResult(1, "", "blocked\n");
    if (args[0] === "exec" && text.includes("@1.1.1.1 example.com")) return captureResult(1, "", "blocked\n");
    if (args[0] === "exec" && text.includes("@127.0.0.11 example.com")) {
      return args.includes("0:0") ? captureResult(0) : captureResult(1, "", "blocked\n");
    }
    if (args[0] === "exec" && text.includes("ip -4 route show default")) return captureResult(1, "", "blocked\n");
    if (args[0] === "exec" && text.includes("host.docker.internal")) return captureResult(1, "", "blocked\n");
    if (args[0] === "exec" && text.includes("CONNECT disallowed.example:443")) return captureResult(0, "HTTP/1.1 200 Connection Established\r\n\r\n");
    if (args[0] === "exec" && text.includes("https://disallowed.example/")) return captureResult(0, "HTTP/1.1 403 Forbidden\r\nx-runfree-blocked: host-not-allowlisted\r\n\r\n");
    // The non-443 CONNECT probe always targets the reserved non-resolving
    // hostname, never a policy host, so one stub covers every project policy.
    if (args[0] === "exec" && text.includes(`CONNECT ${NON_RESOLVING_CONNECT_PROBE_HOST}:22`)) {
      return captureResult(0, `HTTP/1.1 403 Forbidden\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\nblocked by agent proxy policy\nreason: blocked non-HTTPS CONNECT port: 22\nhost: ${NON_RESOLVING_CONNECT_PROBE_HOST}\n`);
    }
    return captureResult(0);
  };
  const isTopologyCapture = (command: string, args: string[]): boolean => {
    if (command !== "docker") return false;
    const text = args.join(" ");
    if (args[0] === "image" && args[1] === "inspect") return true;
    if (args[0] === "ps"
      && (composeStarted || Boolean(process.env.FAKE_PREEXISTING_AGENT_ID))
      && args.includes("--all") && args.includes("--quiet")
      && text.includes("com.docker.compose.project=")
      && !text.includes("com.docker.compose.service=")) return true;
    if (args[0] === "ps" && text.includes("com.docker.compose.service=")) return true;
    if (args[0] === "inspect" && args.includes("--format") && text.includes("io.runfree.runtime-digest")) return true;
    if (args[0] === "container" && args[1] === "inspect") return true;
    if (args[0] === "inspect" && args.includes(FAKE_AGENT_CONTAINER_ID) && args.includes(FAKE_PROXY_CONTAINER_ID)) return true;
    if (args[0] === "inspect" && args.includes(FAKE_AGENT_CONTAINER_ID) && !args.includes("--format")) return true;
    // Post-cutover the topology/security probes inspect only the proxy.
    if (args[0] === "inspect" && args.includes(FAKE_PROXY_CONTAINER_ID) && !args.includes("--format")) return true;
    if (args[0] === "network" && args[1] === "inspect" && (text.includes("_agent_internal") || text.includes("_proxy_egress"))) return true;
    // Blank success is malformed JSON to the named-volume proof, not a neutral
    // answer, so a test's generic stub must not shadow the fake's inspection.
    if (args[0] === "volume" && args[1] === "inspect") return true;
    // Post-cutover agent-position confinement runs in an ephemeral deny-probe
    // helper; classify it so the shared fake's denial answer is not shadowed.
    if (args[0] === "run" && text.includes("io.runfree.helper-purpose=deny-probe")) return true;
    if (args[0] !== "exec") return false;
    return text.includes("ip -o route get")
      || text.includes("/run/runfree-proxy-status/firewall.json")
      || text.includes("nft -j list table inet runfree_proxy")
      || text.includes("nft -j list set inet runfree_proxy session_ipv4")
      || text.includes("nft list ruleset")
      || text.includes("nft list set inet runfree_proxy allowed_ipv4")
      || text.includes("ip route add blackhole 203.0.113.254/32")
      || text.includes("CapBnd")
      || text.includes("NoNewPrivs")
      || text.includes("rev-parse --path-format=absolute --git-dir")
      || text.includes("runfree_security_contract_probe")
      || text.includes("/dev/tcp/")
      || text.includes("@1.1.1.1 example.com")
      || text.includes("@127.0.0.11 example.com")
      || text.includes("ip -4 route show default")
      || text.includes("host.docker.internal")
      || text.includes("CONNECT disallowed.example:443")
      || text.includes("https://disallowed.example/")
      || text.includes(`CONNECT ${NON_RESOLVING_CONNECT_PROBE_HOST}:22`)
      || (text.includes(SESSION_ELIGIBILITY_PATH) && text.includes("existsSync"))
      || text.includes("fs.readdirSync(sessionsDir)");
  };
  const isQuiesceCapture = (command: string, args: string[]): boolean => {
    if (command !== "docker") return false;
    if (args[0] === "pause" || args[0] === "unpause") return args.slice(1).includes(quiescedAgentId);
    if (args[0] === "inspect" && args.length === 2) return args[1] === quiescedAgentId;
    return args[0] === "ps"
      && args.includes("-q")
      && args.some((arg) => arg.startsWith(`label=${PROJECT_ID_LABEL}=`))
      && args.includes("label=com.docker.compose.service=agent");
  };
  const isControlReceiptCapture = (command: string, args: string[]): boolean => command === "docker"
    && args[0] === "exec"
    && args.includes(FAKE_PROXY_CONTAINER_ID)
    && args.join(" ").includes("/run/runfree-proxy-status/firewall.json")
    && args.join(" ").includes("/run/runfree-proxy-status/request-proxy/request-proxy.json");
  const normalizeFakeDockerIds = (command: string, result: CaptureResult): CaptureResult => command === "docker"
    ? {
        ...result,
        stdout: result.stdout
          .replaceAll("agent-id", FAKE_AGENT_CONTAINER_ID)
          .replaceAll("proxy-id", FAKE_PROXY_CONTAINER_ID),
        stderr: result.stderr
          .replaceAll("agent-id", FAKE_AGENT_CONTAINER_ID)
          .replaceAll("proxy-id", FAKE_PROXY_CONTAINER_ID),
      }
    : result;
  return {
    calls,
    async admin(intent, context) {
      const args = runtimeIntentToArgs(intent);
      calls.push({ method: "admin", args });
      if (intent.kind === "ensure-agent-service") {
        const status = applyAgentServiceIntentForTest(intent, context);
        if (status !== 0) return status;
      }
      return overrides.admin?.(args, context) ?? 0;
    },
    capture(command, args, options) {
      if (command === "docker") rememberProject(args);
      calls.push({
        method: "capture",
        command,
        args: [...args],
        cwd: typeof options?.cwd === "string" ? options.cwd : undefined,
        env: options?.env,
        input: typeof options?.input === "string" ? options.input : undefined,
      });
      if (command === "docker" && args[0] === "exec" && typeof options?.input === "string"
        && args.some((arg) => typeof arg === "string" && arg.includes("runtime-validation.json"))) {
        capturedValidationMarker = options.input;
      }
      if (isQuiesceCapture(command, args) || isControlReceiptCapture(command, args)) {
        return defaultCapture(command, args, options?.env);
      }
      // The trust-bundle helper extraction must answer with a PEM regardless
      // of a test's own generic capture stub, exactly like the quiesce and
      // control-receipt captures above: a blank success here is not a neutral
      // answer, it is an implausible root bundle that fails startup.
      if (command === "docker" && args[0] === "run" && args.includes("io.runfree.helper-purpose=trust-bundle")) {
        return defaultCapture(command, args, options?.env);
      }
      if (command === "docker"
        && args[0] === "network"
        && args[1] === "inspect"
        && args.some((arg) => arg.startsWith("runfree-ingress-host-"))) {
        return defaultCapture(command, args, options?.env);
      }
      if (command === "docker"
        && args[0] === "image"
        && args[1] === "inspect"
        && args[2]
        && (builtImageReferences.has(args[2]) || inspectedImagesById.has(args[2]))) {
        return defaultCapture(command, args, options?.env);
      }
      const overridden = overrides.capture?.(command, args, () => defaultCapture(command, args, options?.env));
      if (command === "git" && args[0] === "worktree" && args.at(-1) === "-h"
        && overridden?.status === 0 && !overridden.stdout && !overridden.stderr) {
        return defaultCapture(command, args, options?.env);
      }
      if (composeStarted && isTopologyCapture(command, args)
        && ((args[0] === "ps"
          && args.includes("--all") && args.includes("--quiet")
          && args.some((arg) => arg.startsWith("label=com.docker.compose.project="))
          && !args.some((arg) => arg.includes("com.docker.compose.service=")))
          || (args[0] === "inspect"
            && args.includes("--format")
            && args.some((arg) => arg.includes("io.runfree.runtime-digest"))))) {
        return defaultCapture(command, args, options?.env);
      }
      if (overridden && isTopologyCapture(command, args) && overridden.status === 0 && !overridden.stdout && !overridden.stderr) {
        return defaultCapture(command, args, options?.env);
      }
      return normalizeFakeDockerIds(command, overridden ?? defaultCapture(command, args, options?.env));
    },
    commandExists(command, options) {
      calls.push({
        method: "commandExists",
        command,
        args: [],
        cwd: typeof options?.cwd === "string" ? options.cwd : undefined,
        env: options?.env,
      });
      return overrides.commandExists?.(command) ?? true;
    },
    confirm(question) {
      calls.push({ method: "confirm", args: [question] });
      return overrides.confirm?.(question)
        ?? (question.startsWith("Enable agent-") || question.includes("Approve this build input for this checkout?") || question.includes("Approve this changed build input for this checkout?"));
    },
    choosePiProvider(options) {
      calls.push({ method: "choosePiProvider", args: options.map((option) => `${option.value}: ${option.label}`) });
      return overrides.choosePiProvider?.(options) ?? "custom";
    },
    isInteractive: () => overrides.isInteractive?.() ?? true,
    startTokenAutoRefresh(context, receipts) {
      if (overrides.startTokenAutoRefresh) return overrides.startTokenAutoRefresh(context, receipts);
      const logPath = context.env?.RUNFREE_TEST_TOKEN_AUTO_REFRESH_LOG;
      if (logPath) {
        fs.appendFileSync(logPath, `${JSON.stringify({
          event: "start",
          args: [
            "--workspace",
            context.projectRoot,
            "credential",
            "sync",
            "--watch",
            "--quiet",
            "--delay-first-sync",
          ],
          parentPid: process.pid,
        })}\n`);
      }
      return {
        stop: () => {
          if (logPath) fs.appendFileSync(logPath, `${JSON.stringify({ event: "stop", parentPid: process.pid })}\n`);
        },
      };
    },
    takeTokenResolutionReceipts: overrides.takeTokenResolutionReceipts,
    run(command, args, options) {
      calls.push({
        method: "run",
        command,
        args: [...args],
        cwd: typeof options?.cwd === "string" ? options.cwd : undefined,
        env: options?.env,
      });
      const status = overrides.run?.(command, args) ?? 0;
      if (status === 0 && command === "docker" && args[0] === "build") {
        for (let index = 0; index < args.length; index += 1) {
          if (args[index] === "--tag" && args[index + 1]) builtImageReferences.add(args[index + 1] as string);
        }
      }
      if (status === 0 && command === "docker" && args[0] === "compose" && args.includes("up")) {
        observedContainerProjectRoot = options?.env?.RUNFREE_PROJECT_PHYSICAL_ROOT ?? observedContainerProjectRoot;
        observedComposeEnv = { ...options?.env };
        composeStarted = true;
      }
      if (status === 0 && command === "docker" && args[0] === "compose" && args.includes("down")) {
        composeStarted = false;
      }
      return status;
    },
  };
}

function composeUpCall(io: { calls: RuntimeIoCall[] }): RuntimeIoCall | undefined {
  return io.calls.find((call) => call.method === "run"
    && call.command === "docker"
    && call.args[0] === "compose"
    && call.args.includes("up"));
}

function runtimeValidationMarkerWriteIndex(io: { calls: RuntimeIoCall[] }): number {
  return io.calls.findIndex((call) => call.method === "capture"
    && call.command === "docker"
    && typeof call.input === "string"
    && call.args.join(" ").includes("/run/runfree-runtime-validation.json"));
}

function agentTrustSetupCall(io: { calls: RuntimeIoCall[] }): RuntimeIoCall | undefined {
  return io.calls.find((call) => call.method === "capture"
    && call.command === "docker"
    && call.args[0] === "exec"
    && call.args.includes("--user")
    && call.args.includes("0:0")
    && call.args.includes("sh")
    && call.args.includes("-s"));
}

function configuredAgentExecCall(
  io: { calls: RuntimeIoCall[] },
  agentCommand = "claude --dangerously-skip-permissions --add-dir /runfree/inbox",
): RuntimeIoCall | undefined {
  return io.calls.find((call) => call.method === "run"
    && call.command === "docker"
    && call.args[0] === "exec"
    && call.args.includes(`RUNFREE_AGENT_COMMAND=${agentCommand}`));
}

describe("runtime recovery", () => {
  test("detects compose containers missing the expected project network", () => {
    expect(containerMissingNetwork({
      id: FAKE_AGENT_CONTAINER_ID,
      networks: ["runfree-c07a61836c19_default"],
    }, "runfree-c07a61836c19_agent_internal")).toBe(true);
    expect(containerMissingNetwork({
      id: FAKE_AGENT_CONTAINER_ID,
      networks: ["runfree-c07a61836c19_agent_internal"],
    }, "runfree-c07a61836c19_agent_internal")).toBe(false);
    expect(containerMissingNetwork({
      id: FAKE_AGENT_CONTAINER_ID,
      networks: [],
    }, "runfree-c07a61836c19_agent_internal")).toBe(true);
  });






  test.each(["linked", "main"])("up from %s refuses absolute worktree metadata before compose or token sync", async (launchFrom) => {
    const linkedRoot = path.join(tmp, "main", ".worktrees", "feature");
    const { gitDir } = prepareRelativeLinkedWorktree(linkedRoot);
    fs.writeFileSync(path.join(linkedRoot, ".git"), `gitdir: ${gitDir}\n`);
    const projectRoot = launchFrom === "main" ? path.join(tmp, "main") : linkedRoot;
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO();

    await expect(up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {})).rejects.toThrow("Runfree only supports Git linked worktrees that use relative links");

    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
    expect(io.calls.find((call) => call.method === "run" && call.command === "docker" && call.args.includes("up"))).toBeUndefined();
    expect(fs.existsSync(project.paths.gitConfigPath)).toBe(false);
    expect(fs.existsSync(path.join(project.paths.stateDir, "git-layout-plan.json"))).toBe(false);
  });

  // Old host Git lacks `git worktree --relative-paths`; the probe reads that
  // from the help text and the version only for display.
  function oldHostGitCapture(command: string, args: string[]) {
    if (command !== "git") return undefined;
    if (args[0] === "--version") return captureResult(0, "git version 2.43.0\n");
    if (args[0] === "worktree") return captureResult(129, "usage: git worktree (old Git)");
    return undefined;
  }

  test.each(["plain project", "normal repository"])("up on old host Git launches a %s with one versioned warning and the same sandbox config", async (kind) => {
    const projectRoot = path.join(tmp, "project");
    fs.mkdirSync(projectRoot);
    if (kind === "normal repository") fs.mkdirSync(path.join(projectRoot, ".git"));
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({ capture: oldHostGitCapture });
    flushWarnings();
    const status = await up({
      projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env: { PATH: "/fake-bin" }, network: fixedNetwork,
    }, io, false, {});
    expect(status).toBe(0);
    const warned = pendingWarningsForTest().map((event) => event.message).filter((message) => message.includes("host Git"));
    flushWarnings();
    expect(warned).toEqual([
      "host Git 2.43.0 is older than 2.48: Git worktrees created inside the sandbox will make this repository unreadable to host Git; upgrade host Git (Ubuntu: sudo add-apt-repository ppa:git-core/ppa && sudo apt install git)",
    ]);
    expect(fs.readFileSync(project.paths.gitConfigPath, "utf8")).toContain("\tuseRelativePaths = true");
    // One capability probe per launch.
    expect(io.calls.filter((call) => call.method === "capture" && call.command === "git" && call.args[0] === "--version")).toHaveLength(1);
  });

  // Every file and directory under a root, with file contents, so a refusal
  // can prove it wrote no project, control, network, or runtime state at all.
  function stateSnapshot(roots: string[]): Record<string, string> {
    const snapshot: Record<string, string> = {};
    const visit = (entry: string): void => {
      const stat = fs.lstatSync(entry, { throwIfNoEntry: false });
      if (!stat) return;
      if (stat.isDirectory()) {
        snapshot[entry] = "dir";
        for (const child of fs.readdirSync(entry).sort()) visit(path.join(entry, child));
        return;
      }
      snapshot[entry] = stat.isFile() ? fs.readFileSync(entry, "utf8") : `link:${fs.readlinkSync(entry)}`;
    };
    for (const root of roots) visit(root);
    return snapshot;
  }

  // No host Git: `git --version` cannot spawn.
  function missingHostGitCapture(command: string, args: string[]) {
    if (command !== "git") return undefined;
    return captureResult(127, "", "spawnSync git ENOENT");
  }

  test("up without host Git refuses a real Git repository before any state write", async () => {
    const projectRoot = path.join(tmp, "project");
    fs.mkdirSync(projectRoot);
    const gitEnv = { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" };
    expect(childProcess.spawnSync("git", ["init", "-q", projectRoot], { env: gitEnv }).status).toBe(0);
    const project = prepareProject(projectRoot);
    const runtimeRoot = path.join(tmp, "runtime");
    const watched = [project.paths.stateDir, project.paths.runfreeDir, runtimeRoot, path.join(projectRoot, ".git")];
    const before = stateSnapshot(watched);
    const io = createRuntimeIO({ capture: missingHostGitCapture });
    // Git config reads in classification spawn git directly; make them fail too.
    vi.stubEnv("PATH", "");
    try {
      await expect(up({
        projectRoot, project, runtimeRoot, env: { PATH: "" }, network: fixedNetwork,
      }, io, false, {})).rejects.toThrow("host Git not found: Runfree needs Git to check this repository's worktree layout; install Git 2.48 or newer");
    } finally {
      vi.unstubAllEnvs();
    }
    expect(stateSnapshot(watched)).toEqual(before);
    expect(fs.existsSync(project.paths.gitConfigPath)).toBe(false);
    expect(io.calls.filter((call) => call.command === "docker")).toEqual([]);
    expect(io.calls.filter((call) => call.method === "admin")).toEqual([]);
    flushWarnings();
  });

  test("up without host Git launches a non-Git project with exactly the not-found warning", async () => {
    const projectRoot = path.join(tmp, "project");
    fs.mkdirSync(projectRoot);
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({ capture: missingHostGitCapture });
    flushWarnings();
    const status = await up({
      projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env: { PATH: "/fake-bin" }, network: fixedNetwork,
    }, io, false, {});
    expect(status).toBe(0);
    const warned = pendingWarningsForTest().map((event) => event.message).filter((message) => message.includes("host Git"));
    flushWarnings();
    expect(warned).toEqual([
      "host Git not found: Git worktrees created inside the sandbox will make this repository unreadable to host Git older than 2.48; install Git 2.48 or newer",
    ]);
  });

  test.each(["allocated", "fixed"])("up from a linked worktree on old host Git refuses before any state write (network %s)", async (networkMode) => {
    const projectRoot = path.join(tmp, "main", ".worktrees", "feature");
    prepareRelativeLinkedWorktree(projectRoot);
    const project = prepareProject(projectRoot);
    const runtimeRoot = path.join(tmp, "runtime");
    const watched = [project.paths.stateDir, project.paths.runfreeDir, runtimeRoot, path.join(tmp, "main", ".git")];
    const before = stateSnapshot(watched);
    const io = createRuntimeIO({ capture: oldHostGitCapture });
    await expect(up({
      projectRoot, project, runtimeRoot, env: { PATH: "/fake-bin" },
      ...(networkMode === "fixed" ? { network: fixedNetwork } : {}),
    }, io, false, {})).rejects.toThrow("requires host Git >= 2.48 (found 2.43.0); run runfree from the main checkout, or upgrade Git");
    // No sandbox Git config, Git layout plan, persisted network allocation,
    // effective-control state, or Git metadata change: the state tree is untouched.
    expect(stateSnapshot(watched)).toEqual(before);
    expect(fs.existsSync(project.paths.gitConfigPath)).toBe(false);
    expect(fs.existsSync(path.join(project.paths.stateDir, "git-layout-plan.json"))).toBe(false);
    expect(fs.existsSync(path.join(project.paths.stateDir, "runtime-network.json"))).toBe(false);
    // Nothing reached Docker: no subnet listing for an allocation, no Compose.
    expect(io.calls.filter((call) => call.command === "docker")).toEqual([]);
    expect(io.calls.filter((call) => call.method === "admin")).toEqual([]);
    flushWarnings();
  });

  // Invariant 3 from the `up` end: every `up` reconciles the proxy's session
  // files, its own records, and its session containers before any launch can
  // allocate an address — and it does so after the eligibility publication, so
  // the admitted set is widened before the sweep and narrowed by what the
  // sweep left.
  test("up reconciles the proxy's session files", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const sessionFileEffects: string[] = [];
    const io = createRuntimeIO({
      capture(command, args) {
        if (command !== "docker" || args[0] !== "exec" || args[6] !== "-e") return undefined;
        if (args.length === 8) {
          sessionFileEffects.push("read-served-set");
          return captureResult(0, "[]\n");
        }
        sessionFileEffects.push(args[8] === SESSION_ELIGIBILITY_PATH
          ? "publish-eligibility"
          : `session-file:${args.length > 9 ? "write" : "delete"}`);
        return undefined;
      },
    });

    const status = await up({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(0);
    expect(sessionFileEffects).toContain("read-served-set");
    expect(sessionFileEffects.indexOf("publish-eligibility"))
      .toBeLessThan(sessionFileEffects.indexOf("read-served-set"));
    // Nothing to sweep in a fresh runtime, and the host never writes a session
    // file outside a session's own heartbeat.
    expect(sessionFileEffects).not.toContain("session-file:delete");
    expect(sessionFileEffects).not.toContain("session-file:write");
  });

  test("up leaves dependency overlay mounts out when disabled", async () => {
    const projectRoot = path.join(tmp, "project");
    fs.mkdirSync(projectRoot, { recursive: true });
    fs.writeFileSync(path.join(projectRoot, "package.json"), JSON.stringify({ packageManager: "pnpm@10.28.0" }));
    fs.writeFileSync(path.join(projectRoot, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
    const config = defaultConfig();
    config.runtime.dependencyOverlays = "off";
    const project = prepareProject(projectRoot, config);
    const io = createRuntimeIO();

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    const generatedRoot = onlyMaterializedRuntimeRoot(project);
    const generatedCompose = fs.readFileSync(path.join(generatedRoot, "agent", "compose.yaml"), "utf8");
    const plan = JSON.parse(fs.readFileSync(path.join(project.paths.stateDir, "dependency-overlays.json"), "utf8")) as {
      mode: string;
      overlays: Array<{ hostRelativePath: string; volume: string }>;
      workspaceHash: string;
    };

    expect(status).toBe(0);
    expect(plan.mode).toBe("off");
    expect(plan.overlays).toMatchObject([
      {
        hostRelativePath: "node_modules",
        volume: `runfree-deps-${plan.workspaceHash}-root-node-modules`,
      },
    ]);
    expect(generatedCompose).not.toContain("target: \"/workspace/node_modules\"");
    expect(generatedCompose).not.toContain("NPM_CONFIG_STORE_DIR");
    expect(generatedCompose).not.toContain(`  runfree-deps-${plan.workspaceHash}-root-node-modules:`);
    expect(generatedCompose).not.toContain(`  runfree-deps-${plan.workspaceHash}-pnpm-store:`);
  });

  // The pre-cutover `deps install` refusals (PyPI-preflight-before-runtime-start
  // and overlays-off) tested reachable paths that the per-session gate in
  // dependency-overlays.ts now short-circuits before, so they were retired with
  // the rest of the pre-flip runtime.test.ts coverage. The current behavior — a
  // deliberate refusal with a `runfree shell` workaround — is covered by
  // dependency-overlays.test.ts "deps install is refused with a supported
  // message in the per-session runtime". Those preflight/overlay checks return
  // with the per-session deps install follow-up (see local handoff §4.1).

  // Unknown-flag rejection for `deps <sub>` is parser-level and now covered by
  // the typed yargs grammar — see commands/app.test.ts "deps: ... bad input
  // rejects" (per-subcommand .strict()).

  test("deps doctor reports diagnostic drift without requiring recreate", async () => {
    const projectRoot = path.join(tmp, "project");
    fs.mkdirSync(projectRoot, { recursive: true });
    fs.writeFileSync(path.join(projectRoot, "package.json"), JSON.stringify({ packageManager: "npm@10.0.0" }));
    fs.writeFileSync(path.join(projectRoot, "package-lock.json"), "{}\n");
    const project = prepareProject(projectRoot);
    fs.mkdirSync(project.paths.stateDir, { recursive: true });
    const previousPlan = createDependencyOverlayPlan(projectRoot);
    previousPlan.installCommands = previousPlan.installCommands.map((command) => ({ ...command, command: "npm install" }));
    previousPlan.installCommand = "npm install";
    fs.writeFileSync(path.join(project.paths.stateDir, "dependency-overlays.json"), serializeDependencyOverlayPlan(previousPlan));
    fs.writeFileSync(
      path.join(project.paths.stateDir, "dependency-overlays.signature.json"),
      serializeDependencyOverlayRuntimeSignature(dependencyOverlayRuntimeSignature(previousPlan, "/workspace")),
    );
    fs.mkdirSync(path.join(projectRoot, "scratch-checkouts"), { recursive: true });
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "git" && args.includes("--ignored")) return captureResult(0, "scratch-checkouts/\0");
        if (command === "git" && args.includes("ls-files")) return captureResult(0, "");
        return undefined;
      },
    });

    const status = await depsRuntime({ kind: "doctor" }, {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, createRuntimeAdapters({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io), startRuntime);

    const output = vi.mocked(console.log).mock.calls.flat().join("\n");
    expect(status).toBe(0);
    expect(output).toContain("runtime recreate required: no");
    expect(output).toContain("dependency overlay diagnostic drift detected; runtime recreate is not required");
    expect(output).not.toContain("dependency overlay mount drift detected");
  });

  test("git repair-worktree-links runs host repair and revalidates metadata", async () => {
    const projectRoot = path.join(tmp, "main", ".worktrees", "feature");
    const { gitCommonDir, gitDir } = prepareRelativeLinkedWorktree(projectRoot);
    fs.writeFileSync(path.join(projectRoot, ".git"), `gitdir: ${gitDir}\n`);
    fs.writeFileSync(path.join(gitDir, "gitdir"), `${path.join(projectRoot, ".git")}\n`);
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "git" && args[0] === "worktree" && args.at(-1) === "-h") {
          return captureResult(129, "", "usage: git worktree\n    --[no-]relative-paths use relative paths\n");
        }
        return undefined;
      },
      run: (command, args) => {
        if (command === "git" && args.includes("repair")) {
          fs.writeFileSync(path.join(projectRoot, ".git"), "gitdir: ../../.git/worktrees/feature\n");
          fs.writeFileSync(path.join(gitDir, "gitdir"), "../../../.worktrees/feature/.git\n");
          return 0;
        }
        if (command === "git" && args.includes("config")) {
          fs.writeFileSync(path.join(gitCommonDir, "config"), [
            "[extensions]",
            "\trelativeWorktrees = true",
            "[worktree]",
            "\tuseRelativePaths = true",
            "",
          ].join("\n"));
          return 0;
        }
        return 0;
      },
    });

    const status = await repairWorktreeLinks({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io);

    expect(status).toBe(0);
    expect(io.calls.filter((call) => call.method === "run" && call.command === "git").map((call) => call.args)).toEqual([
      ["-C", projectRoot, "worktree", "repair", "--relative-paths"],
      ["-C", projectRoot, "config", "--local", "worktree.useRelativePaths", "true"],
    ]);
  });

  test("deps reset removes only persisted Runfree dependency volumes", async () => {
    const projectRoot = path.join(tmp, "project");
    fs.mkdirSync(path.join(projectRoot, "node_modules"), { recursive: true });
    const project = prepareProject(projectRoot);
    fs.mkdirSync(project.paths.stateDir, { recursive: true });
    const workspaceHash = projectHash(projectRoot);
    fs.writeFileSync(path.join(project.paths.stateDir, "dependency-overlays.json"), `${JSON.stringify({
      version: 1,
      projectRoot,
      workspaceHash,
      packageManagers: ["npm"],
      workspaceRoots: [],
      overlays: [{
        path: "/workspace/node_modules",
        hostRelativePath: "node_modules",
        volume: `runfree-deps-${workspaceHash}-root-node-modules`,
        reason: "npm workspace root",
      }, {
        path: "/workspace/external",
        hostRelativePath: "external",
        volume: "not-runfree-owned",
        reason: "malformed persisted plan entry",
      }],
      ignoredCandidates: [],
      storeVolumes: [{
        packageManager: "npm",
        volume: `runfree-deps-${workspaceHash}-npm-cache`,
        target: "/home/agent/.npm",
        environment: { NPM_CONFIG_CACHE: "/home/agent/.npm" },
      }],
      installCommand: "npm ci",
    }, null, 2)}\n`);
    const io = createRuntimeIO();

    const status = await depsRuntime({ kind: "reset", force: true }, {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, createRuntimeAdapters({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io), startRuntime);

    expect(status).toBe(0);
    expect(fs.existsSync(path.join(projectRoot, "node_modules"))).toBe(true);
    expect(io.calls).toContainEqual(expect.objectContaining({
      method: "run",
      command: "docker",
      args: ["volume", "rm", `runfree-deps-${workspaceHash}-npm-cache`, `runfree-deps-${workspaceHash}-root-node-modules`],
    }));
    expect(io.calls).not.toContainEqual(expect.objectContaining({
      args: expect.arrayContaining(["not-runfree-owned"]),
    }));
  });

  test("deps reset recognizes volumes created through a symlinked workspace", async () => {
    const realProjectRoot = path.join(tmp, "real-project");
    const linkedProjectRoot = path.join(tmp, "linked-project");
    fs.mkdirSync(realProjectRoot, { recursive: true });
    fs.symlinkSync(realProjectRoot, linkedProjectRoot, "dir");
    const project = prepareProject(linkedProjectRoot);
    fs.mkdirSync(project.paths.stateDir, { recursive: true });
    const workspaceHash = projectHash(fs.realpathSync(linkedProjectRoot));
    fs.writeFileSync(path.join(project.paths.stateDir, "dependency-overlays.json"), `${JSON.stringify({
      version: 1,
      projectRoot: realProjectRoot,
      workspaceHash,
      packageManagers: ["npm"],
      workspaceRoots: [],
      overlays: [{
        path: "/workspace/node_modules",
        hostRelativePath: "node_modules",
        volume: `runfree-deps-${workspaceHash}-root-node-modules`,
        reason: "npm workspace root",
      }],
      ignoredCandidates: [],
      storeVolumes: [],
      installCommand: "npm install",
    }, null, 2)}\n`);
    const io = createRuntimeIO();

    const status = await depsRuntime({ kind: "reset", force: true }, {
      projectRoot: linkedProjectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, createRuntimeAdapters({
      projectRoot: linkedProjectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io), startRuntime);

    expect(status).toBe(0);
    expect(io.calls).toContainEqual(expect.objectContaining({
      method: "run",
      command: "docker",
      args: ["volume", "rm", `runfree-deps-${workspaceHash}-root-node-modules`],
    }));
  });


  test("MCP import lines report only the launched agent's servers and collapse per-agent duplicates", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const hostHome = path.join(tmp, "host-home");
    const hostCodexDir = path.join(hostHome, ".codex");
    fs.mkdirSync(hostCodexDir, { recursive: true });
    fs.writeFileSync(path.join(hostCodexDir, "config.toml"), [
      "[mcp_servers.posthog]",
      'url = "https://mcp.posthog.com/mcp"',
      "oauth = true",
      "",
    ].join("\n"));
    fs.writeFileSync(path.join(hostHome, ".claude.json"), JSON.stringify({
      mcpServers: { posthog: { type: "http", url: "https://mcp.posthog.com/mcp", oauth: true } },
    }));
    const prepare = () => prepareMcpRuntime({
      callbackPort: 47638,
      claudeConfigPath: project.paths.claudeConfigPath,
      claudeMcpConfigPath: project.paths.claudeMcpConfigPath,
      codexDir: project.paths.codexDir,
      env: { HOME: hostHome, CODEX_HOME: hostCodexDir },
      mcpOAuthPolicyPath: project.paths.mcpOAuthPolicyPath,
      policy: { hosts: [], tokens: {} },
      projectRoot,
      tokenConfig: {},
    });
    const warnedLines = () => {
      const lines = pendingWarningsForTest().map((event) => event.message);
      flushWarnings();
      return lines;
    };

    try {
      flushWarnings();
      setMcpLogContext({ agent: "claude" });
      prepare();
      const claudeLines = warnedLines().filter((line) => line.startsWith("mcp: imported"));
      expect(claudeLines).toEqual(["mcp: imported user claude server posthog transport=http auth=oauth"]);

      setMcpLogContext({ agent: "codex" });
      prepare();
      const codexLines = warnedLines().filter((line) => line.startsWith("mcp: imported"));
      expect(codexLines).toEqual(["mcp: imported user codex server posthog transport=http auth=oauth"]);

      // No launched agent (`runfree up`): one line for both agents' import.
      setMcpLogContext({});
      prepare();
      const bothLines = warnedLines().filter((line) => line.startsWith("mcp: imported"));
      expect(bothLines).toEqual(["mcp: imported user server (claude, codex) posthog transport=http auth=oauth"]);

      // OAuth callback guidance is verbose-only.
      setMcpLogContext({ agent: "claude", verbose: true });
      prepare();
      expect(warnedLines().some((line) => line.includes("OAuth login for posthog returns through the session's own loopback callback port"))).toBe(true);
    } finally {
      setMcpLogContext({});
      flushWarnings();
    }
  });

  test("MCP import writes no shared Codex callback settings and keeps existing TOML tables", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const hostHome = path.join(tmp, "host-home");
    const hostCodexDir = path.join(hostHome, ".codex");
    const callbackPort = 47638;
    fs.mkdirSync(hostCodexDir, { recursive: true });
    fs.writeFileSync(path.join(hostCodexDir, "config.toml"), [
      "[mcp_servers.posthog]",
      'url = "https://mcp.posthog.com/mcp"',
      "",
    ].join("\n"));
    fs.mkdirSync(project.paths.codexDir, { recursive: true });
    fs.writeFileSync(path.join(project.paths.codexDir, "config.toml"), [
      "[tui]",
      "model_availability_nux = 1",
      "",
    ].join("\n"));

    prepareMcpRuntime({
      callbackPort,
      claudeConfigPath: project.paths.claudeConfigPath,
      claudeMcpConfigPath: project.paths.claudeMcpConfigPath,
      codexDir: project.paths.codexDir,
      env: { HOME: hostHome, CODEX_HOME: hostCodexDir },
      mcpOAuthPolicyPath: project.paths.mcpOAuthPolicyPath,
      policy: { hosts: [], tokens: {} },
      projectRoot,
      tokenConfig: {},
    });

    const configToml = fs.readFileSync(path.join(project.paths.codexDir, "config.toml"), "utf8");
    // Each session's `codex` adapter supplies its own port. A shared port here
    // would route a login run outside the adapter to a port another session
    // owns, and a URL would make the pinned Codex advertise a port it does not
    // listen on.
    expect(configToml).not.toContain("mcp_oauth_callback_port");
    expect(configToml).not.toContain("mcp_oauth_callback_url");
    expect(configToml).toContain([
      "[tui]",
      "model_availability_nux = 1",
    ].join("\n"));
    expect(configToml).toContain([
      "[mcp_servers.posthog]",
      'url = "https://mcp.posthog.com/mcp"',
    ].join("\n"));
    const parsed = parseToml(configToml) as Record<string, unknown>;
    expect(parsed.mcp_oauth_callback_port).toBeUndefined();
    expect(parsed.mcp_oauth_callback_url).toBeUndefined();
    expect(parsed.tui).toEqual({ model_availability_nux: 1 });
  });

  test("MCP import names an operator Codex callback URL it cannot serve and keeps it", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const hostHome = path.join(tmp, "host-home");
    const hostCodexDir = path.join(hostHome, ".codex");
    fs.mkdirSync(hostCodexDir, { recursive: true });
    fs.writeFileSync(path.join(hostCodexDir, "config.toml"), [
      "[mcp_servers.posthog]",
      'url = "https://mcp.posthog.com/mcp"',
      "",
    ].join("\n"));
    fs.mkdirSync(project.paths.codexDir, { recursive: true });
    fs.writeFileSync(path.join(project.paths.codexDir, "config.toml"), [
      'mcp_oauth_callback_url = "http://localhost:40000/callback"',
      "",
    ].join("\n"));

    try {
      flushWarnings();
      prepareMcpRuntime({
        callbackPort: 47638,
        claudeConfigPath: project.paths.claudeConfigPath,
        claudeMcpConfigPath: project.paths.claudeMcpConfigPath,
        codexDir: project.paths.codexDir,
        env: { HOME: hostHome, CODEX_HOME: hostCodexDir },
        mcpOAuthPolicyPath: project.paths.mcpOAuthPolicyPath,
        policy: { hosts: [], tokens: {} },
        projectRoot,
        tokenConfig: {},
      });
      const warned = pendingWarningsForTest().map((event) => event.message);
      expect(warned.some((line) => line.includes("the Codex config sets mcp_oauth_callback_url"))).toBe(true);
      const configToml = fs.readFileSync(path.join(project.paths.codexDir, "config.toml"), "utf8");
      expect(configToml).toContain('mcp_oauth_callback_url = "http://localhost:40000/callback"');
    } finally {
      flushWarnings();
    }
  });

  test("MCP import gives Claude no shared callback port, even when the source configured one", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const hostHome = path.join(tmp, "host-home");
    fs.mkdirSync(hostHome, { recursive: true });
    fs.writeFileSync(path.join(hostHome, ".claude.json"), JSON.stringify({
      mcpServers: {
        posthog: { type: "http", url: "https://mcp.posthog.com/mcp", oauth: { callbackPort: 40001 } },
        linear: { type: "http", url: "https://mcp.linear.app/mcp", oauth: { clientId: "abc", callbackPort: 40002 } },
        sentry: { type: "http", url: "https://mcp.sentry.dev/mcp" },
      },
    }));

    try {
      flushWarnings();
      prepareMcpRuntime({
        callbackPort: 47638,
        claudeConfigPath: project.paths.claudeConfigPath,
        claudeMcpConfigPath: project.paths.claudeMcpConfigPath,
        codexDir: project.paths.codexDir,
        env: { HOME: hostHome },
        mcpOAuthPolicyPath: project.paths.mcpOAuthPolicyPath,
        policy: { hosts: [], tokens: {} },
        projectRoot,
        tokenConfig: {},
      });
      const written = JSON.parse(fs.readFileSync(project.paths.claudeMcpConfigPath, "utf8")) as {
        mcpServers: Record<string, Record<string, unknown>>;
      };
      expect(JSON.stringify(written)).not.toContain("callbackPort");
      expect(written.mcpServers.linear?.oauth).toEqual({ clientId: "abc" });
      expect(Object.keys(written.mcpServers).sort()).toEqual(["linear", "posthog", "sentry"]);
    } finally {
      flushWarnings();
    }
  });

  test("MCP import skips an unsafe Codex config and continues other projections", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const hostHome = path.join(tmp, "host-home");
    const hostCodexDir = path.join(hostHome, ".codex");
    const outside = path.join(tmp, "outside.toml");
    const configPath = path.join(project.paths.codexDir, "config.toml");
    fs.mkdirSync(hostCodexDir, { recursive: true });
    fs.writeFileSync(path.join(hostCodexDir, "config.toml"), [
      "[mcp_servers.posthog]",
      'url = "https://mcp.posthog.com/mcp"',
      "",
    ].join("\n"));
    fs.mkdirSync(project.paths.codexDir, { recursive: true });
    fs.writeFileSync(outside, "outside = true\n", { mode: 0o640 });
    const outsideMode = fs.statSync(outside).mode & 0o777;
    fs.symlinkSync(outside, configPath);

    prepareMcpRuntime({
      callbackPort: 47638,
      claudeConfigPath: project.paths.claudeConfigPath,
      claudeMcpConfigPath: project.paths.claudeMcpConfigPath,
      codexDir: project.paths.codexDir,
      env: { HOME: hostHome, CODEX_HOME: hostCodexDir },
      mcpOAuthPolicyPath: project.paths.mcpOAuthPolicyPath,
      policy: { hosts: [], tokens: {} },
      projectRoot,
      tokenConfig: {},
    });

    expect(fs.readFileSync(outside, "utf8")).toBe("outside = true\n");
    expect(fs.statSync(outside).mode & 0o777).toBe(outsideMode);
    expect(fs.lstatSync(configPath).isSymbolicLink()).toBe(true);
    expect(JSON.parse(fs.readFileSync(project.paths.claudeMcpConfigPath, "utf8"))).toMatchObject({
      mcpServers: {},
    });
    expect(JSON.parse(fs.readFileSync(project.paths.mcpOAuthPolicyPath, "utf8"))).toMatchObject({
      providers: {},
    });
    expect(pendingWarningsForTest().map((event) => event.message).join("\n")).toContain("Codex config update skipped");
    expect(fs.readdirSync(project.paths.codexDir)).toEqual(["config.toml"]);
  });

  test("MCP import writes operation policy only for imported and approved HTTP servers", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const hostHome = path.join(tmp, "host-home");
    const hostCodexDir = path.join(hostHome, ".codex");
    fs.mkdirSync(hostCodexDir, { recursive: true });
    fs.writeFileSync(path.join(hostCodexDir, "config.toml"), [
      "[mcp_servers.posthog]",
      'url = "https://mcp.posthog.com/mcp"',
      "",
    ].join("\n"));
    fs.mkdirSync(path.join(projectRoot, ".codex"), { recursive: true });
    fs.writeFileSync(path.join(projectRoot, ".codex", "config.toml"), [
      "[mcp_servers.project_tool]",
      'url = "https://project.example.com/mcp"',
      "",
    ].join("\n"));

    prepareMcpRuntime({
      callbackPort: 47638,
      claudeConfigPath: project.paths.claudeConfigPath,
      claudeMcpConfigPath: project.paths.claudeMcpConfigPath,
      codexDir: project.paths.codexDir,
      env: { HOME: hostHome, CODEX_HOME: hostCodexDir },
      mcpOperationPolicyPath: project.paths.mcpOperationPolicyPath,
      mcpOAuthPolicyPath: project.paths.mcpOAuthPolicyPath,
      policy: { hosts: [], tokens: {} },
      projectRoot,
      tokenConfig: {},
    });

    expect(JSON.parse(fs.readFileSync(project.paths.mcpOperationPolicyPath ?? "", "utf8"))).toMatchObject({
      schemaVersion: 1,
      servers: [
        {
          id: "codex:user:posthog",
          agent: "codex",
          name: "posthog",
          source: "user",
          host: "mcp.posthog.com",
          path: "/mcp",
        },
      ],
    });

    const approvalFile = mcpApprovalPath(project.paths.stateDir);
    const projectEntry = mcpInventory({
      projectRoot,
      env: { HOME: hostHome, CODEX_HOME: hostCodexDir },
      approvalPath: approvalFile,
    }).entries.find((entry) => entry.source === "project" && entry.agent === "codex" && entry.name === "project_tool");
    if (!projectEntry) throw new Error("project MCP inventory entry missing");
    saveMcpApproval(projectRoot, approvalFile, projectEntry);

    prepareMcpRuntime({
      approvalPath: approvalFile,
      callbackPort: 47638,
      claudeConfigPath: project.paths.claudeConfigPath,
      claudeMcpConfigPath: project.paths.claudeMcpConfigPath,
      codexDir: project.paths.codexDir,
      env: { HOME: hostHome, CODEX_HOME: hostCodexDir },
      mcpOperationPolicyPath: project.paths.mcpOperationPolicyPath,
      mcpOAuthPolicyPath: project.paths.mcpOAuthPolicyPath,
      policy: { hosts: [], tokens: {} },
      projectRoot,
      tokenConfig: {},
    });

    expect((JSON.parse(fs.readFileSync(project.paths.mcpOperationPolicyPath ?? "", "utf8")) as { servers: Array<{ id: string }> }).servers.map((server) => server.id)).toEqual([
      "codex:project:project_tool",
      "codex:user:posthog",
    ]);
  });

  test("MCP import only replaces whole-line generated Codex blocks", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const hostHome = path.join(tmp, "host-home");
    const hostCodexDir = path.join(hostHome, ".codex");
    fs.mkdirSync(hostCodexDir, { recursive: true });
    fs.writeFileSync(path.join(hostCodexDir, "config.toml"), [
      "[mcp_servers.posthog]",
      'url = "https://mcp.posthog.com/mcp"',
      "",
    ].join("\n"));
    fs.mkdirSync(project.paths.codexDir, { recursive: true });
    fs.writeFileSync(path.join(project.paths.codexDir, "config.toml"), [
      'begin_note = "literal # BEGIN RUNFREE GENERATED MCP"',
      'end_note = "literal # END RUNFREE GENERATED MCP"',
      "",
      "[tui]",
      "model_availability_nux = 1",
      "",
    ].join("\n"));

    prepareMcpRuntime({
      callbackPort: 47638,
      claudeConfigPath: project.paths.claudeConfigPath,
      claudeMcpConfigPath: project.paths.claudeMcpConfigPath,
      codexDir: project.paths.codexDir,
      env: { HOME: hostHome, CODEX_HOME: hostCodexDir },
      mcpOAuthPolicyPath: project.paths.mcpOAuthPolicyPath,
      policy: { hosts: [], tokens: {} },
      projectRoot,
      tokenConfig: {},
    });

    const configToml = fs.readFileSync(path.join(project.paths.codexDir, "config.toml"), "utf8");
    expect(configToml).toContain('begin_note = "literal # BEGIN RUNFREE GENERATED MCP"');
    expect(configToml).toContain('end_note = "literal # END RUNFREE GENERATED MCP"');
    expect(configToml).toContain("[mcp_servers.posthog]");
  });







  test("up fails closed when stale runtime validation marker cannot be removed", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker"
          && args[0] === "exec"
          && args.includes(FAKE_PROXY_CONTAINER_ID)
          && args.join(" ").includes("rm -f '/run/runfree-runtime-validation.json'")) {
          return captureResult(1, "", "permission denied\n");
        }
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(runtimeValidationMarkerWriteIndex(io)).toBe(-1);
    expect(agentTrustSetupCall(io)).toBeUndefined();
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.some((call) => call.method === "admin" && call.args.join(" ") === "token sync")).toBe(false);
  });

  test("up defers cold runtime materialization while a lifecycle lock is held", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const lockDir = path.join(project.paths.stateDir, "runtime-lifecycle.lock");
    fs.mkdirSync(lockDir, { recursive: true });
    fs.writeFileSync(path.join(lockDir, "pid"), `${process.pid}\n`);
    const io = createRuntimeIO();

    vi.useFakeTimers();
    let status: number;
    try {
      const pending = up( {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin" },
        network: fixedNetwork,
      }, io, false, {});
      await vi.advanceTimersByTimeAsync(60_000);
      status = await pending;
    } finally {
      vi.useRealTimers();
    }

    expect(status).toBe(1);
    flushWarnings();
    expect(vi.mocked(console.error).mock.calls.flat().join("\n"))
      .toContain("another Runfree runtime lifecycle or control change is in progress");
    expect(composeUpCall(io)).toBeUndefined();
    expect(io.calls).not.toContainEqual(expect.objectContaining({
      method: "run",
      command: "docker",
      args: expect.arrayContaining(["compose", "-p", projectName, "up"]),
    }));
  });

  test("rebuild writes resolved git identity fallback even when local git identity exists", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    const project = prepareProject(projectRoot);
    fs.mkdirSync(path.join(projectRoot, ".git"), { recursive: true });
    fs.writeFileSync(path.join(projectRoot, ".git", "config"), [
      "[user]",
      "\tname = Repo Local",
      "\temail = repo-local@example.test",
      "",
    ].join("\n"));
    const io = createRuntimeIO({
      capture: gitIdentityCapture({
        email: "repo-local@example.test",
        name: "Repo Local",
      }),
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, true, {});

    expect(status).toBe(0);
    expect(fs.readFileSync(project.paths.gitConfigPath, "utf8")).toBe([
      "[worktree]",
      "\tuseRelativePaths = true",
      "[safe]",
      "\tdirectory = /workspace",
      "\tdirectory = /workspace/*",
      "\tdirectory = /runfree/git-layout",
      "\tdirectory = /runfree/git-layout/*",
      "[user]",
      "\tname = \"Repo Local\"",
      "\temail = \"repo-local@example.test\"",
      "[url \"https://github.com/\"]",
      "\tinsteadOf = git@github.com:",
      "\tinsteadOf = ssh://git@github.com/",
      "\tinsteadOf = ssh://git@github.com:22/",
      "\tinsteadOf = ssh://git@ssh.github.com:443/",
      "[url \"https://gitlab.com/\"]",
      "\tinsteadOf = git@gitlab.com:",
      "\tinsteadOf = ssh://git@gitlab.com/",
      "\tinsteadOf = ssh://git@gitlab.com:22/",
      "",
    ].join("\n"));
    expect(fs.statSync(project.paths.gitConfigPath).mode & 0o777).toBe(0o644);
  });

  test("rebuild fills sandbox git fallback when local git config has no identity", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    const project = prepareProject(projectRoot);
    fs.mkdirSync(path.join(projectRoot, ".git"), { recursive: true });
    fs.writeFileSync(path.join(projectRoot, ".git", "config"), [
      "[remote \"origin\"]",
      "\turl = git@example.test:repo.git",
      "",
    ].join("\n"));
    const io = createRuntimeIO({
      capture: gitIdentityCapture({
        email: "host-global@example.test",
        name: "Host Global",
      }),
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, true, {});

    expect(status).toBe(0);
    expect(fs.readFileSync(project.paths.gitConfigPath, "utf8")).toBe([
      "[worktree]",
      "\tuseRelativePaths = true",
      "[safe]",
      "\tdirectory = /workspace",
      "\tdirectory = /workspace/*",
      "\tdirectory = /runfree/git-layout",
      "\tdirectory = /runfree/git-layout/*",
      "[user]",
      "\tname = \"Host Global\"",
      "\temail = \"host-global@example.test\"",
      "[url \"https://github.com/\"]",
      "\tinsteadOf = git@github.com:",
      "\tinsteadOf = ssh://git@github.com/",
      "\tinsteadOf = ssh://git@github.com:22/",
      "\tinsteadOf = ssh://git@ssh.github.com:443/",
      "[url \"https://gitlab.com/\"]",
      "\tinsteadOf = git@gitlab.com:",
      "\tinsteadOf = ssh://git@gitlab.com/",
      "\tinsteadOf = ssh://git@gitlab.com:22/",
      "",
    ].join("\n"));
  });

  test("up removes stale compose containers before starting Compose", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    let staleRemoved = false;
    const io = createRuntimeIO({
      capture(command, args) {
        if (
          command === "docker"
          && args[0] === "ps"
          && args[1] === "--all" && args[2] === "--quiet"
          && args.includes(`label=com.docker.compose.project=${projectName}`)
          && !args.some((arg) => arg.includes("com.docker.compose.service="))
        ) {
          return captureResult(0, staleRemoved ? "fresh-id\n" : "stale-id\nfresh-id\n");
        }
        if (command === "docker" && args[0] === "inspect" && args.some((arg) => arg.includes("NetworkSettings.Networks"))) {
          const lines = [`fresh-id\t${projectName}_agent_internal`];
          if (!staleRemoved) lines.unshift("stale-id\twrong_default");
          return captureResult(0, [...lines, ""].join("\n"));
        }
        return undefined;
      },
      run(command, args) {
        if (command === "docker" && args[0] === "container" && args[1] === "rm" && args.includes("stale-id")) staleRemoved = true;
        return 0;
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(0);
    expect(io.calls).toContainEqual(expect.objectContaining({
      method: "run",
      command: "docker",
      args: ["container", "rm", "--force", "stale-id"],
    }));
    expect(io.calls).not.toContainEqual(expect.objectContaining({
      method: "run",
      command: "docker",
      args: ["container", "rm", "--force", "fresh-id"],
    }));
  });

  test("verbose proxy logs clear the proxy marker through root docker exec when log streaming fails", async () => {
    const fakeBin = path.join(tmp, "fake-bin");
    const logs = installFakeRuntimeCommands(fakeBin);
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    persistRuntimeNetwork(project, fixedNetwork);
    const env = useFakeRuntime(logs, {
      FAKE_COMPOSE_PROJECT: composeProjectName(projectRoot),
      FAKE_COMPOSE_CONTAINERS: `${FAKE_AGENT_CONTAINER_ID}\n`,
      FAKE_DOCKER_COMPOSE_STATUS: "17",
    });

    const status = await logsRuntime({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env,
    }, nodeRuntimeIO, { service: "proxy", verbose: true });

    expect(status).toBe(17);
    expect(readJsonLines(logs.markerLog)).toEqual([{ action: "set" }, { action: "clear" }]);
    const logsCall = readJsonLines(logs.dockerLog).find((entry) => Array.isArray(entry.args)
      && entry.args.includes("compose")
      && entry.args.includes("logs"));
    expect(logsCall?.env).toMatchObject({
      RUNFREE_SUBNET: fixedNetwork.subnet,
      RUNFREE_PROXY_IP: fixedNetwork.proxyIp,
      RUNFREE_CONTAINER_IP: fixedNetwork.agentIp,
      RUNFREE_PROXY_EGRESS_SUBNET: fixedNetwork.proxyEgressSubnet,
      RUNFREE_PROXY_EGRESS_GATEWAY: fixedNetwork.proxyEgressGateway,
      RUNFREE_PROXY_EGRESS_IP: fixedNetwork.proxyEgressIp,
    });
  });

  test("logs use the selected generation's compose file, never a stale legacy runtime tree", async () => {
    const fakeBin = path.join(tmp, "fake-bin");
    const logs = installFakeRuntimeCommands(fakeBin);
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    persistRuntimeNetwork(project, fixedNetwork);
    const legacyRuntimeRoot = path.join(project.paths.stateDir, "runtime");
    writeRuntimeAssets(legacyRuntimeRoot);
    fs.writeFileSync(path.join(legacyRuntimeRoot, "agent", "compose.yaml"), "services:\n  proxy: {}\n");
    const env = useFakeRuntime(logs, {
      FAKE_COMPOSE_PROJECT: composeProjectName(projectRoot),
      FAKE_COMPOSE_CONTAINERS: `${FAKE_AGENT_CONTAINER_ID}\n`,
    });
    const context: RuntimeContext = { projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env };
    const selected = selectEffectiveRuntimeGenerationForTest(context);
    const generatedComposeDir = selected.activeRuntime.composeDirectory;
    const generatedComposeFile = selected.activeRuntime.composeFile;
    expect(generatedComposeDir.startsWith(path.join(legacyRuntimeRoot, "materializations"))).toBe(true);

    const status = await logsRuntime(context, nodeRuntimeIO, { service: "proxy", verbose: false });

    expect(status).toBe(0);
    const logsCall = readJsonLines(logs.dockerLog).find((entry) => Array.isArray(entry.args)
      && entry.args.includes("compose")
      && entry.args.includes("logs"));
    expect(logsCall?.args).toEqual(expect.arrayContaining([
      "--project-directory",
      generatedComposeDir,
      "-f",
      generatedComposeFile,
      "logs",
      "-f",
      "proxy",
    ]));
  });

  test("stop refuses a live session before Compose down unless --force", async () => {
    // T5a for session protection during intentional proxy restarts: the
    // explicit stop entry point refuses under the lifecycle fence before any
    // disruptive step (no ingress-forwarder teardown, no Compose down) and
    // names the remedy; explicit --force then proceeds from a clean state.
    const fakeBin = path.join(tmp, "fake-bin");
    const logs = installFakeRuntimeCommands(fakeBin);
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    persistRuntimeNetwork(project, fixedNetwork);
    const env = useFakeRuntime(logs, {
      FAKE_COMPOSE_PROJECT: composeProjectName(projectRoot),
      FAKE_COMPOSE_CONTAINERS: `${FAKE_AGENT_CONTAINER_ID}\n`,
    });
    const projectId = projectHash(projectRoot);
    const composeProject = composeProjectName(projectRoot);
    const sessionId = "rf-20260906-live01";
    // The session's owner is this test process on this boot, so the guard
    // classifies it alive rather than as unknown residue.
    const bootId = hostBootId(env);
    const processStart = hostProcessStart(process.pid, env);
    const base = sessionContainerRecordFixture({
      containerId: "c".repeat(64),
      overrides: {
        projectId,
        composeProject,
        sessionId,
        containerName: `runfree-${projectId}-session-${sessionId}`,
        hostPid: process.pid,
        ...(bootId === undefined ? {} : { hostBootId: bootId }),
        ...(processStart === undefined ? {} : { hostProcessStart: processStart }),
        createdAt: "2026-09-06T19:00:00.000Z",
      },
    });
    writeSessionContainerRecordV2(project.paths.stateDir, { projectId, composeProject }, {
      ...base,
      state: "attached",
      admittedAt: "2026-09-06T19:00:00.000Z",
      leaseGeneration: "8".repeat(32),
      leaseExpiresAt: new Date(Date.now() + 5 * 60_000).toISOString(),
    });
    const context = { projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env };
    const dockerCalls = () => (fs.existsSync(logs.dockerLog) ? readJsonLines(logs.dockerLog) : []);
    const composeDowns = () => dockerCalls().filter((entry) => Array.isArray(entry.args)
      && entry.args.includes("compose")
      && entry.args.includes("down"));
    const forwarderListings = () => dockerCalls().filter((entry) => Array.isArray(entry.args)
      && entry.args[0] === "ps"
      && entry.args.includes("label=io.runfree.container-role=ingress-forwarder"));

    await expect(stopRuntime(context, nodeRuntimeIO)).rejects.toThrow(
      `runfree stop refuses disruption while sessions or a lifecycle transaction remain: ${sessionId}`,
    );
    expect(composeDowns()).toHaveLength(0);
    expect(forwarderListings()).toHaveLength(0);

    // The refusal released the lifecycle lock and left no state behind:
    // explicit authorization proceeds through forwarder teardown to Compose down.
    expect(await stopRuntime(context, nodeRuntimeIO, { force: true })).toBe(0);
    expect(composeDowns()).toHaveLength(1);
    expect(forwarderListings().length).toBeGreaterThan(0);
  });

  test("stop passes the explicit Compose file with persisted runtime network env", async () => {
    const fakeBin = path.join(tmp, "fake-bin");
    const logs = installFakeRuntimeCommands(fakeBin);
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    persistRuntimeNetwork(project, fixedNetwork);
    const env = useFakeRuntime(logs, {
      FAKE_COMPOSE_PROJECT: composeProjectName(projectRoot),
      FAKE_COMPOSE_CONTAINERS: `${FAKE_AGENT_CONTAINER_ID}\n`,
    });

    const status = await stopRuntime({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env,
    }, nodeRuntimeIO);

    expect(status).toBe(0);
    const downCall = readJsonLines(logs.dockerLog).find((entry) => Array.isArray(entry.args)
      && entry.args.includes("compose")
      && entry.args.includes("down"));
    expect(downCall?.args).toEqual(expect.arrayContaining([
      "--project-directory",
      path.join(tmp, "runtime", "agent"),
      "-f",
      path.join(tmp, "runtime", "agent", "compose.yaml"),
      "down",
      "--remove-orphans",
    ]));
    expect(downCall?.env).toMatchObject({
      RUNFREE_SUBNET: fixedNetwork.subnet,
      RUNFREE_PROXY_IP: fixedNetwork.proxyIp,
      RUNFREE_CONTAINER_IP: fixedNetwork.agentIp,
      RUNFREE_PROXY_EGRESS_SUBNET: fixedNetwork.proxyEgressSubnet,
      RUNFREE_PROXY_EGRESS_GATEWAY: fixedNetwork.proxyEgressGateway,
      RUNFREE_PROXY_EGRESS_IP: fixedNetwork.proxyEgressIp,
    });
    // Stop tears down ingress forwarders before Compose down, so no dual-homed
    // sidecar or published loopback port outlives the runtime.
    const ingressList = readJsonLines(logs.dockerLog).find((entry) => Array.isArray(entry.args)
      && entry.args[0] === "ps"
      && entry.args.includes("label=io.runfree.container-role=ingress-forwarder"));
    expect(ingressList).toBeDefined();
  });

  test("stop uses the generated project runtime compose file when available", async () => {
    const fakeBin = path.join(tmp, "fake-bin");
    const logs = installFakeRuntimeCommands(fakeBin);
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    persistRuntimeNetwork(project, fixedNetwork);
    publishMaterializedRuntimeGenerationV1({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, {});
    const generatedRuntimeRoot = onlyMaterializedRuntimeRoot(project);
    const generatedComposeDir = path.join(generatedRuntimeRoot, "agent");
    const generatedComposeFile = path.join(generatedComposeDir, "compose.yaml");
    fs.writeFileSync(generatedComposeFile, "services:\n  proxy: {}\n");
    const env = useFakeRuntime(logs, {
      FAKE_COMPOSE_PROJECT: composeProjectName(projectRoot),
      FAKE_COMPOSE_CONTAINERS: `${FAKE_AGENT_CONTAINER_ID}\n`,
    });

    const status = await stopRuntime({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env,
    }, nodeRuntimeIO);

    expect(status).toBe(0);
    const downCall = readJsonLines(logs.dockerLog).find((entry) => Array.isArray(entry.args)
      && entry.args.includes("compose")
      && entry.args.includes("down"));
    expect(downCall?.args).toEqual(expect.arrayContaining([
      "--project-directory",
      generatedComposeDir,
      "-f",
      generatedComposeFile,
      "down",
      "--remove-orphans",
    ]));
  });
});

describe("token auto refresh invocation", () => {
  test("uses the current source script when running through node or tsx", () => {
    const invocation = resolveRunfreeSelfInvocation({
      argv: ["/usr/bin/node", "/repo/packages/cli/src/cli.ts", "claude"],
      execArgv: ["--import", "tsx"],
      execPath: "/usr/bin/node",
      existsSync: (filePath) => filePath === "/repo/packages/cli/src/cli.ts",
      sameExistingFile: () => false,
    });

    expect(invocation).toEqual({
      command: "/usr/bin/node",
      args: ["--import", "tsx", "/repo/packages/cli/src/cli.ts"],
    });
  });

  test("uses the executable directly when the argv script is the compiled binary", () => {
    const invocation = resolveRunfreeSelfInvocation({
      argv: ["/usr/local/bin/runfree", "/usr/local/bin/runfree", "claude"],
      execArgv: [],
      execPath: "/usr/local/bin/runfree",
      existsSync: (filePath) => filePath === "/usr/local/bin/runfree",
      sameExistingFile: () => true,
    });

    expect(invocation).toEqual({
      command: "/usr/local/bin/runfree",
      args: [],
    });
  });

  test("uses the executable directly when Bun reports its virtual bundled entrypoint", () => {
    const invocation = resolveRunfreeSelfInvocation({
      argv: ["/usr/local/bin/runfree", "/$bunfs/root/runfree", "codex"],
      execArgv: [],
      execPath: "/usr/local/bin/runfree",
      existsSync: (filePath) => filePath === "/$bunfs/root/runfree",
      sameExistingFile: () => false,
    });

    expect(invocation).toEqual({
      command: "/usr/local/bin/runfree",
      args: [],
    });
  });

  test("detaches from terminal and delays the first automatic refresh", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);

    const plan = buildTokenAutoRefreshSpawnPlan({
      base: { command: "/usr/local/bin/runfree", args: [] },
      context: {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin", OP_SERVICE_ACCOUNT_TOKEN: "op-token" },
      },
      parentPid: 12345,
    });

    expect(plan.command).toBe("/usr/local/bin/runfree");
    expect(plan.args).toEqual([
      "--workspace",
      projectRoot,
      "credential",
      "sync",
      "--watch",
      "--quiet",
      "--delay-first-sync",
    ]);
    expect(plan.options.detached).toBe(process.platform !== "win32");
    expect(plan.options.stdio).toEqual(["ignore", "ignore", "ignore", "pipe"]);
    expect(plan.options.env).toMatchObject({
      OP_SERVICE_ACCOUNT_TOKEN: "op-token",
      RUNFREE_TOKEN_SYNC_WATCH_PARENT_PID: "12345",
      RUNFREE_TOKEN_SYNC_LIFETIME_FD: "3",
    });
    expect(plan.lifetimeFd).toBe(3);
    expect(plan.options.env).not.toHaveProperty("RUNFREE_TOKEN_SYNC_RECEIPT_FD");
  });

  test("an unattended watcher gets --unattended; an interactive one does not", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const context = { projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env: { PATH: "/fake-bin" } };
    const base = { command: "/usr/local/bin/runfree", args: [] };
    const unattended = buildTokenAutoRefreshSpawnPlan({ base, context, parentPid: 1, initialSourceTruth: true, unattended: true });
    expect(unattended.args.slice(-3)).toEqual(["--quiet", "--initial-source-truth", "--unattended"]);
    const interactive = buildTokenAutoRefreshSpawnPlan({ base, context, parentPid: 1, initialSourceTruth: true });
    expect(interactive.args).not.toContain("--unattended");
    // The rule travels as a flag, never as an environment variable a provider would inherit.
    expect(Object.keys(unattended.options.env ?? {}).filter((key) => /UNATTENDED/i.test(key))).toEqual([]);
  });

  test("passes token resolution receipts to the watcher over an inherited pipe", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);

    const plan = buildTokenAutoRefreshSpawnPlan({
      base: { command: "/usr/local/bin/runfree", args: [] },
      context: {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin" },
      },
      parentPid: 12345,
      receipts: [{
        tokenName: "github",
        sourceFingerprint: "source-fingerprint",
        proxyStoreGeneration: "proxy-generation",
        resolvedAt: 1_771_200_000_000,
      }],
    });

    expect(plan.args).not.toContain("source-fingerprint");
    expect(plan.options.env).toMatchObject({
      RUNFREE_TOKEN_SYNC_RECEIPT_FD: "3",
      RUNFREE_TOKEN_SYNC_WATCH_PARENT_PID: "12345",
    });
    expect(JSON.stringify(plan.options.env)).not.toContain("source-fingerprint");
    expect(plan.options.stdio).toEqual(["ignore", "ignore", "ignore", "pipe", "pipe"]);
    expect(plan.receiptFd).toBe(3);
    expect(plan.lifetimeFd).toBe(4);
    expect(plan.options.env).toMatchObject({ RUNFREE_TOKEN_SYNC_LIFETIME_FD: "4" });
    expect(plan.receiptPayload).toContain("source-fingerprint");
  });
});

// The session's watcher stop protocol, run for real: the production
// `nodeRuntimeIO.startTokenAutoRefresh` and its `stop()` in a session-parent
// process, against a probe watcher (scripts/credential-watch.test-harness.ts)
// that records the signals it and one member of its process group receive.
describe("token auto refresh stop protocol", () => {
  async function stopProbeEvents(command = "stop", timing: { exitMs?: number } = {}): Promise<string[]> {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const probeDir = fs.mkdtempSync(path.join(tmp, "stop-probe-"));
    const configPath = path.join(probeDir, "config.json");
    const eventsPath = path.join(probeDir, "events.log");
    fs.writeFileSync(configPath, JSON.stringify({
      projectRoot,
      stateDir: project.paths.stateDir,
      runtimeRoot: path.join(tmp, "runtime"),
      project,
      launch: "runtime",
      initialSourceTruth: false,
    }));
    const events = (): string[] => fs.existsSync(eventsPath) ? fs.readFileSync(eventsPath, "utf8").split("\n").filter(Boolean) : [];
    const waitFor = async (predicate: () => boolean, timeoutMs: number): Promise<boolean> => {
      const deadline = Date.now() + timeoutMs;
      while (!predicate() && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 50));
      return predicate();
    };
    const parent = childProcess.spawn(process.execPath, [...credentialWatchHarnessEntryArgv(), "parent", configPath], {
      cwd: harnessRepoRoot,
      env: { ...process.env, RUNFREE_CREDENTIAL_WATCH_HARNESS_PROBE: probeDir },
      stdio: ["pipe", "ignore", "ignore"],
    });
    const parentExited = new Promise<void>((resolve) => parent.on("exit", () => resolve()));
    let watcherPid: number | undefined;
    try {
      // A harness that never got this far is a setup failure, not evidence.
      if (!(await waitFor(() => events().includes("group-member-ready") && fs.existsSync(`${configPath}.pid`), 30_000))) {
        throw new Error(`stop probe did not start: ${JSON.stringify(events())}`);
      }
      watcherPid = Number(fs.readFileSync(`${configPath}.pid`, "utf8"));
      const stoppedAt = Date.now();
      parent.stdin?.write(`${command}\n`);
      const exited = await Promise.race([
        parentExited.then(() => true),
        new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 15_000)),
      ]);
      if (!exited) throw new Error("stop probe parent did not exit after stop");
      timing.exitMs = Date.now() - stoppedAt;
      await waitFor(() => events().some((event) => event.startsWith("watcher-sigterm")), 5_000);
      // Room for a group signal to have reached the member too.
      await new Promise((resolve) => setTimeout(resolve, 500));
      return events();
    } finally {
      if (parent.exitCode === null && parent.signalCode === null) parent.kill("SIGKILL");
      // The probe outlives its parent on purpose (it ends itself after 20 s).
      // Its group is ended only after a fresh listing shows the PID still
      // leads its own group and runs with this test's temporary directory in
      // its argv: a PID read earlier may have been reused.
      if (watcherPid !== undefined) {
        const row = childProcess.spawnSync("ps", ["-ww", "-o", "pgid=", "-o", "args=", "-p", String(watcherPid)], { encoding: "utf8" }).stdout.trim();
        const match = /^(\d+)\s+(.*)$/.exec(row);
        if (match && Number(match[1]) === watcherPid && match[2].includes(tmp)) {
          try {
            process.kill(-watcherPid, "SIGKILL");
          } catch {
            // Exited since the listing.
          }
        }
      }
    }
  }

  // One stop, two properties of it: the pipe is closed before the signal, and
  // the signal reaches only the watcher, not the rest of its process group.
  // The watcher owns its providers' cleanup; a group signal from the parent
  // also kills an in-flight Docker client, turning a completed proxy write
  // into an unknown outcome.
  test("stop closes the lifetime pipe before it signals the watcher, and signals only the watcher", async () => {
    const events = await stopProbeEvents();
    expect(events).toContain("watcher-sigterm pipe-closed");
    expect(events.some((event) => event.startsWith("watcher-sigterm"))).toBe(true);
    expect(events).not.toContain("group-member-sigterm");
  }, 60_000);

  // The watcher winds down on its own after the signal: it lets in-flight
  // writes finish and joins its providers, bounded, and it is built to outlive
  // its parent. The session CLI must not wait for that: the probe here stays
  // up for 20 s after its signal, and the parent, which only returns, still
  // has to exit at once.
  test("stop does not keep the session process alive while the watcher winds down", async () => {
    const timing: { exitMs?: number } = {};
    const events = await stopProbeEvents("stop-and-return", timing);
    expect(events.some((event) => event.startsWith("watcher-sigterm"))).toBe(true);
    expect(timing.exitMs).toBeLessThan(5_000);
  }, 60_000);
});

describe("runtime command flow", () => {
  test("up starts the runtime with direct Docker Compose and a sanitized command environment", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    let selectedAtTokenSync: ReturnType<typeof readEffectiveControlPlaneV2>;
    const io = createRuntimeIO({
      admin: async (args) => {
        if (args.join(" ") === "token sync") {
          selectedAtTokenSync = readEffectiveControlPlaneV2(project.paths.stateDir);
        }
        return 0;
      },
    });
    const ambientEnv = {
      PATH: "/runfree-test-bin",
      DOCKER_HOST: "unix:///tmp/runfree-test.sock",
      OP_SERVICE_ACCOUNT_TOKEN: "op-token",
      COMPOSE_PROJECT_NAME: "attacker-compose-project",
      RUNFREE_CLAUDE_DIR: "/attacker/claude",
      RUNFREE_EVIL: "/attacker/value",
    };

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: ambientEnv,
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(0);
    const generatedRuntimeRoot = onlyMaterializedRuntimeRoot(project);
    const composeDir = path.join(generatedRuntimeRoot, "agent");
    const composeFile = path.join(composeDir, "compose.yaml");
    const composeRun = composeUpCall(io);
    expect(composeRun?.args).toEqual([
      "compose",
      "--project-directory",
      composeDir,
      "-p",
      projectName,
      "-f",
      composeFile,
      "up",
      "-d",
      "--remove-orphans",
    ]);
    expect(composeRun?.env).toMatchObject({
      PATH: "/runfree-test-bin",
      DOCKER_HOST: "unix:///tmp/runfree-test.sock",
      RUNFREE_CLAUDE_DIR: project.paths.claudeDir,
      RUNFREE_COMPOSE_PROJECT_NAME: projectName,
      RUNFREE_PROXY_IMAGE: proxyRuntimeImageTag(),
      RUNFREE_SUBNET: fixedNetwork.subnet,
      DOCKER_CLI_HINTS: "false",
    });
    expect(composeRun?.env).not.toHaveProperty("COMPOSE_PROJECT_NAME");
    expect(composeRun?.env).not.toHaveProperty("OP_SERVICE_ACCOUNT_TOKEN");
    expect(composeRun?.env).not.toHaveProperty("RUNFREE_EVIL");
    expect(composeRun).toMatchObject({ cwd: composeDir });
    expect(selectedAtTokenSync?.selection).toMatchObject({
      proxyContainerId: FAKE_PROXY_CONTAINER_ID,
      proxyImageId: sha256Digest(proxyRuntimeImageTag()),
      networkIds: {
        agentInternal: FAKE_AGENT_INTERNAL_NETWORK_ID,
        proxyEgress: FAKE_PROXY_EGRESS_NETWORK_ID,
      },
    });
    const exactContainerInspections = io.calls.filter((call) => call.method === "capture"
      && call.command === "docker"
      && call.args[0] === "container"
      && call.args[1] === "inspect");
    const exactNetworkInspections = io.calls.filter((call) => call.method === "capture"
      && call.command === "docker"
      && call.args[0] === "network"
      && call.args[1] === "inspect"
      && call.args.includes(`${projectName}_agent_internal`)
      && call.args.includes(`${projectName}_proxy_egress`));
    const baseStateInspections = io.calls.filter((call) => call.method === "capture"
      && call.command === "docker"
      && call.args.includes(SESSION_ELIGIBILITY_PATH)
      && call.args.join(" ").includes("existsSync"));
    const sessionSetInspections = io.calls.filter((call) => call.method === "capture"
      && call.command === "docker"
      && call.args.join(" ").includes("nft -j list set inet runfree_proxy session_ipv4"));
    // One more than before warm proofs bound the validated incarnation: the
    // full validation reads the proxy start it proves before its topology.
    expect(exactContainerInspections).toHaveLength(6);
    expect(exactContainerInspections.every((call) => call.args.includes(FAKE_PROXY_CONTAINER_ID))).toBe(true);
    expect(exactNetworkInspections).toHaveLength(2);
    expect(baseStateInspections).toHaveLength(2);
    expect(sessionSetInspections).toHaveLength(2);
  });

  test("spawn timeouts from deadline arithmetic are rounded up to the integer spawnSync requires", () => {
    expect(integerSpawnTimeout({ timeout: 9999.954208 })).toEqual({ timeout: 10_000 });
    expect(integerSpawnTimeout({ timeout: 0.2, maxBuffer: 8 })).toEqual({ timeout: 1, maxBuffer: 8 });
    const whole = { timeout: 1000 };
    expect(integerSpawnTimeout(whole)).toBe(whole);
    expect(integerSpawnTimeout({})).toEqual({});
  });

  describe("docker calls run the Docker CLI", () => {
    test("runs the docker binary on PATH even when RUNFREE_DOCKER_TRANSPORT=api", () => {
      const bin = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-docker-cli-"));
      try {
        const shim = path.join(bin, "docker");
        fs.writeFileSync(shim, "#!/bin/sh\nprintf 'shim:%s\\n' \"$*\"\n", { mode: 0o755 });
        const env = { ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH ?? ""}`, RUNFREE_DOCKER_TRANSPORT: "api" };
        const id = "a".repeat(64);
        const result = nodeRuntimeIO.capture("docker", ["container", "inspect", id], { env, timeout: 5_000 });
        expect(result.status).toBe(0);
        expect(result.stdout).toBe(`shim:container inspect ${id}\n`);
      } finally {
        fs.rmSync(bin, { recursive: true, force: true });
      }
    });
  });

  describe("stop and the effective control-plane selection", () => {
    // After `compose down` the selection still names the removed proxy and
    // networks; left in place, the next start rebinds against networks that no
    // longer exist and refuses on every start.
    const absenceReads = (io: { calls: RuntimeIoCall[] }) => io.calls.filter((call) => call.method === "capture"
      && call.command === "docker"
      && ((call.args[0] === "ps" && call.args[1] === "--all" && call.args.some((arg) => arg.startsWith("id=")))
        || (call.args[0] === "network" && call.args[1] === "ls")));
    const goneAfterDown = (command: string, args: string[]): CaptureResult | undefined => {
      if (command !== "docker") return undefined;
      if (args[0] === "ps" && args[1] === "--all" && args.some((arg) => arg.startsWith("id="))) return captureResult(0);
      if (args[0] === "network" && args[1] === "ls") return captureResult(0);
      return undefined;
    };
    /** The workspace still has its Compose project, so stop takes compose down. */
    const withComposeProject = (context: RuntimeContext) => (command: string, args: string[]): CaptureResult | undefined => {
      if (command === "docker" && args[0] === "ps" && args[1] === "--all" && args[2] === "--quiet"
        && args.some((arg) => arg.startsWith("label="))) {
        return captureResult(0, `${FAKE_PROXY_CONTAINER_ID}\n`);
      }
      if (command === "docker" && args[0] === "inspect" && args.some((arg) => arg.includes("com.docker.compose.project"))) {
        return captureResult(0, `${composeProjectName(context.projectRoot)}\n`);
      }
      return goneAfterDown(command, args);
    };
    const composeDowns = (io: { calls: RuntimeIoCall[] }) => io.calls.filter((call) => call.method === "run"
      && call.command === "docker" && call.args.includes("down"));

    async function startedProject(): Promise<RuntimeContext> {
      const projectRoot = path.join(tmp, "project");
      const context: RuntimeContext = {
        projectRoot,
        project: prepareProject(projectRoot),
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin" },
        network: fixedNetwork,
      };
      expect((await startRuntime(context, createRuntimeIO(), false, {})).status).toBe(0);
      expect(readEffectiveControlPlaneV2(context.project.paths.stateDir)).toBeDefined();
      return context;
    }

    test("a clean compose down whose proxy and networks Docker proves gone clears the selection", async () => {
      const context = await startedProject();
      const io = createRuntimeIO({ capture: withComposeProject(context) });
      expect(await stopRuntime(context, io)).toBe(0);
      expect(composeDowns(io)).toHaveLength(1);
      expect(absenceReads(io)).toHaveLength(3);
      expect(readEffectiveControlPlaneV2(context.project.paths.stateDir)).toBeUndefined();
    });

    test("a failed compose down keeps the selection and reads nothing to prove absence", async () => {
      const context = await startedProject();
      const io = createRuntimeIO({
        capture: withComposeProject(context),
        run: (command, args) => (command === "docker" && args.includes("down") ? 1 : 0),
      });
      expect(await stopRuntime(context, io)).toBe(1);
      expect(composeDowns(io)).toHaveLength(1);
      expect(absenceReads(io)).toHaveLength(0);
      expect(readEffectiveControlPlaneV2(context.project.paths.stateDir)).toBeDefined();
    });

    test("with nothing left to stop, a selection an earlier stop left behind is reclaimed", async () => {
      const context = await startedProject();
      const io = createRuntimeIO({
        capture: (command, args) => (command === "docker" && args[0] === "ps" && args[1] === "--all" && args[2] === "--quiet"
          && args.some((arg) => arg.startsWith("label="))
          ? captureResult(0)
          : goneAfterDown(command, args)),
      });
      expect(await stopRuntime(context, io)).toBe(0);
      expect(composeDowns(io)).toHaveLength(0);
      expect(absenceReads(io)).toHaveLength(3);
      expect(readEffectiveControlPlaneV2(context.project.paths.stateDir)).toBeUndefined();
    });
  });

  // A run's credential preflight runs again on the generation the launch
  // selects, before any Docker work.
  test("the after-selection hook sees the newly selected generation before Docker, and its refusal ends the start", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const context: RuntimeContext = {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    };
    const io = createRuntimeIO();
    let selectedAtHook: string | undefined;
    let dockerCallsAtHook = -1;
    const result = await startRuntime(context, io, false, {
      afterControlSelection: async () => {
        selectedAtHook = readActiveEffectiveControl(project)?.controlGeneration;
        dockerCallsAtHook = io.calls.filter((call) => call.method !== "admin" && call.command === "docker").length;
        return 65;
      },
    });
    expect(result).toMatchObject({ kind: "failed", status: 65 });
    expect(selectedAtHook).toEqual(expect.any(String));
    expect(dockerCallsAtHook).toBe(0);
    expect(composeUpCall(io)).toBeUndefined();

    const passed = await startRuntime(context, createRuntimeIO(), false, { afterControlSelection: async () => 0 });
    expect(passed.status).toBe(0);
  });

  // A runtime materialized before the session-file cutover has a manifest with
  // no `sessionAdmissionSource`. That manifest is not "not files", it is
  // unreadable — so the durable selection it backs is refused, and `up` must
  // answer the refusal by materializing the control plane again rather than
  // wedging the project on state it can no longer parse.
  test("up recreates the control plane a pre-cutover materialization can no longer back", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const context: RuntimeContext = {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    };
    const io = createRuntimeIO();

    expect((await startRuntime(context, io, false, {})).status).toBe(0);
    const warm = readEffectiveControlPlaneV2(project.paths.stateDir);
    if (!warm) throw new Error("first startup did not publish the v2 control plane");

    // Republish the same control plane as its pre-cutover self: its own
    // content-addressed digest, its manifest without the one field the flip
    // made required, and the durable selection pointing at it.
    const legacyDigest = `sha256:${"9".repeat(64)}`;
    const { sessionAdmissionSource: _retired, ...legacy } = JSON.parse(fs.readFileSync(
      controlPlaneMaterializationManifestPathV2(
        project.paths.stateDir,
        warm.selection.controlPlaneMaterializationDigest,
      ),
      "utf8",
    )) as Record<string, unknown>;
    const legacyManifestPath = controlPlaneMaterializationManifestPathV2(project.paths.stateDir, legacyDigest);
    fs.mkdirSync(path.dirname(legacyManifestPath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(
      legacyManifestPath,
      `${JSON.stringify({ ...legacy, controlPlaneMaterializationDigest: legacyDigest })}\n`,
      { mode: 0o400 },
    );
    const selectionPath = controlPlaneEffectiveSelectionPathV2(project.paths.stateDir);
    fs.writeFileSync(selectionPath, `${JSON.stringify({
      ...warm.selection,
      controlPlaneMaterializationDigest: legacyDigest,
    })}\n`);
    expect(() => readEffectiveControlPlaneV2(project.paths.stateDir))
      .toThrow("v2 control-plane materialization manifest is invalid");

    // `up` refuses rather than starting against evidence it cannot read, and
    // names the command that reclaims it.
    expect(await up(context, io, false, {})).toBe(1);
    flushWarnings();
    const refusal = vi.mocked(console.error).mock.calls.flat().join("\n");
    expect(refusal).toContain("component evidence is invalid: v2 control-plane materialization manifest is invalid");
    expect(refusal).toContain("runfree rebuild");

    // And the named remedy is the reclamation: the control plane is
    // materialized again, carrying the field this CLI requires.
    vi.mocked(console.error).mockClear();
    expect(await up(context, createRuntimeIO(), true, {})).toBe(0);
    const recreated = readEffectiveControlPlaneV2(project.paths.stateDir);
    expect(recreated?.manifest.sessionAdmissionSource).toBe("files");
    expect(recreated?.selection.controlPlaneMaterializationDigest).not.toBe(legacyDigest);
  });

  test("up reuses a proxy-only warm runtime while a stale session record awaits admission recovery", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    const project = prepareProject(projectRoot);
    const context: RuntimeContext = {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    };
    const io = createRuntimeIO();

    const first = await startRuntime(context, io, false, {});
    expect(first.status).toBe(0);
    const desiredSessionAgent = readDesiredSessionAgentV2(project.paths.stateDir);
    const effectiveControlPlane = readEffectiveControlPlaneV2(project.paths.stateDir);
    if (!desiredSessionAgent || !effectiveControlPlane) {
      throw new Error("first startup did not publish the v2 runtime selections");
    }
    const allocated = createAllocatedSessionContainerRecordV2({
      sessionId: "rf-20260823-abcdef",
      displayName: "stale-session",
      command: "codex",
      launch: createSessionLaunchTarget({
        path: "/usr/local/bin/codex",
        args: ["--dangerously-bypass-approvals-and-sandbox"],
        interactive: true,
        tty: true,
      }),
      sourceIp: "172.31.90.20",
      materialization: desiredSessionAgent.manifest,
      effectiveControlPlane: effectiveControlPlane.selection,
      // A lapsed lease does not prove death. This record has a dead owner.
      hostPid: 99_999_999,
      createdAt: "2026-08-23T19:00:00.000Z",
      launchMode: "interactive",
    });
    const bound = bindAllocatedSessionContainerIdV2(allocated, "7".repeat(64));
    const attached = transitionProvisioningRunningSessionContainerToAttachedV2(
      transitionBoundAllocatedSessionContainerToProvisioningRunningV2(bound, {
        admittedAt: "2026-08-23T19:00:00.000Z",
        leaseGeneration: "8".repeat(32),
        leaseExpiresAt: "2026-08-23T19:05:00.000Z",
      }),
    );
    writeSessionContainerRecordV2(project.paths.stateDir, {
      projectId: desiredSessionAgent.selection.projectId,
      composeProject: desiredSessionAgent.selection.composeProject,
    }, attached);

    const second = await startRuntime(context, io, false, {});
    expect(second.status).toBe(0);
    expect(second.fastPath).toBe(true);
    expect(io.calls.filter((call) => call.method === "run"
      && call.command === "docker"
      && call.args[0] === "compose"
      && call.args.includes("up"))).toHaveLength(1);
  });

  // The Docker operations one warm `up` issues, by category. A change that
  // removes a launch operation shows its reduction as a diff of this
  // snapshot; an unexplained increase is a regression, not a snapshot to
  // refresh.
  test("warm up Docker operation profile", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const context: RuntimeContext = {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    };
    const io = createRuntimeIO();
    expect((await startRuntime(context, io, false, {})).status).toBe(0);
    const warmStart = io.calls.length;
    const warm = await startRuntime(context, io, false, {});
    expect(warm.status).toBe(0);
    expect(warm.fastPath).toBe(true);
    // `runfree up` always validates fully, and then records the warm-proof
    // facts for the next launch: one type-less inspect and one root batch
    // (+1 `docker inspect`, +1 `docker exec`; sub-second launch plan Task 2).
    // The uid-1001 host gateway probe rides the server-UID batch (no extra
    // exec); this policy approves no host service, so no root probe runs.
    // The full validation reads the proxy start it proves (+1 `docker
    // container inspect`), so the record binds that incarnation. The full
    // topology and the warm-proof record each look up the Engine
    // host-service relay to prove it present on Engine or absent elsewhere
    // (+2 `docker ps`).
    expect(dockerOperationProfile(io.calls.slice(warmStart))).toMatchInlineSnapshot(`
      {
        "docker container inspect": 5,
        "docker exec": 13,
        "docker image inspect": 9,
        "docker info": 1,
        "docker inspect": 6,
        "docker network inspect": 3,
        "docker ps": 16,
        "docker run": 1,
      }
    `);
  });

  // The same snapshot for a warm session launch whose warm proof matches and
  // whose cleanup inputs are unchanged (sub-second launch plan Tasks 2 and 4):
  // no deny-probe `docker run`, no marker reset or rewrite, no volume create,
  // no readiness poll, no topology, security-contract, or cleanup inventory.
  test("warm launch Docker operation profile", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const context: RuntimeContext = {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    };
    const io = createRuntimeIO();
    expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
    expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
    const warmStart = io.calls.length;
    const warm = await startRuntime(context, io, false, { launch: true });
    expect(warm.status).toBe(0);
    // The warm proof looks up the Engine host-service relay on every backend
    // (+1 `docker ps`): proven absent on Desktop, exactly one on Engine.
    expect(dockerOperationProfile(io.calls.slice(warmStart))).toMatchInlineSnapshot(`
      {
        "docker container inspect": 1,
        "docker exec": 3,
        "docker image inspect": 9,
        "docker info": 1,
        "docker inspect": 2,
        "docker ps": 9,
      }
    `);
  });

  describe("held-lock launch handoff minting (sub-second launch plan Task 3)", () => {
    afterEach(() => {
      for (const key of ["FAKE_WARM_SESSION_FILES", "FAKE_WARM_SESSION_FILES_EXIT", "FAKE_INTERNAL_PARTICIPANT_ROLE"]) {
        delete process.env[key];
      }
    });
    function launchContext(): RuntimeContext {
      const projectRoot = path.join(tmp, "project");
      const project = prepareProject(projectRoot);
      return {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin" },
        network: fixedNetwork,
      };
    }
    /** The same context with `RUNFREE_TIMINGS=1`, so startup reports its timing details. */
    const timed = (context: RuntimeContext): RuntimeContext => ({ ...context, env: { ...context.env, RUNFREE_TIMINGS: "1" } });
    const timingDetails = (): string[] => vi.mocked(console.error).mock.calls.flat().map(String)
      .filter((line) => line.includes("timing: startup:warm-empty") || line.includes("timing: startup:reconcile-sessions"))
      .map((line) => line.slice(line.indexOf("timing: ")));
    const lockIsFree = (context: RuntimeContext): boolean => {
      const lock = tryAcquireProjectLifecycleLock(context);
      lock?.release();
      return lock !== undefined;
    };

    test("a warm launch that asked for it keeps the lock and hands it off exactly once", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const warm = await startRuntime(context, io, false, { launch: true, launchHandoff: true });
      if (warm.kind !== "ready") throw new Error("warm launch failed");
      // Startup returned without releasing: the lock is the launch's now.
      expect(lockIsFree(context)).toBe(false);
      const handoff = takeLaunchHandoff(warm.preparedRuntime);
      expect(handoff?.proxy.id).toBe(FAKE_PROXY_CONTAINER_ID);
      // A warm proof matched and its evidence showed no session state.
      expect(handoff?.sessionState.kind).toBe("warm-empty");
      // A warm proof matched, so the handoff carries the batch's IP listing
      // and the observed incarnation.
      expect(handoff?.ipAssignmentDigests).toEqual({});
      expect(handoff?.proxy.pid).toBe(4242);
      expect(takeLaunchHandoff(warm.preparedRuntime)).toBeUndefined();
      handoff?.lifecycleLock.release();
      expect(lockIsFree(context)).toBe(true);
    });

    test("a warm handoff launch with no session state skips the startup reconcile", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      // Two launches: the second is warm and stamps the image-cleanup inputs,
      // so the launch under test runs no image-cleanup pass, which reads the
      // same session-file listing and container inventory the reconcile does.
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const start = io.calls.length;
      const warm = await startRuntime(timed(context), io, false, { launch: true, launchHandoff: true });
      if (warm.kind !== "ready") throw new Error("warm launch failed");
      const handoff = takeLaunchHandoff(warm.preparedRuntime);
      try {
        expect(handoff?.sessionState.kind).toBe("warm-empty");
        expect(timingDetails()).toEqual(expect.arrayContaining([
          "timing: startup:warm-empty empty",
          "timing: startup:reconcile-sessions skipped warm-empty",
        ]));
        const calls = io.calls.slice(start).filter((call) => call.command === "docker");
        expect(calls.filter((call) => warmProofBatch(call.args))).toHaveLength(1);
        expect(calls.filter((call) => servedSetRead(call.args))).toHaveLength(0);
        expect(calls.filter((call) => orphanInventoryListing(call.args))).toHaveLength(0);
        expect(calls.filter((call) => absenceListing(call.args))).toHaveLength(1);
      } finally {
        handoff?.lifecycleLock.release();
      }
    });

    test.each([
      ["a session file the proxy holds", { FAKE_WARM_SESSION_FILES: JSON.stringify([{ sessionKey: "b".repeat(64), name: `${"b".repeat(64)}.json`, malformed: true }]) }, undefined, "session-files-present"],
      ["an unreadable session-file listing", { FAKE_WARM_SESSION_FILES_EXIT: "1" }, undefined, "session-files-unreadable"],
      ["an unparseable session-file listing", { FAKE_WARM_SESSION_FILES: "not json" }, undefined, "session-files-unreadable"],
      ["a session agent on the internal network", { FAKE_INTERNAL_PARTICIPANT_ROLE: "session-agent" }, undefined, "session-participant"],
      ["a container that may be a session", {}, "present", "session-containers-present"],
      ["an absence listing that timed out", {}, "timeout", "session-containers-unreadable"],
    ] as const)("a warm handoff launch with %s reconciles as before", async (_label, env, absence, reason) => {
      const context = launchContext();
      const io = createRuntimeIO({
        capture: (_command, args) => {
          if (absence === undefined || !absenceListing(args)) return undefined;
          if (absence === "timeout") return captureResult(124, "", "timed out");
          return captureResult(0, `${JSON.stringify([
            "6".repeat(64),
            `runfree-${projectHash(context.projectRoot)}-session-x`,
            "",
            ...Array.from({ length: 13 }, () => ""),
          ])}\n`);
        },
      });
      // Present from the cold launch on, so the warm proof still matches.
      Object.assign(process.env, env);
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const start = io.calls.length;
      const warm = await startRuntime(timed(context), io, false, { launch: true, launchHandoff: true });
      if (warm.kind !== "ready") throw new Error("warm launch failed");
      const handoff = takeLaunchHandoff(warm.preparedRuntime);
      try {
        // The warm proof matched; only the session-state evidence blocked.
        expect(handoff?.proxy.pid).toBe(4242);
        expect(timingDetails()).toContain(`timing: startup:warm-empty blocked:${reason}`);
        expect(handoff?.sessionState.kind).toBe("reconciled");
        // The reclamation: the startup reconcile ran after the warm proof.
        const afterProof = dockerCallsAfterWarmProof(io.calls.slice(start));
        expect(afterProof.filter((call) => servedSetRead(call.args)).length).toBeGreaterThan(0);
        expect(afterProof.filter((call) => orphanInventoryListing(call.args)).length).toBeGreaterThan(0);
      } finally {
        handoff?.lifecycleLock.release();
      }
    });

    test("a launch that does not ask for a handoff still reconciles", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const start = io.calls.length;
      const warm = await startRuntime(context, io, false, { launch: true });
      if (warm.kind !== "ready") throw new Error("warm launch failed");
      const afterProof = dockerCallsAfterWarmProof(io.calls.slice(start));
      expect(afterProof.filter((call) => servedSetRead(call.args)).length).toBeGreaterThan(0);
      expect(afterProof.filter((call) => absenceListing(call.args))).toHaveLength(0);
    });

    test("a start that held the lock longer than a handoff may carry releases it and hands nothing off", async () => {
      const context = launchContext();
      // The warm token sync is the last startup step under the lock; it runs
      // one span past the handoff's allowance here.
      const realNow = performance.now.bind(performance);
      let skew = 0;
      const clock = vi.spyOn(performance, "now").mockImplementation(() => realNow() + skew);
      const io = createRuntimeIO({
        admin: async (args) => {
          if (args.includes("--startup-convergence")) skew += LAUNCH_HANDOFF_STARTUP_SPAN_MAX_MS + 1;
          return 0;
        },
      });
      try {
        expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
        const warm = await startRuntime(context, io, false, { launch: true, launchHandoff: true });
        if (warm.kind !== "ready") throw new Error("warm launch failed");
        expect(takeLaunchHandoff(warm.preparedRuntime)).toBeUndefined();
        // The launch frame is told to yield to a waiting command first.
        expect(takeLaunchHandoffDeclined(warm.preparedRuntime)).toBe(true);
        expect(lockIsFree(context)).toBe(true);
      } finally {
        clock.mockRestore();
      }
    });

    test("a handoff carries when startup took its lock", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const before = performance.now();
      const warm = await startRuntime(context, io, false, { launch: true, launchHandoff: true });
      const after = performance.now();
      if (warm.kind !== "ready") throw new Error("warm launch failed");
      const handoff = takeLaunchHandoff(warm.preparedRuntime);
      expect(handoff?.lockAcquiredAtMonotonicMs).toBeGreaterThanOrEqual(before);
      expect(handoff?.lockAcquiredAtMonotonicMs).toBeLessThanOrEqual(after);
      handoff?.lifecycleLock.release();
    });

    test("an untaken handoff is released by its caller's dispose", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const warm = await startRuntime(context, io, false, { launch: true, launchHandoff: true });
      if (warm.kind !== "ready") throw new Error("warm launch failed");
      expect(lockIsFree(context)).toBe(false);
      disposeLaunchHandoff(warm.preparedRuntime);
      expect(lockIsFree(context)).toBe(true);
    });

    test("runfree up and a launch that did not ask never hand off", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      const upResult = await startRuntime(context, io, false, { launchHandoff: true });
      if (upResult.kind !== "ready") throw new Error("up failed");
      expect(takeLaunchHandoff(upResult.preparedRuntime)).toBeUndefined();
      expect(lockIsFree(context)).toBe(true);
      const unasked = await startRuntime(context, io, false, { launch: true });
      if (unasked.kind !== "ready") throw new Error("launch failed");
      expect(takeLaunchHandoff(unasked.preparedRuntime)).toBeUndefined();
      expect(lockIsFree(context)).toBe(true);
    });

    describe("cold launch handoff", () => {
      const tokenSyncCalls = (calls: readonly RuntimeIoCall[]): string[][] => calls
        .filter((call) => call.method === "admin" && call.args[0] === "token")
        .map((call) => call.args.filter((arg) => !arg.startsWith("--hold-deadline-ms=")));
      const holdDeadlines = (calls: readonly RuntimeIoCall[]): number[] => calls
        .filter((call) => call.method === "admin" && call.args[0] === "token")
        .flatMap((call) => call.args.filter((arg) => arg.startsWith("--hold-deadline-ms=")))
        .map((arg) => Number(arg.slice("--hold-deadline-ms=".length)));
      const syncTimings = (): string[] => vi.mocked(console.error).mock.calls.flat().map(String)
        .filter((line) => line.includes("timing: token-sync ") || line.includes("timing: launch-handoff "))
        .filter((line) => !/timing: token-sync [\d.]+ms$/.test(line))
        .map((line) => line.slice(line.indexOf("timing: ")));

      test("eligible cold path takes one lifecycle lock", async () => {
        const context = launchContext();
        const lockFreeAtPrepare: boolean[] = [];
        const lockFreeAtSync: boolean[] = [];
        const io = createRuntimeIO({
          admin: async (args) => {
            if (args[0] === "token") lockFreeAtSync.push(lockIsFree(context));
            return 0;
          },
        });
        io.prepareTokenSources = async (prepareContext) => {
          if (prepareContext.projectRoot === context.projectRoot) lockFreeAtPrepare.push(lockIsFree(context));
        };
        const before = performance.now();
        const cold = await startRuntime(timed(context), io, false, { launch: true, launchHandoff: true });
        if (cold.kind !== "ready") throw new Error("cold launch failed");
        const handoff = takeLaunchHandoff(cold.preparedRuntime);
        try {
          // Every source was read before the lock, once; the sync ran under
          // the lock and read none; the lock was never released in between.
          expect(lockFreeAtPrepare).toEqual([true]);
          expect(tokenSyncCalls(io.calls)).toEqual([["token", "sync", "--prepared-source-truth"]]);
          expect(lockFreeAtSync).toEqual([false]);
          expect(lockIsFree(context)).toBe(false);
          expect(handoff?.sessionState.kind).toBe("reconciled");
          expect(handoff?.proxy.id).toBe(FAKE_PROXY_CONTAINER_ID);
          expect(handoff?.lockOwnerToken).toBe(handoff?.lifecycleLock.ownerToken);
          // The sync's allowance ends where the handoff's span does, both
          // counted from the one acquisition.
          expect(handoff?.lockAcquiredAtMonotonicMs).toBeGreaterThanOrEqual(before);
          expect(holdDeadlines(io.calls)).toEqual([(handoff?.lockAcquiredAtMonotonicMs ?? Number.NaN) + LAUNCH_HANDOFF_STARTUP_SPAN_MAX_MS]);
          expect(cold.credentialFreshness).toBe("source-truth");
          expect(takeLaunchHandoffDeclined(cold.preparedRuntime)).toBe(false);
          expect(syncTimings()).toEqual(expect.arrayContaining([
            "timing: token-sync prepared-source-truth",
            "timing: launch-handoff minted",
          ]));
        } finally {
          handoff?.lifecycleLock.release();
        }
        expect(lockIsFree(context)).toBe(true);
      });

      test("8s boundary uses original clock", async () => {
        const context = launchContext();
        const realNow = performance.now.bind(performance);
        let skew = 0;
        const clock = vi.spyOn(performance, "now").mockImplementation(() => realNow() + skew);
        try {
          // Time spent after the lock was taken counts: past the allowance,
          // nothing is dispatched under the lock, the lock is released before
          // the sources are read again, and the frame is told to yield.
          let skewed = false;
          const lockFreeAtPrepare: boolean[] = [];
          const late = createRuntimeIO({
            capture: (command) => {
              if (!skewed && command === "docker" && !lockIsFree(context)) {
                skewed = true;
                skew += LAUNCH_HANDOFF_STARTUP_SPAN_MAX_MS + 1;
              }
              return undefined;
            },
          });
          late.prepareTokenSources = async () => { lockFreeAtPrepare.push(lockIsFree(context)); };
          const spent = await startRuntime(timed(context), late, false, { launch: true, launchHandoff: true });
          if (spent.kind !== "ready") throw new Error(`launch failed: ${pendingWarningsForTest().map((event) => event.message).join(" | ")}`);
          expect(skewed).toBe(true);
          expect(takeLaunchHandoff(spent.preparedRuntime)).toBeUndefined();
          expect(takeLaunchHandoffDeclined(spent.preparedRuntime)).toBe(true);
          expect(tokenSyncCalls(late.calls)).toEqual([["token", "sync"]]);
          // Every provider ran once, before the lock: the fallback reuses
          // that preparation rather than reading the sources again.
          expect(lockFreeAtPrepare).toEqual([true]);
          expect(lockIsFree(context)).toBe(true);
          expect(syncTimings()).toEqual(expect.arrayContaining([
            "timing: token-sync deferred hold-span",
            "timing: launch-handoff skipped hold-span",
          ]));
        } finally {
          clock.mockRestore();
        }
      });

      test("a slow provider before the lock spends none of the startup allowance", async () => {
        const context = launchContext();
        const realNow = performance.now.bind(performance);
        let skew = 0;
        const clock = vi.spyOn(performance, "now").mockImplementation(() => realNow() + skew);
        try {
          const io = createRuntimeIO();
          io.prepareTokenSources = async () => { skew += 2 * LAUNCH_HANDOFF_STARTUP_SPAN_MAX_MS; };
          const cold = await startRuntime(context, io, false, { launch: true, launchHandoff: true });
          if (cold.kind !== "ready") throw new Error("cold launch failed");
          const handoff = takeLaunchHandoff(cold.preparedRuntime);
          expect(handoff).toBeDefined();
          expect(tokenSyncCalls(io.calls)).toEqual([["token", "sync", "--prepared-source-truth"]]);
          handoff?.lifecycleLock.release();
        } finally {
          clock.mockRestore();
        }
      });

      test.each([
        ["a busy lock, an unready proxy or a failed write", TOKEN_SYNC_DEFERRED_STATUS, [true], "timing: token-sync deferred source-truth"],
        ["an expired or incomplete prepared set", TOKEN_SYNC_REPREPARE_STATUS, [true, true], "timing: token-sync deferred re-prepare"],
      ] as const)("expired or incomplete prepared set defers before effects: %s", async (_label, deferral, prepares, detail) => {
        const context = launchContext();
        const lockFreeAtPrepare: boolean[] = [];
        const io = createRuntimeIO({
          admin: async (args) => (args.includes("--prepared-source-truth") ? deferral : 0),
        });
        io.prepareTokenSources = async (prepareContext) => {
          if (prepareContext.projectRoot === context.projectRoot) lockFreeAtPrepare.push(lockIsFree(context));
        };
        const cold = await startRuntime(timed(context), io, false, { launch: true, launchHandoff: true });
        if (cold.kind !== "ready") throw new Error("cold launch failed");
        // The fallback succeeded: released, then the ordinary source-truth
        // sync. Only a preparation that was itself the reason is read again
        // (once, outside the lock); otherwise every provider ran once.
        expect(tokenSyncCalls(io.calls)).toEqual([["token", "sync", "--prepared-source-truth"], ["token", "sync"]]);
        expect(lockFreeAtPrepare).toEqual(prepares);
        expect(syncTimings()).toContain(detail);
        expect(takeLaunchHandoff(cold.preparedRuntime)).toBeUndefined();
        expect(takeLaunchHandoffDeclined(cold.preparedRuntime)).toBe(false);
        expect(cold.credentialFreshness).toBe("source-truth");
        expect(lockIsFree(context)).toBe(true);
      });

      test("a receipt-gated preparation never feeds a held-lock source-truth sync", async () => {
        const context = launchContext();
        const prepares: Array<Readonly<{ mode?: string }> | undefined> = [];
        let replaceFirstProxyObservation = false;
        const io = createRuntimeIO({
          capture: (command, args) => {
            if (!replaceFirstProxyObservation || command !== "docker" || args[0] !== "ps" || args[1] !== "--quiet") return undefined;
            if (!args.includes("label=com.docker.compose.service=proxy")) return undefined;
            replaceFirstProxyObservation = false;
            return captureResult(0, `${"9".repeat(64)}\n`);
          },
        });
        io.prepareTokenSources = async (_context, options) => { prepares.push(options); };
        expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
        const start = io.calls.length;
        prepares.length = 0;
        replaceFirstProxyObservation = true;
        const launched = await startRuntime(context, io, false, { launch: true, launchHandoff: true });
        if (launched.kind !== "ready") throw new Error("launch failed");
        // The warm preparation skipped held tokens: the lock is released
        // before every source is read again, and nothing is handed off.
        expect(tokenSyncCalls(io.calls.slice(start))).toEqual([["token", "sync"]]);
        expect(prepares).toEqual([{ mode: "convergence" }, undefined]);
        expect(takeLaunchHandoff(launched.preparedRuntime)).toBeUndefined();
        expect(lockIsFree(context)).toBe(true);
      });

      test("a refused held-lock sync releases the lock, and a retry hands off", async () => {
        const context = launchContext();
        let refuse = true;
        const io = createRuntimeIO({
          // The sync refused (a same-ID proxy restart behind the write fence).
          admin: async (args) => (refuse && args.includes("--prepared-source-truth") ? 1 : 0),
        });
        const refused = await startRuntime(context, io, false, { launch: true, launchHandoff: true });
        expect(refused.kind).toBe("failed");
        expect(lockIsFree(context)).toBe(true);
        refuse = false;
        const retried = await startRuntime(context, io, false, { launch: true, launchHandoff: true });
        if (retried.kind !== "ready") throw new Error("retry failed");
        const handoff = takeLaunchHandoff(retried.preparedRuntime);
        expect(handoff).toBeDefined();
        handoff?.lifecycleLock.release();
      });

      test("a start that asks for no handoff, as resume's does, keeps the unlocked source-truth order", async () => {
        const context = launchContext();
        const lockFreeAtSync: boolean[] = [];
        const io = createRuntimeIO({
          admin: async (args) => {
            if (args[0] === "token") lockFreeAtSync.push(lockIsFree(context));
            return 0;
          },
        });
        // `runfree resume` starts the runtime without asking for a handoff:
        // its recovery claim takes the lifecycle lock itself, after startup.
        const resumed = await startRuntime(context, io, false, { launch: true });
        if (resumed.kind !== "ready") throw new Error("resume start failed");
        expect(tokenSyncCalls(io.calls)).toEqual([["token", "sync"]]);
        expect(lockFreeAtSync).toEqual([true]);
        expect(takeLaunchHandoff(resumed.preparedRuntime)).toBeUndefined();
        expect(lockIsFree(context)).toBe(true);
      });
    });

    test("a deferred token sync releases the lock before reading sources and hands nothing off", async () => {
      const context = launchContext();
      let lockHeldDuringFallback: boolean | undefined;
      const io = createRuntimeIO({
        admin: async (args) => (args.includes("--startup-convergence") ? TOKEN_SYNC_DEFERRED_STATUS : 0),
      });
      io.prepareTokenSources = async (_context, options) => {
        if (options === undefined && lockHeldDuringFallback === undefined && _context.projectRoot === context.projectRoot) {
          lockHeldDuringFallback = !lockIsFree(context);
        }
      };
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      lockHeldDuringFallback = undefined;
      const warm = await startRuntime(context, io, false, { launch: true, launchHandoff: true });
      if (warm.kind !== "ready") throw new Error("warm launch failed");
      expect(lockHeldDuringFallback).toBe(false);
      expect(takeLaunchHandoff(warm.preparedRuntime)).toBeUndefined();
      expect(lockIsFree(context)).toBe(true);
    });
  });

  describe("warm-proof fingerprint (sub-second launch plan Task 2)", () => {
    const warmEnvKeys = [
      "FAKE_PROXY_STARTED_AT", "FAKE_PROXY_PID", "FAKE_DOCKER_DAEMON_ID", "FAKE_DOCKER_LIVE_RESTORE",
      "FAKE_WARM_NFT_TABLE", "FAKE_WARM_CAPBND", "FAKE_WARM_BATCH_UID", "FAKE_WARM_BOOT_ID", "FAKE_VOLUME_CREATED_AT",
      "FAKE_WARM_HOST_SERVICE_SET", "FAKE_WARM_SESSION_FILES", "FAKE_WARM_SESSION_FILES_EXIT",
    ] as const;
    afterEach(() => {
      for (const key of warmEnvKeys) delete process.env[key];
    });
    /** `withSessionVolumes`: a pnpm project, so dependency overlays mount session named volumes. */
    function launchContext(withSessionVolumes = false): RuntimeContext {
      const projectRoot = path.join(tmp, "project");
      if (withSessionVolumes) {
        fs.mkdirSync(projectRoot, { recursive: true });
        fs.writeFileSync(path.join(projectRoot, "package.json"), JSON.stringify({ packageManager: "pnpm@10.28.0" }));
        fs.writeFileSync(path.join(projectRoot, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
      }
      const project = prepareProject(projectRoot);
      return {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin" },
        network: fixedNetwork,
      };
    }
    const recordPath = (context: RuntimeContext): string =>
      path.join(context.project.paths.stateDir, "runtime", "v2", "launch", "runtime-warm-proof.json");
    const denyProbeRuns = (calls: readonly RuntimeIoCall[]): number => calls.filter((call) => call.command === "docker"
      && call.args[0] === "run" && call.args.includes("io.runfree.helper-purpose=deny-probe")).length;
    const markerResets = (calls: readonly RuntimeIoCall[]): number => calls.filter((call) => call.command === "docker"
      && call.args[0] === "exec" && call.args.join(" ").includes("rm -f '/run/runfree-runtime-validation.json'")).length;
    async function warmedUp(context: RuntimeContext, io: ReturnType<typeof createRuntimeIO>): Promise<void> {
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(fs.existsSync(recordPath(context))).toBe(true);
    }

    test("a second warm launch skips runtime validation when the warm proof matches", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      const start = io.calls.length;
      const warm = await startRuntime(context, io, false, { launch: true });
      expect(warm.status).toBe(0);
      const calls = io.calls.slice(start);
      // No deny-probe helper, no marker reset and rewrite, no volume create.
      expect(denyProbeRuns(calls)).toBe(0);
      expect(markerResets(calls)).toBe(0);
      expect(dockerOperationProfile(calls)["docker volume create"]).toBeUndefined();
      expect(dockerOperationProfile(calls)["docker run"]).toBeUndefined();
      // The prepared runtime still carries an exact validation proof.
      expect(warm.kind === "ready" && preparedRuntimeProxyId(warm.preparedRuntime)).toBe(FAKE_PROXY_CONTAINER_ID);
    });

    // REVIEW-1 #2: the warm proof proves the relay's absence where it does
    // not apply, so a relay introduced after the full proof is never outside
    // the warm observation.
    test("a host relay that appears off Engine after the full proof fails the warm launch; runfree destroy reclaims it", async () => {
      const context = launchContext();
      // A stateful inventory: only the Compose teardown below removes the
      // relay, exactly as its COMPOSE_PROFILES allow; the test never clears it.
      const inventory = { relay: false, relayRemovals: 0 };
      const relayId = "9".repeat(64);
      const relayLookup = (args: readonly string[]): boolean => args[0] === "ps"
        && args.includes("label=com.docker.compose.service=host_relay");
      const io: ReturnType<typeof createRuntimeIO> = createRuntimeIO({
        capture: (_command, args) => (inventory.relay && relayLookup(args) ? captureResult(0, `${relayId}\n`) : undefined),
        run: (command, args) => {
          if (command !== "docker" || args[0] !== "compose" || !args.includes("down")) return 0;
          const profiles = (io.calls.at(-1)?.env?.COMPOSE_PROFILES ?? "").split(",");
          if (profiles.includes("host-relay") && inventory.relay) {
            inventory.relay = false;
            inventory.relayRemovals += 1;
          }
          return 0;
        },
      });
      await warmedUp(context, io);
      inventory.relay = true;
      const start = io.calls.length;
      const refused = await startRuntime(context, io, false, { launch: true });
      expect(refused.status).not.toBe(0);
      expect(io.calls.slice(start).some((call) => call.method === "capture" && relayLookup(call.args))).toBe(true);
      expect(pendingWarningsForTest().map((event) => event.message).join("\n"))
        .toContain("host relay container must not exist where Docker Desktop's host gateway serves host services");
      expect(inventory).toEqual({ relay: true, relayRemovals: 0 });

      // Reclamation by the product: the teardown always enables the relay
      // profile, so `compose down` removes a relay the runtime never asked for.
      await destroyRuntime(context, io);
      expect(inventory).toEqual({ relay: false, relayRemovals: 1 });
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
    });

    test("an unreadable runtime generation pointer refuses plain destroy with the remedy and yields to destroy --force", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      const pointer = path.join(context.project.paths.stateDir, "runtime", "effective.json");
      expect(fs.existsSync(pointer)).toBe(true);
      fs.writeFileSync(pointer, "{ torn");

      // Plain destroy reads the pointer before anything else and must say
      // what clears it, since nothing else does.
      await expect(destroyRuntime(context, io)).rejects.toThrow("runfree destroy --force");

      // The forced destroy is that remedy: it no longer dies on the pointer
      // it exists to remove.
      expect(await destroyRuntime(context, io, { force: true })).toBe(0);
      expect(fs.existsSync(pointer)).toBe(false);
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
    });

    test("runfree up always runs the full validation and rewrites the record", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      const before = JSON.parse(fs.readFileSync(recordPath(context), "utf8")) as { writtenAt: string };
      const start = io.calls.length;
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
      const after = JSON.parse(fs.readFileSync(recordPath(context), "utf8")) as { writtenAt: string };
      expect(Date.parse(after.writtenAt)).toBeGreaterThanOrEqual(Date.parse(before.writtenAt));
    });

    describe("legacy runtime files", () => {
      const runtimeDirOf = (context: RuntimeContext): string => path.join(context.project.paths.stateDir, "runtime");
      function plantLegacyTree(context: RuntimeContext): void {
        const legacy = path.join(runtimeDirOf(context), "agent");
        fs.mkdirSync(legacy, { recursive: true });
        // The pre-materialization compose that wedged credential refresh.
        fs.writeFileSync(path.join(legacy, "compose.yaml"), "services:\n  proxy:\n    environment:\n      X: ${RUNFREE_MCP_OPERATION_POLICY_HOST_PATH}\n");
      }
      function liveSnapshot(context: RuntimeContext): string {
        const runtimeDir = runtimeDirOf(context);
        const walk = (target: string): string[] => fs.lstatSync(target).isDirectory()
          ? fs.readdirSync(target).sort().flatMap((entry) => walk(path.join(target, entry)))
          : [`${path.relative(runtimeDir, target)}=${fs.readFileSync(target, "utf8")}`];
        return JSON.stringify(walk(path.join(runtimeDir, "materializations"))
          .concat(fs.readFileSync(path.join(runtimeDir, "effective.json"), "utf8")));
      }

      test.each([
        ["runfree up", {}],
        ["a warm launch", { launch: true }],
      ] as const)("%s retires a legacy runtime/agent tree and reclaims leftovers, leaving the live generation", async (_label, options) => {
        const context = launchContext();
        const io = createRuntimeIO();
        await warmedUp(context, io);
        plantLegacyTree(context);
        fs.mkdirSync(path.join(runtimeDirOf(context), "retired-legacy.leftover", "agent"), { recursive: true });
        const before = liveSnapshot(context);

        expect((await startRuntime(context, io, false, { ...options })).status).toBe(0);

        expect(fs.readdirSync(runtimeDirOf(context)).filter((entry) => entry === "agent" || entry.startsWith("retired-legacy")))
          .toEqual([]);
        expect(liveSnapshot(context)).toBe(before);
        expect(fs.existsSync(path.join(runtimeDirOf(context), "v2"))).toBe(true);
        expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      });

      test("a legacy runtime/agent symlink is refused and its target untouched; startup still succeeds", async () => {
        const context = launchContext();
        const io = createRuntimeIO();
        await warmedUp(context, io);
        const outside = path.join(tmp, "outside-legacy");
        fs.mkdirSync(outside, { recursive: true });
        fs.writeFileSync(path.join(outside, "compose.yaml"), "keep\n");
        fs.symlinkSync(outside, path.join(runtimeDirOf(context), "agent"));

        expect((await startRuntime(context, io, false, {})).status).toBe(0);

        expect(fs.lstatSync(path.join(runtimeDirOf(context), "agent")).isSymbolicLink()).toBe(true);
        expect(fs.readFileSync(path.join(outside, "compose.yaml"), "utf8")).toBe("keep\n");
        expect(pendingWarningsForTest().filter((event) => event.message.includes("legacy runtime path"))).toHaveLength(1);
      });

      test("a rename failure logs one warning and startup continues", async () => {
        const context = launchContext();
        const io = createRuntimeIO();
        await warmedUp(context, io);
        plantLegacyTree(context);
        const legacy = path.join(runtimeDirOf(context), "agent");
        const rename = fs.renameSync;
        const spy = vi.spyOn(fs, "renameSync").mockImplementation((from, to) => {
          if (String(from) === legacy) throw Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" });
          rename(from, to);
        });
        try {
          expect((await startRuntime(context, io, false, {})).status).toBe(0);
        } finally {
          spy.mockRestore();
        }
        expect(fs.existsSync(path.join(legacy, "compose.yaml"))).toBe(true);
        expect(pendingWarningsForTest().filter((event) => event.message.includes("legacy runtime files"))).toHaveLength(1);

        // Reclamation: the next startup retires it.
        expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
        expect(fs.existsSync(legacy)).toBe(false);
      });
    });

    test("a startup whose session reconcile fails writes no warm-proof record, and the next launch reclaims", async () => {
      const context = launchContext();
      let failListing = false;
      const io = createRuntimeIO({
        capture: (_command, args) => (failListing && servedSetRead(args) ? captureResult(1, "", "proxy gone") : undefined),
      });
      await warmedUp(context, io);
      // Full path: a new proxy pid is a warm mismatch; image cleanup inputs are unchanged.
      process.env.FAKE_PROXY_PID = "5151";
      failListing = true;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(1);
      expect(pendingWarningsForTest().map((event) => event.message).join("\n")).toContain("could not report its session files");
      expect(fs.existsSync(recordPath(context))).toBe(false);
      // Reclamation: the proxy answers again; the full path records, the next launch is warm.
      failListing = false;
      const start = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
      expect(fs.existsSync(recordPath(context))).toBe(true);
      const warmStart = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(warmStart))).toBe(0);
    });

    test("a warm launch whose reconcile fails removes the warm-proof record, and the next launch reclaims", async () => {
      const context = launchContext();
      let failListing = false;
      const io = createRuntimeIO({
        capture: (_command, args) => (failListing && servedSetRead(args) ? captureResult(1, "", "proxy gone") : undefined),
      });
      await warmedUp(context, io);
      // Warm match: the failing launch skips the full validation.
      failListing = true;
      const failStart = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(1);
      expect(denyProbeRuns(io.calls.slice(failStart))).toBe(0);
      expect(pendingWarningsForTest().map((event) => event.message).join("\n")).toContain("could not report its session files");
      expect(fs.existsSync(recordPath(context))).toBe(false);
      // Reclamation: the proxy answers again; the full path records, the next launch is warm.
      failListing = false;
      const start = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
      expect(fs.existsSync(recordPath(context))).toBe(true);
      const warmStart = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(warmStart))).toBe(0);
    });

    test("a reconcile that repaired residue leaves no warm-proof record", async () => {
      const context = launchContext();
      let orphanListings = 0;
      const io = createRuntimeIO({
        capture: (_command, args) => {
          if (orphanListings === 0 || !servedSetRead(args)) return undefined;
          orphanListings -= 1;
          return captureResult(0, JSON.stringify([{ sessionKey: "b".repeat(64), name: `${"b".repeat(64)}.json`, malformed: true }]));
        },
      });
      await warmedUp(context, io);
      // An orphan session file the reconcile removes (a failed delete only warns).
      orphanListings = 1;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(orphanListings).toBe(0);
      expect(fs.existsSync(recordPath(context))).toBe(false);
      // The next launch takes the full path and records again.
      const start = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
      expect(fs.existsSync(recordPath(context))).toBe(true);
    });

    test("a full-path launch whose reconcile repaired residue writes no warm-proof record", async () => {
      const context = launchContext();
      let orphanListings = 0;
      let recordDuringReconcile: boolean | undefined;
      const io = createRuntimeIO({
        capture: (_command, args) => {
          if (orphanListings === 0 || !servedSetRead(args)) return undefined;
          orphanListings -= 1;
          recordDuringReconcile = fs.existsSync(recordPath(context));
          return captureResult(0, JSON.stringify([{ sessionKey: "c".repeat(64), name: `${"c".repeat(64)}.json`, malformed: true }]));
        },
      });
      await warmedUp(context, io);
      // Full path: a new proxy pid is a warm mismatch. The full validation
      // passes, and then the reconcile finds an orphan session file and removes
      // it. A record written before the reconcile would survive a crash
      // during the repair, so none may exist while the reconcile runs.
      process.env.FAKE_PROXY_PID = "5151";
      orphanListings = 1;
      const repairStart = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(repairStart))).toBe(1);
      expect(orphanListings).toBe(0);
      expect(recordDuringReconcile).toBe(false);
      expect(fs.existsSync(recordPath(context))).toBe(false);
      // The next launch takes the full path again and records.
      const start = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
      expect(fs.existsSync(recordPath(context))).toBe(true);
    });

    test.each([
      ["a restarted proxy (new StartedAt)", { FAKE_PROXY_STARTED_AT: "2026-06-13T06:00:00.000Z" }],
      ["a new proxy process id", { FAKE_PROXY_PID: "5151" }],
      ["another daemon", { FAKE_DOCKER_DAEMON_ID: "other-daemon-id" }],
      ["a daemon with live-restore", { FAKE_DOCKER_LIVE_RESTORE: "1" }],
      ["a rebooted Docker VM", { FAKE_WARM_BOOT_ID: "99999999-2222-3333-4444-555555555555" }],
      ["a volume replaced under its name", { FAKE_VOLUME_CREATED_AT: "2026-06-13T09:00:00Z" }],
    ])("a warm launch runs the full validation after %s", async (_label, env) => {
      // The volume case needs a session named volume for the proof to bind.
      const context = launchContext("FAKE_VOLUME_CREATED_AT" in env);
      const io = createRuntimeIO();
      await warmedUp(context, io);
      Object.assign(process.env, env);
      const start = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
      expect(markerResets(io.calls.slice(start))).toBe(1);
    });

    test("fresh evidence that fails a validator takes the full path even when every recorded fact matches", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      // NET_RAW in the proxy's bounding set: the record cannot see it, the
      // re-run capability validator does.
      process.env.FAKE_WARM_CAPBND = "0000000000003000";
      const start = io.calls.length;
      await startRuntime(context, io, false, { launch: true });
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
    });

    test("the record binds the host_service members, and a member the effective policy lacks takes the full path", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      const record = JSON.parse(fs.readFileSync(recordPath(context), "utf8")) as { facts: { hostServiceMembers?: unknown } };
      expect(record.facts.hostServiceMembers).toEqual([]);
      // A kernel pair the effective policy does not approve: the re-run warm
      // topology refuses it, so the launch validates fully.
      process.env.FAKE_WARM_HOST_SERVICE_SET = proxyHostServiceSetJson([{ ip: "192.168.65.254", port: 5432 }]);
      const start = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
    });

    test("unreadable effective host services refuse the start before topology, and a readable generation recovers", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      effectiveHostServicesFault.failNext = Number.POSITIVE_INFINITY;
      try {
        const start = io.calls.length;
        expect((await startRuntime(context, io, false, { launch: true })).status).toBe(1);
        // Refused before the topology proof: no deny-probe helper ran and no
        // warm record was written.
        expect(denyProbeRuns(io.calls.slice(start))).toBe(0);
        expect(fs.existsSync(recordPath(context))).toBe(false);
        flushWarnings();
        expect(vi.mocked(console.error).mock.calls.flat().join("\n"))
          .toContain("effective host services could not be read: effective host-service generation payload is corrupt (injected); new authority was refused");
      } finally {
        effectiveHostServicesFault.failNext = 0;
      }
      // Reclaim: like any refused cold start, the proxy left without an
      // effective control-plane selection is recreated by `runfree rebuild`;
      // once the generation reads, that succeeds.
      vi.mocked(console.error).mockClear();
      const reclaimed = await startRuntime(context, io, true, {});
      flushWarnings();
      expect(reclaimed.status, vi.mocked(console.error).mock.calls.flat().join("\n")).toBe(0);
    });

    test("unreadable effective host services give no warm path; the launch validates fully", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      // Only the warm-proof input's read fails; the full path reads normally.
      effectiveHostServicesFault.failNext = 1;
      const callsBefore = effectiveHostServicesFault.calls;
      try {
        const start = io.calls.length;
        expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
        expect(effectiveHostServicesFault.failNext).toBe(0);
        expect(effectiveHostServicesFault.calls - callsBefore).toBeGreaterThan(1);
        expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
      } finally {
        effectiveHostServicesFault.failNext = 0;
      }
    });

    test("a batch that did not run as root takes the full path", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      process.env.FAKE_WARM_BATCH_UID = "1001";
      const start = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
    });

    test("an unreadable or foreign-shaped record takes the full path and is replaced", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      const valid = JSON.parse(fs.readFileSync(recordPath(context), "utf8")) as Record<string, unknown>;
      for (const contents of ["{not json", JSON.stringify({ ...valid, extra: 1 }), JSON.stringify({ ...valid, version: 3 })]) {
        fs.writeFileSync(recordPath(context), contents);
        const start = io.calls.length;
        expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
        expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
        expect(JSON.parse(fs.readFileSync(recordPath(context), "utf8")).version).toBe(2);
      }
    });

    test("a record older than the warm bound takes the full path", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      const record = JSON.parse(fs.readFileSync(recordPath(context), "utf8")) as Record<string, unknown>;
      fs.writeFileSync(recordPath(context), JSON.stringify({ ...record, writtenAt: new Date(Date.now() - 25 * 60 * 60 * 1000).toISOString() }));
      const start = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
    });

    test("a failed full validation leaves no record behind", async () => {
      const context = launchContext();
      let denyProbeEscapes = false;
      const io = createRuntimeIO({
        // One agent-position probe reaches the internet: a boundary failure.
        capture: (command, args) => (denyProbeEscapes && command === "docker" && args[0] === "run"
          && args.includes("io.runfree.helper-purpose=deny-probe") && args.join(" ").includes("RUNFREE_DENY_PROBE")
          ? captureResult(0, `${[0, 1, 2, 3, 4, 5, 6].map((index) => `RUNFREE_DENY_PROBE ${index} exit=0`).join("\n")}\n`)
          : undefined),
      });
      await warmedUp(context, io);
      // A changed proxy forces the full path, and that validation now fails.
      process.env.FAKE_PROXY_STARTED_AT = "2026-06-13T07:00:00.000Z";
      denyProbeEscapes = true;
      expect((await startRuntime(context, io, false, { launch: true })).status).not.toBe(0);
      expect(fs.existsSync(recordPath(context))).toBe(false);
    });

    test("a launch beside a lifecycle record whose owner is gone takes the full path", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      const desiredSessionAgent = readDesiredSessionAgentV2(context.project.paths.stateDir);
      const effectiveControlPlane = readEffectiveControlPlaneV2(context.project.paths.stateDir);
      if (!desiredSessionAgent || !effectiveControlPlane) throw new Error("warm-up did not publish the v2 selections");
      const allocated = createAllocatedSessionContainerRecordV2({
        sessionId: "rf-20260823-abcdef",
        displayName: "other-session",
        command: "codex",
        launch: createSessionLaunchTarget({
          path: "/usr/local/bin/codex",
          args: ["--dangerously-bypass-approvals-and-sandbox"],
          interactive: true,
          tty: true,
        }),
        sourceIp: "172.31.90.20",
        materialization: desiredSessionAgent.manifest,
        effectiveControlPlane: effectiveControlPlane.selection,
        hostPid: 99_999_999,
        createdAt: "2026-08-23T19:00:00.000Z",
        launchMode: "interactive",
      });
      const attached = transitionProvisioningRunningSessionContainerToAttachedV2(
        transitionBoundAllocatedSessionContainerToProvisioningRunningV2(
          bindAllocatedSessionContainerIdV2(allocated, "7".repeat(64)),
          {
            admittedAt: "2026-08-23T19:00:00.000Z",
            leaseGeneration: "8".repeat(32),
            leaseExpiresAt: "2026-08-23T19:05:00.000Z",
          },
        ),
      );
      writeSessionContainerRecordV2(context.project.paths.stateDir, {
        projectId: desiredSessionAgent.selection.projectId,
        composeProject: desiredSessionAgent.selection.composeProject,
      }, attached);
      const start = io.calls.length;
      vi.mocked(console.error).mockClear();
      expect((await startRuntime({ ...context, env: { ...context.env, RUNFREE_TIMINGS: "1" } }, io, false, { launch: true })).status).toBe(0);
      // The stable record matched, but the peer judgement cannot account for
      // a session whose owner is gone: the full path validates, and its
      // reconcile and restore handle the record.
      expect(vi.mocked(console.error).mock.calls.flat().map(String))
        .toContainEqual(expect.stringContaining("timing: validation:warm-peer miss:peer-owner-dead"));
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
    });
  });

  describe("warm launch beside live peers", () => {
    const peerEnvKeys = ["FAKE_PROXY_STARTED_AT", "FAKE_PROXY_PID", "FAKE_INTERNAL_PARTICIPANT_ROLE"] as const;
    const owners: Array<() => void> = [];
    afterEach(() => {
      for (const key of peerEnvKeys) delete process.env[key];
      for (const stop of owners.splice(0)) stop();
    });
    function launchContext(): RuntimeContext {
      const projectRoot = path.join(tmp, "project");
      const project = prepareProject(projectRoot);
      return {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin" },
        network: fixedNetwork,
      };
    }
    /** The same context with `RUNFREE_TIMINGS=1`, so startup reports its timing details. */
    const timed = (context: RuntimeContext): RuntimeContext => ({ ...context, env: { ...context.env, RUNFREE_TIMINGS: "1" } });
    const timings = (): string[] => vi.mocked(console.error).mock.calls.flat().map(String)
      .filter((line) => line.includes("timing: "))
      .map((line) => line.slice(line.indexOf("timing: ")));
    const timingsFor = (name: string): string[] => timings().filter((line) => line.startsWith(`timing: ${name} `));
    const recordPath = (context: RuntimeContext): string =>
      path.join(context.project.paths.stateDir, "runtime", "v2", "launch", "runtime-warm-proof.json");
    const denyProbeRuns = (calls: readonly RuntimeIoCall[]): number => calls.filter((call) => call.command === "docker"
      && call.args[0] === "run" && call.args.includes("io.runfree.helper-purpose=deny-probe")).length;
    const markerResets = (calls: readonly RuntimeIoCall[]): number => calls.filter((call) => call.command === "docker"
      && call.args[0] === "exec" && call.args.join(" ").includes("rm -f '/run/runfree-runtime-validation.json'")).length;
    const lockIsFree = (context: RuntimeContext): boolean => {
      const lock = tryAcquireProjectLifecycleLock(context);
      lock?.release();
      return lock !== undefined;
    };
    const peerRecordBytes = (context: RuntimeContext, peer: FakeLivePeer): string | undefined => {
      const file = sessionContainerRecordPath(context.project.paths.stateDir, peer.record.sessionId);
      return fs.existsSync(file) ? fs.readFileSync(file, "utf8") : undefined;
    };
    /**
     * A host process that owns a peer and can die on cue. It is a grandchild
     * whose own parent shell reaps it, so once killed it is gone at once
     * rather than a zombie this test process would only reap asynchronously.
     */
    async function spawnOwner(): Promise<number> {
      const shell = childProcess.spawn("/bin/sh", ["-c", "sleep 120 & owner=$!; echo $owner; wait $owner"], {
        stdio: ["ignore", "pipe", "ignore"],
      });
      const pid = await new Promise<number>((resolve, reject) => {
        shell.stdout?.once("data", (chunk) => resolve(Number(String(chunk).trim())));
        shell.once("error", reject);
      });
      owners.push(() => {
        try { process.kill(pid, "SIGKILL"); } catch { /* Already gone. */ }
        shell.kill("SIGKILL");
      });
      return pid;
    }

    /**
     * Admits one live peer into the fake world the way a launch would leave
     * it: an attached record owned by a live host process, its running
     * container rendered from the exact proof plan restore rebuilds, its
     * endpoint on the internal network, its session file, kernel member, and
     * ready IP assignment.
     */
    function installLivePeer(
      context: RuntimeContext,
      io: ReturnType<typeof createRuntimeIO>,
      options: { index?: number; ownerPid?: number; unknownOwner?: boolean } = {},
    ): FakeLivePeer {
      const stateDir = context.project.paths.stateDir;
      const desired = readDesiredSessionAgentV2(stateDir);
      const effective = readEffectiveControlPlaneV2(stateDir);
      if (!desired || !effective) throw new Error("the cold launch did not publish the v2 selections");
      const index = options.index ?? 0;
      const ownerPid = options.ownerPid ?? process.pid;
      const bootId = hostBootId(context.env);
      const processStart = hostProcessStart(ownerPid, context.env);
      const containerId = crypto.createHash("sha256").update(`fake-live-peer-${index}`).digest("hex");
      const allocated = createAllocatedSessionContainerRecordV2({
        sessionId: `rf-20261011-peer${String(index).padStart(2, "0")}x`,
        displayName: `peer-${index}`,
        command: "codex",
        launch: createSessionLaunchTarget({
          path: "/usr/local/bin/codex",
          args: ["--dangerously-bypass-approvals-and-sandbox"],
          interactive: true,
          tty: true,
        }),
        sourceIp: `172.31.90.${20 + index}`,
        materialization: desired.manifest,
        effectiveControlPlane: effective.selection,
        hostPid: ownerPid,
        ...(bootId ? { hostBootId: bootId } : {}),
        // Without its process start a live pid on this boot is not proof of
        // the owner either way: the owner reads as unknown.
        ...(processStart && !options.unknownOwner ? { hostProcessStart: processStart } : {}),
        createdAt: new Date().toISOString(),
        launchMode: "interactive",
      });
      const record = transitionProvisioningRunningSessionContainerToAttachedV2(
        transitionBoundAllocatedSessionContainerToProvisioningRunningV2(
          bindAllocatedSessionContainerIdV2(allocated, containerId),
          {
            admittedAt: new Date().toISOString(),
            leaseGeneration: "8".repeat(32),
            leaseExpiresAt: new Date(Date.now() + 5 * 60_000).toISOString(),
          },
        ),
      );
      const expectedProject = { projectId: desired.selection.projectId, composeProject: desired.selection.composeProject };
      writeSessionContainerRecordV2(stateDir, expectedProject, record);
      const plan = createRetainedSessionRebindProofPlan({
        stateDir,
        expectedProject,
        replacementRecord: record,
        candidateControlPlane: effective.selection,
        candidateMaterialization: effective.manifest,
        docker: createRuntimeAdapters(context, io).docker,
        lifecycleLock: { ownerToken: "fake-live-peer", assertHeld: () => undefined, release: () => undefined },
        runfreeVersion: RUNFREE_VERSION,
      });
      const [inspect] = JSON.parse(sessionContainerInspectJsonFixture(plan, { running: true })) as Array<Record<string, unknown>>;
      const endpointId = crypto.createHash("sha256").update(`fake-live-peer-endpoint-${index}`).digest("hex");
      const networks = (inspect.NetworkSettings as { Networks: Record<string, Record<string, unknown>> }).Networks;
      for (const network of Object.values(networks)) network.EndpointID = endpointId;
      const peer: FakeLivePeer = { record, inspect, endpointId };
      fakeLivePeers.push(peer);
      return peer;
    }

    /**
     * An MCP OAuth callback forwarder on the internal network, bound to
     * `peer`'s session id and to `boundContainerId` (the peer's own container
     * unless a test binds it elsewhere), shaped as the facility creates it.
     */
    function addCallbackForwarder(context: RuntimeContext, peer: FakeLivePeer, options: { id: string; boundContainerId?: string; address: string }): Record<string, unknown> {
      const projectId = projectHash(context.projectRoot);
      const composeProject = `runfree-${projectId}`;
      const hostPort = String(47100 + Number.parseInt(options.id.slice(0, 2), 16));
      const base = boundCallbackForwarder({
        composeProject,
        projectId,
        hostPort,
        containerId: options.id,
        sessionId: peer.record.sessionId,
        sessionContainerId: options.boundContainerId ?? peer.record.containerId,
        target: peer.record.sourceIp,
      }) as unknown as Record<string, unknown>;
      const settings = base.NetworkSettings as { Networks: Record<string, Record<string, unknown>> };
      const forwarder = {
        ...base,
        Image: `sha256:${crypto.createHash("sha256").update(INGRESS_FORWARDER_IMAGE).digest("hex")}`,
        NetworkSettings: {
          ...settings,
          Networks: {
            ...settings.Networks,
            [`${composeProject}_agent_internal`]: { IPAddress: options.address, EndpointID: options.id },
          },
        },
      };
      fakeCallbackForwarders.push(forwarder);
      return forwarder;
    }

    /** A cold launch, then a full-path launch that writes the warm-proof record. */
    async function warmedUp(context: RuntimeContext, io: ReturnType<typeof createRuntimeIO>): Promise<void> {
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(fs.existsSync(recordPath(context))).toBe(true);
    }

    test("a launch beside one fully accounted live peer skips the full validation and the restore", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      const peer = installLivePeer(context, io);
      const peerBytes = peerRecordBytes(context, peer);
      const start = io.calls.length;
      const warm = await startRuntime(timed(context), io, false, { launch: true, launchHandoff: true });
      if (warm.kind !== "ready") throw new Error("warm launch beside a peer failed");
      const handoff = takeLaunchHandoff(warm.preparedRuntime);
      try {
        const calls = io.calls.slice(start);
        expect(timingsFor("validation:warm-peer")).toEqual(["timing: validation:warm-peer match"]);
        // No deny-probe helper, no marker rewrite, no full validation span.
        expect(denyProbeRuns(calls)).toBe(0);
        expect(markerResets(calls)).toBe(0);
        expect(timingsFor("runtime-validation")).toEqual([]);
        // The startup reconcile still ran; the restore did not.
        expect(dockerCallsAfterWarmProof(calls).filter((call) => servedSetRead(call.args)).length).toBeGreaterThan(0);
        expect(timingsFor("startup:restore-sessions")).toEqual(["timing: startup:restore-sessions skipped warm-peer"]);
        // The handoff carries the reconcile's clean state, never the peer judgement.
        expect(handoff?.sessionState).toEqual({ kind: "reconciled", inventoryClean: true, reservedSourceIps: [peer.record.sourceIp] });
        expect(peerRecordBytes(context, peer)).toBe(peerBytes);
      } finally {
        handoff?.lifecycleLock.release();
      }
    });

    test("a proxy restart after the judgement refuses the launch; the retry validates fully and restores", async () => {
      const context = launchContext();
      let restartDuringReconcile = false;
      let judged = false;
      const io = createRuntimeIO({
        capture: (_command, args) => {
          // The first session-file read after the warm proof's observation is
          // the reconcile's: the peer judgement has already matched by then.
          if (restartDuringReconcile && warmProofInspect(args)) judged = true;
          if (restartDuringReconcile && judged && servedSetRead(args)) {
            restartDuringReconcile = false;
            process.env.FAKE_PROXY_STARTED_AT = "2026-06-13T06:00:00.000Z";
          }
          return undefined;
        },
      });
      await warmedUp(context, io);
      const peer = installLivePeer(context, io);
      const peerBytes = peerRecordBytes(context, peer);
      restartDuringReconcile = true;
      const start = io.calls.length;
      const refused = await startRuntime(timed(context), io, false, { launch: true, launchHandoff: true });
      expect(refused.status).toBe(1);
      expect(timingsFor("validation:warm-peer")).toEqual(["timing: validation:warm-peer match"]);
      expect(timingsFor("startup:restore-sessions")).toEqual([
        "timing: startup:restore-sessions refused the proxy restarted since the warm peer judgement",
      ]);
      expect(pendingWarningsForTest().map((event) => event.message).join("\n"))
        .toContain("the session state changed during a warm launch; retry the command to validate the runtime fully");
      // Refused before credential sync and before any handoff.
      expect(io.calls.slice(start).some((call) => call.method === "admin" && call.args.includes("--startup-convergence"))).toBe(false);
      expect(refused.kind === "ready").toBe(false);
      expect(lockIsFree(context)).toBe(true);
      expect(fs.existsSync(recordPath(context))).toBe(false);
      expect(peerRecordBytes(context, peer)).toBe(peerBytes);
      // The retry: no record, so a full validation, and the restore runs.
      vi.mocked(console.error).mockClear();
      const retryStart = io.calls.length;
      expect((await startRuntime(timed(context), io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(retryStart))).toBe(1);
      expect(timingsFor("startup:restore-sessions")).toHaveLength(1);
      expect(timingsFor("startup:restore-sessions")[0]).toMatch(/^timing: startup:restore-sessions [0-9.]+ms$/);
      expect(fs.existsSync(recordPath(context))).toBe(true);
      expect(peerRecordBytes(context, peer)).toBe(peerBytes);
    });

    test("a peer whose owner dies after the judgement is torn down by the reconcile, and the launch refuses", async () => {
      const context = launchContext();
      let killOwnerDuringReconcile: (() => void) | undefined;
      let judged = false;
      const io = createRuntimeIO({
        capture: (_command, args) => {
          // As above: the reconcile's read is the first after the warm proof's observation.
          if (killOwnerDuringReconcile && warmProofInspect(args)) judged = true;
          if (killOwnerDuringReconcile && judged && servedSetRead(args)) {
            killOwnerDuringReconcile();
            killOwnerDuringReconcile = undefined;
          }
          return undefined;
        },
      });
      await warmedUp(context, io);
      const ownerPid = await spawnOwner();
      const dying = installLivePeer(context, io, { index: 0, ownerPid });
      const surviving = installLivePeer(context, io, { index: 1 });
      const survivingBytes = peerRecordBytes(context, surviving);
      killOwnerDuringReconcile = () => {
        process.kill(ownerPid, "SIGKILL");
        // Wait until the host no longer reports the process as alive.
        const deadline = Date.now() + 5_000;
        while (Date.now() < deadline) {
          try {
            process.kill(ownerPid, 0);
          } catch {
            return;
          }
          childProcess.spawnSync(process.execPath, ["-e", ""], { stdio: "ignore" });
        }
      };
      const refused = await startRuntime(timed(context), io, false, { launch: true, launchHandoff: true });
      expect(refused.status).toBe(1);
      expect(timingsFor("validation:warm-peer")).toEqual(["timing: validation:warm-peer match"]);
      expect(pendingWarningsForTest().map((event) => event.message).join("\n"))
        .toContain("retry the command to validate the runtime fully");
      expect(fs.existsSync(recordPath(context))).toBe(false);
      // The reconcile ended the dead owner's session; the other peer is intact.
      expect(peerRecordBytes(context, dying)).toBeUndefined();
      expect(peerRecordBytes(context, surviving)).toBe(survivingBytes);
      expect(lockIsFree(context)).toBe(true);
    });

    test("concurrent launches beside a live peer each take the warm peer path in turn, and the peer stays intact", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      const peer = installLivePeer(context, io);
      const peerBytes = peerRecordBytes(context, peer);
      const start = io.calls.length;
      // The lifecycle lock serializes the two: each judges under its own hold.
      const [first, second] = await Promise.all([
        startRuntime(timed(context), io, false, { launch: true }),
        startRuntime(timed(context), io, false, { launch: true }),
      ]);
      expect(first.status).toBe(0);
      expect(second.status).toBe(0);
      expect(timingsFor("validation:warm-peer")).toEqual(["timing: validation:warm-peer match", "timing: validation:warm-peer match"]);
      expect(timingsFor("startup:restore-sessions")).toEqual([
        "timing: startup:restore-sessions skipped warm-peer",
        "timing: startup:restore-sessions skipped warm-peer",
      ]);
      expect(denyProbeRuns(io.calls.slice(start))).toBe(0);
      expect(peerRecordBytes(context, peer)).toBe(peerBytes);
      expect(fakeLivePeers).toContain(peer);
      expect(lockIsFree(context)).toBe(true);
    });

    test("a peer whose owner cannot be proved is a warm peer miss and is never torn down; the warm path returns once it ends", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      const unknown = installLivePeer(context, io, { unknownOwner: true });
      const unknownBytes = peerRecordBytes(context, unknown);
      const start = io.calls.length;
      expect((await startRuntime(timed(context), io, false, { launch: true })).status).toBe(0);
      expect(timingsFor("validation:warm-peer")).toEqual(["timing: validation:warm-peer miss:peer-owner-unknown"]);
      // The miss took the full path, whose reconcile reports the unknown
      // owner and leaves it alone: unknown is never dead.
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
      expect(peerRecordBytes(context, unknown)).toBe(unknownBytes);
      expect(fakeLivePeers).toContain(unknown);
      expect(io.calls.slice(start).some((call) => call.command === "docker" && call.args.includes(unknown.inspect.Id as string)
        && (call.args[0] === "rm" || call.args[1] === "rm" || call.args[1] === "stop"))).toBe(false);
      // An unreported owner is not a clean reconcile, so nothing is recorded.
      expect(fs.existsSync(recordPath(context))).toBe(false);
      // Reclaim: the session ends the ordinary way (record and container go);
      // the next launch validates fully and records, the one after is warm.
      fs.rmSync(sessionContainerRecordPath(context.project.paths.stateDir, unknown.record.sessionId));
      fakeLivePeers.splice(fakeLivePeers.indexOf(unknown), 1);
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(fs.existsSync(recordPath(context))).toBe(true);
      const warmStart = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(warmStart))).toBe(0);
    });

    test("a peer's own callback forwarder is accounted for; a replacement bound to a gone container is reclaimed only by the full path", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      const peer = installLivePeer(context, io);
      const peerBytes = peerRecordBytes(context, peer);
      addCallbackForwarder(context, peer, { id: "b1".repeat(32), address: "172.31.90.4" });
      expect((await startRuntime(timed(context), io, false, { launch: true })).status).toBe(0);
      expect(timingsFor("validation:warm-peer")).toEqual(["timing: validation:warm-peer match"]);
      // The forwarder is replaced by one bound to a container that no longer
      // runs: it routes to no live owner. The stable topology refuses it
      // before any peer judgement, and nothing on the warm path removes it.
      fakeCallbackForwarders.length = 0;
      const replacement = addCallbackForwarder(context, peer, { id: "b2".repeat(32), boundContainerId: "d".repeat(64), address: "172.31.90.5" });
      vi.mocked(console.error).mockClear();
      const start = io.calls.length;
      const replaced = await startRuntime(timed(context), io, false, { launch: true });
      expect(replaced.status).toBe(0);
      expect(timingsFor("validation:warm-proof")[0]).toBe("timing: validation:warm-proof mismatch:topology");
      expect(timingsFor("validation:warm-peer")).toEqual([]);
      const calls = io.calls.slice(start).filter((call) => call.command === "docker");
      const removal = calls.findIndex((call) => (call.args[0] === "rm" || call.args[1] === "rm") && call.args.includes(replacement.Id as string));
      const denyProbe = calls.findIndex((call) => call.args[0] === "run" && call.args.includes("io.runfree.helper-purpose=deny-probe"));
      // Reclaimed by the full validation's topology retry, after the warm
      // proof missed: the removal follows the batch, never precedes it.
      expect(removal).toBeGreaterThan(calls.findIndex((call) => warmProofBatch(call.args)));
      expect(denyProbe).toBeGreaterThan(-1);
      expect(fakeCallbackForwarders).toEqual([]);
      expect(peerRecordBytes(context, peer)).toBe(peerBytes);
      expect(fakeLivePeers).toContain(peer);
      // Retry: that full path recorded, so the next launch beside the peer is warm.
      vi.mocked(console.error).mockClear();
      expect((await startRuntime(timed(context), io, false, { launch: true })).status).toBe(0);
      expect(timingsFor("validation:warm-peer")).toEqual(["timing: validation:warm-peer match"]);
    });

    test("a peer's session file renewed between the judgement and the reconcile still takes the warm peer path", async () => {
      const context = launchContext();
      let renew = false;
      let judged = false;
      let renewed = 0;
      const io = createRuntimeIO({
        capture: (_command, args) => {
          if (renew && warmProofInspect(args)) judged = true;
          if (!renew || !judged || !servedSetRead(args)) return undefined;
          // The peer's heartbeat rewrote its file: a new lease end. File bytes
          // are not bound, so this is the same accounted peer.
          renewed += 1;
          return captureResult(0, `${JSON.stringify(fakePeerSessionFiles().map((file) => ({
            ...(file as Record<string, unknown>),
            aliveUntil: new Date(Date.now() + 5 * 60_000).toISOString(),
          })))}\n`);
        },
      });
      await warmedUp(context, io);
      const peer = installLivePeer(context, io);
      renew = true;
      const warm = await startRuntime(timed(context), io, false, { launch: true, launchHandoff: true });
      if (warm.kind !== "ready") throw new Error("warm launch beside a renewing peer failed");
      const handoff = takeLaunchHandoff(warm.preparedRuntime);
      try {
        expect(renewed).toBeGreaterThan(0);
        expect(timingsFor("validation:warm-peer")).toEqual(["timing: validation:warm-peer match"]);
        expect(timingsFor("startup:restore-sessions")).toEqual(["timing: startup:restore-sessions skipped warm-peer"]);
        expect(handoff?.sessionState).toEqual({ kind: "reconciled", inventoryClean: true, reservedSourceIps: [peer.record.sourceIp] });
      } finally {
        handoff?.lifecycleLock.release();
      }
    });

    test("a proxy restart during the full validation records nothing", async () => {
      const context = launchContext();
      let active = false;
      let flipped = false;
      const io = createRuntimeIO({
        capture: (_command, args) => {
          // The deny probe runs inside the topology proof: after the
          // validation read the proxy start it proves, before the
          // eligibility publication reads it again.
          if (active && !flipped && args[0] === "run" && args.includes("io.runfree.helper-purpose=deny-probe")) {
            flipped = true;
            process.env.FAKE_PROXY_STARTED_AT = "2026-06-13T09:00:00.000Z";
          }
          return undefined;
        },
      });
      await warmedUp(context, io);
      // Full path: a new proxy pid is a warm mismatch.
      process.env.FAKE_PROXY_PID = "5151";
      vi.mocked(console.error).mockClear();
      const start = io.calls.length;
      active = true;
      expect((await startRuntime(timed(context), io, false, { launch: true })).status).toBe(0);
      expect(flipped).toBe(true);
      expect(timingsFor("validation:warm-proof")).toContain("timing: validation:warm-proof not-recorded");
      // Refused before any record observation: the only warm batch is the launch's own check.
      expect(io.calls.slice(start).filter((call) => call.command === "docker" && warmProofBatch(call.args))).toHaveLength(1);
      expect(fs.existsSync(recordPath(context))).toBe(false);
      // The next launch validates fully against the restarted proxy and records.
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(fs.existsSync(recordPath(context))).toBe(true);
    });

    test("a proxy restart between the validation's eligibility and the restore records nothing", async () => {
      const context = launchContext();
      let active = false;
      let armed = false;
      let flipped = false;
      const io = createRuntimeIO({
        capture: (_command, args) => {
          // Armed by the judged launch's full validation deny probe; the
          // first session-file read after it is the reconcile's, which follows
          // the eligibility publication's proxy observation and precedes the
          // restore's.
          if (active && !flipped && args[0] === "run" && args.includes("io.runfree.helper-purpose=deny-probe")) armed = true;
          if (armed && !flipped && servedSetRead(args)) {
            flipped = true;
            process.env.FAKE_PROXY_STARTED_AT = "2026-06-13T08:00:00.000Z";
          }
          return undefined;
        },
      });
      await warmedUp(context, io);
      installLivePeer(context, io);
      // Full path: a new proxy pid is a warm mismatch.
      process.env.FAKE_PROXY_PID = "5151";
      vi.mocked(console.error).mockClear();
      const start = io.calls.length;
      active = true;
      expect((await startRuntime(timed(context), io, false, { launch: true })).status).toBe(0);
      expect(flipped).toBe(true);
      expect(timingsFor("startup:restore-sessions")[0]).toMatch(/^timing: startup:restore-sessions [0-9.]+ms$/);
      expect(timingsFor("validation:warm-proof")).toContain("timing: validation:warm-proof not-recorded");
      // Short-circuited before any record observation: the only warm batch
      // is the launch's own check.
      expect(io.calls.slice(start).filter((call) => call.command === "docker" && warmProofBatch(call.args))).toHaveLength(1);
      expect(fs.existsSync(recordPath(context))).toBe(false);
      // The next launch validates fully against the restarted proxy and records.
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(fs.existsSync(recordPath(context))).toBe(true);
    });

    test("a v1 warm-proof record is a clean miss: the full path writes v2, and the next launches match empty and beside a peer", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      const v2 = JSON.parse(fs.readFileSync(recordPath(context), "utf8")) as { version: number; facts: Record<string, unknown>; writtenAt: string };
      expect(v2.version).toBe(2);
      const { fixedParticipants: _fixed, ...v1Facts } = v2.facts;
      fs.writeFileSync(recordPath(context), JSON.stringify({
        version: 1,
        facts: { ...v1Facts, participants: [{ id: FAKE_PROXY_CONTAINER_ID, ipv4: `${fixedNetwork.proxyIp}/24`, endpointId: "endpoint" }] },
        writtenAt: v2.writtenAt,
      }));
      const fullStart = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(fullStart))).toBe(1);
      expect(JSON.parse(fs.readFileSync(recordPath(context), "utf8")).version).toBe(2);
      const emptyStart = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(emptyStart))).toBe(0);
      installLivePeer(context, io);
      const peerStart = io.calls.length;
      expect((await startRuntime(timed(context), io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(peerStart))).toBe(0);
      expect(timingsFor("validation:warm-peer")).toEqual(["timing: validation:warm-peer match"]);
    });

    test("a full-path launch whose restore fails leaves no warm-proof record", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      installLivePeer(context, io);
      // Full path: a new proxy pid is a warm mismatch; the restore's per-session proof then fails.
      process.env.FAKE_PROXY_PID = "5151";
      sessionProofSeam.beforeValidate = () => {
        sessionProofSeam.beforeValidate = undefined;
        throw new Error("session container proof failed (injected)");
      };
      await expect(startRuntime(context, io, false, { launch: true })).rejects.toThrow("session container proof failed (injected)");
      expect(fs.existsSync(recordPath(context))).toBe(false);
      expect(lockIsFree(context)).toBe(true);
      // Reclamation: the next launch validates fully, restores, and records.
      const start = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
      expect(fs.existsSync(recordPath(context))).toBe(true);
    });

    test("a proxy restart between the restore and the record write records nothing", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      installLivePeer(context, io);
      process.env.FAKE_PROXY_PID = "5151";
      // The restore published eligibility against the proxy start it observed;
      // the proxy restarts in place while the restore proves the peer.
      sessionProofSeam.beforeValidate = () => {
        sessionProofSeam.beforeValidate = undefined;
        process.env.FAKE_PROXY_STARTED_AT = "2026-06-13T07:00:00.000Z";
      };
      expect((await startRuntime(timed(context), io, false, { launch: true })).status).toBe(0);
      expect(timingsFor("startup:restore-sessions")[0]).toMatch(/^timing: startup:restore-sessions [0-9.]+ms$/);
      expect(timingsFor("validation:warm-proof")).toContain("timing: validation:warm-proof not-recorded");
      expect(fs.existsSync(recordPath(context))).toBe(false);
      // The next launch validates fully against the restarted proxy and records.
      const start = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
      expect(fs.existsSync(recordPath(context))).toBe(true);
    });

    test("no warm-proof record is written while an ephemeral helper is on the internal network", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      process.env.FAKE_INTERNAL_PARTICIPANT_ROLE = "ephemeral-helper";
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(fs.existsSync(recordPath(context))).toBe(false);
      const start = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
      expect(fs.existsSync(recordPath(context))).toBe(false);
      // Reclamation: once the helper is gone, the full path records again.
      delete process.env.FAKE_INTERNAL_PARTICIPANT_ROLE;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(fs.existsSync(recordPath(context))).toBe(true);
    });

    test("an ephemeral helper attached after the record was written is a warm-proof mismatch, never a warm-empty launch", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      process.env.FAKE_INTERNAL_PARTICIPANT_ROLE = "ephemeral-helper";
      const start = io.calls.length;
      const launched = await startRuntime(timed(context), io, false, { launch: true, launchHandoff: true });
      if (launched.kind !== "ready") throw new Error("the launch beside a helper failed");
      takeLaunchHandoff(launched.preparedRuntime)?.lifecycleLock.release();
      expect(timingsFor("validation:warm-proof")[0]).toBe("timing: validation:warm-proof mismatch:fixedParticipants");
      // Not warm, so the warm-empty check (which would block it as
      // non-ingress-participant) is never reached.
      expect(timingsFor("startup:warm-empty")).toEqual([]);
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
      expect(fs.existsSync(recordPath(context))).toBe(false);
    });

    test("runfree up beside a live peer validates fully and restores without asking the warm proof", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      await warmedUp(context, io);
      installLivePeer(context, io);
      const start = io.calls.length;
      expect((await startRuntime(timed(context), io, false, {})).status).toBe(0);
      expect(denyProbeRuns(io.calls.slice(start))).toBe(1);
      expect(timingsFor("validation:warm-proof-check")).toEqual([]);
      expect(timingsFor("validation:warm-peer")).toEqual([]);
      expect(timingsFor("startup:restore-sessions")[0]).toMatch(/^timing: startup:restore-sessions [0-9.]+ms$/);
    });

    test("a warm peer launch that held the lock past the handoff span releases it and hands nothing off", async () => {
      const context = launchContext();
      const realNow = performance.now.bind(performance);
      let skew = 0;
      let skewNext = false;
      const clock = vi.spyOn(performance, "now").mockImplementation(() => realNow() + skew);
      const io = createRuntimeIO({
        admin: async (args) => {
          if (skewNext && args.includes("--startup-convergence")) skew += LAUNCH_HANDOFF_STARTUP_SPAN_MAX_MS + 1;
          return 0;
        },
      });
      try {
        await warmedUp(context, io);
        installLivePeer(context, io);
        skewNext = true;
        const warm = await startRuntime(timed(context), io, false, { launch: true, launchHandoff: true });
        if (warm.kind !== "ready") throw new Error("warm launch beside a peer failed");
        expect(timingsFor("validation:warm-peer")).toEqual(["timing: validation:warm-peer match"]);
        expect(takeLaunchHandoff(warm.preparedRuntime)).toBeUndefined();
        expect(takeLaunchHandoffDeclined(warm.preparedRuntime)).toBe(true);
        expect(lockIsFree(context)).toBe(true);
      } finally {
        clock.mockRestore();
      }
    });
  });

  describe("host-service re-check and registry refresh at launch (design \"Policy shape\", Re-check, SR13; HS7)", () => {
    // The live firewall's kernel `host_service` set the full validation
    // batch reports: it must match the effective policy's approved host
    // services (gateway 192.168.65.254, the fixed fake gateway IP) or
    // topology validation itself refuses the launch for an unrelated reason.
    const idbHostServiceSet = [{ ip: "192.168.65.254", port: 10882 }];

    function launchContext(): RuntimeContext {
      const projectRoot = path.join(tmp, "project");
      const project = prepareProjectWithHostServices(projectRoot, { idb: { target: "host-loopback", port: 10882 } });
      return {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin", XDG_STATE_HOME: path.join(tmp, "xdg-state") },
        network: fixedNetwork,
      };
    }

    beforeEach(() => {
      hostServiceRecheckEvents.events = [];
    });

    test("a launch emits the same live-owner warning status reports, and never fails because of it", async () => {
      const context = launchContext();
      const io = createRuntimeIO({ hostServiceSet: idbHostServiceSet });

      // No darwin stub: the live-owner probe is unavailable on this
      // platform, exactly like a status check would see.
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      flushWarnings();
      const errOutput = vi.mocked(console.error).mock.calls.flat().join("\n");
      expect(errOutput).toContain("runfree warning:");
      expect(errOutput).toContain("host service idb (127.0.0.1:10882):");
    });

    test("a launch says when the proxy withholds the host-service gateway, with the reclaim", async () => {
      // Before, a withheld gateway was visible only in `runfree status`: the
      // launch went green and the agent's host-service connections failed.
      const context = launchContext();
      // With the gateway withheld the kernel holds no host-service pairs, so
      // topology validation passes and the launch is green: the silent case.
      const io = createRuntimeIO({ hostServiceSet: [] });
      process.env.FAKE_HOST_SERVICE_GATEWAY_UNAVAILABLE = "gateway address changed";
      try {
        expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      } finally {
        delete process.env.FAKE_HOST_SERVICE_GATEWAY_UNAVAILABLE;
      }
      flushWarnings();
      const errOutput = vi.mocked(console.error).mock.calls.flat().join("\n");
      expect(errOutput).toContain("host services are approved but the proxy withholds their gateway: gateway address changed");
      expect(errOutput).toContain("runfree rebuild");
    });

    test("a launch refreshes the host-global port registry with the effective ports", async () => {
      const context = launchContext();
      const io = createRuntimeIO({ hostServiceSet: idbHostServiceSet });

      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const registry = readHostServicePortRegistry(context.env ?? {});
      if (!registry.ok) throw new Error(registry.reason);
      expect(registry.owners.get(10882)?.[0]?.projectId).toBe(projectHash(context.projectRoot));
    });

    test("the live-owner probe never runs under the project lifecycle lock", async () => {
      const context = launchContext();
      const io = createRuntimeIO({ hostServiceSet: idbHostServiceSet });

      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      // Control preparation takes and releases the project lifecycle lock
      // transiently for its own control-plane selection, before the probe
      // runs; the launch's own long-held lock (guarding Docker/session
      // admission) is always the *last* lock acquisition of a plain cold
      // launch. The probe must complete before that one.
      expect(hostServiceRecheckEvents.events).toContain("probe");
      expect(hostServiceRecheckEvents.events).toContain("lock");
      expect(hostServiceRecheckEvents.events.indexOf("probe"))
        .toBeLessThan(hostServiceRecheckEvents.events.lastIndexOf("lock"));
    });

    describe("F29: one batched listener observation per launch, not one lsof call per service", () => {
      const platformDescriptor = Object.getOwnPropertyDescriptor(process, "platform") as PropertyDescriptor;
      afterEach(() => {
        Object.defineProperty(process, "platform", platformDescriptor);
      });

      const lsofCalls = (io: { calls: RuntimeIoCall[] }): RuntimeIoCall[] => io.calls
        .filter((call) => call.method === "capture" && call.command === "/usr/sbin/lsof");
      // The published-port check's `docker ps --format {{.Ports}}` reads.
      const publishedPortReads = (io: { calls: RuntimeIoCall[] }): RuntimeIoCall[] => io.calls
        .filter((call) => call.method === "capture" && call.command === "docker" && call.args[0] === "ps"
          && call.args.includes("{{.Ports}}"));

      test("zero approved host services makes zero live-owner probe calls", async () => {
        Object.defineProperty(process, "platform", { value: "darwin" });
        const projectRoot = path.join(tmp, "project");
        const context: RuntimeContext = {
          projectRoot,
          project: prepareProject(projectRoot),
          runtimeRoot: path.join(tmp, "runtime"),
          env: { PATH: "/fake-bin", XDG_STATE_HOME: path.join(tmp, "xdg-state") },
          network: fixedNetwork,
        };
        const io = createRuntimeIO();

        expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
        expect(lsofCalls(io)).toHaveLength(0);
        // Nor any published-port read (C4).
        expect(publishedPortReads(io)).toHaveLength(0);
      });

      // Ports and process names for `count` approved host services, built the
      // same way regardless of count, so 1 and 10 exercise the identical
      // shape the brief's "1/10 services each make one [call]" names.
      const hostServicesOfSize = (count: number): Record<string, { target: "host-loopback"; port: number }> => Object.fromEntries(
        Array.from({ length: count }, (_unused, index) => [`svc${index}`, { target: "host-loopback" as const, port: 10882 + index }]),
      );
      const hostServiceSetOfSize = (count: number): Array<{ ip: string; port: number }> => Array.from(
        { length: count },
        (_unused, index) => ({ ip: "192.168.65.254", port: 10882 + index }),
      );
      const lsofStdoutFor = (count: number): string => Array.from(
        { length: count },
        (_unused, index) => `p${4000 + index}\ncservice_${index}\nf7\nn127.0.0.1:${10882 + index}\n`,
      ).join("");

      test.each([1, 10])("%i approved host service(s) still make exactly one live-owner probe call", async (count) => {
        Object.defineProperty(process, "platform", { value: "darwin" });
        const projectRoot = path.join(tmp, "project");
        const context: RuntimeContext = {
          projectRoot,
          project: prepareProjectWithHostServices(projectRoot, hostServicesOfSize(count)),
          runtimeRoot: path.join(tmp, "runtime"),
          env: { PATH: "/fake-bin", XDG_STATE_HOME: path.join(tmp, "xdg-state") },
          network: fixedNetwork,
        };
        const io = createRuntimeIO({
          hostServiceSet: hostServiceSetOfSize(count),
          capture: (command) => (command === "/usr/sbin/lsof" ? captureResult(0, lsofStdoutFor(count)) : undefined),
        });

        const result = await startRuntime(context, io, false, { launch: true });
        flushWarnings();
        expect(result.status, vi.mocked(console.error).mock.calls.flat().join("\n")).toBe(0);
        expect(lsofCalls(io)).toHaveLength(1);
        // And exactly one published-port read (C4).
        expect(publishedPortReads(io)).toHaveLength(1);
      });

      // Regression (Linux commit 4, C1): a container that publishes the
      // approved port after `add` is named at launch, whatever the listener
      // check sees of its host socket; a failed `docker ps` is one warning.
      // Neither changes the launch result.
      test.each([
        ["no visible listener", captureResult(1, ""), "0.0.0.0:10882->80/tcp\n", "host service idb (127.0.0.1:10882): published by a container (docker ps)"],
        ["a visible listener", captureResult(0, "p4242\ncidb_companion\nf7\nn127.0.0.1:10882\n"), "127.0.0.1:10882->80/tcp\n",
          "host service idb (127.0.0.1:10882): published by a container (docker ps)"],
        ["a failed docker ps", captureResult(0, "p4242\ncidb_companion\nf7\nn127.0.0.1:10882\n"), undefined,
          "host services: container-published ports were not checked: docker ps exited with status 1"],
      ])("a launch beside %s warns from its one docker ps read and still succeeds", async (_label, lsof, ports, warning) => {
        Object.defineProperty(process, "platform", { value: "darwin" });
        const context = launchContext();
        const io = createRuntimeIO({
          hostServiceSet: idbHostServiceSet,
          capture: (command, args) => {
            if (command === "/usr/sbin/lsof") return lsof;
            if (command === "docker" && args[0] === "ps" && args.includes("{{.Ports}}")) {
              return ports === undefined ? captureResult(1, "", "Cannot connect to the Docker daemon") : captureResult(0, ports);
            }
            return undefined;
          },
        });

        const result = await startRuntime(context, io, false, { launch: true });
        flushWarnings();
        const errOutput = vi.mocked(console.error).mock.calls.flat().join("\n");
        expect(result.status, errOutput).toBe(0);
        expect(errOutput).toContain(warning);
        expect(publishedPortReads(io)).toHaveLength(1);
      });
    });

    // A host-service activation (`host-service add`) selects a new effective
    // policy generation only. The session template renders the approved host
    // services, so the plan built from that generation carries a new session
    // agent generation, which only a startup selects as the desired session
    // agent. A production launch runs that startup, so the service appears in
    // the next session while live sessions keep their materialization.
    function hostServiceActivationContext(): RuntimeContext {
      const projectRoot = path.join(tmp, "project");
      return {
        projectRoot,
        project: prepareProject(projectRoot),
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin", XDG_STATE_HOME: path.join(tmp, "xdg-state") },
        network: fixedNetwork,
      };
    }
    function activateHostService(context: RuntimeContext): void {
      fs.writeFileSync(context.project.paths.policyPath, `${JSON.stringify({
        version: 2, hosts: ["api.github.com"], hostServices: { idb: { target: "host-loopback", port: 10882 } },
      }, null, 2)}\n`);
      approveAndPublishEffectiveControlsForTest(context.projectRoot, context.project);
    }

    test("a launch after a host-service activation selects the session agent that renders the service", async () => {
      const context = hostServiceActivationContext();
      const overrides: { hostServiceSet: Array<{ ip: string; port: number }> } = { hostServiceSet: [] };
      const io = createRuntimeIO(overrides);
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      const before = readDesiredSessionAgentV2(context.project.paths.stateDir);
      activateHostService(context);
      overrides.hostServiceSet = idbHostServiceSet;
      const launched = await startRuntime(context, io, false, { launch: true, launchHandoff: true });
      flushWarnings();
      expect(launched.status, vi.mocked(console.error).mock.calls.flat().join("\n")).toBe(0);
      if (launched.kind === "ready") disposeLaunchHandoff(launched.preparedRuntime);
      const desired = readDesiredSessionAgentV2(context.project.paths.stateDir);
      if (!before || !desired) throw new Error("no desired session agent was selected");
      expect(desired.manifest.generation.sessionAgentGenerationDigest)
        .not.toBe(before.manifest.generation.sessionAgentGenerationDigest);
      expect(readSessionAgentTemplateArtifactV2(context.project.paths.stateDir, desired.manifest)).toContain("idb:10882");
    });

    // The live crash runner and admission matrix mint a prepared runtime from a
    // plan rebuilt from current inputs, with no startup. After an activation
    // that plan names an unselected session agent: the refusal names that
    // family, and the startup a production launch runs (here `up`) clears it.
    test("a plan rebuilt after a host-service activation is refused by family until a startup selects it", async () => {
      const context = hostServiceActivationContext();
      const overrides: { hostServiceSet: Array<{ ip: string; port: number }> } = { hostServiceSet: [] };
      const io = createRuntimeIO(overrides);
      const mintFromCurrentInputs = () => {
        const activePlan = activeRuntimePlanFromContext(generatedRuntimeContextIfAvailable(context));
        const contract = createRuntimeSecurityContract(activePlan);
        const validation = runtimeValidationMarkerStatus(runtimeContextFromActivePlan(activePlan), io,
          { contractHash: contract.contractHash });
        if (!validation.proof || validation.issue) throw new Error(`no validation proof: ${validation.issue ?? "missing"}`);
        return mintPreparedRuntime({ plan: activePlan, validationProof: validation.proof });
      };
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      expect(preparedRuntimeProxyId(mintFromCurrentInputs())).toBe(FAKE_PROXY_CONTAINER_ID);
      activateHostService(context);
      overrides.hostServiceSet = idbHostServiceSet;
      expect(mintFromCurrentInputs).toThrow(
        "prepared runtime plan does not match its durable desired session-agent selection",
      );
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      expect(preparedRuntimeProxyId(mintFromCurrentInputs())).toBe(FAKE_PROXY_CONTAINER_ID);
    });

    // Controller ruling R15: a project that never used host services must
    // not take the host-global registry lock on every launch. Proven
    // behaviorally (not by spying on the write function): neither the
    // registry file nor its lock directory may exist on disk afterward.
    test("a project with no host services and no existing registry row makes no registry write and takes no lock", async () => {
      const projectRoot = path.join(tmp, "project");
      const project = prepareProject(projectRoot);
      const context = {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin", XDG_STATE_HOME: path.join(tmp, "xdg-state") },
        network: fixedNetwork,
      } satisfies RuntimeContext;
      const io = createRuntimeIO();

      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);

      const registryStateRoot = path.join(context.env.XDG_STATE_HOME, "runfree");
      expect(fs.existsSync(path.join(registryStateRoot, "host-service-ports.json"))).toBe(false);
      expect(fs.existsSync(path.join(registryStateRoot, "host-service-ports.lock"))).toBe(false);
    });

    // The other half of R15's "or": a project with no *effective* host
    // services but a stale registry row (left behind, for example, by
    // removing `hostServices` outside `host-service remove`) must still get
    // the write that prunes it.
    test("a project with no host services but a stale registry row still gets pruned", async () => {
      const projectRoot = path.join(tmp, "project");
      const project = prepareProject(projectRoot);
      const context = {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin", XDG_STATE_HOME: path.join(tmp, "xdg-state") },
        network: fixedNetwork,
      } satisfies RuntimeContext;
      const projectId = projectHash(projectRoot);
      await recordProjectHostServicePorts(context.env, { id: projectId, root: projectRoot }, [10882]);
      const io = createRuntimeIO();

      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);

      const registry = readHostServicePortRegistry(context.env);
      if (!registry.ok) throw new Error(registry.reason);
      expect(registry.owners.has(10882)).toBe(false);
    });
  });

  describe("host-service port registry pruning at destroy (design \"Policy shape\", HS7)", () => {
    test("destroy prunes the project's host-service port registry row", async () => {
      const projectRoot = path.join(tmp, "project");
      const project = prepareProjectWithHostServices(projectRoot, { idb: { target: "host-loopback", port: 10882 } });
      const context = {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin", XDG_STATE_HOME: path.join(tmp, "xdg-state") },
        network: fixedNetwork,
      } satisfies RuntimeContext;
      const projectId = projectHash(projectRoot);
      await recordProjectHostServicePorts(context.env, { id: projectId, root: projectRoot }, [10882]);
      const before = readHostServicePortRegistry(context.env);
      if (!before.ok) throw new Error(before.reason);
      expect(before.owners.get(10882)?.[0]?.projectId).toBe(projectId);

      const io = createRuntimeIO();
      await destroyRuntime(context, io);

      const after = readHostServicePortRegistry(context.env);
      if (!after.ok) throw new Error(after.reason);
      expect(after.owners.has(10882)).toBe(false);
    });

    test("up enables the Engine relay profile only on Engine; destroy always enables it so no relay survives (C6)", async () => {
      const projectRoot = path.join(tmp, "project");
      const project = prepareProject(projectRoot);
      const context = {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin", XDG_STATE_HOME: path.join(tmp, "xdg-state"), COMPOSE_PROFILES: "user-profile" },
        network: fixedNetwork,
      } satisfies RuntimeContext;
      const io = createRuntimeIO();
      backendDetections.count = 0;
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      // One backend detection for the whole start (C5).
      expect(backendDetections.count).toBe(1);
      // The fake daemon is not this host's Engine: no relay, and the user's
      // own COMPOSE_PROFILES never leaks into the runtime's Compose.
      expect(composeUpCall(io)?.env?.COMPOSE_PROFILES).toBe("");

      await destroyRuntime(context, io);
      const down = io.calls.find((call) => call.method === "run" && call.command === "docker"
        && call.args[0] === "compose" && call.args.includes("down"));
      expect(down?.env?.COMPOSE_PROFILES).toBe("host-relay");
    });

    // REVIEW-1 #5 and LEAD-NOTES-1: on a local Engine the relay is created by
    // `up`, survives every later lifecycle step that is not teardown (the
    // stale-network repair once removed it, because it is on the host network
    // by design), is proved cold and warm, and is gone after destroy. The fake
    // daemon keeps a container inventory the Compose calls change exactly as
    // their COMPOSE_PROFILES allow, and the assertions read that inventory.
    // `options.project` prepares the project (default: no host services);
    // `options.capture` answers first, for the reads a test adds.
    function localEngineRelayFixture(options: {
      project?: (projectRoot: string) => RuntimeContext["project"];
      capture?: (command: string, args: readonly string[]) => CaptureResult | undefined;
      hostServiceSet?: ReadonlyArray<{ ip: string; port: number }>;
    } = {}) {
      const projectRoot = path.join(tmp, "project");
      const project = (options.project ?? prepareProject)(projectRoot);
      const context = {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin", XDG_STATE_HOME: path.join(tmp, "xdg-state"), DOCKER_HOST: "unix:///var/run/docker.sock", COMPOSE_PROFILES: "user-profile" },
        network: fixedNetwork,
      } satisfies RuntimeContext;
      const relayId = "7".repeat(64);
      const inventory = { relay: false, relayRemovals: 0 };
      let composeEnv: NodeJS.ProcessEnv = {};
      const profilesOf = (env: NodeJS.ProcessEnv | undefined): string[] => (env?.COMPOSE_PROFILES ?? "").split(",").filter(Boolean);
      const relayLookup = (args: readonly string[]): boolean => args[0] === "ps"
        && args.includes("label=com.docker.compose.service=host_relay");
      const relayInspect = (proxy: Record<string, unknown>): Record<string, unknown> => ({
        Id: relayId,
        Name: `/${composeEnv.RUNFREE_COMPOSE_PROJECT_NAME}-host-relay`,
        Image: proxy.Image,
        State: { Running: true, Status: "running" },
        Config: {
          User: "65534:65534",
          Entrypoint: (proxy.Config as Record<string, unknown> | undefined)?.Entrypoint,
          Cmd: ["node", "/app/proxy/host-relay.js"],
          Env: [
            "PATH=/usr/local/bin:/usr/bin:/bin",
            "RUNFREE_EFFECTIVE_PROXY_ROOT=/app/runfree-effective",
            `RUNFREE_PROXY_IP=${composeEnv.RUNFREE_PROXY_IP}`,
            `RUNFREE_SUBNET=${composeEnv.RUNFREE_SUBNET}`,
            `RUNFREE_PROXY_EGRESS_IP=${composeEnv.RUNFREE_PROXY_EGRESS_IP}`,
            `RUNFREE_PROXY_EGRESS_SUBNET=${composeEnv.RUNFREE_PROXY_EGRESS_SUBNET}`,
            `RUNFREE_PROXY_EGRESS_GATEWAY=${composeEnv.RUNFREE_PROXY_EGRESS_GATEWAY}`,
          ],
          Labels: {
            "io.runfree.project-id": composeEnv.RUNFREE_PROJECT_ID,
            "io.runfree.compose-project": composeEnv.RUNFREE_COMPOSE_PROJECT_NAME,
            "io.runfree.digest-schema": "1",
            "io.runfree.managed": "true",
            "io.runfree.container-role": "host-relay",
            "io.runfree.lifecycle-owner": "compose",
            "io.runfree.label-schema": "1",
            "io.runfree.proxy-image-input-digest": composeEnv.RUNFREE_PROXY_IMAGE_INPUT_DIGEST,
            "io.runfree.topology-digest": composeEnv.RUNFREE_TOPOLOGY_DIGEST,
            "io.runfree.version": composeEnv.RUNFREE_VERSION,
            "com.docker.compose.project": composeEnv.RUNFREE_COMPOSE_PROJECT_NAME,
            "com.docker.compose.service": "host_relay",
          },
        },
        HostConfig: {
          NetworkMode: "host",
          Privileged: false,
          CapAdd: null,
          CapDrop: ["ALL"],
          ReadonlyRootfs: true,
          SecurityOpt: ["no-new-privileges:true"],
          PidsLimit: 64,
          PortBindings: {},
          ExtraHosts: ["gateway.runfree.internal:host-gateway"],
        },
        Mounts: [{ Type: "bind", Source: composeEnv.RUNFREE_EFFECTIVE_PROXY_DIR, Destination: "/app/runfree-effective", RW: false }],
        NetworkSettings: { Networks: { host: {} } },
      });
      const io: ReturnType<typeof createRuntimeIO> = createRuntimeIO({
        // The Compose set listing names the relay while it exists.
        extraComposeContainers: () => (inventory.relay ? [{ id: relayId, service: "host_relay" }] : []),
        ...(options.hostServiceSet ? { hostServiceSet: options.hostServiceSet } : {}),
        capture: (command, args, fallback) => {
          const extra = options.capture?.(command, args);
          if (extra) return extra;
          if (command !== "docker") return undefined;
          // A local Engine on this host: not Desktop, this host's name and kernel.
          if (args[0] === "info" && args.includes("{{json .}}")) {
            const answer = fallback();
            return captureResult(0, JSON.stringify({
              ...JSON.parse(answer.stdout) as Record<string, unknown>,
              OperatingSystem: "Debian GNU/Linux 13 (trixie)",
              Name: os.hostname(),
              KernelVersion: os.release(),
            }));
          }
          if (relayLookup(args)) return captureResult(0, inventory.relay ? `${relayId}\n` : "");
          const proxy = (): Record<string, unknown> => (JSON.parse(io.capture("docker", ["inspect", FAKE_PROXY_CONTAINER_ID]).stdout) as Array<Record<string, unknown>>)[0] ?? {};
          // The full topology's relay inspection, by the looked-up id.
          if (args[0] === "inspect" && args.length === 2 && args[1] === relayId) {
            return inventory.relay ? captureResult(0, JSON.stringify([relayInspect(proxy())])) : captureResult(1, "[]", "Error: No such object");
          }
          // The warm proof's batch: the relay rides at the end, by exact id.
          if (args[0] === "inspect" && args.length > 2 && args.at(-1) === relayId && !args.includes("--format")) {
            if (!inventory.relay) return captureResult(1, "[]", "Error: No such object");
            const rest = io.capture("docker", args.slice(0, -1));
            if (rest.status !== 0) return rest;
            const objects = JSON.parse(rest.stdout) as Array<Record<string, unknown>>;
            return captureResult(0, JSON.stringify([...objects, relayInspect(objects[0] ?? {})]));
          }
          // The Compose set's network inspection (stale-network repair).
          if (args[0] === "inspect" && args.includes("--format") && args.some((arg) => arg.includes("NetworkSettings.Networks"))) {
            const ids = args.slice(args.indexOf("--format") + 2);
            const project = composeEnv.RUNFREE_COMPOSE_PROJECT_NAME;
            return captureResult(0, ids.map((id) => id === relayId
              ? `${id}\thost \thost_relay`
              : `${id}\t${project}_agent_internal ${project}_proxy_egress \tproxy`).join("\n"));
          }
          if ((args[0] === "rm" || (args[0] === "container" && args[1] === "rm")) && args.includes(relayId)) {
            inventory.relay = false;
            inventory.relayRemovals += 1;
            return captureResult(0, `${relayId}\n`);
          }
          return undefined;
        },
        run: (command, args) => {
          if (command !== "docker") return 0;
          // A direct removal (the stale-network repair removes through `rm -f`).
          if ((args[0] === "rm" || (args[0] === "container" && args[1] === "rm")) && args.includes(relayId)) {
            inventory.relay = false;
            inventory.relayRemovals += 1;
            return 0;
          }
          if (args[0] !== "compose") return 0;
          const env = io.calls.at(-1)?.env;
          const profiles = profilesOf(env);
          if (args.includes("up")) {
            composeEnv = { ...env };
            const services = args.slice(args.indexOf("up") + 1).filter((arg) => !arg.startsWith("-"));
            if (profiles.includes("host-relay") && (services.length === 0 || services.includes("host_relay"))) inventory.relay = true;
            // Without the profile, an existing relay is an orphan Compose may remove.
            if (!profiles.includes("host-relay") && args.includes("--remove-orphans") && inventory.relay) {
              inventory.relay = false;
              inventory.relayRemovals += 1;
            }
          }
          if (args.includes("down") && profiles.includes("host-relay") && inventory.relay) {
            inventory.relay = false;
            inventory.relayRemovals += 1;
          }
          return 0;
        },
      });
      return { context, io, inventory, relayId };
    }

    test.runIf(process.platform === "linux")("on a local Engine the relay is created by up, survives later starts and the stale-network repair, and destroy removes it (C6)", async () => {
      const { context, io, inventory, relayId } = localEngineRelayFixture();

      // C5: each start detects the backend exactly once, and Compose `up`, the
      // full topology proof, and the warm proof all use that one answer.
      const startOnce = async (options: NonNullable<Parameters<typeof startRuntime>[3]>): ReturnType<typeof startRuntime> => {
        backendDetections.count = 0;
        const started = await startRuntime(context, io, false, options);
        expect(backendDetections.count).toBe(1);
        return started;
      };

      // Cold up: Engine selects the relay profile, and the user's own profile never leaks in.
      const cold = await startOnce({});
      expect(cold.status, pendingWarningsForTest().map((event) => event.message).join("\n")).toBe(0);
      expect(composeUpCall(io)?.env?.COMPOSE_PROFILES).toBe("host-relay");
      expect(inventory).toEqual({ relay: true, relayRemovals: 0 });

      // A later up runs the stale-network repair over the Compose set (the
      // relay is listed, on the host network) and the full topology proof.
      const second = io.calls.length;
      expect((await startOnce({})).status).toBe(0);
      expect(io.calls.slice(second).some((call) => call.args[0] === "inspect"
        && call.args.some((arg) => arg.includes("NetworkSettings.Networks")) && call.args.includes(relayId))).toBe(true);
      expect(inventory).toEqual({ relay: true, relayRemovals: 0 });

      // Warm launches prove the relay from the batch and keep it.
      expect((await startOnce({ launch: true })).status).toBe(0);
      const warmStart = io.calls.length;
      expect((await startOnce({ launch: true })).status).toBe(0);
      expect(io.calls.slice(warmStart).some((call) => call.args[0] === "inspect" && call.args.at(-1) === relayId)).toBe(true);
      expect(inventory).toEqual({ relay: true, relayRemovals: 0 });
      // Every Compose call that creates, recreates, or removes services on
      // Engine carries the relay profile.
      const composeCalls = io.calls.filter((call) => call.method === "run" && call.command === "docker" && call.args[0] === "compose"
        && (call.args.includes("up") || call.args.includes("down")));
      expect(composeCalls.length).toBeGreaterThan(0);
      expect(composeCalls.every((call) => call.env?.COMPOSE_PROFILES === "host-relay")).toBe(true);

      // Destroy leaves no relay behind: the inventory is empty and the
      // relay lookup finds nothing.
      await destroyRuntime(context, io);
      expect(inventory).toEqual({ relay: false, relayRemovals: 1 });
      expect(io.capture("docker", ["ps", "--all", "--quiet", "--no-trunc", "--filter", "label=com.docker.compose.service=host_relay"]).stdout).toBe("");
    });

    // Regression (Linux commit 4, C1), launch: on a local Engine a container
    // that publishes the approved port after `add` is named by the launch's
    // warning loop, whatever the /proc listener check sees of its host socket
    // (root's socket, uid 0, or a visible listener). The warning comes from
    // the launch's one `docker ps` read and never changes the launch result.
    test.runIf(process.platform === "linux").each(["hidden", "visible"] as const)("a launch on a local Engine names a port docker ps shows published, beside a %s /proc listener", async (shape) => {
      const platformDescriptor = Object.getOwnPropertyDescriptor(process, "platform") as PropertyDescriptor;
      const { context, io } = localEngineRelayFixture({
        project: (projectRoot) => prepareProjectWithHostServices(projectRoot, { idb: { target: "host-loopback", port: 10882 } }),
        hostServiceSet: [{ ip: "192.168.65.254", port: 10882 }],
        capture: (command, args) => (command === "docker" && args[0] === "ps" && args.includes("{{.Ports}}")
          ? captureResult(0, "0.0.0.0:10882->80/tcp, [::]:10882->80/tcp\n")
          : undefined),
      });
      Object.defineProperty(process, "platform", { value: "linux" });
      hostListenerProc.procFs = linuxListenerProc(shape);
      try {
        expect((await startRuntime(context, io, false, {})).status, pendingWarningsForTest().map((event) => event.message).join("\n")).toBe(0);
        // The cold up ran on Engine: the relay profile is selected.
        expect(composeUpCall(io)?.env?.COMPOSE_PROFILES).toBe("host-relay");
        flushWarnings();
        vi.mocked(console.error).mockClear();
        const before = io.calls.length;
        const launched = await startRuntime(context, io, false, { launch: true });
        flushWarnings();
        const err = vi.mocked(console.error).mock.calls.flat().join("\n");
        expect(launched.status, err).toBe(0);
        const warning = "host service idb (127.0.0.1:10882): published by a container (docker ps)";
        expect(err).toContain(warning);
        expect(err.split(warning)).toHaveLength(2);
        // The listener check read the fixture /proc (not lsof, nor this host's /proc).
        if (shape === "hidden") expect(err).toContain("no visible listener (a socket owned by uid 0 on *:10882)");
        const launchCalls = io.calls.slice(before);
        expect(launchCalls.some((call) => call.command === "/usr/sbin/lsof")).toBe(false);
        expect(launchCalls.filter((call) => call.method === "capture" && call.command === "docker" && call.args[0] === "ps"
          && call.args.includes("{{.Ports}}"))).toHaveLength(1);
      } finally {
        hostListenerProc.procFs = undefined;
        Object.defineProperty(process, "platform", platformDescriptor);
      }
    });

    // Every Compose call that can create, recreate, or remove services names
    // its profiles explicitly: the relay profile on Engine for up (including
    // the proxy-only rebind up and the relay sync), always for down/destroy,
    // never off Engine for up. The relay sync is a no-op off Engine, because
    // naming `host_relay` would enable its profile.
    test.each([
      ["a local Engine", "engine"],
      ["Docker Desktop", "desktop"],
    ] as const)("on %s every Compose create/recreate/remove call pins COMPOSE_PROFILES", (_label, backend) => {
      if (backend === "engine" && process.platform !== "linux") return;
      const projectRoot = path.join(tmp, "project");
      const project = prepareProject(projectRoot);
      const context = {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin", DOCKER_HOST: "unix:///var/run/docker.sock", COMPOSE_PROFILES: "user-profile" },
        network: fixedNetwork,
      } satisfies RuntimeContext;
      const io = createRuntimeIO({
        capture: (command, args, fallback) => {
          if (command !== "docker" || args[0] !== "info" || !args.includes("{{json .}}")) return undefined;
          const base = JSON.parse(fallback().stdout) as Record<string, unknown>;
          return captureResult(0, JSON.stringify(backend === "engine"
            ? { ...base, OperatingSystem: "Debian GNU/Linux 13 (trixie)", Name: os.hostname(), KernelVersion: os.release() }
            : { ...base, OperatingSystem: "Docker Desktop", Name: "docker-desktop" }));
        },
      });
      const docker = createRuntimeDocker(context, io);
      docker.assertAvailable();
      // The run's one backend decision, made once and passed to every `up`.
      const hostServiceRelay = hostServiceRelayMode(context, io);
      expect(hostServiceRelay).toBe(backend === "engine" ? "engine-relay" : "none");
      const composeProject = "runfree-0123456789ab";
      const start = io.calls.length;
      expect(docker.composeUp(composeProject, { hostServiceRelay })).toBe(0);
      expect(docker.composeUp(composeProject, { forceRecreate: true, noDeps: true, removeOrphans: false, services: ["proxy"], hostServiceRelay })).toBe(0);
      expect(docker.composeSyncHostRelay(composeProject, hostServiceRelay)).toBe(0);
      expect(docker.composeDown(composeProject)).toBe(0);
      expect(docker.destroyProject(composeProject)).toBe(0);
      const compose = io.calls.slice(start).filter((call) => call.method === "run" && call.command === "docker" && call.args[0] === "compose")
        .map((call) => ({ verb: call.args.slice(call.args.indexOf("-f") + 2).join(" "), profiles: call.env?.COMPOSE_PROFILES }));
      const up = backend === "engine" ? "host-relay" : "";
      expect(compose).toEqual([
        { verb: "up -d --remove-orphans", profiles: up },
        { verb: "up -d --no-deps --force-recreate proxy", profiles: up },
        ...(backend === "engine" ? [{ verb: "up -d --no-deps host_relay", profiles: "host-relay" }] : []),
        { verb: "down --remove-orphans", profiles: "host-relay" },
        { verb: "down -v --rmi local --remove-orphans", profiles: "host-relay" },
      ]);
    });

    test("a refused destroy never prunes the registry row: a still-live session must keep its port", async () => {
      const projectRoot = path.join(tmp, "project");
      const project = prepareProjectWithHostServices(projectRoot, { idb: { target: "host-loopback", port: 10882 } });
      const context = {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin", XDG_STATE_HOME: path.join(tmp, "xdg-state") },
        network: fixedNetwork,
      } satisfies RuntimeContext;
      const projectId = projectHash(projectRoot);
      await recordProjectHostServicePorts(context.env, { id: projectId, root: projectRoot }, [10882]);

      // Obstruct the session lifecycle registry so plain destroy refuses
      // before any teardown effect (an unreadable registry may hide a live
      // session, so destroy without --force fails closed on it).
      const recordsRoot = path.join(project.paths.stateDir, "runtime", "v2", "session-containers");
      fs.mkdirSync(path.dirname(recordsRoot), { recursive: true });
      fs.writeFileSync(recordsRoot, "not a directory");

      const io = createRuntimeIO();
      const status = await destroyRuntime(context, io);
      expect(status).not.toBe(0);

      // Nothing was torn down: the registry row the project's approved host
      // service still needs must survive the refused destroy untouched.
      const after = readHostServicePortRegistry(context.env);
      if (!after.ok) throw new Error(after.reason);
      expect(after.owners.get(10882)?.[0]?.projectId).toBe(projectId);
    });
  });

  describe("a parked proxy replacement whose retained plan cannot be rebuilt", () => {
    afterEach(() => {
      retainedRebindSeam.journal = undefined;
      retainedRebindSeam.failure = undefined;
    });

    const IMAGE_GONE = "pending replacement image is missing or changed; restore its exact immutable image before recovery";
    const lockIsFree = (context: RuntimeContext): boolean => {
      const lock = tryAcquireProjectLifecycleLock(context);
      lock?.release();
      return lock !== undefined;
    };
    async function parked(): Promise<{ context: RuntimeContext; io: ReturnType<typeof createRuntimeIO>; prepares: unknown[] }> {
      const projectRoot = path.join(tmp, "project");
      const context: RuntimeContext = {
        projectRoot,
        project: prepareProject(projectRoot),
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin" },
        network: fixedNetwork,
      };
      const io = createRuntimeIO();
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const prepares: unknown[] = [];
      io.prepareTokenSources = async (_context, options) => { prepares.push(options); };
      retainedRebindSeam.journal = { candidateMaterialization: {} };
      retainedRebindSeam.failure = new Error(IMAGE_GONE);
      return { context, io, prepares };
    }

    // A parked journal plans a proxy replacement, so the start keeps the
    // failure for the dead-topology reclaim. A running proxy fails its proof,
    // so the start raises the kept failure under the lock and releases it.
    test("a start whose reclaim keeps the state raises the retained failure after the lock", async () => {
      const { context, io, prepares } = await parked();
      await expect(startRuntime(context, io, false, { launch: true })).rejects.toThrow(IMAGE_GONE);
      expect(prepares).toEqual([undefined]);
      expect(lockIsFree(context)).toBe(true);
    });

    // A rebuild never runs the reclaim, so nothing can outlive the failure:
    // it refuses before it reads a credential source or takes the lock.
    test("a rebuild refuses before credentials and the lock", async () => {
      const { context, io, prepares } = await parked();
      await expect(startRuntime(context, io, true, { assumeYes: true })).rejects.toThrow(IMAGE_GONE);
      expect(prepares).toEqual([]);
      expect(lockIsFree(context)).toBe(true);
    });
  });

  describe("receipt-gated warm launch token sync (launch plan D4)", () => {
    function launchContext(): RuntimeContext {
      const projectRoot = path.join(tmp, "project");
      const project = prepareProject(projectRoot);
      return {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin" },
        network: fixedNetwork,
      };
    }
    const tokenSyncCalls = (calls: readonly RuntimeIoCall[]): string[][] => calls
      .filter((call) => call.method === "admin" && call.args[0] === "token")
      .map((call) => [...call.args]);

    test("a warm launch syncs receipt-gated and tells the watcher to re-read sources", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const warmStart = io.calls.length;
      const warm = await startRuntime(context, io, false, { launch: true });
      expect(warm.status).toBe(0);
      expect(tokenSyncCalls(io.calls.slice(warmStart))).toEqual([["token", "sync", "--startup-convergence"]]);
      expect(warm.kind === "ready" && warm.credentialFreshness).toBe("receipt-gated");
    });

    test("a deferred receipt-gated sync re-reads every source and syncs source-truth instead", async () => {
      const context = launchContext();
      const prepares: Array<Readonly<{ mode?: string }> | undefined> = [];
      const io = createRuntimeIO({
        admin: async (args) => (args.includes("--startup-convergence") ? TOKEN_SYNC_DEFERRED_STATUS : 0),
      });
      io.prepareTokenSources = async (_context, options) => { prepares.push(options); };
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const warmStart = io.calls.length;
      prepares.length = 0;
      const warm = await startRuntime(context, io, false, { launch: true });
      expect(warm.status).toBe(0);
      expect(tokenSyncCalls(io.calls.slice(warmStart))).toEqual([
        ["token", "sync", "--startup-convergence"],
        ["token", "sync"],
      ]);
      // First the warm preparation, then the full re-read after the deferral.
      expect(prepares).toEqual([{ mode: "convergence" }, undefined]);
      expect(warm.kind === "ready" && warm.credentialFreshness).toBe("source-truth");
    });

    test("a proxy replaced after a receipt-gated preparation re-reads every source before the source-truth sync", async () => {
      const context = launchContext();
      const prepares: Array<Readonly<{ mode?: string }> | undefined> = [];
      let replaceFirstProxyObservation = false;
      const io = createRuntimeIO({
        // The proxy this launch observes first is not the one it syncs against.
        capture: (command, args) => {
          if (!replaceFirstProxyObservation || command !== "docker" || args[0] !== "ps" || args[1] !== "--quiet") return undefined;
          if (!args.includes("label=com.docker.compose.service=proxy")) return undefined;
          replaceFirstProxyObservation = false;
          return captureResult(0, `${"9".repeat(64)}\n`);
        },
      });
      io.prepareTokenSources = async (_context, options) => { prepares.push(options); };
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const warmStart = io.calls.length;
      prepares.length = 0;
      replaceFirstProxyObservation = true;
      const warm = await startRuntime(context, io, false, { launch: true });
      expect(warm.status).toBe(0);
      expect(tokenSyncCalls(io.calls.slice(warmStart))).toEqual([["token", "sync"]]);
      // The warm preparation skipped held tokens; source-truth reads them all.
      expect(prepares).toEqual([{ mode: "convergence" }, undefined]);
      expect(warm.kind === "ready" && warm.credentialFreshness).toBe("source-truth");
    });

    test("runfree up and a cold launch keep the source-truth sync", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      const coldStart = io.calls.length;
      const cold = await startRuntime(context, io, false, { launch: true });
      expect(cold.status).toBe(0);
      expect(tokenSyncCalls(io.calls.slice(coldStart))).toEqual([["token", "sync"]]);
      expect(cold.kind === "ready" && cold.credentialFreshness).toBe("source-truth");
      const upStart = io.calls.length;
      const warmUp = await startRuntime(context, io, false, {});
      expect(warmUp.status).toBe(0);
      expect(tokenSyncCalls(io.calls.slice(upStart))).toEqual([["token", "sync"]]);
    });

    test("the watcher spawned after a receipt-gated launch re-reads sources before its first wait", () => {
      const projectRoot = path.join(tmp, "project");
      const project = prepareProject(projectRoot);
      const plan = buildTokenAutoRefreshSpawnPlan({
        base: { command: "/usr/local/bin/runfree", args: [] },
        context: { projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env: { PATH: "/fake-bin" } },
        parentPid: 12345,
        initialSourceTruth: true,
      });
      expect(plan.args).toContain("--initial-source-truth");
      expect(plan.args).not.toContain("--delay-first-sync");
    });
  });

  describe("image cleanup off the unchanged warm launch path", () => {
    function launchContext(): RuntimeContext {
      const projectRoot = path.join(tmp, "project");
      const project = prepareProject(projectRoot);
      return {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin" },
        network: fixedNetwork,
      };
    }
    // The cleanup pass is the only startup step that lists every container
    // for the image accounting before validation; the reconcile after
    // eligibility publication issues the other listing. Both build their
    // argv as `ps --all --no-trunc --format {{.ID}}` with no `--filter`
    // (createDockerClient's listContainers); that unfiltered shape is unique
    // to this inventory scan, so it still discriminates it from every other
    // (always filtered) `docker ps` listing in the same window.
    const containerListings = (calls: readonly RuntimeIoCall[]): number =>
      calls.filter((call) => call.method === "capture" && call.command === "docker"
        && call.args[0] === "ps"
        && call.args.includes("--all")
        && call.args.includes("--no-trunc")
        && call.args.includes("--format")
        && !call.args.includes("--filter")).length;

    test("unchanged inputs: a second warm launch runs no cleanup inventory", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const warmUpStart = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const firstWarm = io.calls.slice(warmUpStart);
      const secondWarmStart = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const secondWarm = io.calls.slice(secondWarmStart);
      expect(containerListings(secondWarm)).toBe(containerListings(firstWarm) - 1);
      expect(fs.existsSync(path.join(context.project.paths.stateDir, "runtime", "v2", "launch", "image-cleanup-stamp.json"))).toBe(true);
    });

    test("runfree up skips cleanup on a matching stamp, and runs it once the stamp is gone", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const launchStart = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const launchListings = containerListings(io.calls.slice(launchStart));
      const upStart = io.calls.length;
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      expect(containerListings(io.calls.slice(upStart))).toBe(launchListings);
      // `stop`, `destroy`, and `rebuild` delete the stamp before the runtime
      // changes; the start after them has nothing to match and cleans up.
      const stampPath = path.join(context.project.paths.stateDir, "runtime", "v2", "launch", "image-cleanup-stamp.json");
      fs.rmSync(stampPath);
      const cleanedStart = io.calls.length;
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      expect(containerListings(io.calls.slice(cleanedStart))).toBe(launchListings + 1);
      expect(fs.existsSync(stampPath)).toBe(true);
    });

    test.each([
      ["a forged digest", (stamp: Record<string, unknown>) => ({ ...stamp, inputsDigest: `sha256:${"0".repeat(64)}` })],
      ["another project's stamp", (stamp: Record<string, unknown>) => ({ ...stamp, projectId: "0".repeat(12) })],
      ["a malformed stamp", () => "not a stamp"],
    ] as const)("runfree up runs cleanup past %s", async (_label, rewrite) => {
      const context = launchContext();
      const io = createRuntimeIO();
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      const skippedStart = io.calls.length;
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      const skippedListings = containerListings(io.calls.slice(skippedStart));
      const stampPath = path.join(context.project.paths.stateDir, "runtime", "v2", "launch", "image-cleanup-stamp.json");
      const rewritten = rewrite(JSON.parse(fs.readFileSync(stampPath, "utf8")) as Record<string, unknown>);
      fs.writeFileSync(stampPath, typeof rewritten === "string" ? rewritten : `${JSON.stringify(rewritten)}\n`);
      const cleanedStart = io.calls.length;
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      expect(containerListings(io.calls.slice(cleanedStart))).toBe(skippedListings + 1);
    });

    test("a changed cleanup input runs cleanup again and the stamp follows the pass", async () => {
      const context = launchContext();
      const io = createRuntimeIO();
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const stampPath = path.join(context.project.paths.stateDir, "runtime", "v2", "launch", "image-cleanup-stamp.json");
      const stampBefore = fs.readFileSync(stampPath, "utf8");
      // Crash residue: a materialization directory nothing references.
      const stale = path.join(sessionAgentMaterializationsRootV2(context.project.paths.stateDir), `sha256-${"e".repeat(64)}`);
      fs.mkdirSync(stale, { recursive: true });
      const changedStart = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      const changed = io.calls.slice(changedStart);
      const unchangedStart = io.calls.length;
      expect((await startRuntime(context, io, false, { launch: true })).status).toBe(0);
      expect(containerListings(changed)).toBe(containerListings(io.calls.slice(unchangedStart)) + 1);
      expect(fs.existsSync(stale)).toBe(false);
      expect(JSON.parse(fs.readFileSync(stampPath, "utf8")).inputsDigest)
        .toBe(JSON.parse(stampBefore).inputsDigest);
    });
  });

  describe("helper residue at startup", () => {
    const HELPER_ID = "4".repeat(64);
    const HELPER_ROLE_FILTER = "label=io.runfree.container-role=ephemeral-helper";

    function residueContext(): { context: RuntimeContext; project: ProjectInfo; markerPath: string; lockPath: string } {
      const projectRoot = path.join(tmp, "project");
      const project = prepareProject(projectRoot);
      const context: RuntimeContext = {
        projectRoot, project, runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin" }, network: fixedNetwork,
      };
      return { context, project, markerPath: helperMarkerPath(project.paths.stateDir), lockPath: projectLifecycleLockPath(context) };
    }

    /** A marker a dead run left long ago: its late-create window has passed. */
    function leaveOldMarker(stateDir: string): void {
      markHelperRunPending(stateDir, { wallClockMs: () => Date.parse("2026-01-01T00:00:00.000Z") });
    }

    /** A Docker double for one leftover helper; everything else is the default fake. */
    function residueDocker(options: { present: boolean; rmRemoves?: boolean; projectId: string; lockPath: string }) {
      let present = options.present;
      const lockHeldAtSweep: boolean[] = [];
      const io = createRuntimeIO({
        capture: (command, args) => {
          if (command !== "docker") return undefined;
          if (args[0] === "ps" && args.includes(HELPER_ROLE_FILTER)) {
            lockHeldAtSweep.push(fs.existsSync(options.lockPath));
            expect(args).toContain(`label=io.runfree.project-id=${options.projectId}`);
            return captureResult(0, present ? `${HELPER_ID}\n` : "");
          }
          if (args[0] === "container" && args[1] === "rm" && args[2] === "--force" && args.includes(HELPER_ID)) {
            if (options.rmRemoves !== false) present = false;
            return options.rmRemoves === false ? captureResult(1, "", "daemon is busy") : captureResult(0, `${HELPER_ID}\n`);
          }
          return undefined;
        },
      });
      return { io, lockHeldAtSweep };
    }

    const dockerArgs = (io: ReturnType<typeof createRuntimeIO>) => io.calls
      .filter((call) => (call.method === "capture" || call.method === "run") && call.command === "docker")
      .map((call) => call.args);

    test("a crashed run's helper is swept under the lock before any helper or Compose runs", async () => {
      const { context, project, markerPath, lockPath } = residueContext();
      const projectId = projectHash(context.projectRoot);
      leaveOldMarker(project.paths.stateDir);
      const { io, lockHeldAtSweep } = residueDocker({ present: true, projectId, lockPath });

      expect((await startRuntime(context, io, false, {})).status).toBe(0);

      const calls = dockerArgs(io);
      const removal = calls.findIndex((args) => args[0] === "container" && args[1] === "rm" && args.includes(HELPER_ID));
      expect(removal).toBeGreaterThanOrEqual(0);
      expect(lockHeldAtSweep.length).toBeGreaterThan(0);
      expect(lockHeldAtSweep.every(Boolean)).toBe(true);
      const firstHelperRun = calls.findIndex((args) => args[0] === "run");
      expect(firstHelperRun).toBeGreaterThan(removal);
      expect(fs.existsSync(markerPath)).toBe(false);
    });

    test("an unconfirmed sweep refuses up with both remedies and keeps the marker; a later up clears it", async () => {
      const { context, project, markerPath, lockPath } = residueContext();
      const projectId = projectHash(context.projectRoot);
      leaveOldMarker(project.paths.stateDir);
      const stuck = residueDocker({ present: true, rmRemoves: false, projectId, lockPath });
      // Skip the sweep's real-time absence poll: each clock read jumps past
      // its deadline, so the first post-rm listing is the last.
      let clock = performance.now();
      const fastClock = vi.spyOn(performance, "now").mockImplementation(() => (clock += 60_000));

      expect((await startRuntime(context, stuck.io, false, {})).status).toBe(1);
      fastClock.mockRestore();
      flushWarnings();
      const refusal = vi.mocked(console.error).mock.calls.flat().join("\n");
      expect(refusal).toContain("ephemeral helpers could not be confirmed removed");
      expect(refusal).toContain("runfree up");
      expect(refusal).toContain("runfree destroy --force");
      expect(fs.existsSync(markerPath)).toBe(true);
      // Refused before anything new: no helper, no Compose.
      expect(dockerArgs(stuck.io).some((args) => args[0] === "run")).toBe(false);
      expect(dockerArgs(stuck.io).some((args) => args[0] === "compose" && args.includes("up"))).toBe(false);

      // Docker now shows the helper gone: the retried up clears the marker.
      const recovered = residueDocker({ present: false, projectId, lockPath });
      expect((await startRuntime(context, recovered.io, false, {})).status).toBe(0);
      expect(fs.existsSync(markerPath)).toBe(false);
      expect(dockerArgs(recovered.io).some((args) => args[0] === "container" && args[1] === "rm" && args.includes(HELPER_ID))).toBe(false);
    });

    test("a legacy helper-runs directory is swept for and removed, whatever it holds", async () => {
      const { context, project, lockPath } = residueContext();
      const legacyRun = path.join(legacyHelperRunsRoot(project.paths.stateDir), "run-Crash1");
      fs.mkdirSync(legacyRun, { recursive: true, mode: 0o700 });
      fs.writeFileSync(path.join(legacyRun, "intent.json"), "{ torn");
      const { io } = residueDocker({ present: true, projectId: projectHash(context.projectRoot), lockPath });

      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      expect(dockerArgs(io).some((args) => args[0] === "container" && args[1] === "rm" && args.includes(HELPER_ID))).toBe(true);
      expect(fs.existsSync(legacyHelperRunsRoot(project.paths.stateDir))).toBe(false);
    });

    test("an open late-create window does not refuse up and keeps the marker for the next sweep", async () => {
      const { context, project, markerPath, lockPath } = residueContext();
      const projectId = projectHash(context.projectRoot);
      fs.writeFileSync(markerPath, `${JSON.stringify({ v: 1, lateCreateUntil: new Date(Date.now() + 60_000).toISOString() })}\n`);
      const { io } = residueDocker({ present: false, projectId, lockPath });

      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      expect(dockerArgs(io).some((args) => args[0] === "ps" && args.includes(HELPER_ROLE_FILTER))).toBe(true);
      expect(readHelperMarker(project.paths.stateDir)?.lateCreateUntil).toBeDefined();
    });

    // Review C4, end to end: `runtime reload-policy --force` rebuilds the plan
    // from the context (as admin does) and restores with no validation, so
    // the restore runs the helpers itself. The fence must reach them.
    test("the reload-policy restore runs its helpers under the fence and sweeps residue first", async () => {
      const { context, project, markerPath, lockPath } = residueContext();
      const projectId = projectHash(context.projectRoot);
      const io = createRuntimeIO();
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      leaveOldMarker(project.paths.stateDir);
      const plan = activeRuntimePlanFromContext(context);
      const proxyId = readEffectiveControlPlaneV2(plan.paths.stateDir)?.selection.proxyContainerId as string;
      const lock = await tryAcquireProjectLifecycleLockWithRetry(context);
      if (!lock) throw new Error("lock not acquired");
      const containment = residueDocker({ present: true, projectId, lockPath });
      try {
        const start = io.calls.length;
        backendDetections.count = 0;
        await restoreSameProxySessionAdmission({ plan, io, lifecycleLock: lock, proxyId, containmentIO: containment.io });
        // The reload-policy run's topology proof detects the backend once (C5).
        expect(backendDetections.count).toBe(1);
        // Residue first, through the containment IO.
        expect(dockerArgs(containment.io).some((args) => args[0] === "container" && args[1] === "rm" && args.includes(HELPER_ID))).toBe(true);
        expect(fs.existsSync(markerPath)).toBe(false);
        // Then the validation's helpers ran (the deny probe at least).
        const helperRuns = io.calls.slice(start).filter((call) => call.command === "docker" && call.args[0] === "run");
        expect(helperRuns.some((call) => call.args.includes("io.runfree.helper-purpose=deny-probe"))).toBe(true);
      } finally {
        lock.release();
      }
    });

    test("no residue adds no Docker call: two warm starts issue the same operations", async () => {
      const { context } = residueContext();
      const io = createRuntimeIO();
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      // The second start is the first to match the image-cleanup stamp, so
      // the two compared starts are the ones after it.
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      const firstWarm = io.calls.length;
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      const secondWarm = io.calls.length;
      expect((await startRuntime(context, io, false, {})).status).toBe(0);
      expect(dockerOperationProfile(io.calls.slice(secondWarm)))
        .toEqual(dockerOperationProfile(io.calls.slice(firstWarm, secondWarm)));
      expect(io.calls.slice(firstWarm).some((call) => call.args.includes(HELPER_ROLE_FILTER))).toBe(false);
    });
  });

  test("warm up reads the validation marker only for verbose output", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const context: RuntimeContext = {
      projectRoot, project, runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" }, network: fixedNetwork,
    };
    const io = createRuntimeIO();
    expect((await startRuntime(context, io, false, {})).status).toBe(0);
    const markerReads = (from: number) => io.calls.slice(from).filter((call) => call.method === "capture"
      && call.command === "docker" && call.args[0] === "exec"
      && call.args.includes("/run/runfree-runtime-validation.json") && call.args.includes("cat")).length;

    const quietStart = io.calls.length;
    expect((await startRuntime(context, io, false, {})).status).toBe(0);
    const verboseStart = io.calls.length;
    expect((await startRuntime(context, io, false, { verbose: true })).status).toBe(0);

    expect(markerReads(quietStart) - markerReads(verboseStart)).toBe(0);
    expect(markerReads(verboseStart)).toBe(1);
  });

  test("up refuses token sync when the final session-admission base-set proof is non-empty", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    const project = prepareProject(projectRoot);
    let sessionSetInspections = 0;
    const io = createRuntimeIO({
      capture(command, args) {
        if (command === "docker" && args.join(" ").includes("nft -j list set inet runfree_proxy session_ipv4")) {
          sessionSetInspections += 1;
          if (sessionSetInspections === 2) {
            return captureResult(0, JSON.stringify({
              nftables: [{ set: {
                family: "inet",
                table: "runfree_proxy",
                name: "session_ipv4",
                type: "ipv4_addr",
                elem: [fixedNetwork.agentIp],
              } }],
            }));
          }
        }
        return undefined;
      },
    });

    const status = await up({
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(sessionSetInspections).toBe(2);
    expect(readEffectiveControlPlaneV2(project.paths.stateDir)).toBeUndefined();
    expect(io.calls.some((call) => call.method === "admin" && call.args.join(" ") === "token sync")).toBe(false);
  });

  test("up refuses token sync when legacy selection persistence fails before v2 authority publication", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    const project = prepareProject(projectRoot);
    const dependencyPlanPath = path.join(project.paths.stateDir, "dependency-overlays.json");
    let blockedLegacySelection = false;
    const io = createRuntimeIO({
      capture(command, args) {
        if (!blockedLegacySelection
          && command === "docker"
          && args[0] === "exec"
          && args.join(" ").includes("cat >")
          && args.join(" ").includes("/run/runfree-runtime-validation.json")) {
          blockedLegacySelection = true;
          fs.rmSync(dependencyPlanPath, { force: true });
          fs.mkdirSync(dependencyPlanPath);
        }
        return undefined;
      },
    });

    const status = await up({
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(blockedLegacySelection).toBe(true);
    expect(readEffectiveControlPlaneV2(project.paths.stateDir)).toBeUndefined();
    expect(io.calls.some((call) => call.method === "admin" && call.args.join(" ") === "token sync")).toBe(false);
  });

  test("up contains lifecycle-lock replacement after live proof without publishing v2 authority", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    const project = prepareProject(projectRoot);
    const lifecycleLockPath = path.join(project.paths.stateDir, "runtime-lifecycle.lock");
    const displacedLockPath = `${lifecycleLockPath}.displaced`;
    let sessionSetInspections = 0;
    const io = createRuntimeIO({
      capture(command, args) {
        if (command === "docker" && args.join(" ").includes("nft -j list set inet runfree_proxy session_ipv4")) {
          sessionSetInspections += 1;
          if (sessionSetInspections === 2) {
            fs.renameSync(lifecycleLockPath, displacedLockPath);
            fs.mkdirSync(lifecycleLockPath);
          }
        }
        return undefined;
      },
    });

    const status = await up({
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(sessionSetInspections).toBe(2);
    expect(readEffectiveControlPlaneV2(project.paths.stateDir)).toBeUndefined();
    expect(fs.existsSync(lifecycleLockPath)).toBe(true);
    expect(fs.existsSync(displacedLockPath)).toBe(true);
    expect(io.calls.some((call) => call.method === "admin" && call.args.join(" ") === "token sync")).toBe(false);
  });

  test("admin runtime environment preserves host credential env while removing retired authority paths", () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    const project = prepareProject(projectRoot);

    const env = runtimeEnvironment(projectRoot, project, runtimeRoot, {
      HOME: "/host/home",
      OP_SERVICE_ACCOUNT_TOKEN: "op-token",
      RUNFREE_PROJECT_ROOT: "/attacker/project",
      RUNFREE_POLICY_DIR: "/attacker/policy",
      RUNFREE_TOKEN_CONFIG_PATH: "/attacker/tokens.json",
      PATH: "/usr/local/bin",
    }, fixedNetwork);

    expect(env.HOME).toBe("/host/home");
    expect(env.OP_SERVICE_ACCOUNT_TOKEN).toBe("op-token");
    expect(env.PATH).toBe("/usr/local/bin");
    expect(env.RUNFREE_PROJECT_ROOT).toBe(projectRoot);
    expect(env).not.toHaveProperty("RUNFREE_POLICY_DIR");
    expect(env).not.toHaveProperty("RUNFREE_TOKEN_CONFIG_PATH");
    expect(env.RUNFREE_SUBNET).toBe(fixedNetwork.subnet);
  });



  test("the in-process runtime admin rejects an unknown intent before any side effect", async () => {
    // The runtime only issues policy reload/token sync/prepare in-process. The
    // closed RuntimeAdminIntent union makes anything else a compile error; a
    // cast-in invalid intent must still be rejected before policy/token state is
    // touched (the defensive default branch).
    const projectRoot = path.join(tmp, "bad-admin");
    const project = prepareProject(projectRoot);

    await expect(
      nodeRuntimeIO.admin(
        { kind: "totally-bogus" } as unknown as RuntimeAdminIntent,
        { projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env: { PATH: "/fake-bin" }, network: fixedNetwork },
      ),
    ).rejects.toThrow("unsupported in-process runtime admin intent");
  });

  describe("resolveRuntimeAdminEnvironment: effective-control-gated admin env", () => {
    function adminContext(projectRoot: string, project: ProjectInfo): RuntimeContext {
      return { projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env: { PATH: "/fake-bin" }, network: fixedNetwork };
    }

    test("v4 ensure-agent-service without a selected control takes the minimal env, not the full runtime env", () => {
      // Reproduces the fresh-project launch order: reviewAgentOperationalServices
      // enables a required service through the admin seam BEFORE startRuntime
      // publishes and selects the first effective control generation. Building the
      // full runtime env here calls selectedAgentEnvironmentPath, which throws on a
      // v4 project with no selection. The authoring intent must instead take the
      // minimal env and never read the selected generation.
      const projectRoot = path.join(tmp, "fresh-ensure");
      const project = prepareProject(projectRoot);
      clearActiveControlSelection(project);

      const { env, activeEffective } = resolveRuntimeAdminEnvironment(
        { kind: "ensure-agent-service", id: "agent-claude", quiet: true },
        adminContext(projectRoot, project),
      );

      expect(activeEffective).toBeUndefined();
      expect(env.RUNFREE_PROJECT_ROOT).toBe(projectRoot);
      // The minimal env omits the runtime-network variables the full env carries;
      // their absence proves runtimeEnvironment (and its throwing generation read)
      // was never called.
      expect(env).not.toHaveProperty("RUNFREE_SUBNET");
    });

    test("v4 prepare without a selected control takes the minimal env", () => {
      const projectRoot = path.join(tmp, "fresh-prepare");
      const project = prepareProject(projectRoot);
      clearActiveControlSelection(project);

      const { env, activeEffective } = resolveRuntimeAdminEnvironment(
        { kind: "prepare" },
        adminContext(projectRoot, project),
      );

      expect(activeEffective).toBeUndefined();
      expect(env).not.toHaveProperty("RUNFREE_SUBNET");
    });

    test("v4 token-sync fails closed when no effective control is selected", () => {
      const projectRoot = path.join(tmp, "fresh-token-sync");
      const project = prepareProject(projectRoot);
      clearActiveControlSelection(project);

      expect(() =>
        resolveRuntimeAdminEnvironment({ kind: "token-sync", verbose: false }, adminContext(projectRoot, project)),
      ).toThrow("token-sync requires a selected effective policy generation");
    });

    test("v4 live intents take the full runtime env once a control is selected", () => {
      const projectRoot = path.join(tmp, "selected-live");
      const project = prepareProject(projectRoot); // publishes AND selects a generation

      for (const intent of [
        { kind: "token-sync", verbose: false },
      ] satisfies RuntimeAdminIntent[]) {
        const { env, activeEffective } = resolveRuntimeAdminEnvironment(intent, adminContext(projectRoot, project));
        expect(activeEffective).toBeDefined();
        expect(env.RUNFREE_SUBNET).toBe(fixedNetwork.subnet);
      }
    });

    test("v4 unknown intent takes the minimal env and defers rejection to dispatch", () => {
      const projectRoot = path.join(tmp, "unknown-intent-env");
      const project = prepareProject(projectRoot);
      clearActiveControlSelection(project);

      const { env } = resolveRuntimeAdminEnvironment(
        { kind: "totally-bogus" } as unknown as RuntimeAdminIntent,
        adminContext(projectRoot, project),
      );
      // An unknown intent is neither live nor authoring: no fail-closed throw, and
      // the minimal env leaves rejection to the dispatch default branch.
      expect(env).not.toHaveProperty("RUNFREE_SUBNET");
    });
  });

  test("runAgentCommand: an unknown agent name is an unknown-command error", async () => {
    const projectRoot = path.join(tmp, "unknown-agent");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO();

    await expect(
      runAgentCommand(
        { projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env: { PATH: "/fake-bin" }, network: fixedNetwork },
        io,
        "totally-bogus",
        { quiet: false, verbose: false },
      ),
    ).rejects.toThrow("unknown command: totally-bogus");
  });

  test("runAgentCommand: a configured custom agent is refused before any Docker command", async () => {
    // The refusal itself is a membership test against a frozen list of
    // built-ins, so it depends on nothing a runtime produces. It used to run
    // inside the launch, after `startRuntime`: `runfree <custom>` built the
    // whole runtime and only then reported that custom agents are unsupported
    // — measured at 5.5 s idle and 18.1 s under load in the live suite.
    //
    // Asserting the message alone cannot catch a regression to that ordering,
    // because the text is identical either way. The load-bearing assertion is
    // the empty Docker call list: a runtime was never started.
    const projectRoot = path.join(tmp, "custom-agent-refusal");
    const config = defaultConfig();
    config.agents = { ...config.agents, customTool: { command: "some-custom-tool" } };
    const project = prepareProject(projectRoot, config);
    const io = createRuntimeIO();

    await expect(
      runAgentCommand(
        { projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env: { PATH: "/fake-bin" }, network: fixedNetwork },
        io,
        "customTool",
        { quiet: false, verbose: false },
      ),
    ).rejects.toThrow("per-session launch supports only the built-in agents");

    expect(
      io.calls.filter((call) => call.command === "docker"),
      "the custom-agent refusal issued Docker commands, so it ran after startup rather than before it",
    ).toEqual([]);
    // Nothing else ran either: no approval read, no service review, no admin
    // intent. The gate is genuinely first, not merely ahead of Docker.
    expect(io.calls.map((call) => call.method), "the refusal did work before deciding").toEqual([]);
  });


  test("up does not start token auto refresh after initial token sync", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const autoRefreshLog = path.join(tmp, "up-token-auto-refresh.jsonl");
    const io = createRuntimeIO();

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: {
        PATH: "/fake-bin",
        RUNFREE_TEST_TOKEN_AUTO_REFRESH_LOG: autoRefreshLog,
      },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(0);
    expect(fs.existsSync(autoRefreshLog)).toBe(false);
  });


  test("up stops after admin prepare failure before touching Docker Compose", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      admin: async () => 42,
      // The host Git capability probe runs first; only Docker is off limits.
      capture: (command) => {
        if (command !== "docker") return undefined;
        throw new Error("Docker should not be touched after prepare fails");
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(42);
    expect(fs.existsSync(project.paths.claudeConfigPath)).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin")).toEqual([{ method: "admin", args: ["prepare"] }]);
    expect(composeUpCall(io)).toBeUndefined();
  });

  test("up skips token sync when Compose startup fails", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      run: (command, args) => command === "docker" && args[0] === "compose" && args.includes("up") ? 23 : 0,
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(23);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
    flushWarnings();
    const remedyLines = vi.mocked(console.error).mock.calls.flat().filter((line) => String(line).includes(COMPOSE_UP_FAILURE_REMEDY));
    expect(remedyLines).toHaveLength(1);
    expect(COMPOSE_UP_FAILURE_REMEDY).toContain("`runfree stop`");
    expect(COMPOSE_UP_FAILURE_REMEDY).toContain("`runfree up`");
    expect(COMPOSE_UP_FAILURE_REMEDY).toContain("`runfree rebuild`");
    expect(COMPOSE_UP_FAILURE_REMEDY).not.toContain("--yes");
  });

  test("up prints no Compose remedy when Compose startup succeeds", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO();

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(0);
    expect(composeUpCall(io)).toBeDefined();
    flushWarnings();
    expect(vi.mocked(console.error).mock.calls.flat().join("\n")).not.toContain(COMPOSE_UP_FAILURE_REMEDY);
  });

  test("rebuild prints no Compose remedy when Compose startup fails", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      run: (command, args) => command === "docker" && args[0] === "compose" && args.includes("up") ? 23 : 0,
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, true, {});

    expect(status).toBe(23);
    expect(composeUpCall(io)).toBeDefined();
    flushWarnings();
    expect(vi.mocked(console.error).mock.calls.flat().join("\n")).not.toContain(COMPOSE_UP_FAILURE_REMEDY);
  });

  test("up passes sanitized Docker client env through Docker checks and Compose launch", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const env = {
      DOCKER_HOST: "unix:///tmp/runfree-test.sock",
      PATH: "/runfree-test-bin",
    };
    const io = createRuntimeIO();

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env,
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(0);
    expect(io.calls.find((call) => call.method === "commandExists" && call.command === "docker")?.env).toMatchObject({
      DOCKER_HOST: "unix:///tmp/runfree-test.sock",
      PATH: "/runfree-test-bin",
      DOCKER_CLI_HINTS: "false",
    });
    expect(io.calls.find((call) => call.method === "capture" && call.command === "docker" && call.args[0] === "info")?.env).toMatchObject({
      DOCKER_HOST: "unix:///tmp/runfree-test.sock",
      PATH: "/runfree-test-bin",
      DOCKER_CLI_HINTS: "false",
    });
    const composeRun = composeUpCall(io);
    expect(composeRun?.env).toMatchObject({
      DOCKER_HOST: "unix:///tmp/runfree-test.sock",
      PATH: "/runfree-test-bin",
      RUNFREE_SUBNET: fixedNetwork.subnet,
      RUNFREE_PROXY_IP: fixedNetwork.proxyIp,
      RUNFREE_CONTAINER_IP: fixedNetwork.agentIp,
      RUNFREE_PROXY_EGRESS_SUBNET: fixedNetwork.proxyEgressSubnet,
      RUNFREE_PROXY_EGRESS_GATEWAY: fixedNetwork.proxyEgressGateway,
      RUNFREE_PROXY_EGRESS_IP: fixedNetwork.proxyEgressIp,
      RUNFREE_RUNTIME_DIGEST: effectiveRuntimeDigest(projectRoot, project.config),
      RUNFREE_VERSION,
    });
    expect(composeRun?.env).not.toHaveProperty("COMPOSE_PROJECT_NAME");
  });

  test("up rejects symlinked runtime policy files before starting the agent", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const visibleTarget = path.join(projectRoot, "visible-policy.json");
    fs.writeFileSync(visibleTarget, fs.readFileSync(project.paths.policyPath));
    fs.rmSync(project.paths.policyPath);
    fs.symlinkSync(path.relative(path.dirname(project.paths.policyPath), visibleTarget), project.paths.policyPath);
    const io = createRuntimeIO();

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    flushWarnings();
    expect(vi.mocked(console.error).mock.calls.flat().join("\n"))
      .toContain(".runfree/network-policy.json must be a regular, non-hard-linked file");
    expect(io.calls.filter((call) => call.method === "admin")).toEqual([]);
  });

  test("up rejects hard-linked runtime policy files for read-write projects", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    fs.linkSync(project.paths.policyPath, path.join(projectRoot, "policy-hardlink.json"));
    const io = createRuntimeIO();

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    flushWarnings();
    expect(vi.mocked(console.error).mock.calls.flat().join("\n"))
      .toContain(".runfree/network-policy.json must be a regular, non-hard-linked file");
    expect(io.calls.filter((call) => call.method === "admin")).toEqual([]);
  });

  test("agent launch refuses a legacy domains policy before rewriting it", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const legacy = `${JSON.stringify({ domains: ["api.openai.com"], tokens: {} }, null, 2)}\n`;
    fs.writeFileSync(project.paths.policyPath, legacy);

    const status = await runAgentCommand({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, createRuntimeIO(), "codex", { quiet: false, verbose: false });

    expect(status).toBe(1);
    expect(fs.readFileSync(project.paths.policyPath, "utf8")).toBe(legacy);
  });


  // Partial runtime loss: one container removed while the other survives. This
  // used to classify as unattestable evidence and refuse, so a project stayed
  // unstartable until someone rebuilt it by hand, while total loss recovered.

  // The recreate this path plans runs `compose down` before the validation gate
  // that would reject a foreign container, so the identity check has to happen
  // while that container still exists.

  test("up refuses duplicated proxy evidence before token sync instead of recreating", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    writeRuntimeAssets(runtimeRoot);
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const context = {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    } satisfies RuntimeContext;
    const desired = createRuntimePlan(context, { dockerSubnets: [], persistNetwork: false });
    const proxyImageId = sha256Digest("duplicate-proxy-image");
    const materialization = createControlPlaneMaterializationManifestV2({
      projectId: desired.projectId,
      composeProject: desired.composeProjectName,
      generation: desired.generationV2.controlPlane,
      proxyImageRef: proxyRuntimeImageTag(desired.generationV2.controlPlane.proxyImageInputDigest),
      proxyImageId,
      renderedControlPlaneSha256: desired.generationV2.controlPlane.controlPlaneTopologyDigest,
    
      sessionAdmissionSource: "files",
    });
    publishControlPlaneMaterializationV2(project.paths.stateDir, materialization);
    selectEffectiveControlPlaneV2(project.paths.stateDir, {
      schemaVersion: 2,
      projectId: desired.projectId,
      composeProject: desired.composeProjectName,
      controlPlaneGenerationDigest: desired.generationV2.controlPlane.controlPlaneGenerationDigest,
      controlPlaneMaterializationDigest: materialization.controlPlaneMaterializationDigest,
      proxyContainerId: FAKE_PROXY_CONTAINER_ID,
      proxyImageId,
      sidecarContainerIds: [],
      networkIds: { agentInternal: FAKE_AGENT_INTERNAL_NETWORK_ID, proxyEgress: FAKE_PROXY_EGRESS_NETWORK_ID },
      securityContractHash: sha256Digest("duplicate-proxy-security-contract"),
      proofSchemaVersion: CONTROL_PLANE_PROOF_SCHEMA_VERSION,
      admissionContractEpoch: desired.generationV2.controlPlane.admissionContractEpoch,
      denyByDefaultBaseProofHash: sha256Digest("duplicate-proxy-deny-proof"),
      selectedAt: "2026-08-27T00:00:00.000Z",
      runfreeVersion: RUNFREE_VERSION,
    });
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "ps"
          && args.includes(`label=com.docker.compose.project=${projectName}`)
          && args.includes("label=com.docker.compose.service=proxy")) {
          return captureResult(0, `${FAKE_PROXY_CONTAINER_ID}\n${"3".repeat(64)}\n`);
        }
        return undefined;
      },
    });

    const status = await up(context, io, false, {});

    expect(status).toBe(1);
    flushWarnings();
    expect(vi.mocked(console.error).mock.calls.flat().join("\n"))
      .toContain("the runtime did not start: component evidence is invalid: live proxy evidence is duplicated");
    // Two containers claim to be the proxy, so nothing may pick between them:
    // no teardown, no creation, and above all no credentials.
    expect(composeUpCall(io)).toBeUndefined();
    expect(io.calls).not.toContainEqual(expect.objectContaining({
      method: "run",
      command: "docker",
      args: expect.arrayContaining(["compose", "down"]),
    }));
    expect(io.calls).not.toContainEqual(expect.objectContaining({ method: "admin", args: ["token", "sync"] }));
  });



  test.each(["list", "inspect", "churn", "relist"])("up fails before persisting a network when Docker network discovery fails (%s)", async (failure) => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const networkStatePath = path.join(project.paths.stateDir, "runtime-network.json");
    let lists = 0;
    const io = createRuntimeIO({
      admin: async () => 0,
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "docker" && args[0] === "network" && args[1] === "ls") {
          lists += 1;
          return failure === "list" || (failure === "relist" && lists > 1)
            ? captureResult(19, "", "network list failed")
            : captureResult(0, "1395a4232aaa\n");
        }
        if (command === "docker" && args[0] === "network" && args[1] === "inspect") {
          return captureResult(1, "[]", failure === "inspect"
            ? "permission denied"
            : "Error response from daemon: network 1395a4232aaa not found");
        }
        return captureResult(0);
      },
    });

    await expect(up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
    }, io, false, {})).rejects.toThrow("could not inspect Docker networks");

    expect(fs.existsSync(networkStatePath)).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
    expect(io.calls.filter((call) => call.method === "run")).toEqual([]);
    expect(lists).toBe(failure === "churn" ? 3 : failure === "relist" ? 2 : 1);
  });

  test("up inspects only the current compose project for runtime freshness", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const otherProject = "runfree-otherproject";
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "docker" && args[0] === "ps" && args.some((arg) => arg.includes(`com.docker.compose.project=${projectName}`))) {
          return captureResult(0);
        }
        if (command === "docker" && args[0] === "ps" && args.some((arg) => arg.includes(`com.docker.compose.project=${otherProject}`))) {
          return captureResult(0, "stale-other-id\n");
        }
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(0);
    expect(io.calls).toContainEqual(expect.objectContaining({
      method: "capture",
      command: "docker",
      args: ["ps", "--all", "--quiet", "--filter", `label=com.docker.compose.project=${projectName}`],
    }));
    expect(io.calls).not.toContainEqual(expect.objectContaining({
      method: "capture",
      command: "docker",
      args: expect.arrayContaining([`label=com.docker.compose.project=${otherProject}`]),
    }));
  });

  test("dry run reports a network without persisting runtime network state", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const networkStatePath = path.join(project.paths.stateDir, "runtime-network.json");
    // Dry run plans the same generation the real command would, which means
    // discovering overlays the way startup does: read-only Git queries are
    // expected, Docker calls are not.
    const io = createRuntimeIO({
      capture: (command) => {
        if (command === "docker") throw new Error("dry run should not inspect Docker");
        return undefined;
      },
    });

    const status = await runtimeDryRun({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: {
        RUNFREE_RUNTIME_DRY_RUN: "1",
        PATH: "/fake-bin",
      },
    }, io, "status");

    const [printed] = vi.mocked(console.log).mock.calls[0] ?? [];
    const dryRun = JSON.parse(String(printed)) as { network: RuntimeNetwork };
    expect(status).toBe(0);
    expect(dryRun.network.subnet).toMatch(/^172\.(30|31|28|29)\.\d+\.0\/24$/);
    expect(fs.existsSync(networkStatePath)).toBe(false);
    expect(io.calls).not.toContainEqual(expect.objectContaining({ command: "docker" }));
    expect(io.calls.every((call) => call.method === "capture" && call.command === "git")).toBe(true);
    const gitScans = io.calls.filter((call) => call.command === "git" && call.args.includes("ls-files"));
    expect(gitScans).toHaveLength(2);
    expect(gitScans.map((call) => call.args.slice(0, 2))).toEqual([
      ["-c", "core.fsmonitor="],
      ["-c", "core.fsmonitor="],
    ]);
  });

  test("status reports no migration action for retained v1 materialization state", () => {
    // The v1 materialization layout (generation.json / effective.json) is the
    // live runtime-files record, but the migrate-legacy-v1 planner arm is gone:
    // retained v1 state must not surface any migration action or evidence line.
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const context = {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    } satisfies RuntimeContext;
    publishMaterializedRuntimeGenerationV1(context, {});
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        return captureResult(0);
      },
    });

    expect(statusRuntime(context, io)).toBe(0);
    const output = vi.mocked(console.log).mock.calls.map((call) => call.join(" ")).join("\n");
    // The default view is the actionable posture with short digests; the
    // component/lifecycle dump sits behind --verbose.
    expect(output).not.toContain("launch behavior: per-session schema v2");
    expect(output).not.toMatch(/[0-9a-f]{64}/);
    expect(output).toContain("effective control plane: ");
    expect(output).toContain("runtime component and lifecycle detail: runfree status --verbose");
    expect(output).not.toContain("migrate legacy runtime state");
    expect(output).not.toContain("legacy v1 migration evidence");
    expect(output).toContain("next safe action: start the v2 runtime");
    // Session files are the only admission source, so the section is always
    // reported; with no runtime started it can only be unavailable.
    expect(output).toContain("session files: unavailable (proxy not running)");
    expect(output).not.toContain("Session files");

    vi.mocked(console.log).mockClear();
    expect(statusRuntime(context, io, { verbose: true })).toBe(0);
    const verbose = vi.mocked(console.log).mock.calls.map((call) => call.join(" ")).join("\n");
    expect(verbose).toContain("launch behavior: per-session schema v2");
    expect(verbose).toContain("next safe action: start the v2 runtime");
    expect(verbose).toContain("session files: unavailable (proxy not running)");
  });

  test("status reports host Git worktree support when host Git is new enough", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const context = {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    } satisfies RuntimeContext;
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "git" && args[0] === "--version") return captureResult(0, "git version 2.49.0\n");
        if (command === "git" && args[0] === "init") return captureResult(0);
        if (command === "git" && args[0] === "worktree" && args.at(-1) === "-h") {
          return captureResult(129, "    --[no-]relative-paths");
        }
        return captureResult(0);
      },
    });

    expect(statusRuntime(context, io)).toBe(0);
    const output = vi.mocked(console.log).mock.calls.map((call) => call.join(" ")).join("\n");
    expect(output).toContain("host git: 2.49.0 (worktrees: enabled)");

    vi.mocked(console.log).mockClear();
    expect(statusRuntime(context, io, { verbose: true })).toBe(0);
    const verbose = vi.mocked(console.log).mock.calls.map((call) => call.join(" ")).join("\n");
    expect(verbose).toContain("host git: 2.49.0 (worktrees: enabled)");
  });

  test("status reports host Git worktree support as disabled on old host Git", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const context = {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    } satisfies RuntimeContext;
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "git" && args[0] === "--version") return captureResult(0, "git version 2.43.0\n");
        if (command === "git" && args[0] === "init") return captureResult(0);
        if (command === "git" && args[0] === "worktree" && args.at(-1) === "-h") {
          return captureResult(129, "usage: git worktree repair [<path>...]");
        }
        return captureResult(0);
      },
    });

    expect(statusRuntime(context, io)).toBe(0);
    const output = vi.mocked(console.log).mock.calls.map((call) => call.join(" ")).join("\n");
    expect(output).toContain("host git: 2.43.0 (worktrees: disabled)");

    vi.mocked(console.log).mockClear();
    expect(statusRuntime(context, io, { verbose: true })).toBe(0);
    const verbose = vi.mocked(console.log).mock.calls.map((call) => call.join(" ")).join("\n");
    expect(verbose).toContain("host git: 2.43.0 (worktrees: disabled)");
  });

  test("a host Git probe failure drops the host git status line without changing the exit code or breaking other status lines", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const context = {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    } satisfies RuntimeContext;
    publishMaterializedRuntimeGenerationV1(context, {});
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        // "git --version" is unique to the host Git capability probe; other
        // Git calls (overlay discovery's `git ls-files`, etc.) must keep
        // working so a probe failure proves isolated to its own status line.
        if (command === "git" && args[0] === "--version") throw new Error("git probe exploded");
        return captureResult(0);
      },
    });

    expect(statusRuntime(context, io)).toBe(0);
    const output = vi.mocked(console.log).mock.calls.map((call) => call.join(" ")).join("\n");
    expect(output).not.toContain("host git:");
    // The rest of status still reports: a probe failure is isolated to its
    // own best-effort line.
    expect(output).toContain("next safe action: start the v2 runtime");
    expect(output).toContain("session files: unavailable (proxy not running)");
  });

  test("status surfaces open ingress forwarders", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const context = {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    } satisfies RuntimeContext;
    const components = publishMaterializedRuntimeGenerationV1(context, {});
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        // The ingress-forwarder listing: two open forwards for this project.
        if (command === "docker" && args[0] === "ps"
          && args.includes("label=io.runfree.container-role=ingress-forwarder")) {
          return captureResult(0, `runfree-ingress-port-${projectHash(projectRoot)}-3000\nrunfree-ingress-port-${projectHash(projectRoot)}-8080\n`);
        }
        // The status container table reads `{{json .}}` rows.
        if (command === "docker" && args[0] === "ps" && args.includes("{{json .}}")) {
          return captureResult(0, `${JSON.stringify({ Names: `${projectName}-proxy-1`, Status: "Up 4 minutes", Image: `${projectName}-proxy` })}\n`);
        }
        if (command === "docker" && args[0] === "ps"
          && args.includes(`label=com.docker.compose.project=${projectName}`)
          && !args.some((arg) => arg.includes("com.docker.compose.service="))) {
          return captureResult(0, "agent-id\nproxy-id\n");
        }
        if (command === "docker" && args[0] === "inspect" && args.some((arg) => arg.includes("io.runfree.runtime-digest"))) {
          return captureResult(0, runtimeContainerLabelRows(components, {
            composeProject: projectName,
            projectId: projectHash(projectRoot),
          }, ["agent", "proxy"]));
        }
        return captureResult(0);
      },
    });

    expect(statusRuntime(context, io)).toBe(0);
    const output = vi.mocked(console.log).mock.calls.map((call) => call.join(" ")).join("\n");
    expect(output).toContain("ingress forwarders: 2 open");
    expect(output).toContain("NAME");
    expect(output).toMatch(new RegExp(`${projectName}-proxy-1\\s+Up 4 minutes\\s+${projectName}-proxy`));
    expect(output).not.toContain("\t");
  });

  describe("host-service status (design \"Policy shape\", Re-check, SR13)", () => {
    const platformDescriptor = Object.getOwnPropertyDescriptor(process, "platform") as PropertyDescriptor;
    afterEach(() => {
      Object.defineProperty(process, "platform", platformDescriptor);
    });

    const PROXY_ID = "a".repeat(64);

    // A darwin host with idb listening on 10882 and a running proxy whose
    // gateway status read is answered by `gateway` (undefined: no proxy).
    // `dockerPs` answers the published-port check's `docker ps --format
    // {{.Ports}}` (default: nothing published); `hostServices: false` approves none.
    // `engine: true` makes it a Linux host on its own local Docker Engine
    // (unix socket, this host's name and kernel) instead.
    function hostServiceStatusFixture(
      gateway: (() => ReturnType<typeof captureResult>) | undefined,
      options: { dockerPs?: ReturnType<typeof captureResult>; hostServices?: boolean; engine?: boolean } = {},
    ) {
      const projectRoot = path.join(tmp, "project");
      const project = options.hostServices === false
        ? prepareProject(projectRoot)
        : prepareProjectWithHostServices(projectRoot, { idb: { target: "host-loopback", port: 10882 } });
      const context = {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: {
          PATH: "/fake-bin",
          XDG_STATE_HOME: path.join(tmp, "xdg-state"),
          ...(options.engine ? { DOCKER_HOST: "unix:///var/run/docker.sock" } : {}),
        },
        network: fixedNetwork,
      } satisfies RuntimeContext;
      Object.defineProperty(process, "platform", { value: options.engine ? "linux" : "darwin" });
      const gatewayReads: string[][] = [];
      const io = createRuntimeIO({
        capture: (command, args) => {
          if (options.engine && command === "docker" && args[0] === "info" && args.includes("{{json .}}")) {
            return captureResult(0, JSON.stringify({ OperatingSystem: "Debian GNU/Linux 13 (trixie)", Name: os.hostname(), KernelVersion: os.release() }));
          }
          if (command === "docker" && args[0] === "info") return captureResult(0);
          if (command === "/usr/sbin/lsof") return captureResult(0, "p4242\ncidb_companion\nf7\nn127.0.0.1:10882\n");
          if (options.dockerPs && command === "docker" && args[0] === "ps" && args.includes("{{.Ports}}")) return options.dockerPs;
          if (gateway && command === "docker" && args[0] === "ps" && args.includes("--quiet")
            && args.includes("label=com.docker.compose.service=proxy")) {
            return captureResult(0, `${PROXY_ID}\n`);
          }
          if (gateway && command === "docker" && args[0] === "exec" && args.includes(PROXY_ID)
            && args.includes("/run/runfree-proxy-status/host-service-gateway.json")) {
            gatewayReads.push(args);
            return gateway();
          }
          return captureResult(0);
        },
      });
      return { context, io, gatewayReads };
    }

    function gatewayStatusJson(fields: Record<string, unknown>): string {
      return `${JSON.stringify({ schemaVersion: 1, policyGeneration: `sha256:${"1".repeat(64)}`, writtenAt: "2026-10-04T00:00:00.000Z", ...fields })}\n`;
    }

    function statusOutput(): { out: string; err: string } {
      flushWarnings();
      return {
        out: vi.mocked(console.log).mock.calls.map((call) => call.join(" ")).join("\n"),
        err: vi.mocked(console.error).mock.calls.flat().join("\n"),
      };
    }

    test("status reports a healthy host service and its pinned gateway, and raises no warning", () => {
      const { context, io, gatewayReads } = hostServiceStatusFixture(() => captureResult(0, gatewayStatusJson({ gatewayIp: "192.168.65.254" })));

      expect(statusRuntime(context, io)).toBe(0);
      const { out, err } = statusOutput();
      expect(out).toContain("host services: idb 127.0.0.1:10882 (idb_companion)");
      expect(out).toContain("host-service gateway: 192.168.65.254");
      expect(err).not.toContain("runfree warning:");
      expect(gatewayReads).toHaveLength(1);
    });

    const publishedPortReads = (io: { calls: RuntimeIoCall[] }): RuntimeIoCall[] => io.calls
      .filter((call) => call.method === "capture" && call.command === "docker" && call.args[0] === "ps"
        && call.args.includes("{{.Ports}}"));

    // Regression (Linux commit 4, C1/C4): status names a port a container
    // published after `add`, from one `docker ps` read; a failed read is one
    // warning; neither changes the exit code.
    test.each([
      ["published", captureResult(0, "0.0.0.0:10882->80/tcp, [::]:10882->80/tcp\n"),
        "host service idb (127.0.0.1:10882): published by a container (docker ps)"],
      ["failed", captureResult(1, "", "Cannot connect to the Docker daemon"),
        "host services: container-published ports were not checked: docker ps exited with status 1"],
    ])("status warns once from its one docker ps read (%s) and still succeeds", (_label, dockerPs, warning) => {
      const { context, io } = hostServiceStatusFixture(() => captureResult(0, gatewayStatusJson({ gatewayIp: "192.168.65.254" })), { dockerPs });

      expect(statusRuntime(context, io)).toBe(0);
      const { err } = statusOutput();
      expect(err).toContain(warning);
      expect(err.split(warning)).toHaveLength(2);
      expect(publishedPortReads(io)).toHaveLength(1);
    });

    // Regression (Linux commit 4, C1), Engine: on a local Docker Engine the
    // /proc listener check sees either no visible listener (root's socket,
    // uid 0) or a visible one; the real `hostServiceOwnerWarnings` still reads
    // `docker ps` and names the container-published port.
    test.each(["hidden", "visible"] as const)("status on a Linux Docker Engine host names a port docker ps shows published, beside a %s /proc listener", (shape) => {
      const { context, io } = hostServiceStatusFixture(() => captureResult(0, gatewayStatusJson({ gatewayIp: "192.168.65.254" })),
        { dockerPs: captureResult(0, "0.0.0.0:10882->80/tcp, [::]:10882->80/tcp\n"), engine: true });
      hostListenerProc.procFs = linuxListenerProc(shape);
      try {
        expect(statusRuntime(context, io)).toBe(0);
      } finally {
        hostListenerProc.procFs = undefined;
      }
      const { err } = statusOutput();
      const warning = "host service idb (127.0.0.1:10882): published by a container (docker ps)";
      expect(err).toContain(warning);
      expect(err.split(warning)).toHaveLength(2);
      // The listener check read the fixture /proc, not lsof (nor this host's /proc).
      if (shape === "hidden") expect(err).toContain("no visible listener (a socket owned by uid 0 on *:10882)");
      expect(io.calls.some((call) => call.command === "/usr/sbin/lsof")).toBe(false);
      expect(publishedPortReads(io)).toHaveLength(1);
      // The fixture is this host's own Engine: the relay is what it dictates.
      expect(hostServiceRelayMode(context, io)).toBe("engine-relay");
    });

    test("status with no approved host service makes no docker ps read", () => {
      const { context, io } = hostServiceStatusFixture(undefined, { hostServices: false });

      expect(statusRuntime(context, io)).toBe(0);
      expect(publishedPortReads(io)).toHaveLength(0);
    });

    test("status shows an unavailable gateway with its reason and still succeeds", () => {
      const { context, io } = hostServiceStatusFixture(() => captureResult(0, gatewayStatusJson({
        unavailableReason: "gateway address changed from 192.168.65.254 to 192.168.65.2; run `runfree rebuild`",
      })));

      expect(statusRuntime(context, io)).toBe(0);
      const { out } = statusOutput();
      expect(out).toContain("host-service gateway: unavailable (gateway address changed from 192.168.65.254 to 192.168.65.2; run `runfree rebuild`)");
    });

    test("status prints an unknown gateway without a warning when the proxy is not running", () => {
      const { context, io, gatewayReads } = hostServiceStatusFixture(undefined);

      expect(statusRuntime(context, io)).toBe(0);
      const { out, err } = statusOutput();
      expect(out).toContain("host-service gateway: unknown (proxy not running)");
      expect(err).not.toContain("host-service gateway");
      expect(gatewayReads).toHaveLength(0);
    });

    test.each([
      ["the read fails", () => captureResult(1, "", "cat: no such file")],
      ["the file is malformed", () => captureResult(0, gatewayStatusJson({ gatewayIp: "192.168.65.254", extra: true }))],
    ])("status prints an unknown gateway and a warning when %s, and still succeeds", (_label, gateway) => {
      const { context, io } = hostServiceStatusFixture(gateway);

      expect(statusRuntime(context, io)).toBe(0);
      const { out, err } = statusOutput();
      expect(out).toContain("host-service gateway: unknown");
      expect(err).toContain("runfree warning:");
      expect(err).toContain("host-service gateway");
    });

    test("an unavailable live-owner probe is a warning, never an error, and status still succeeds", () => {
      const projectRoot = path.join(tmp, "project");
      const project = prepareProjectWithHostServices(projectRoot, { idb: { target: "host-loopback", port: 10882 } });
      const context = {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin", XDG_STATE_HOME: path.join(tmp, "xdg-state") },
        network: fixedNetwork,
      } satisfies RuntimeContext;
      // No darwin stub: the live-owner probe is unavailable on this platform.
      const io = createRuntimeIO({
        capture: (command, args) => (command === "docker" && args[0] === "info" ? captureResult(0) : undefined),
      });

      expect(statusRuntime(context, io)).toBe(0);
      flushWarnings();
      const errOutput = vi.mocked(console.error).mock.calls.flat().join("\n");
      expect(errOutput).toContain("runfree warning:");
      expect(errOutput).toContain("host service idb (127.0.0.1:10882):");
    });

    test("status prints no host-services line when none are approved", () => {
      const projectRoot = path.join(tmp, "project");
      const project = prepareProject(projectRoot);
      const context = {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin", XDG_STATE_HOME: path.join(tmp, "xdg-state") },
        network: fixedNetwork,
      } satisfies RuntimeContext;
      const io = createRuntimeIO({
        capture: (command, args) => (command === "docker" && args[0] === "info" ? captureResult(0) : undefined),
      });

      expect(statusRuntime(context, io)).toBe(0);
      const output = vi.mocked(console.log).mock.calls.map((call) => call.join(" ")).join("\n");
      expect(output).not.toContain("host services:");
    });
  });

  /** Selects a `files`-backed effective control plane for `context`'s project. */
  function selectFileBackedControlPlaneForStatus(context: RuntimeContext, proxyContainerId: string): void {
    const stateDir = context.project.paths.stateDir;
    const projectId = projectHash(context.projectRoot);
    const composeProject = composeProjectName(context.projectRoot);
    const generation = createControlPlaneGenerationV2({
      projectId,
      composeProject,
      proxyImageInputDigest: sha256Digest("proxy-image-input"),
      controlPlaneTopologyDigest: sha256Digest("control-plane-topology"),
      admissionContractEpoch: 1,
    });
    const manifest = createControlPlaneMaterializationManifestV2({
      projectId,
      composeProject,
      generation,
      proxyImageRef: "runfree/proxy:test",
      proxyImageId: sha256Digest("proxy-image-id"),
      renderedControlPlaneSha256: generation.controlPlaneTopologyDigest,
      sessionAdmissionSource: "files",
    });
    publishControlPlaneMaterializationV2(stateDir, manifest);
    selectEffectiveControlPlaneV2(stateDir, {
      schemaVersion: 2,
      projectId,
      composeProject,
      controlPlaneGenerationDigest: generation.controlPlaneGenerationDigest,
      controlPlaneMaterializationDigest: manifest.controlPlaneMaterializationDigest,
      proxyContainerId,
      proxyImageId: manifest.proxyImageId,
      sidecarContainerIds: [],
      networkIds: { agentInternal: "8".repeat(64), proxyEgress: "9".repeat(64) },
      securityContractHash: sha256Digest("security-contract"),
      proofSchemaVersion: CONTROL_PLANE_PROOF_SCHEMA_VERSION,
      admissionContractEpoch: 1,
      denyByDefaultBaseProofHash: sha256Digest("deny-by-default-base-proof"),
      selectedAt: "2026-09-07T11:59:00.000Z",
      runfreeVersion: "0.3.0",
    });
  }

  test("formats one session-file status line per the proxy's own verdict", () => {
    const served = "a".repeat(64);
    expect(formatSessionFileStatusLine({
      sessionKey: served,
      name: `${served}.json`,
      sourceIp: "172.31.90.10",
      malformed: false,
      aliveUntil: "2026-09-07T12:05:00.000Z",
      eligible: true,
      wallActive: true,
    })).toBe(`${served}: served until 2026-09-07T12:05:00.000Z`);

    const ineligible = "b".repeat(64);
    expect(formatSessionFileStatusLine({
      sessionKey: ineligible,
      name: `${ineligible}.json`,
      sourceIp: "172.31.90.11",
      malformed: false,
      aliveUntil: "2026-09-07T12:05:00.000Z",
      eligible: false,
      wallActive: true,
    })).toBe(`${ineligible}: on disk, not served (ineligible)`);

    const expired = "c".repeat(64);
    expect(formatSessionFileStatusLine({
      sessionKey: expired,
      name: `${expired}.json`,
      sourceIp: "172.31.90.12",
      malformed: false,
      aliveUntil: "2026-08-01T00:00:00.000Z",
      eligible: true,
      wallActive: false,
    })).toBe(`${expired}: on disk, not served (expired)`);

    expect(formatSessionFileStatusLine({
      name: "notes.json",
      malformed: true,
    })).toBe("notes.json: on disk, not served (malformed)");
  });

  test("status lists served and not-served session files under the files source", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const context = {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    } satisfies RuntimeContext;
    publishMaterializedRuntimeGenerationV1(context, {});
    const proxyContainerId = "7".repeat(64);
    selectFileBackedControlPlaneForStatus(context, proxyContainerId);
    const servedKey = "a".repeat(64);
    const expiredKey = "b".repeat(64);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "docker" && args[0] === "ps" && args.includes("--quiet") && !args.includes("--all") && args.includes("--no-trunc")
          && args.includes(`label=com.docker.compose.project=${projectName}`)
          && args.includes("label=com.docker.compose.service=proxy")) {
          return captureResult(0, `${proxyContainerId}\n`);
        }
        if (command === "docker" && args[0] === "exec" && args[4] === proxyContainerId) {
          return captureResult(0, `${JSON.stringify([
            { sessionKey: servedKey, sourceIp: "172.31.90.10", aliveUntil: "2026-09-07T12:05:00.000Z", nonce: "a".repeat(32), eligible: true, wallActive: true },
            { sessionKey: expiredKey, sourceIp: "172.31.90.11", aliveUntil: "2026-08-01T00:00:00.000Z", nonce: "b".repeat(32), eligible: true, wallActive: false },
          ])}\n`);
        }
        return captureResult(0);
      },
    });

    expect(statusRuntime(context, io)).toBe(0);
    const output = vi.mocked(console.log).mock.calls.map((call) => call.join(" ")).join("\n");
    expect(output).toContain("Session files:");
    expect(output).toContain(`${servedKey}: served until 2026-09-07T12:05:00.000Z`);
    expect(output).toContain(`${expiredKey}: on disk, not served (expired)`);
  });

  test("status reports session files unavailable when the proxy is not running", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const context = {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    } satisfies RuntimeContext;
    publishMaterializedRuntimeGenerationV1(context, {});
    selectFileBackedControlPlaneForStatus(context, "7".repeat(64));
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        // No running proxy container for this project: status must report,
        // not throw or hang.
        if (command === "docker" && args[0] === "ps" && args.includes("--quiet") && !args.includes("--all") && args.includes("--no-trunc")
          && args.includes("label=com.docker.compose.service=proxy")) {
          return captureResult(0, "");
        }
        return captureResult(0);
      },
    });

    expect(statusRuntime(context, io)).toBe(0);
    const output = vi.mocked(console.log).mock.calls.map((call) => call.join(" ")).join("\n");
    expect(output).toContain("session files: unavailable (");
    expect(output).not.toContain("Session files:");
  });

  test("status reports session files unavailable when the served-set read fails", () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const context = {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    } satisfies RuntimeContext;
    publishMaterializedRuntimeGenerationV1(context, {});
    const proxyContainerId = "7".repeat(64);
    selectFileBackedControlPlaneForStatus(context, proxyContainerId);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "docker" && args[0] === "ps" && args.includes("--quiet") && !args.includes("--all") && args.includes("--no-trunc")
          && args.includes(`label=com.docker.compose.project=${projectName}`)
          && args.includes("label=com.docker.compose.service=proxy")) {
          return captureResult(0, `${proxyContainerId}\n`);
        }
        // The served-set read fails outright.
        if (command === "docker" && args[0] === "exec" && args[4] === proxyContainerId) {
          return captureResult(1, "", "no such container");
        }
        return captureResult(0);
      },
    });

    expect(statusRuntime(context, io)).toBe(0);
    const output = vi.mocked(console.log).mock.calls.map((call) => call.join(" ")).join("\n");
    expect(output).toContain("session files: unavailable (");
    expect(output).not.toContain("Session files:");
  });

  test("resources lists Docker resources scoped to the project", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const projectId = projectHash(projectRoot);
    const json = (rows: Array<Record<string, string>>) => `${rows.map((row) => JSON.stringify(row)).join("\n")}\n`;
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        // Every list command reads structured rows; only `image inspect` differs.
        if (command === "docker" && ["ps", "network", "volume"].includes(args[0] ?? "")) expect(args).toContain("{{json .}}");
        if (command === "docker" && args[0] === "image" && args[1] === "ls") expect(args).toContain("{{json .}}");
        if (command === "docker" && args[0] === "ps") {
          expect(args).toContain(`label=io.runfree.project-id=${projectId}`);
          expect(args).toContain(`label=com.docker.compose.project=${projectName}`);
          return captureResult(0, json([
            {
              Names: `runfree-session-${projectId}-rf-20260827-example`,
              Status: "Up 2 minutes",
              Image: "runfree/agent-runtime:abc123",
              Labels: `com.docker.compose.service=session-agent,io.runfree.runtime-digest=sha256:runtime,com.docker.compose.project.config_files=a.yml,b.yml`,
            },
            {
              Names: `${projectName}-proxy-1`,
              Status: "Exited (0)",
              Image: `${projectName}-proxy`,
              Labels: "com.docker.compose.service=proxy,io.runfree.runtime-digest=sha256:runtime",
            },
          ]));
        }
        if (command === "docker" && args[0] === "network" && args[1] === "ls") {
          expect(args).toContain(`label=com.docker.compose.project=${projectName}`);
          return captureResult(0, json([
            { Name: `${projectName}_agent_internal`, Driver: "bridge", Scope: "local" },
            { Name: `${projectName}_proxy_egress`, Driver: "bridge", Scope: "local" },
          ]));
        }
        if (command === "docker" && args[0] === "volume" && args[1] === "ls") {
          if (args.includes(`label=com.docker.compose.project=${projectName}`)) {
            return captureResult(0, json([
              { Name: `${projectName}_runfree-commandhistory`, Driver: "local", Scope: "local" },
              { Name: `runfree-deps-${projectId}-root-node-modules`, Driver: "local", Scope: "local" },
              { Name: `${projectName}_runfree-oauth-state`, Driver: "local", Scope: "local" },
            ]));
          }
          if (args.includes(`name=runfree-deps-${projectId}-`)) {
            return captureResult(0, json([
              { Name: `runfree-deps-${projectId}-root-node-modules`, Driver: "local", Scope: "local" },
              { Name: `runfree-deps-${projectId}-npm-cache`, Driver: "local", Scope: "local" },
              { Name: `not-runfree-deps-${projectId}-leak`, Driver: "local", Scope: "local" },
            ]));
          }
        }
        if (command === "docker" && args[0] === "image" && args[1] === "ls") {
          if (args.includes(`label=io.runfree.project-id=${projectId}`)) {
            return captureResult(0, json([
              { Repository: "runfree/agent-runtime", Tag: "abc123", ID: "img-runtime", CreatedSince: "2 hours ago", Size: "1.2GB" },
              { Repository: `${projectName}-proxy`, Tag: "latest", ID: "img-proxy", CreatedSince: "2 hours ago", Size: "420MB" },
              { Repository: "<none>", Tag: "<none>", ID: "img-dangling", CreatedSince: "3 hours ago", Size: "1MB" },
            ]));
          }
        }
        if (command === "docker" && args[0] === "image" && args[1] === "inspect") {
          // Dangling `<none>:<none>` refs are never passed to inspect.
          expect(args).toEqual([
            "image",
            "inspect",
            "--format",
            "{{json .Config.Labels}}",
            "runfree/agent-runtime:abc123",
            `${projectName}-proxy:latest`,
          ]);
          return captureResult(0, [
            JSON.stringify({ "io.runfree.image-role": "agent-runtime", "io.runfree.runtime-digest": "sha256:runtime" }),
            JSON.stringify({ "io.runfree.image-role": "proxy-runtime", "io.runfree.runtime-digest": "sha256:runtime" }),
            "",
          ].join("\n"));
        }
        return captureResult(0);
      },
    });

    const status = await resourcesRuntime({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io);

    expect(status).toBe(0);
    const output = vi.mocked(console.log).mock.calls.map((call) => call.join(" ")).join("\n");
    expect(output).toContain(`project: ${projectName}`);
    expect(output).toContain(`project id: ${projectId}`);
    expect(output).not.toContain("\t");
    expect(output).toMatch(new RegExp(`runfree-session-${projectId}-rf-20260827-example\\s+Up 2 minutes\\s+runfree/agent-runtime:abc123\\s+session-agent\\s+sha256:runtime`));
    expect(output).toMatch(new RegExp(`${projectName}-proxy-1\\s+Exited \\(0\\)\\s+${projectName}-proxy\\s+proxy\\s+sha256:runtime`));
    expect(output).toContain(`${projectName}_agent_internal  bridge  local`);
    expect(output).toMatch(new RegExp(`${projectName}_runfree-commandhistory\\s+local\\s+local\\s+compose`));
    expect(output).toMatch(new RegExp(`runfree-deps-${projectId}-root-node-modules\\s+local\\s+local\\s+dependency-overlay`));
    expect(output).not.toMatch(new RegExp(`runfree-deps-${projectId}-root-node-modules\\s+local\\s+local\\s+compose`));
    expect(output).not.toContain(`not-runfree-deps-${projectId}-leak`);
    expect(output).toMatch(/runfree\/agent-runtime:abc123\s+img-runtime\s+2 hours ago\s+1\.2GB\s+agent-runtime\s+sha256:runtime/);
    expect(output).toMatch(/<none>:<none>\s+img-dangling\s+3 hours ago\s+1MB/);
  });

  test("up aborts when stale compose container removal fails", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "docker" && args[0] === "ps"
          && args.some((arg) => arg.includes(`com.docker.compose.project=${projectName}`))) {
          if (args.some((arg) => arg.includes("com.docker.compose.service="))) return captureResult(0);
          return captureResult(0, "stale-id\n");
        }
        if (command === "docker" && args[0] === "inspect" && args.some((arg) => arg.includes("NetworkSettings.Networks"))) {
          return captureResult(0, "stale-id\twrong_default\n");
        }
        if (command === "docker" && args[0] === "inspect") return captureResult(0, "wrong_default\n");
        return captureResult(0);
      },
      run: (command, args) => {
        if (command === "docker" && args[0] === "container" && args[1] === "rm") return 17;
        return 0;
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(17);
  });

  test("up accepts exposed-but-unpublished proxy ports before token sync", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(31);
  });

  test("up rejects loopback-only published agent TCP ports before token sync", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
      capture: (command, args) => {
        if (command === "docker" && args[0] === "inspect" && args.includes(FAKE_PROXY_CONTAINER_ID) && !args.includes("--format")) {
          return captureResult(0, JSON.stringify([
            {
              Id: FAKE_AGENT_CONTAINER_ID,
              Config: { User: "1000:1000" },
              HostConfig: {
                CapAdd: null,
                CapDrop: ["NET_ADMIN", "NET_RAW"],
                NetworkMode: `${projectName}_agent_internal`,
                PortBindings: { "47123/tcp": [{ HostIp: "127.0.0.1", HostPort: "47123" }] },
                SecurityOpt: ["no-new-privileges:true"],
              },
              NetworkSettings: {
                Ports: { "47123/tcp": [{ HostIp: "127.0.0.1", HostPort: "47123" }] },
                Networks: { [`${projectName}_agent_internal`]: { IPAddress: fixedNetwork.agentIp } },
              },
            },
            {
              Id: FAKE_PROXY_CONTAINER_ID,
              HostConfig: {
                CapAdd: ["NET_ADMIN"],
                CapDrop: ["NET_RAW"],
                ExtraHosts: ["gateway.runfree.internal:host-gateway"],
                NetworkMode: `${projectName}_agent_internal`,
                PortBindings: {},
                SecurityOpt: ["no-new-privileges:true"],
              },
              NetworkSettings: {
                Ports: { "8080/tcp": null },
                Networks: {
                  [`${projectName}_agent_internal`]: { IPAddress: fixedNetwork.proxyIp },
                  [`${projectName}_proxy_egress`]: { IPAddress: fixedNetwork.proxyEgressIp },
                },
              },
            },
          ]));
        }
        if (command === "docker" && args[0] === "exec" && args.includes(FAKE_PROXY_CONTAINER_ID) && args.join(" ").includes("CapBnd")) {
          return captureResult(0, "0000000000001000\n");
        }
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.some((call) => call.method === "admin" && call.args.join(" ") === "token sync")).toBe(false);
  });

  test("up reuses the persisted runtime network while its own Docker networks are active", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    fs.mkdirSync(project.paths.stateDir, { recursive: true });
    fs.writeFileSync(
      path.join(project.paths.stateDir, "runtime-network.json"),
      `${JSON.stringify(fixedNetwork, null, 2)}\n`,
    );
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
      capture: (command, args) => {
        if (command === "docker" && args[0] === "network" && args[1] === "ls") {
          return captureResult(0, "own-agent-internal\nown-proxy-egress\nforeign-network\n");
        }
        if (command === "docker" && args[0] === "network" && args[1] === "inspect" && args.includes("--format")) {
          return captureResult(0, [
            fixedNetwork.subnet,
            fixedNetwork.proxyEgressSubnet,
            "172.31.200.0/24",
            "",
          ].join("\n"));
        }
        if (command === "docker" && args[0] === "network" && args[1] === "inspect" && args.includes("own-agent-internal")) {
          return captureResult(0, JSON.stringify([
            {
              Name: `${projectName}_agent_internal`,
              IPAM: { Config: [{ Subnet: fixedNetwork.subnet }] },
            },
            {
              Name: `${projectName}_proxy_egress`,
              IPAM: { Config: [{ Subnet: fixedNetwork.proxyEgressSubnet, Gateway: fixedNetwork.proxyEgressGateway }] },
            },
            {
              Name: "foreign-network",
              IPAM: { Config: [{ Subnet: "172.31.200.0/24" }] },
            },
          ]));
        }
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
    }, io, false, {});

    expect(status).toBe(31);
    expect(composeUpCall(io)?.env).toMatchObject({
      RUNFREE_SUBNET: fixedNetwork.subnet,
      RUNFREE_PROXY_IP: fixedNetwork.proxyIp,
      RUNFREE_CONTAINER_IP: fixedNetwork.agentIp,
      RUNFREE_PROXY_EGRESS_SUBNET: fixedNetwork.proxyEgressSubnet,
      RUNFREE_PROXY_EGRESS_GATEWAY: fixedNetwork.proxyEgressGateway,
      RUNFREE_PROXY_EGRESS_IP: fixedNetwork.proxyEgressIp,
    });
  });

  test("up refuses a mislabelled session named volume before syncing proxy-managed tokens", async () => {
    const projectRoot = path.join(tmp, "project");
    // A pnpm project, so dependency overlays mount session named volumes.
    fs.mkdirSync(projectRoot, { recursive: true });
    fs.writeFileSync(path.join(projectRoot, "package.json"), JSON.stringify({ packageManager: "pnpm@10.28.0" }));
    fs.writeFileSync(path.join(projectRoot, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
      capture: (command, args) => {
        // A pre-placed local volume that `docker volume create` reused keeps its
        // own labels, so it is not owned by this Compose project.
        if (command === "docker" && args[0] === "volume" && args[1] === "inspect") {
          return captureResult(0, JSON.stringify(args.slice(2).map((name) => ({
            Name: name,
            Driver: "local",
            Scope: "local",
            Mountpoint: `/var/lib/docker/volumes/${name}/_data`,
            Labels: { "com.docker.compose.project": "someone-else" },
            Options: {},
          }))));
        }
        return undefined;
      },
    });

    const status = await up({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    flushWarnings();
    const warningText = vi.mocked(console.error).mock.calls.flat().join("\n");
    expect(warningText).toContain("has invalid Compose ownership labels");
    expect(warningText).toContain("session named-volume setup failed");
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
  });

  test("up validates the runtime topology before syncing proxy-managed tokens", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "docker" && args[0] === "inspect" && args.includes(FAKE_PROXY_CONTAINER_ID) && !args.includes("--format")) {
          return captureResult(0, JSON.stringify([
            {
              Id: FAKE_AGENT_CONTAINER_ID,
              HostConfig: { CapAdd: null, CapDrop: ["NET_ADMIN", "NET_RAW"], NetworkMode: `${projectName}_agent_internal`, PortBindings: {} },
              NetworkSettings: { Ports: {}, Networks: { [`${projectName}_agent_internal`]: { IPAddress: fixedNetwork.agentIp } } },
            },
            {
              Id: FAKE_PROXY_CONTAINER_ID,
              HostConfig: { NetworkMode: `${projectName}_agent_internal`, PortBindings: {} },
              NetworkSettings: {
                Ports: { "8080/tcp": null },
                Networks: {
                  [`${projectName}_agent_internal`]: { IPAddress: fixedNetwork.proxyIp },
                  [`${projectName}_proxy_egress`]: { IPAddress: fixedNetwork.proxyEgressIp },
                },
              },
            },
          ]));
        }
        if (command === "docker" && args[0] === "network" && args[1] === "inspect") {
          if (args.includes(`${projectName}_proxy_egress`)) {
            return captureResult(0, JSON.stringify([{
              Name: `${projectName}_proxy_egress`,
              Internal: false,
              EnableIPv6: false,
              IPAM: { Config: [{ Subnet: fixedNetwork.proxyEgressSubnet, Gateway: fixedNetwork.proxyEgressGateway }] },
              Containers: {
                [FAKE_PROXY_CONTAINER_ID]: { Name: `${projectName}-proxy-1` },
              },
            }]));
          }
          return captureResult(0, JSON.stringify([{
            Name: `${projectName}_agent_internal`,
            Internal: true,
            EnableIPv6: false,
            Options: { "com.docker.network.bridge.inhibit_ipv4": "true" },
            IPAM: { Config: [{ Subnet: fixedNetwork.subnet }] },
            Containers: {
              [FAKE_AGENT_CONTAINER_ID]: { Name: `${projectName}-agent-1` },
              [FAKE_PROXY_CONTAINER_ID]: { Name: `${projectName}-proxy-1` },
            },
          }]));
        }
        if (command === "docker"
          && args[0] === "exec"
          && args.includes(FAKE_AGENT_CONTAINER_ID)
          && args.join(" ").includes("/dev/tcp/1.1.1.1/443")) {
          return captureResult(0, "direct TCP egress unexpectedly connected\n");
        }
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    flushWarnings();
    expect(vi.mocked(console.error).mock.calls.flat().join("\n")).toContain("runtime topology validation failed");
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
  });

  // Startup waits for firewall readiness against one exact proxy, and only
  // afterwards fetches and validates the live nftables table that mints the
  // deny-by-default observation. Readiness therefore attests a container that
  // validation has not yet looked at, and Docker can recreate the proxy in
  // between. `expectedProxyId` threads the readiness identity into topology
  // validation and the marker write so a replacement cannot inherit its
  // predecessor's readiness.
  test("up refuses a proxy replaced between firewall readiness and live-table validation", async () => {
    // Readiness reads firewall.json alone; the admin convergence receipt reads
    // it together with request-proxy.json in one shell exec, so an exact
    // argument match is what separates the two.
    const isReadinessFirewallRead = (call: RuntimeIoCall): boolean => call.method === "capture"
      && call.command === "docker"
      && call.args[0] === "exec"
      && call.args.includes("cat")
      && call.args.includes("/run/runfree-proxy-status/firewall.json");
    const isLiveTableFetch = (call: RuntimeIoCall): boolean => call.method === "capture"
      && call.command === "docker"
      && call.args.join(" ").includes("nft -j list table inet runfree_proxy");

    // The window is real: a clean startup reads readiness first and fetches the
    // live table only afterwards. Without that order there is nothing for the
    // readiness identity to be carried across, and the guard below guards
    // nothing.
    const baselineRoot = path.join(tmp, "project");
    const baselineProject = prepareProject(baselineRoot);
    const baselineIo = createRuntimeIO();
    expect(await up({
      projectRoot: baselineRoot,
      project: baselineProject,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, baselineIo, false, {})).toBe(0);
    // Baseline also fixes what the refusal below has to withhold: a startup
    // that reaches the end publishes the durable selection sessions launch
    // against, in its own state directory.
    expect(readEffectiveControlPlaneV2(baselineProject.paths.stateDir)).toBeDefined();
    const readinessRead = baselineIo.calls.findIndex(isReadinessFirewallRead);
    const liveTableFetch = baselineIo.calls.findIndex(isLiveTableFetch);
    expect(readinessRead).toBeGreaterThanOrEqual(0);
    expect(liveTableFetch).toBeGreaterThan(readinessRead);

    // Now recreate the proxy inside that window: readiness observes the proxy
    // the fake answers for, and every service-container lookup after it
    // resolves a different exact identity.
    const replacedProxyId = "b".repeat(64);
    const projectRoot = path.join(tmp, "replaced-proxy", "project");
    const project = prepareProject(projectRoot);
    let readinessSettled = false;
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
      capture: (command, args) => {
        if (isReadinessFirewallRead({ method: "capture", command, args })) {
          readinessSettled = true;
          return undefined;
        }
        if (readinessSettled
          && command === "docker"
          && args[0] === "ps"
          && args.some((arg) => arg.includes("com.docker.compose.service=proxy"))) {
          return captureResult(0, `${replacedProxyId}\n`);
        }
        return undefined;
      },
    });

    const status = await up({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    flushWarnings();
    expect(vi.mocked(console.error).mock.calls.flat().join("\n"))
      .toContain("proxy container changed after firewall readiness");
    // The refusal lands before the replacement's table is ever fetched, so no
    // deny-by-default observation is minted from it.
    expect(io.calls.some(isLiveTableFetch)).toBe(false);
    // And nothing downstream of validation ran: no proxy-managed token sync,
    // and no durable control-plane selection to launch sessions against.
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
    expect(readEffectiveControlPlaneV2(project.paths.stateDir)).toBeUndefined();
  });

  test("up rejects proxy nftables table without server-UID DNS denial before syncing tokens", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
      capture: (command, args) => {
        const text = args.join(" ");
        if (command === "docker" && args[0] === "exec" && text.includes("nft -j list table inet runfree_proxy")) {
          return captureResult(0, JSON.stringify({
            nftables: [
              { table: { family: "inet", name: "runfree_proxy" } },
              { set: { family: "inet", table: "runfree_proxy", name: "allowed_ipv4", type: "ipv4_addr" } },
              { chain: { family: "inet", table: "runfree_proxy", name: "input", type: "filter", hook: "input", prio: 0, policy: "drop" } },
              { chain: { family: "inet", table: "runfree_proxy", name: "output", type: "filter", hook: "output", prio: 0, policy: "drop" } },
              { chain: { family: "inet", table: "runfree_proxy", name: "forward", type: "filter", hook: "forward", prio: 0, policy: "drop" } },
            ],
          }));
        }
        return undefined;
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
  });

  test("up rejects incomplete owned-table nftables proof before syncing tokens", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
      capture: (command, args) => {
        const text = args.join(" ");
        if (command === "docker" && args[0] === "exec" && text.includes("nft -j list table inet runfree_proxy")) {
          return captureResult(0, JSON.stringify({
            nftables: [
              { table: { family: "inet", name: "runfree_proxy" } },
              { set: { family: "inet", table: "runfree_proxy", name: "allowed_ipv4", type: "ipv4_addr" } },
            ],
          }));
        }
        return undefined;
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
    expect(io.calls.some((call) => call.method === "capture"
      && call.command === "docker"
      && call.args.includes("0:0")
      && call.args.join(" ").includes("nft list ruleset"))).toBe(false);
  });

  test("up rejects proxy server nftables command access before syncing tokens", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
      capture: (command, args) => {
        const text = args.join(" ");
        if (
          command === "docker"
          && args[0] === "exec"
          && args.includes("1001:1001")
          && text.includes("nft list ruleset")
        ) {
          return captureResult(0, "table inet runfree_proxy {}\n");
        }
        return undefined;
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
  });

  test("up rejects missing proxy nftables allowlist set before syncing tokens", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
      capture: (command, args) => {
        const text = args.join(" ");
        if (command === "docker" && args[0] === "exec" && text.includes("nft list set inet runfree_proxy allowed_ipv4")) {
          return captureResult(1, "", "Error: No such file or directory\n");
        }
        return undefined;
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
  });

  test("up rejects broken proxy root Docker DNS after nftables install before syncing tokens", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    // Every retry attempt fails: a persistently broken DNS path must still
    // fail closed before token sync despite the bounded probe retry.
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
      capture: (command, args) => {
        const text = args.join(" ");
        if (
          command === "docker"
          && args[0] === "exec"
          && args.includes("0:0")
          && text.includes("@127.0.0.11 example.com")
        ) {
          return captureResult(1, "", "Docker DNS unreachable\n");
        }
        return undefined;
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
  });

  test("up survives one transient proxy root Docker DNS failure via the bounded probe retry", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    let dnsAttempts = 0;
    const io = createRuntimeIO({
      capture: (command, args, fallback) => {
        const text = args.join(" ");
        if (
          command === "docker"
          && args[0] === "exec"
          && args.includes("0:0")
          && text.includes("@127.0.0.11 example.com")
        ) {
          dnsAttempts += 1;
          // First attempt rides the root batch (L5b): every other section
          // passes while the DNS section loses one UDP query. Only the DNS
          // probe retries, solo — the second attempt is a bare exec.
          if (text.includes("RUNFREE_FIREWALL_SECTION")) {
            const batch = fallback();
            return captureResult(0, batch.stdout.replace(
              /RUNFREE_FIREWALL_SECTION 1 exit=0\n[^\n]*\nRUNFREE_FIREWALL_SECTION_END 1/u,
              "RUNFREE_FIREWALL_SECTION 1 exit=1\none lost UDP query\nRUNFREE_FIREWALL_SECTION_END 1",
            ));
          }
          return captureResult(0);
        }
        return undefined;
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(0);
    expect(dnsAttempts).toBe(2);
  });

  test("up rejects proxy nftables OUTPUT chain without chain-local default drop before syncing tokens", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
      capture: (command, args) => {
        const text = args.join(" ");
        if (command === "docker" && args[0] === "exec" && text.includes("nft -j list table inet runfree_proxy")) {
          const table = JSON.parse(proxyNftablesTableJson()) as { nftables: Array<{ chain?: { name?: string; policy?: string } }> };
          for (const statement of table.nftables) {
            if (statement.chain?.name === "output") statement.chain.policy = "accept";
          }
          return captureResult(0, JSON.stringify(table));
        }
        return undefined;
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
  });

  test("up rejects proxy nftables ingress rule with inverted agent match before syncing tokens", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
      capture: (command, args) => {
        const text = args.join(" ");
        if (command === "docker" && args[0] === "exec" && text.includes("nft -j list table inet runfree_proxy")) {
          const table = JSON.parse(proxyNftablesTableJson()) as {
            nftables: Array<{ rule?: { chain?: string; expr?: Array<{ match?: { left?: unknown; op?: string } }> } }>;
          };
          for (const statement of table.nftables) {
            const expr = statement.rule?.expr;
            const ipSourceMatch = expr?.find((entry) => {
              const payload = entry.match?.left && typeof entry.match.left === "object" && "payload" in entry.match.left
                ? (entry.match.left as { payload?: { field?: string; protocol?: string } }).payload
                : undefined;
              return statement.rule?.chain === "input" && payload?.protocol === "ip" && payload.field === "saddr";
            });
            if (ipSourceMatch?.match) {
              ipSourceMatch.match.op = "!=";
              break;
            }
          }
          return captureResult(0, JSON.stringify(table));
        }
        return undefined;
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
  });

  test("up rejects proxy nftables egress rule with inverted allowlist match before syncing tokens", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
      capture: (command, args) => {
        const text = args.join(" ");
        if (command === "docker" && args[0] === "exec" && text.includes("nft -j list table inet runfree_proxy")) {
          const table = JSON.parse(proxyNftablesTableJson()) as {
            nftables: Array<{ rule?: { chain?: string; expr?: Array<{ match?: { left?: unknown; right?: unknown; op?: string } }> } }>;
          };
          for (const statement of table.nftables) {
            const expr = statement.rule?.expr;
            const allowlistMatch = expr?.find((entry) => {
              const payload = entry.match?.left && typeof entry.match.left === "object" && "payload" in entry.match.left
                ? (entry.match.left as { payload?: { field?: string; protocol?: string } }).payload
                : undefined;
              return statement.rule?.chain === "output"
                && payload?.protocol === "ip"
                && payload.field === "daddr"
                && entry.match?.right === "@allowed_ipv4";
            });
            if (allowlistMatch?.match) {
              allowlistMatch.match.op = "!=";
              break;
            }
          }
          return captureResult(0, JSON.stringify(table));
        }
        return undefined;
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
  });

  test("up rejects a proxy default egress route whose source address is not the proxy_egress address", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
      capture: (command, args) => {
        const text = args.join(" ");
        // Isolate the unprivileged route-inspection batch (no --user flag) from
        // the root nftables/DNS batch and the server-uid denial probes, which
        // both run under an explicit --user.
        if (
          command === "docker"
          && args[0] === "exec"
          && args.includes(FAKE_PROXY_CONTAINER_ID)
          && !args.includes("--user")
          && text.includes("RUNFREE_FIREWALL_SECTION")
          && text.includes("ip -o route get 1.1.1.1")
        ) {
          const sections = [
            { exit: 0, body: `${fixedNetwork.agentIp} dev eth0 src ${fixedNetwork.proxyIp} uid 1001` },
            // Wrong source address: not fixedNetwork.proxyEgressIp.
            { exit: 0, body: `1.1.1.1 via ${fixedNetwork.proxyEgressGateway} dev eth1 src 10.99.99.99 uid 1001` },
          ];
          return captureResult(0, `${sections.map((section, index) => [
            `RUNFREE_FIREWALL_SECTION ${index} exit=${section.exit}`,
            section.body,
            `RUNFREE_FIREWALL_SECTION_END ${index}`,
          ].join("\n")).join("\n")}\n`);
        }
        return undefined;
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    flushWarnings();
    expect(vi.mocked(console.error).mock.calls.flat().join("\n")).toContain("must use proxy_egress address");
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
  });

  test("up rejects proxy NET_RAW capability before syncing tokens", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      admin: async (args) => args[0] === "token" ? 31 : 0,
      capture: (command, args) => {
        if (command === "docker" && args[0] === "inspect" && args.includes(FAKE_PROXY_CONTAINER_ID) && !args.includes("--format")) {
          return captureResult(0, JSON.stringify([
            {
              Id: FAKE_AGENT_CONTAINER_ID,
              Config: { User: "1000:1000" },
              HostConfig: {
                CapAdd: null,
                CapDrop: ["NET_ADMIN", "NET_RAW"],
                NetworkMode: `${projectName}_agent_internal`,
                PortBindings: {},
                SecurityOpt: ["no-new-privileges:true"],
              },
              NetworkSettings: { Ports: {}, Networks: { [`${projectName}_agent_internal`]: { IPAddress: fixedNetwork.agentIp } } },
            },
            {
              Id: FAKE_PROXY_CONTAINER_ID,
              HostConfig: {
                CapAdd: ["NET_ADMIN", "NET_RAW"],
                CapDrop: null,
                NetworkMode: `${projectName}_agent_internal`,
                PortBindings: {},
                SecurityOpt: ["no-new-privileges:true"],
              },
              NetworkSettings: {
                Ports: { "8080/tcp": null },
                Networks: {
                  [`${projectName}_agent_internal`]: { IPAddress: fixedNetwork.proxyIp },
                  [`${projectName}_proxy_egress`]: { IPAddress: fixedNetwork.proxyEgressIp },
                },
              },
            },
          ]));
        }
        return undefined;
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
  });


  test("up rejects published runtime host ports before syncing proxy-managed tokens", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "inspect" && args.includes(FAKE_PROXY_CONTAINER_ID) && !args.includes("--format")) {
          return captureResult(0, JSON.stringify([
            {
              Id: FAKE_AGENT_CONTAINER_ID,
              HostConfig: { CapAdd: null, CapDrop: ["NET_ADMIN", "NET_RAW"], NetworkMode: `${projectName}_agent_internal`, PortBindings: {} },
              NetworkSettings: { Ports: {}, Networks: { [`${projectName}_agent_internal`]: { IPAddress: fixedNetwork.agentIp } } },
            },
            {
              Id: FAKE_PROXY_CONTAINER_ID,
              HostConfig: {
                NetworkMode: `${projectName}_agent_internal`,
                PortBindings: { "8080/tcp": [{ HostIp: "0.0.0.0", HostPort: "8080" }] },
              },
              NetworkSettings: {
                Ports: { "8080/tcp": [{ HostIp: "0.0.0.0", HostPort: "8080" }] },
                Networks: {
                  [`${projectName}_agent_internal`]: { IPAddress: fixedNetwork.proxyIp },
                  [`${projectName}_proxy_egress`]: { IPAddress: fixedNetwork.proxyEgressIp },
                },
              },
            },
          ]));
        }
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
  });

  test("up rejects non-loopback published agent ports before syncing proxy-managed tokens", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "inspect" && args.includes(FAKE_PROXY_CONTAINER_ID) && !args.includes("--format")) {
          return captureResult(0, JSON.stringify([
            {
              Id: FAKE_AGENT_CONTAINER_ID,
              Config: { User: "1000:1000" },
              HostConfig: {
                CapAdd: null,
                CapDrop: ["NET_ADMIN", "NET_RAW"],
                NetworkMode: `${projectName}_agent_internal`,
                PortBindings: { "47123/tcp": [{ HostIp: "0.0.0.0", HostPort: "47123" }] },
                SecurityOpt: ["no-new-privileges:true"],
              },
              NetworkSettings: {
                Ports: { "47123/tcp": [{ HostIp: "0.0.0.0", HostPort: "47123" }] },
                Networks: { [`${projectName}_agent_internal`]: { IPAddress: fixedNetwork.agentIp } },
              },
            },
            {
              Id: FAKE_PROXY_CONTAINER_ID,
              HostConfig: { NetworkMode: `${projectName}_agent_internal`, PortBindings: {} },
              NetworkSettings: {
                Ports: { "8080/tcp": null },
                Networks: {
                  [`${projectName}_agent_internal`]: { IPAddress: fixedNetwork.proxyIp },
                  [`${projectName}_proxy_egress`]: { IPAddress: fixedNetwork.proxyEgressIp },
                },
              },
            },
          ]));
        }
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
  });



  test("up rejects an internal network with a bridge gateway before syncing proxy-managed tokens", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "network" && args[1] === "inspect") {
          if (args.includes(`${projectName}_proxy_egress`)) {
            return captureResult(0, JSON.stringify([{
              Name: `${projectName}_proxy_egress`,
              Internal: false,
              EnableIPv6: false,
              IPAM: { Config: [{ Subnet: fixedNetwork.proxyEgressSubnet, Gateway: fixedNetwork.proxyEgressGateway }] },
              Containers: {
                [FAKE_PROXY_CONTAINER_ID]: { Name: `${projectName}-proxy-1` },
              },
            }]));
          }
          return captureResult(0, JSON.stringify([{
            Name: `${projectName}_agent_internal`,
            Internal: true,
            EnableIPv6: false,
            Options: {},
            IPAM: { Config: [{ Subnet: fixedNetwork.subnet, Gateway: "172.31.90.1" }] },
            Containers: {
              [FAKE_AGENT_CONTAINER_ID]: { Name: `${projectName}-agent-1` },
              [FAKE_PROXY_CONTAINER_ID]: { Name: `${projectName}-proxy-1` },
            },
          }]));
        }
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
  });

  test("up reports stopped proxy logs and preserves runtime resources", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "inspect" && args.includes(FAKE_PROXY_CONTAINER_ID) && !args.includes("--format")) {
          // Post-cutover the topology inspects only the proxy; return exactly it.
          return captureResult(0, JSON.stringify([
            {
              Id: FAKE_PROXY_CONTAINER_ID,
              State: { Running: false, Status: "exited", ExitCode: 1 },
              HostConfig: { NetworkMode: `${projectName}_agent_internal`, PortBindings: {} },
              NetworkSettings: { Ports: { "8080/tcp": null }, Networks: {} },
            },
          ]));
        }
        if (command === "docker" && args[0] === "logs" && args.includes(FAKE_PROXY_CONTAINER_ID)) {
          return captureResult(0, "proxy-firewall: startup failed: could not identify interface for agent 172.31.90.11\n");
        }
        if (command === "docker" && args[0] === "network" && args[1] === "inspect") {
          if (args.includes(`${projectName}_proxy_egress`)) {
            return captureResult(0, JSON.stringify([{
              Name: `${projectName}_proxy_egress`,
              Internal: false,
              EnableIPv6: false,
              IPAM: { Config: [{ Subnet: fixedNetwork.proxyEgressSubnet, Gateway: fixedNetwork.proxyEgressGateway }] },
              Containers: {},
            }]));
          }
          return captureResult(0, JSON.stringify([{
            Name: `${projectName}_agent_internal`,
            Internal: true,
            EnableIPv6: false,
            Options: { "com.docker.network.bridge.inhibit_ipv4": "true" },
            IPAM: { Config: [{ Subnet: fixedNetwork.subnet }] },
            Containers: {
              [FAKE_PROXY_CONTAINER_ID]: { Name: `${projectName}-proxy-1` },
            },
          }]));
        }
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(1);
    flushWarnings();
    const warningText = vi.mocked(console.error).mock.calls.flat().join("\n");
    expect(warningText).toContain("proxy container is exited exit=1");
    expect(warningText).toContain("proxy-firewall: startup failed: could not identify interface");
    expect(warningText).not.toContain("proxy egress route inspection failed");
    expect(io.calls.some((call) => call.command === "docker" && call.args.includes("down"))).toBe(false);
    expect(io.calls.filter((call) => call.method === "admin").map((call) => call.args)).toEqual([["prepare"]]);
  });


  test("project agent base image build fails before docker build when runtime input lock is missing", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    fs.mkdirSync(path.join(projectRoot, ".runfree", "image"), { recursive: true });
    fs.writeFileSync(path.join(projectRoot, ".runfree", "image", "Dockerfile"), [
      "ARG RUNFREE_BASE_IMAGE",
      "FROM ${RUNFREE_BASE_IMAGE}",
      "",
    ].join("\n"));
    writeRuntimeAssets(runtimeRoot);
    fs.rmSync(path.join(runtimeRoot, "runtime-inputs.lock.json"));

    const config = {
      ...defaultConfig(),
      runtime: {
        agent: {
          build: {
            context: ".runfree/image",
            dockerfile: ".runfree/image/Dockerfile",
          },
        },
      },
    } satisfies RunfreeConfig;
    const project = prepareProject(projectRoot, config);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "image" && args[1] === "inspect") return captureResult(1);
        return captureResult(0);
      },
    });

    await expect(up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {})).rejects.toThrow("runtime input lock missing");
    expect(io.calls.some((call) => call.method === "run" && call.command === "docker" && call.args[0] === "build")).toBe(false);
  });

  test("project agent base image build fails before docker build when runtime input lock is malformed", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    fs.mkdirSync(path.join(projectRoot, ".runfree", "image"), { recursive: true });
    fs.writeFileSync(path.join(projectRoot, ".runfree", "image", "Dockerfile"), [
      "ARG RUNFREE_BASE_IMAGE",
      "FROM ${RUNFREE_BASE_IMAGE}",
      "",
    ].join("\n"));
    writeRuntimeAssets(runtimeRoot);
    const lockPath = path.join(runtimeRoot, "runtime-inputs.lock.json");
    const lock = JSON.parse(fs.readFileSync(lockPath, "utf8")) as { images: { agentBase: { ref: string } } };
    lock.images.agentBase.ref = "ubuntu:26.04";
    fs.writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);

    const config = {
      ...defaultConfig(),
      runtime: {
        agent: {
          build: {
            context: ".runfree/image",
            dockerfile: ".runfree/image/Dockerfile",
          },
        },
      },
    } satisfies RunfreeConfig;
    const project = prepareProject(projectRoot, config);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "image" && args[1] === "inspect") return captureResult(1);
        return captureResult(0);
      },
    });

    await expect(up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {})).rejects.toThrow("runtime input images.agentBase.ref must include @sha256:");
    expect(io.calls.some((call) => call.method === "run" && call.command === "docker" && call.args[0] === "build")).toBe(false);
  });

  test.each([
    {
      name: "snapshot apt source",
      mutate: (lock: Record<string, any>) => {
        lock.apt.sources.ubuntu.url = "http://snapshot.ubuntu.com/ubuntu/20260531T000000Z";
      },
      expected: "runtime input apt.sources.ubuntu.url must point at http://archive.ubuntu.com/ubuntu",
    },
    {
      name: "https apt bootstrap source",
      mutate: (lock: Record<string, any>) => {
        lock.apt.sources.ubuntu.url = "https://archive.ubuntu.com/ubuntu";
      },
      expected: "runtime input apt.sources.ubuntu.url must be an http URL",
    },
    {
      name: "apt source with port",
      mutate: (lock: Record<string, any>) => {
        lock.apt.sources.ubuntu.url = "http://archive.ubuntu.com:8080/ubuntu";
      },
      expected: "runtime input apt.sources.ubuntu.url must not include username, password, or port",
    },
    {
      name: "unexpected top-level field",
      mutate: (lock: Record<string, any>) => {
        lock.project = "not part of schema";
      },
      expected: "runtime input lock unexpected root.project",
    },
    {
      name: "unexpected GitHub CLI release URL",
      mutate: (lock: Record<string, any>) => {
        lock.releaseArtifacts.githubCli.linuxAmd64Deb.url = "https://example.com/gh.deb";
      },
      expected: "runtime input releaseArtifacts.githubCli.linuxAmd64Deb.url must point at /cli/cli/releases/download/v2.83.1/gh_2.83.1_linux_amd64.deb",
    },
    {
      name: "GitHub CLI release URL with userinfo",
      mutate: (lock: Record<string, any>) => {
        lock.releaseArtifacts.githubCli.linuxAmd64Deb.url = "https://user:pass@github.com/cli/cli/releases/download/v2.83.1/gh_2.83.1_linux_amd64.deb";
      },
      expected: "runtime input releaseArtifacts.githubCli.linuxAmd64Deb.url must not include username, password, or port",
    },
    {
      name: "Antigravity CLI tarball on another host",
      mutate: (lock: Record<string, any>) => {
        lock.releaseArtifacts.antigravityCli.linuxAmd64Tarball.url = "https://example.com/antigravity-public/antigravity-cli/1.5.27-6126849739325440/linux-x64/cli_linux_x64.tar.gz";
      },
      expected: "runtime input releaseArtifacts.antigravityCli.linuxAmd64Tarball.url must point at storage.googleapis.com/antigravity-public/antigravity-cli/1.5.27-<build>/linux-x64/cli_linux_x64.tar.gz",
    },
    {
      name: "Antigravity CLI tarball of another version",
      mutate: (lock: Record<string, any>) => {
        lock.releaseArtifacts.antigravityCli.linuxArm64Tarball.url = "https://storage.googleapis.com/antigravity-public/antigravity-cli/1.5.26-6126849739325440/linux-arm/cli_linux_arm64.tar.gz";
      },
      expected: "runtime input releaseArtifacts.antigravityCli.linuxArm64Tarball.url must point at storage.googleapis.com/antigravity-public/antigravity-cli/1.5.27-<build>/linux-arm/cli_linux_arm64.tar.gz",
    },
    {
      name: "Antigravity CLI tarball with a sha256 instead of a sha512",
      mutate: (lock: Record<string, any>) => {
        lock.releaseArtifacts.antigravityCli.linuxAmd64Tarball.sha512 = "835afbb0404889c5595929117eccb2681547c387f6a711b50b08288436de7b22";
      },
      expected: "runtime input releaseArtifacts.antigravityCli.linuxAmd64Tarball.sha512 must be a 128-character sha512",
    },
    {
      name: "unlocked pnpm package",
      mutate: (_lock: Record<string, any>, runtimeRoot: string) => {
        const packageLockPath = path.join(runtimeRoot, "agent", "agent-tools", "package-lock.json");
        const packageLock = JSON.parse(fs.readFileSync(packageLockPath, "utf8")) as Record<string, any>;
        packageLock.packages["node_modules/pnpm"].integrity = "";
        fs.writeFileSync(packageLockPath, `${JSON.stringify(packageLock, null, 2)}\n`);
      },
      expected: "runtime input lock missing agent/agent-tools/package-lock.json.packages[\"node_modules/pnpm\"].integrity",
    },
  ])("project agent base image build fails before docker build with $name", async ({ mutate, expected }) => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    fs.mkdirSync(path.join(projectRoot, ".runfree", "image"), { recursive: true });
    fs.writeFileSync(path.join(projectRoot, ".runfree", "image", "Dockerfile"), [
      "ARG RUNFREE_BASE_IMAGE",
      "FROM ${RUNFREE_BASE_IMAGE}",
      "",
    ].join("\n"));
    writeRuntimeAssets(runtimeRoot);
    const lockPath = path.join(runtimeRoot, "runtime-inputs.lock.json");
    const lock = JSON.parse(fs.readFileSync(lockPath, "utf8")) as Record<string, any>;
    mutate(lock, runtimeRoot);
    fs.writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);

    const config = {
      ...defaultConfig(),
      runtime: {
        agent: {
          build: {
            context: ".runfree/image",
            dockerfile: ".runfree/image/Dockerfile",
          },
        },
      },
    } satisfies RunfreeConfig;
    const project = prepareProject(projectRoot, config);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "image" && args[1] === "inspect") return captureResult(1);
        return captureResult(0);
      },
    });

    await expect(up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {})).rejects.toThrow(expected);
    expect(io.calls.some((call) => call.method === "run" && call.command === "docker" && call.args[0] === "build")).toBe(false);
  });



  test("up builds a stale project agent image before tearing down the old runtime", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    fs.mkdirSync(path.join(projectRoot, ".runfree", "image"), { recursive: true });
    fs.writeFileSync(path.join(projectRoot, ".runfree", "image", "Dockerfile"), [
      "ARG RUNFREE_BASE_IMAGE",
      "FROM ${RUNFREE_BASE_IMAGE}",
      "",
    ].join("\n"));
    writeRuntimeAssets(runtimeRoot);

    const config = {
      ...defaultConfig(),
      runtime: {
        agent: {
          build: {
            context: ".runfree/image",
            dockerfile: ".runfree/image/Dockerfile",
          },
        },
      },
    } satisfies RunfreeConfig;
    const project = prepareProject(projectRoot, config);
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "docker" && args[0] === "ps"
          && args.some((arg) => arg.includes(`com.docker.compose.project=${projectName}`))
          && !args.some((arg) => arg.includes("com.docker.compose.service="))) {
          return captureResult(0, "agent-id\nproxy-id\n");
        }
        if (command === "docker" && args[0] === "inspect" && args.some((arg) => arg.includes("io.runfree.runtime-digest"))) {
          return captureResult(0, "agent-id\tagent\tsha256:old-runtime\nproxy-id\tproxy\tsha256:old-runtime\n");
        }
        if (command === "docker" && args[0] === "image" && args[1] === "inspect") return captureResult(1);
        return captureResult(0);
      },
      run: (command, args) => {
        if (command === "docker" && args[0] === "build") return 27;
        return 0;
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(27);
    expect(io.calls).toContainEqual(expect.objectContaining({
      method: "run",
      command: "docker",
      args: expect.arrayContaining(["build"]),
    }));
    expect(io.calls).not.toContainEqual(expect.objectContaining({
      method: "run",
      command: "docker",
      args: expect.arrayContaining(["compose", "down"]),
    }));
  });

  test("rebuild never uses tag-based or broad prune image cleanup", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    fs.mkdirSync(path.join(projectRoot, ".runfree", "image"), { recursive: true });
    fs.writeFileSync(path.join(projectRoot, ".runfree", "image", "Dockerfile"), [
      "ARG RUNFREE_BASE_IMAGE",
      "FROM ${RUNFREE_BASE_IMAGE}",
      "",
    ].join("\n"));
    writeRuntimeAssets(runtimeRoot);

    const config = {
      ...defaultConfig(),
      runtime: {
        agent: {
          build: {
            context: ".runfree/image",
            dockerfile: ".runfree/image/Dockerfile",
          },
        },
      },
    } satisfies RunfreeConfig;
    const project = prepareProject(projectRoot, config);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "image" && args[1] === "inspect") return captureResult(0);
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, true, {});

    expect(status).toBe(0);
    expect(io.calls).not.toContainEqual(expect.objectContaining({
      method: "run",
      command: "docker",
      args: expect.arrayContaining(["image", "prune"]),
    }));
  });

  test("rebuild runs fenced teardown when Compose discovery is empty", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    writeRuntimeAssets(runtimeRoot);
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "image" && args[1] === "inspect") return captureResult(0);
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, true, {});

    expect(status).toBe(0);
    // The fake daemon reports no pre-existing Compose project. Rebuild must
    // still run its whole-project fenced inventory before the new Compose up.
    expect(io.calls).toContainEqual(expect.objectContaining({
      method: "capture",
      command: "docker",
      args: [
        "ps",
        "--all",
        "--quiet",
        "--no-trunc",
        "--filter",
        `label=${PROJECT_ID_LABEL}=${projectHash(projectRoot)}`,
      ],
    }));
    expect(io.calls).not.toContainEqual(expect.objectContaining({
      method: "run",
      command: "docker",
      args: expect.arrayContaining(["build"]),
    }));
    expect(io.calls).toContainEqual(expect.objectContaining({
      method: "run",
      command: "docker",
      args: expect.arrayContaining(["compose", "down"]),
    }));
    expect(io.calls).toContainEqual(expect.objectContaining({
      method: "run",
      command: "docker",
      args: expect.arrayContaining(["compose", "up", "--force-recreate"]),
    }));
    expect(composeUpCall(io)?.args).not.toContain("--build");
  });


  test("up builds a missing tagged proxy runtime image before compose without compose build", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    writeRuntimeAssets(runtimeRoot);
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "image" && args[1] === "inspect") {
          return captureResult(args[2] === proxyRuntimeImageTag() ? 1 : 0);
        }
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(0);
    // Quiet default (contract D7): the start line is the only progress line;
    // step-level progress sits behind --verbose. A larger budget here means a
    // new unconditional line slipped into the warm launch.
    const progressLines = vi.mocked(console.error).mock.calls.flat().map(String).filter((line) => / runfree: /.test(line));
    expect(progressLines).toHaveLength(1);
    expect(progressLines[0]).toContain("runfree: starting runtime");
    expect(vi.mocked(console.error).mock.calls.flat().join("\n")).not.toContain("topology:");
    const dockerBuilds = io.calls.filter((call) => call.method === "run" && call.command === "docker" && call.args[0] === "build");
    expect(dockerBuilds).toHaveLength(1);
    expect(dockerBuilds[0].args).toEqual(expect.arrayContaining([
      "--tag",
      proxyRuntimeImageTag(),
      "--label",
      "io.runfree.image-role=proxy-runtime",
      "--file",
      path.join(runtimeRoot, "proxy", "Dockerfile"),
      path.join(runtimeRoot, "proxy"),
    ]));
    expect(composeUpCall(io)?.args).not.toContain("--build");
  });

  test("up --verbose prints startup diagnostics and enables verbose token sync", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    writeRuntimeAssets(runtimeRoot);
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "image" && args[1] === "inspect") return captureResult(0);
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, { verbose: true });

    expect(status).toBe(0);
    const output = vi.mocked(console.error).mock.calls.flat().join("\n");
    expect(output).toMatch(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z runfree: starting runtime/);
    expect(output).toContain("runfree: starting runtime");
    expect(output).toContain("runfree: verbose: checking Docker CLI and daemon");
    expect(output).toContain("runfree: verbose: runtime agent image present:");
    expect(output).toContain("runfree: verbose: effective control plane");
    expect(output).toContain("runfree: verbose: upgrade action: none");
    expect(output).toContain("runfree: syncing proxy-managed tokens");
    expect(io.calls).toContainEqual(expect.objectContaining({
      method: "admin",
      args: ["token", "sync", "--verbose"],
    }));
  });

  test("up with RUNFREE_TIMINGS=1 emits startup-ops category lines that never carry the proxy container id", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    writeRuntimeAssets(runtimeRoot);
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "image" && args[1] === "inspect") return captureResult(0);
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin", RUNFREE_TIMINGS: "1" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(0);
    const emittedLines = vi.mocked(console.error).mock.calls.flat().map(String);
    const timingLines = emittedLines.filter((line) => line.includes("timing: "));
    expect(timingLines.some((line) => line.includes("timing: startup-ops docker exec count="))).toBe(true);
    for (const line of timingLines) {
      expect(line).not.toContain(FAKE_PROXY_CONTAINER_ID);
    }
  });

  test("up reports a missing project agent Dockerfile before building images", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    fs.mkdirSync(projectRoot, { recursive: true });
    writeRuntimeAssets(runtimeRoot);

    const config = {
      ...defaultConfig(),
      runtime: {
        agent: {
          build: {
            context: ".",
            dockerfile: ".runfree/Dockerfile",
          },
        },
      },
    } satisfies RunfreeConfig;
    const project = prepareProject(projectRoot, config);
    const io = createRuntimeIO();

    await expect(up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {})).rejects.toThrow("agent Dockerfile not found: .runfree/Dockerfile");

    expect(io.calls).not.toContainEqual(expect.objectContaining({ method: "run", command: "docker" }));
  });

  test("rebuild forces project agent image builds without rebuilding the unchanged base image", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    fs.mkdirSync(path.join(projectRoot, ".runfree", "image"), { recursive: true });
    fs.writeFileSync(path.join(projectRoot, ".runfree", "image", "Dockerfile"), [
      "ARG RUNFREE_BASE_IMAGE",
      "FROM ${RUNFREE_BASE_IMAGE}",
      "",
    ].join("\n"));
    writeRuntimeAssets(runtimeRoot);

    const config = {
      ...defaultConfig(),
      runtime: {
        agent: {
          build: {
            context: ".runfree/image",
            dockerfile: ".runfree/image/Dockerfile",
          },
        },
      },
    } satisfies RunfreeConfig;
    const project = prepareProject(projectRoot, config);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "image" && args[1] === "inspect") return captureResult(0);
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, true, {});

    expect(status).toBe(0);
    const dockerBuilds = io.calls.filter((call) => call.method === "run" && call.command === "docker" && call.args[0] === "build");
    expect(dockerBuilds).toHaveLength(1);
    expect(dockerBuilds[0].args).toEqual(expect.arrayContaining([
      "--label",
      "io.runfree.image-role=agent-project",
      "--build-arg",
      expect.stringMatching(/^RUNFREE_BASE_IMAGE=runfree\/agent-base:/),
    ]));
    expect(io.calls).toContainEqual(expect.objectContaining({
      method: "run",
      command: "docker",
      args: expect.arrayContaining(["compose", "up", "--force-recreate"]),
    }));
    expect(composeUpCall(io)?.args).not.toContain("--build");
  });

  test("wide project agent build fails closed without approval before docker build", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    fs.mkdirSync(path.join(projectRoot, ".runfree"), { recursive: true });
    fs.writeFileSync(path.join(projectRoot, ".runfree", "Dockerfile"), [
      "ARG RUNFREE_BASE_IMAGE",
      "FROM ${RUNFREE_BASE_IMAGE}",
      "",
    ].join("\n"));
    writeRuntimeAssets(runtimeRoot);

    const config = {
      ...defaultConfig(),
      runtime: {
        agent: {
          build: {
            context: ".",
            dockerfile: ".runfree/Dockerfile",
          },
        },
      },
    } satisfies RunfreeConfig;
    const project = prepareProject(projectRoot, config);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "image" && args[1] === "inspect") return captureResult(1);
        return captureResult(0);
      },
    });

    await expect(up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {})).rejects.toThrow("pre-sandbox Docker build context approval is required");

    expect(io.calls).not.toContainEqual(expect.objectContaining({
      method: "run",
      command: "docker",
      args: expect.arrayContaining(["build"]),
    }));
  });

  test("interactive approval stores wide context approval and allows the build", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    fs.mkdirSync(path.join(projectRoot, ".runfree"), { recursive: true });
    fs.writeFileSync(path.join(projectRoot, ".runfree", "Dockerfile"), [
      "ARG RUNFREE_BASE_IMAGE",
      "FROM ${RUNFREE_BASE_IMAGE}",
      "",
    ].join("\n"));
    writeRuntimeAssets(runtimeRoot);

    const config = {
      ...defaultConfig(),
      runtime: {
        agent: {
          build: {
            context: ".",
            dockerfile: ".runfree/Dockerfile",
          },
        },
      },
    } satisfies RunfreeConfig;
    const project = prepareProject(projectRoot, config);
    const io = createRuntimeIO({
      confirm: (question) => question.includes("build context \".\""),
      capture: (command, args) => {
        if (command === "docker" && args[0] === "image" && args[1] === "inspect") return captureResult(1);
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(0);
    expect(fs.existsSync(path.join(project.paths.stateDir, "approved-build-contexts.json"))).toBe(true);
    const dockerBuilds = io.calls.filter((call) => call.method === "run" && call.command === "docker" && call.args[0] === "build");
    expect(dockerBuilds.at(-1)?.args).toEqual(expect.arrayContaining([
      "--file",
      path.join(projectRoot, ".runfree", "Dockerfile"),
      projectRoot,
    ]));
  });

  test("rebuild aborts by default when active agent sessions would be killed", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    writeRuntimeAssets(runtimeRoot);
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "docker" && args[0] === "ps"
          && args.includes(`label=com.docker.compose.project=${projectName}`)
          && args.includes("label=com.docker.compose.service=agent")) {
          return captureResult(0, "agent-id\n");
        }
        if (command === "docker" && args[0] === "exec" && args[1] === "--interactive" && args.includes("1000:1000") && args.includes(FAKE_AGENT_CONTAINER_ID)) {
          return captureResult(0, [
            "101\t/dev/pts/0\tzsh",
            "122\t/dev/pts/0\tclaude --dangerously-skip-permissions",
            "201\t/dev/pts/1\tnode /usr/bin/codex --dangerously-bypass-approvals-and-sandbox",
            "202\t/dev/pts/1\t/usr/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-arm64/vendor/aarch64-unknown-linux-musl/codex/codex --dangerously-bypass-approvals-and-sandbox",
            "301\t/dev/pts/2\t/usr/local/bin/pi",
            "",
          ].join("\n"));
        }
        return captureResult(0);
      },
      confirm: () => {
        expect(fs.existsSync(path.join(project.paths.stateDir, "runtime-lifecycle.lock"))).toBe(false);
        return false;
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
    }, io, true, {});

    expect(status).toBe(1);
    flushWarnings();
    const warningText = vi.mocked(console.error).mock.calls.flat().join("\n");
    expect(warningText).toContain("runfree rebuild will recreate the runtime");
    expect(warningText).toContain(
      "legacy session claude code: claude --da 0 (/dev/pts/0): Claude Code: claude --dangerously-skip-permissions (2 processes)",
    );
    expect(warningText).toContain(
      "legacy session codex cli: codex --dange 1 (/dev/pts/1): Codex CLI: codex --dangerously-bypass-approvals-and-sandbox (2 processes)",
    );
    expect(warningText).toContain("legacy session pi: pi 2 (/dev/pts/2): Pi: pi");
    expect(warningText).not.toContain("@openai/codex");
    expect(warningText).toContain("rebuild aborted");
    expect(io.calls).toContainEqual({ method: "confirm", args: ["Continue with rebuild? [y/N] "] });
    const probeCall = io.calls.find((call) => call.method === "capture"
      && call.command === "docker"
      && call.args[0] === "exec"
      && call.args.includes(FAKE_AGENT_CONTAINER_ID));
    const probeScript = probeCall?.input;
    expect(probeCall?.args).toEqual(["exec", "--interactive", "--user", "1000:1000", FAKE_AGENT_CONTAINER_ID, "sh", "-s"]);
    expect(probeScript).toContain("\n");
    const syntax = childProcess.spawnSync("sh", ["-n"], { encoding: "utf8", input: probeScript ?? "" });
    expect(syntax.status, syntax.stderr).toBe(0);
  });

  test("rebuild warns about an attached per-session container after host metadata expires", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    writeRuntimeAssets(runtimeRoot);
    const project = prepareProject(projectRoot);
    const projectId = projectHash(projectRoot);
    const sessionId = "rf-20260824-longrun";
    const base = sessionContainerRecordFixture({
      containerId: "7".repeat(64),
      overrides: {
        projectId,
        composeProject: composeProjectName(projectRoot),
        sessionId,
        containerName: `runfree-${projectId}-session-${sessionId}`,
        displayName: "long-running codex",
        command: "codex",
        hostPid: process.pid,
        createdAt: "2026-08-24T00:00:00.000Z",
      },
    });
    writeSessionContainerRecordV2(project.paths.stateDir, {
      projectId,
      composeProject: composeProjectName(projectRoot),
    }, {
      ...base,
      state: "attached",
      admittedAt: "2026-08-24T00:00:00.000Z",
      leaseGeneration: "8".repeat(32),
      leaseExpiresAt: "2099-08-24T00:05:00.000Z",
    });
    const io = createRuntimeIO({ confirm: () => false });

    const status = await up({
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
    }, io, true, {});

    expect(status).toBe(1);
    flushWarnings();
    const warningText = vi.mocked(console.error).mock.calls.flat().join("\n");
    expect(warningText).toContain(`session ${sessionId}`);
    expect(warningText).toContain("long-running codex");
    expect(io.calls).toContainEqual({ method: "confirm", args: ["Continue with rebuild? [y/N] "] });
  });

  test("rebuild defers when a new active session appears before the lifecycle lock", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    writeRuntimeAssets(runtimeRoot);
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    let confirmationFinished = false;
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "docker" && args[0] === "ps"
          && args.includes(`label=com.docker.compose.project=${projectName}`)
          && args.includes("label=com.docker.compose.service=agent")) {
          return captureResult(0, "agent-id\n");
        }
        if (command === "docker" && args[0] === "exec" && args[1] === "--interactive"
          && args.includes("1000:1000") && args.includes(FAKE_AGENT_CONTAINER_ID)) {
          return captureResult(0, confirmationFinished
            ? "201\t/dev/pts/1\tcodex --dangerously-bypass-approvals-and-sandbox\n"
            : "101\t/dev/pts/0\tclaude --dangerously-skip-permissions\n");
        }
        return captureResult(0);
      },
      confirm: () => {
        expect(fs.existsSync(path.join(project.paths.stateDir, "runtime-lifecycle.lock"))).toBe(false);
        confirmationFinished = true;
        return true;
      },
    });

    const status = await up({
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
    }, io, true, {});

    expect(status).toBe(1);
    flushWarnings();
    expect(vi.mocked(console.error).mock.calls.flat().join("\n"))
      .toContain("a new active session appeared during preparation");
    expect(io.calls.some((call) => call.method === "run" && call.command === "docker"
      && call.args.includes("down"))).toBe(false);
  });

  test("rebuild accepts volatile process-count changes for the confirmed session", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    writeRuntimeAssets(runtimeRoot);
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    let confirmationFinished = false;
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "docker" && args[0] === "ps"
          && args.includes(`label=com.docker.compose.project=${projectName}`)
          && args.includes("label=com.docker.compose.service=agent")) {
          return captureResult(0, "agent-id\n");
        }
        if (command === "docker" && args[0] === "exec" && args[1] === "--interactive"
          && args.includes("1000:1000") && args.includes(FAKE_AGENT_CONTAINER_ID)) {
          return captureResult(0, confirmationFinished
            ? "101\t/dev/pts/0\tclaude --dangerously-skip-permissions\n102\t/dev/pts/0\tbash tool.sh\n"
            : "101\t/dev/pts/0\tclaude --dangerously-skip-permissions\n");
        }
        return captureResult(0);
      },
      confirm: () => {
        confirmationFinished = true;
        return true;
      },
    });

    await up({
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
    }, io, true, {});

    flushWarnings();
    expect(vi.mocked(console.error).mock.calls.flat().join("\n"))
      .not.toContain("a new active session appeared during preparation");
    expect(io.calls.some((call) => call.method === "run" && call.command === "docker"
      && call.args.includes("down"))).toBe(true);
  });

  test("rebuild --yes does not apply an interactive session recheck", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    writeRuntimeAssets(runtimeRoot);
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    let activeProbeCount = 0;
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "docker" && args[0] === "ps"
          && args.includes(`label=com.docker.compose.project=${projectName}`)
          && args.includes("label=com.docker.compose.service=agent")) {
          return captureResult(0, "agent-id\n");
        }
        if (command === "docker" && args[0] === "exec" && args[1] === "--interactive"
          && args.includes("1000:1000") && args.includes(FAKE_AGENT_CONTAINER_ID)) {
          activeProbeCount += 1;
          return captureResult(0, "101\t/dev/pts/0\tclaude --dangerously-skip-permissions\n");
        }
        return captureResult(0);
      },
      confirm: () => {
        throw new Error("--yes must not prompt");
      },
    });

    await up({
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
    }, io, true, { assumeYes: true });

    expect(activeProbeCount).toBe(1);
    expect(io.calls.some((call) => call.method === "run" && call.command === "docker"
      && call.args.includes("down"))).toBe(true);
  });


  test("codex refuses to start while a runtime lifecycle lock is held", async () => {
    process.env.FAKE_PREEXISTING_AGENT_ID = "1";
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const lockDir = path.join(project.paths.stateDir, "runtime-lifecycle.lock");
    fs.mkdirSync(lockDir, { recursive: true });
    fs.writeFileSync(path.join(lockDir, "pid"), `${process.pid}\n`);
    const io = createRuntimeIO();

    vi.useFakeTimers();
    let status: number;
    try {
      const pending = runAgentCommand( {
        projectRoot,
        project,
        runtimeRoot: path.join(tmp, "runtime"),
        env: { PATH: "/fake-bin" },
        network: fixedNetwork,
      }, io, "codex", { quiet: false, verbose: false });
      await vi.advanceTimersByTimeAsync(60_000);
      status = await pending;
    } finally {
      vi.useRealTimers();
    }

    expect(status).toBe(1);
    flushWarnings();
    expect(vi.mocked(console.error).mock.calls.flat().join("\n"))
      .toContain("another Runfree runtime lifecycle or control change is in progress");
    expect(configuredAgentExecCall(io)).toBeUndefined();
  });

  test("sessions lists active stamped sessions with host terminal metadata without starting runtime", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    fs.mkdirSync(project.paths.sessionsDir, { recursive: true });
    fs.writeFileSync(path.join(project.paths.sessionsDir, "rf-20260517-a1b2c3.json"), `${JSON.stringify({
      id: "rf-20260517-a1b2c3",
      projectRoot,
      composeProject: composeProjectName(projectRoot),
      command: "codex",
      agentCommand: "codex --dangerously-bypass-approvals-and-sandbox",
      hostPid: process.pid,
      hostParentPid: 48001,
      hostTty: "/dev/ttys004",
      termProgram: "iTerm.app",
      startedAt: "2026-05-17T14:32:05.000Z",
      lastSeenAt: "2026-05-17T14:32:05.000Z",
    })}\n`);
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "ps"
          && args.includes(`label=com.docker.compose.project=${projectName}`)
          && args.includes("label=com.docker.compose.service=agent")) {
          return captureResult(0, "agent-id\n");
        }
        if (command === "docker" && args[0] === "exec" && args[1] === "--interactive" && args.includes("1000:1000") && args.includes(FAKE_AGENT_CONTAINER_ID)) {
          return captureResult(0, "201\t/dev/pts/1\trf-20260517-a1b2c3\t/usr/bin/codex --dangerously-bypass-approvals-and-sandbox\n");
        }
        return captureResult(0);
      },
    });

    const status = await sessionsRuntime({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
    }, io);

    expect(status).toBe(0);
    const output = vi.mocked(console.log).mock.calls.flat().join("\n");
    expect(output).not.toContain("\t");
    expect(output).toBe([
      "ID                  NAME                 COMMAND  HOST TTY      TERMINAL   STARTED  CONTAINER TTY",
      "rf-20260517-a1b2c3  codex ttys004 14:32  codex    /dev/ttys004  iTerm.app  14:32    /dev/pts/1",
    ].join("\n"));
    expect(composeUpCall(io)).toBeUndefined();
    expect(io.calls).not.toContainEqual(expect.objectContaining({ method: "admin" }));
  });

  test("sessions probes with the package inspector, never a stale legacy runtime tree", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    persistRuntimeNetwork(project, fixedNetwork);
    const context: RuntimeContext = { projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env: { PATH: "/fake-bin" } };
    selectEffectiveRuntimeGenerationForTest(context);
    fs.mkdirSync(path.join(project.paths.stateDir, "runtime", "agent"), { recursive: true });
    fs.writeFileSync(path.join(project.paths.stateDir, "runtime", "agent", "inspect-active-sessions.sh"), "LEGACY-INSPECTOR");
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "ps"
          && args.includes(`label=com.docker.compose.project=${projectName}`)
          && args.includes("label=com.docker.compose.service=agent")) {
          return captureResult(0, "agent-id\n");
        }
        return captureResult(0);
      },
    });

    expect(await sessionsRuntime(context, io)).toBe(0);
    const probes = io.calls.filter((call) => call.command === "docker" && call.args[0] === "exec" && call.input !== undefined);
    expect(probes.map((call) => call.input)).toContain(
      fs.readFileSync(path.join(context.runtimeRoot, "agent", "inspect-active-sessions.sh"), "utf8"),
    );
    expect(probes.map((call) => call.input).join("\n")).not.toContain("LEGACY-INSPECTOR");
  });

  test("sessions lists live per-session lifecycle sessions without a Compose agent", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const projectId = projectHash(projectRoot);
    const composeProject = composeProjectName(projectRoot);
    const sessionId = "rf-20260831-lcycle1";
    const base = sessionContainerRecordFixture({
      containerId: "c".repeat(64),
      overrides: {
        projectId,
        composeProject,
        sessionId,
        containerName: `runfree-${projectId}-session-${sessionId}`,
        hostPid: process.pid,
        createdAt: "2026-08-31T00:00:00.000Z",
      },
    });
    writeSessionContainerRecordV2(project.paths.stateDir, { projectId, composeProject }, {
      ...base,
      state: "attached",
      admittedAt: "2026-08-31T00:00:00.000Z",
      leaseGeneration: "8".repeat(32),
      leaseExpiresAt: new Date(Date.now() + 5 * 60_000).toISOString(),
    });
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "ps" && args.includes("label=com.docker.compose.service=agent")) {
          return captureResult(0, "");
        }
        return captureResult(0);
      },
    });

    const status = await sessionsRuntime({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
    }, io);

    expect(status).toBe(0);
    const output = vi.mocked(console.log).mock.calls.flat().join("\n");
    expect(output).toContain(sessionId);
    expect(output).toContain(base.displayName);
    expect(output).toContain("<session-container>");
    expect(composeUpCall(io)).toBeUndefined();
  });

  test("sessions ignores host-detached stamped container sessions", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    fs.mkdirSync(project.paths.sessionsDir, { recursive: true });
    fs.writeFileSync(path.join(project.paths.sessionsDir, "rf-20260618-stale1.json"), `${JSON.stringify({
      id: "rf-20260618-stale1",
      projectRoot,
      composeProject: composeProjectName(projectRoot),
      command: "claude",
      agentCommand: "claude --dangerously-skip-permissions",
      hostPid: 99_999_999,
      hostTty: "/dev/ttys019",
      termProgram: "iTerm.app",
      startedAt: "2026-06-18T09:52:05.000Z",
      lastSeenAt: "2026-06-18T09:52:05.000Z",
    })}\n`);
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "ps"
          && args.includes(`label=com.docker.compose.project=${projectName}`)
          && args.includes("label=com.docker.compose.service=agent")) {
          return captureResult(0, "agent-id\n");
        }
        if (command === "docker" && args[0] === "exec" && args[1] === "--interactive" && args.includes("1000:1000") && args.includes(FAKE_AGENT_CONTAINER_ID)) {
          return captureResult(0, "201\t/dev/pts/1\trf-20260618-stale1\t/usr/bin/claude --dangerously-skip-permissions\n");
        }
        return captureResult(0);
      },
    });

    const status = await sessionsRuntime({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
    }, io);

    expect(status).toBe(0);
    expect(vi.mocked(console.log).mock.calls.flat().join("\n")).toContain("no active Runfree sessions");
  });

  test("sessions reports no active sessions without starting runtime", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "ps" && args.includes("label=com.docker.compose.service=agent")) {
          return captureResult(0, "");
        }
        return captureResult(0);
      },
    });

    const status = await sessionsRuntime({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
    }, io);

    expect(status).toBe(0);
    expect(vi.mocked(console.log).mock.calls.flat().join("\n")).toContain("no active Runfree sessions");
    expect(composeUpCall(io)).toBeUndefined();
  });

  test("rebuild warning prefers stamped session metadata over container-local tty", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    writeRuntimeAssets(runtimeRoot);
    const project = prepareProject(projectRoot);
    fs.mkdirSync(project.paths.sessionsDir, { recursive: true });
    fs.writeFileSync(path.join(project.paths.sessionsDir, "rf-20260517-a1b2c3.json"), `${JSON.stringify({
      id: "rf-20260517-a1b2c3",
      projectRoot,
      composeProject: composeProjectName(projectRoot),
      command: "codex",
      agentCommand: "codex --dangerously-bypass-approvals-and-sandbox",
      hostPid: process.pid,
      hostTty: "/dev/ttys004",
      termProgram: "iTerm.app",
      startedAt: "2026-05-17T14:32:05.000Z",
      lastSeenAt: "2026-05-17T14:32:05.000Z",
    })}\n`);
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "docker" && args[0] === "ps"
          && args.includes(`label=com.docker.compose.project=${projectName}`)
          && args.includes("label=com.docker.compose.service=agent")) {
          return captureResult(0, "agent-id\n");
        }
        if (command === "docker" && args[0] === "exec" && args[1] === "--interactive" && args.includes("1000:1000") && args.includes(FAKE_AGENT_CONTAINER_ID)) {
          return captureResult(0, "201\t/dev/pts/1\trf-20260517-a1b2c3\t/usr/bin/codex --dangerously-bypass-approvals-and-sandbox\n");
        }
        return captureResult(0);
      },
      confirm: () => false,
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
    }, io, true, {});

    expect(status).toBe(1);
    flushWarnings();
    const warningText = vi.mocked(console.error).mock.calls.flat().join("\n");
    expect(warningText).toContain(
      "session rf-20260517-a1b2c3 (codex ttys004 14:32): Codex CLI, host tty /dev/ttys004, iTerm.app, started 14:32",
    );
    expect(warningText).not.toContain("/dev/pts/1: Codex CLI");
    expect(warningText).toContain("rebuild aborted");
  });


  test("legacy host metadata does not replace the per-session proxy runtime", async () => {
    // The mirror of the test above: an unclean end leaves the same metadata
    // behind, because the cleanup in attach.ts runs in a `finally` that a
    // SIGKILL or power loss never reaches. Treating that leftover as a pending
    // start would block the recreate for the whole recency window, right when
    // the operator is trying to get back to work after a crash.
    const { pid: reapedPid } = childProcess.spawnSync("/bin/sh", ["-c", "exit 0"], { stdio: "ignore" });
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    writeRuntimeAssets(runtimeRoot);
    const project = prepareProject(projectRoot);
    fs.mkdirSync(project.paths.sessionsDir, { recursive: true });
    fs.writeFileSync(path.join(project.paths.sessionsDir, "rf-20260517-crashed.json"), `${JSON.stringify({
      id: "rf-20260517-crashed",
      projectRoot,
      composeProject: composeProjectName(projectRoot),
      command: "codex",
      agentCommand: "codex --dangerously-bypass-approvals-and-sandbox",
      hostPid: reapedPid,
      hostTty: "/dev/ttys004",
      termProgram: "iTerm.app",
      startedAt: new Date().toISOString(),
      lastSeenAt: new Date().toISOString(),
    })}\n`);
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "docker" && args[0] === "ps"
          && args.includes(`label=com.docker.compose.project=${projectName}`)
          && args.includes("label=com.docker.compose.service=agent")) {
          return captureResult(0, "agent-id\n");
        }
        if (command === "docker" && args[0] === "ps"
          && args.some((arg) => arg.includes(`com.docker.compose.project=${projectName}`))
          && !args.some((arg) => arg.includes("com.docker.compose.service="))) {
          return captureResult(0, "agent-id\nproxy-id\n");
        }
        if (command === "docker" && args[0] === "inspect" && args.some((arg) => arg.includes("io.runfree.runtime-digest"))) {
          return captureResult(0, "agent-id\tagent\tsha256:old-runtime\nproxy-id\tproxy\tsha256:old-runtime\n");
        }
        if (command === "docker" && args[0] === "exec" && args[1] === "--interactive" && args.includes("1000:1000") && args.includes(FAKE_AGENT_CONTAINER_ID)) {
          return captureResult(0, "");
        }
        return captureResult(0);
      },
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(0);
    flushWarnings();
    expect(vi.mocked(console.error).mock.calls.flat().join("\n")).not.toContain("rf-20260517-crashed");
    expect(io.calls).not.toContainEqual(expect.objectContaining({
      method: "run",
      command: "docker",
      args: expect.arrayContaining(["compose", "down"]),
    }));
  });

  test("rebuild warning includes stderr when active session inspection fails", async () => {
    const projectRoot = path.join(tmp, "project");
    const runtimeRoot = path.join(tmp, "runtime");
    writeRuntimeAssets(runtimeRoot);
    const project = prepareProject(projectRoot);
    const projectName = composeProjectName(projectRoot);
    const io = createRuntimeIO({
      capture: (command, args) => {
        if (command === "docker" && args[0] === "info") return captureResult(0);
        if (command === "docker" && args[0] === "ps"
          && args.includes(`label=com.docker.compose.project=${projectName}`)
          && args.includes("label=com.docker.compose.service=agent")) {
          return captureResult(0, "agent-id\n");
        }
        if (command === "docker" && args[0] === "exec" && args[1] === "--interactive" && args.includes("1000:1000") && args.includes(FAKE_AGENT_CONTAINER_ID)) {
          return captureResult(126, "", "container is paused\ntry again later\n");
        }
        return captureResult(0);
      },
      confirm: () => false,
    });

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot,
      env: { PATH: "/fake-bin" },
    }, io, true, {});

    expect(status).toBe(1);
    flushWarnings();
    const warningText = vi.mocked(console.error).mock.calls.flat().join("\n");
    expect(warningText).toContain("could not inspect active agent sessions");
    expect(warningText).toContain("container is paused try again later");
    expect(warningText).toContain(`legacy session unknown session (<unknown>): agent container ${FAKE_AGENT_CONTAINER_ID}`);
  });


  test("claude preserves the up failure status", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      admin: async () => 42,
    });

    const status = await runAgentCommand( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, "claude", { quiet: false, verbose: false });

    expect(status).toBe(42);
  });

  test.each(["claude", "pi"])("non-interactive %s launch fails before policy mutation or runtime attach with exact remediation", async (agent) => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const before = fs.readFileSync(project.paths.policyPath, "utf8");
    const io = createRuntimeIO({ isInteractive: () => false });

    const status = await runAgentCommand({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, agent, { quiet: false, verbose: false });

    expect(status).toBe(1);
    expect(vi.mocked(console.error).mock.calls.flat().join("\n")).toContain(`Run: runfree service enable agent-${agent}`);
    expect(fs.readFileSync(project.paths.policyPath, "utf8")).toBe(before);
    expect(io.calls.some((call) => call.method === "admin")).toBe(false);
    expect(composeUpCall(io)).toBeUndefined();
    expect(configuredAgentExecCall(io)).toBeUndefined();
  });

  // Headless-run spec §3.3: the run's runtime half uses the same reviews on
  // a non-interactive IO, so a review that would ask refuses before any
  // policy mutation, runtime start, or launch.
  test.each(["claude", "pi"])("a headless %s runtime refuses a review that would ask, before startup and before its hooks", async (agent) => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const before = fs.readFileSync(project.paths.policyPath, "utf8");
    const io = createRuntimeIO();
    const hooks = { afterControlSelection: vi.fn(async () => 0), beforeLaunch: vi.fn(() => undefined), launch: vi.fn(async () => 0) };

    const result = await runHeadlessAgentRuntime({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, createHeadlessRuntimeIO(io), agent, {}, hooks);

    expect(result).toEqual({ kind: "refused", status: 1 });
    expect(vi.mocked(console.error).mock.calls.flat().join("\n")).toContain(`Run: runfree service enable agent-${agent}`);
    expect(io.calls.some((call) => call.method === "confirm")).toBe(false);
    expect(fs.readFileSync(project.paths.policyPath, "utf8")).toBe(before);
    expect(io.calls.some((call) => call.method === "admin")).toBe(false);
    expect(composeUpCall(io)).toBeUndefined();
    expect(hooks.afterControlSelection).not.toHaveBeenCalled();
    expect(hooks.beforeLaunch).not.toHaveBeenCalled();
    expect(hooks.launch).not.toHaveBeenCalled();
  });

  test.each([
    { agent: "claude", hosts: ["api.anthropic.com", "platform.claude.com"] },
    { agent: "pi", hosts: ["pi.dev"] },
  ])("declining exact-host $agent review leaves policy and runtime untouched", async ({ agent, hosts }) => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const before = fs.readFileSync(project.paths.policyPath, "utf8");
    const io = createRuntimeIO({ confirm: () => false });

    const status = await runAgentCommand({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, agent, { quiet: false, verbose: false });

    expect(status).toBe(1);
    const review = vi.mocked(console.log).mock.calls.flat().join("\n");
    expect(review).toContain(`service: agent-${agent}`);
    for (const host of hosts) expect(review).toContain(host);
    if (agent === "pi") expect(review).toContain("write posture: read-only");
    expect(io.calls).toContainEqual({ method: "confirm", args: [`Enable agent-${agent} for this project? [y/N] `] });
    expect(fs.readFileSync(project.paths.policyPath, "utf8")).toBe(before);
    expect(io.calls.some((call) => call.method === "admin")).toBe(false);
    expect(composeUpCall(io)).toBeUndefined();
    expect(configuredAgentExecCall(io)).toBeUndefined();
  });

  test("declining Pi catalog access reports the declined service without hiding an approved provider", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO({
      choosePiProvider: () => "agent-codex",
      confirm: (question) => question.startsWith("Enable agent-codex"),
    });
    const status = await runAgentCommand({
      projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env: { PATH: "/fake-bin" }, network: fixedNetwork,
    }, io, "pi", { quiet: false, verbose: false });

    expect(status).toBe(1);
    const policy = JSON.parse(fs.readFileSync(project.paths.policyPath, "utf8"));
    expect(Object.keys(policy.services)).toEqual(["agent-codex"]);
    const errors = vi.mocked(console.error).mock.calls.flat().join("\n");
    expect(errors).toContain("Pi launch cancelled; agent-pi was not enabled.");
    expect(errors).not.toContain("project policy was not changed");
    expect(composeUpCall(io)).toBeUndefined();
    expect(configuredAgentExecCall(io)).toBeUndefined();
  });

  test("enabling the Pi catalog service clears the headless launch refusal without adding a provider", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const context = {
      projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env: { PATH: "/fake-bin" }, network: fixedNetwork,
    };
    expect(applyAgentServiceIntentForTest({ kind: "ensure-agent-service", id: "agent-pi", quiet: true }, context)).toBe(0);
    const before = fs.readFileSync(project.paths.policyPath, "utf8");
    const io = createRuntimeIO();
    const hooks = { afterControlSelection: async () => 0, beforeLaunch: vi.fn(() => undefined), launch: vi.fn(async () => "launched") };

    const result = await runHeadlessAgentRuntime(context, createHeadlessRuntimeIO(io), "pi", {}, hooks);

    expect(result).toEqual({ kind: "launched", value: "launched" });
    expect(hooks.launch).toHaveBeenCalledOnce();
    expect(io.calls.some((call) => call.method === "confirm" || call.method === "choosePiProvider")).toBe(false);
    expect(io.calls.some((call) => call.method === "admin" && call.args[0] === "service")).toBe(false);
    expect(fs.readFileSync(project.paths.policyPath, "utf8")).toBe(before);
    const errors = vi.mocked(console.error).mock.calls.flat().join("\n");
    expect(errors).toContain("no model-provider access was enabled");
    expect(errors).not.toContain("deny-all network policy");
  });

  test("an approved Pi catalog service does not suppress model-provider setup", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const context = {
      projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env: { PATH: "/fake-bin" }, network: fixedNetwork,
    };
    expect(applyAgentServiceIntentForTest({ kind: "ensure-agent-service", id: "agent-pi", quiet: true }, context)).toBe(0);
    const before = fs.readFileSync(project.paths.policyPath, "utf8");
    const io = createRuntimeIO({ choosePiProvider: () => "configure" });

    expect(await runAgentCommand(context, io, "pi", { quiet: false, verbose: false })).toBe(1);
    expect(io.calls.some((call) => call.method === "choosePiProvider")).toBe(true);
    expect(vi.mocked(console.error).mock.calls.flat().join("\n")).toContain("pi did not start; configure provider access");
    expect(fs.readFileSync(project.paths.policyPath, "utf8")).toBe(before);
    expect(io.calls.some((call) => call.method === "admin")).toBe(false);
    expect(composeUpCall(io)).toBeUndefined();
  });

  // Startup reuses the selected effective policy generation while another
  // session in the project is live, so a service enabled at the launch prompt
  // must be activated by the prompt itself or the shared proxy keeps denying
  // its hosts for this session.
  test("a launch-time service enable beside a live session activates the approved policy before startup", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO();
    liveSessionSeam.active = [{ command: "claude", containerTty: "/dev/pts/0", name: "rf-live", processCount: 1 }];
    activationSeam.enabled = true;
    let ensuredBeforeActivation = false;
    const admin = io.admin;
    io.admin = async (intent, context) => {
      const status = await admin(intent, context);
      if (intent.kind === "ensure-agent-service" && activationSeam.calls === 0) ensuredBeforeActivation = true;
      return status;
    };

    // Only the steps before startup matter here; the harness cannot admit
    // the session itself.
    await runAgentCommand({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, "codex", { quiet: false, verbose: false }).catch(() => 1);

    expect(ensuredBeforeActivation).toBe(true);
    expect(activationSeam.calls).toBe(1);
    expect(vi.mocked(console.log).mock.calls.flat().join("\n"))
      .toContain("effective policy: live now (effective policy generation sha256:seam)");
  });

  // D-3: replacing a proxy from another build is a runtime start, and the
  // launch is about to run its own. The launch asks activation to report the
  // change as waiting instead, and goes on.
  test("a launch-time service enable beside a proxy from another build reports waiting and does not stop the launch", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO();
    liveSessionSeam.active = [{ command: "claude", containerTty: "/dev/pts/0", name: "rf-live", processCount: 1 }];
    activationSeam.enabled = true;
    activationSeam.result = { kind: "waiting", reason: "the running proxy is from another Runfree build; replace the proxy with: runfree up" };

    await runAgentCommand({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, "codex", { quiet: false, verbose: false }).catch(() => 1);

    expect(activationSeam.calls).toBe(1);
    expect(activationSeam.options).toEqual([{ proxyFromAnotherBuild: "wait" }]);
    expect(vi.mocked(console.log).mock.calls.flat().join("\n"))
      .toContain("effective policy: saved, not applied: the running proxy is from another Runfree build; replace the proxy with: runfree up");
    expect(vi.mocked(console.error).mock.calls.flat().join("\n")).not.toContain("could not apply the enabled service");
    expect(JSON.parse(fs.readFileSync(project.paths.policyPath, "utf8")).services).toHaveProperty("agent-codex");
  });

  test("a failed activation beside a live session stops the launch before the runtime starts", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO();
    liveSessionSeam.active = [{ command: "claude", containerTty: "/dev/pts/0", name: "rf-live", processCount: 1 }];
    activationSeam.enabled = true;
    activationSeam.fail = new Error("could not identify the live proxy consumer");

    const status = await runAgentCommand({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, "codex", { quiet: false, verbose: false });

    expect(status).toBe(1);
    const errors = vi.mocked(console.error).mock.calls.flat().join("\n");
    expect(errors).toContain("could not identify the live proxy consumer");
    expect(errors).toContain("runfree runtime reload-policy");
    // The approved enable stays saved; reclaiming it is the reload above.
    expect(JSON.parse(fs.readFileSync(project.paths.policyPath, "utf8")).services).toHaveProperty("agent-codex");
    expect(composeUpCall(io)).toBeUndefined();
    expect(configuredAgentExecCall(io)).toBeUndefined();
  });

  test("a launch-time service enable with no other live session leaves activation to startup", async () => {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    const io = createRuntimeIO();
    liveSessionSeam.active = [];
    activationSeam.enabled = true;

    // Only the steps before startup matter here; the harness cannot admit
    // the session itself.
    await runAgentCommand({
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, "codex", { quiet: false, verbose: false }).catch(() => 1);

    expect(io.calls.some((call) => call.method === "admin" && call.args.join(" ") === "service ensure agent-codex")).toBe(true);
    expect(activationSeam.calls).toBe(0);
  });


  test("runtime management commands take precedence over configured agent names", async () => {
    const projectRoot = path.join(tmp, "project");
    const config = {
      ...defaultConfig(),
      agents: {
        default: "claude",
        claude: { command: "claude --dangerously-skip-permissions" },
        codex: { command: "codex --dangerously-bypass-approvals-and-sandbox" },
        up: { command: "codex --model gpt-5.2 --dangerously-bypass-approvals-and-sandbox" },
      },
    } as RunfreeConfig;
    const project = prepareProject(projectRoot, config);
    const io = createRuntimeIO();

    const status = await up( {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin" },
      network: fixedNetwork,
    }, io, false, {});

    expect(status).toBe(0);
    expect(configuredAgentExecCall(io)).toBeUndefined();
    expect(composeUpCall(io)).toBeDefined();
  });

});

// One state dir, two readers: the credential watcher's admin validation
// target and the startup that wrote the validation marker must agree on the
// contract hash. A stale pre-generation runtime tree under the state dir is
// never a render source for either.
describe("active runtime parity", () => {
  function parityContext(): RuntimeContext {
    const projectRoot = path.join(tmp, "project");
    const project = prepareProject(projectRoot);
    // A real startup persists the network it chose; the admin reader takes it
    // from there, not from the fixture's context.
    fs.writeFileSync(path.join(project.paths.stateDir, "runtime-network.json"), `${JSON.stringify(fixedNetwork, null, 2)}\n`);
    return {
      projectRoot,
      project,
      runtimeRoot: path.join(tmp, "runtime"),
      env: { PATH: "/fake-bin", XDG_STATE_HOME: path.join(tmp, "xdg-state") },
      network: fixedNetwork,
    };
  }

  // The admin state the watcher builds from the command context: the package
  // root and the generated runtime environment, no supplied runtime context.
  async function adminTargetHash(context: RuntimeContext, launchEnv?: NodeJS.ProcessEnv): Promise<string | undefined> {
    const env = launchEnv ?? runtimeEnvironment(context.projectRoot, context.project, context.runtimeRoot, context.env, undefined, {
      runtimeDigest: effectiveRuntimeDigest(context.projectRoot, context.project.config),
    });
    const state = createAdminState({
      projectRoot: context.projectRoot,
      packageRoot: context.runtimeRoot,
      policyPath: context.project.paths.controlProxyActivePath,
      tokenConfigPath: context.project.paths.tokenConfigPath,
      stateDir: context.project.paths.stateDir,
      env,
    });
    let hash: string | undefined;
    await runAdminAction(state, () => {
      const resolved = currentRuntimeValidationTarget();
      if (!resolved.ok) throw new Error(resolved.cause);
      hash = resolved.target.contract.contractHash;
    });
    return hash;
  }

  function validatedContractHash(io: { calls: RuntimeIoCall[] }): string {
    const index = runtimeValidationMarkerWriteIndex(io);
    const input = io.calls[index]?.input;
    if (input === undefined) throw new Error("startup wrote no runtime validation marker");
    return (JSON.parse(input) as { contractHash: string }).contractHash;
  }

  test("a selected generation of another project throws before any Docker call", async () => {
    const context = parityContext();
    // Another project whose state dir is this one selects its own generation.
    const otherRoot = path.join(tmp, "other");
    const other: RuntimeContext = { ...context, projectRoot: otherRoot, project: prepareProject(otherRoot) };
    expect(other.project.paths.stateDir).toBe(context.project.paths.stateDir);
    selectEffectiveRuntimeGenerationForTest(other);
    const io = createRuntimeIO();
    expect(() => logsRuntime(context, io, { service: "proxy", verbose: false }))
      .toThrow("selected runtime generation belongs to another project");
    expect(() => activeRuntimePlanFromContext(context)).toThrow("selected runtime generation belongs to another project");
    expect(io.calls.filter((call) => call.command === "docker")).toEqual([]);
  });

  test.each([false, true])("the admin target hashes the contract startup validated (stale legacy tree: %s)", async (legacy) => {
    const context = parityContext();
    const io = createRuntimeIO();
    expect((await startRuntime(context, io, false, {})).status).toBe(0);
    const validated = validatedContractHash(io);
    if (legacy) {
      // A pre-generation runtime tree whose Compose file still interpolates a
      // variable the current topology digest does not classify.
      const legacyAgent = path.join(context.project.paths.stateDir, "runtime", "agent");
      fs.mkdirSync(legacyAgent, { recursive: true });
      const compose = fs.readFileSync(path.join(context.runtimeRoot, "agent", "compose.yaml"), "utf8")
        .replace("services:\n", "x-legacy: ${RUNFREE_MCP_OPERATION_POLICY_HOST_PATH:?required}\nservices:\n");
      fs.writeFileSync(path.join(legacyAgent, "compose.yaml"), compose);
    }
    const sessionStart = createRuntimeSecurityContract(
      activeRuntimePlanFromContext(generatedRuntimeContextIfAvailable(context)),
    ).contractHash;
    expect(sessionStart).toBe(validated);
    expect(await adminTargetHash(context)).toBe(validated);
  });

  // The watcher inherits the launch environment, whose runtime root names the
  // generation's materialization. The package root, not that variable, is the
  // render source, so the watcher still validates.
  test("a watcher that inherits the materialization root as RUNFREE_RUNTIME_ROOT hashes the validated contract", async () => {
    const context = parityContext();
    const io = createRuntimeIO();
    expect((await startRuntime(context, io, false, {})).status).toBe(0);
    const validated = validatedContractHash(io);
    const generation = generatedRuntimeContextIfAvailable(context);
    expect(generation.runtimeRoot.startsWith(path.join(context.project.paths.stateDir, "runtime"))).toBe(true);
    const launchEnv = {
      ...runtimeEnvironment(context.projectRoot, context.project, context.runtimeRoot, context.env, undefined, {
        runtimeDigest: effectiveRuntimeDigest(context.projectRoot, context.project.config),
      }),
      RUNFREE_RUNTIME_ROOT: generation.runtimeRoot,
    };
    expect(await adminTargetHash(context, launchEnv)).toBe(validated);
  });
});

