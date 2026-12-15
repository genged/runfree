import fs from "node:fs";
import crypto from "node:crypto";
import os from "node:os";
import path from "node:path";

import { afterEach, expect, onTestFinished, test, vi } from "vitest";

// Task-local fault injection: a topology digest that fails the way a Compose
// file with an unclassified interpolation does.
const topologyFault = vi.hoisted(() => ({ message: undefined as string | undefined }));
vi.mock("../runtime/topology-digest.ts", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../runtime/topology-digest.ts")>();
  return {
    ...actual,
    runtimeTopologyDigest: (...args: Parameters<typeof actual.runtimeTopologyDigest>) => {
      if (topologyFault.message !== undefined) throw new Error(topologyFault.message);
      return actual.runtimeTopologyDigest(...args);
    },
  };
});

import { defaultConfig, projectControlPaths, type ProjectInfo } from "../config.ts";
import { approveNetworkCandidate, approveRuntimeIsolationControl } from "../control/approvals.ts";
import { captureDesiredPolicyCandidate } from "../control/candidates.ts";
import { publishEffectivePolicyGeneration } from "../control/effective.ts";
import { selectEffectiveRuntimeGenerationForTest } from "../runtime/effective-generation.test-harness.ts";
import { createRuntimeSecurityContract } from "../runtime/security-contract.ts";
import { currentRuntimeValidationTarget, proxyRuntime } from "./admin-core.ts";
import { createAdminState } from "./context.ts";
import { domainList, reloadProxy, runAdminAction, takeLastTokenSyncReceipts, credentialSyncIntent } from "./options.ts";
import { ensureClaudeMcpConfigFile, mcpOAuthCallbackPort } from "../runtime/mcp.ts";
import { projectHash } from "../project-identity.ts";
import { commandExistsTarget } from "../command-exists.ts";
import { withoutFsync } from "../../../../tests/support/without-fsync.ts";

let consoleLogSpy: ReturnType<typeof vi.spyOn> | undefined;
let consoleErrorSpy: ReturnType<typeof vi.spyOn> | undefined;

afterEach(() => {
  topologyFault.message = undefined;
  consoleLogSpy?.mockRestore();
  consoleLogSpy = undefined;
  consoleErrorSpy?.mockRestore();
  consoleErrorSpy = undefined;
});

function writeExecutable(filePath: string, source: string): void {
  fs.writeFileSync(filePath, source, { mode: 0o755 });
}

function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map((entry) => stableJson(entry)).join(",")}]`;
  if (value && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, entry]) => entry !== undefined)
      .sort(([left], [right]) => left.localeCompare(right));
    return `{${entries.map(([key, entry]) => `${JSON.stringify(key)}:${stableJson(entry)}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function sha256Json(value: unknown): string {
  return crypto.createHash("sha256").update(stableJson(value)).digest("hex");
}

function adminTestProjectInfo(options: {
  mcpOperationPolicyPath?: string;
  mcpOAuthPolicyPath?: string;
  policyPath: string;
  projectRoot: string;
  stateDir: string;
  tokenConfigPath: string;
}): ProjectInfo {
  const runfreeDir = path.join(options.projectRoot, ".runfree");
  const mountsDir = path.join(options.stateDir, "mounts");
  return {
    config: defaultConfig(),
    paths: {
      runfreeDir,
      agentEnvPath: path.join(runfreeDir, "config", "agent.env"),
      claudeConfigPath: path.join(options.stateDir, "claude.json"),
      claudeMcpConfigPath: path.join(mountsDir, "claude-mcp.json"),
      claudeDir: path.join(options.stateDir, "claude"),
      codexDir: path.join(options.stateDir, "codex"),
      configPath: path.join(runfreeDir, "runfree.json"),
      ...projectControlPaths(options.stateDir),
      gitConfigPath: path.join(options.stateDir, "gitconfig"),
      inboxDir: path.join(options.stateDir, "inbox"),
      projectCodexDirMaskPath: path.join(mountsDir, "project-codex-mask"),
      mcpOperationPolicyPath: options.mcpOperationPolicyPath ?? path.join(options.stateDir, "mcp-operation-policy.json"),
      mcpOAuthPolicyPath: options.mcpOAuthPolicyPath ?? path.join(options.stateDir, "oauth-mediation-policy.json"),
      proxyCaCertDir: path.join(options.stateDir, "proxy-ca", "public"),
      proxyCaKeyDir: path.join(options.stateDir, "proxy-ca", "private"),
      policyPath: options.policyPath,
      sessionsDir: path.join(options.stateDir, "sessions"),
      stateDir: options.stateDir,
      tokenConfigPath: options.tokenConfigPath,
    },
  };
}

function prepareSelectedAdminControls(
  projectRoot: string,
  project: ProjectInfo,
  policyPath: string,
): void {
  const legacyPolicy = fs.readFileSync(policyPath, "utf8");
  const desiredPolicy = {
    ...(JSON.parse(legacyPolicy) as Record<string, unknown>),
    version: 2,
  };
  fs.writeFileSync(policyPath, `${JSON.stringify(desiredPolicy, null, 2)}\n`);
  // Fixture state only: the selected controls an admin action starts from.
  // The admin action under test runs outside this, with real fsync.
  withoutFsync(() => {
    try {
      const candidate = captureDesiredPolicyCandidate(projectRoot, project.paths.controlCandidatesDir);
      approveNetworkCandidate(projectRoot, project, candidate, "network-project", "interactive");
      approveNetworkCandidate(projectRoot, project, candidate, "network-local", "interactive");
      approveRuntimeIsolationControl(projectRoot, project, "interactive");
    } finally {
      fs.writeFileSync(policyPath, legacyPolicy);
    }
    publishEffectivePolicyGeneration(projectRoot, project);
  });
}

function expectedAdminTarget(options: {
  mcpOAuthPolicyPath?: string;
  policyPath: string;
  projectRoot: string;
  runtimeDigest: string;
  stateDir: string;
  tokenConfigPath: string;
}) {
  fs.mkdirSync(options.projectRoot, { recursive: true });
  const project = adminTestProjectInfo(options);
  fs.mkdirSync(path.dirname(project.paths.claudeMcpConfigPath), { recursive: true });
  if (!fs.existsSync(project.paths.claudeMcpConfigPath)) {
    fs.writeFileSync(project.paths.claudeMcpConfigPath, '{\n  "mcpServers": {}\n}\n');
  }
  prepareSelectedAdminControls(options.projectRoot, project, options.policyPath);
  // The faked running proxy was started from an effective runtime generation:
  // admin validation reads only that generation.
  const plan = selectEffectiveRuntimeGenerationForTest({
    projectRoot: options.projectRoot,
    project,
    runtimeRoot: path.join(process.cwd(), "packages/agent-runtime"),
    env: {
      RUNFREE_RUNTIME_DIGEST: options.runtimeDigest,
    },
  });
  return { contract: createRuntimeSecurityContract(plan), plan };
}

function expectedAdminContract(options: Parameters<typeof expectedAdminTarget>[0]) {
  return expectedAdminTarget(options).contract;
}

function expectedAdminContractHash(options: Parameters<typeof expectedAdminContract>[0]): string {
  return expectedAdminContract(options).contractHash ?? "";
}

function expectedAdminContractComponents(options: Parameters<typeof expectedAdminContract>[0]) {
  return expectedAdminContract(options).components;
}

const FAKE_PROXY_STARTED_AT = "2026-06-18T00:00:00.000000000Z";

function dockerComponentEvidenceShell(options: Parameters<typeof expectedAdminTarget>[0], startedAt = FAKE_PROXY_STARTED_AT): string {
  const { plan } = expectedAdminTarget(options);
  const agentRow = [
    "agent-id",
    "agent",
    "1",
    plan.components.selectedAgentImageInputDigest,
    "<no value>",
    plan.components.topologyDigest,
    "<no value>",
    plan.activeRuntime.agentImage,
    "true",
    plan.projectId,
    plan.composeProjectName,
  ].join("\\t");
  const proxyRow = [
    "proxy-id",
    "proxy",
    "1",
    "<no value>",
    plan.components.proxyImageInputDigest,
    plan.components.topologyDigest,
    "<no value>",
    plan.activeRuntime.proxyImage,
    "true",
    plan.projectId,
    plan.composeProjectName,
  ].join("\\t");
  const callbackRow = [
    "callback-id",
    "mcp_callback",
    "1",
    "<no value>",
    plan.components.proxyImageInputDigest,
    plan.components.topologyDigest,
    "<no value>",
    plan.activeRuntime.proxyImage,
    "true",
    plan.projectId,
    plan.composeProjectName,
  ].join("\\t");
  return `
if [ "$1" = "inspect" ] && [ "$2" = "--format" ]; then
  case "$3" in
    *"io.runfree.agent-image-input-digest"*)
      # The incarnation, when the inspect groups it after the label fields.
      rf_started=''
      case "$3" in *"State.StartedAt"*) rf_started=${JSON.stringify(`\t${startedAt}`)} ;; esac
      shift 3
      for id in "$@"; do
        case "$id" in
          agent-id) printf '%b%b\\n' ${JSON.stringify(agentRow)} "$rf_started" ;;
          proxy-id) printf '%b%b\\n' ${JSON.stringify(proxyRow)} "$rf_started" ;;
          callback-id) printf '%b%b\\n' ${JSON.stringify(callbackRow)} "$rf_started" ;;
        esac
      done
      exit 0
      ;;
  esac
fi
`;
}

// The credential observation batch runs for real: the fake runs the CLI's own
// script in the host shell with the proxy's /run paths mapped onto this
// test's files. A missing marker path or secret directory reads as absent or
// unlistable, the way a proxy without them answers. Place it after
// dockerComponentEvidenceShell, whose label inspect also names both fields.
function dockerCredentialObservationShell(options: { markerPath?: string; secretsDir: string; startedAt?: string }): string {
  fs.mkdirSync(options.secretsDir, { recursive: true });
  const markerPath = options.markerPath ?? path.join(options.secretsDir, "..", "no-runtime-validation-marker");
  return `
if [ "$1" = "inspect" ] && [ "$2" = "--format" ]; then
  case "$3" in
    *"State.Running"*"State.StartedAt"*)
      printf 'true\\t%s\\n' ${JSON.stringify(options.startedAt ?? FAKE_PROXY_STARTED_AT)}
      exit 0
      ;;
  esac
fi
case "$*" in
  *"runfree-credential-observation"*)
    for rf_last; do :; done
    rf_script=$(printf '%s' "$rf_last" | PATH=/usr/bin:/bin sed \\
      -e "s#'/run/runfree-runtime-validation.json'#'${markerPath}'#" \\
      -e "s#'/run/runfree-proxy-secrets'#'${options.secretsDir}'#")
    PATH=/usr/bin:/bin /bin/sh -c "$rf_script"
    exit $?
    ;;
esac
`;
}

function dockerInspectSecurityEvidence(options: {
  mcpOAuthPolicyPath?: string;
  policyPath: string;
  projectRoot: string;
  stateDir: string;
}): string {
  const mountsDir = path.join(options.stateDir, "mounts");
  const proxyCaCertDir = path.join(options.stateDir, "proxy-ca", "public");
  const proxyCaKeyDir = path.join(options.stateDir, "proxy-ca", "private");
  const mcpOperationPolicyPath = path.join(options.stateDir, "mcp-operation-policy.json");
  const bind = (Destination: string, Source: string, mode: "ro" | "rw") => ({
    Destination,
    Mode: mode,
    RW: mode === "rw",
    Source,
    Type: "bind",
  });
  return JSON.stringify([
    {
      Id: "agent-id",
      HostConfig: {},
      Mounts: [
        bind("/runfree/inbox", path.join(options.stateDir, "inbox"), "ro"),
        bind("/runfree/mcp/claude.json", path.join(mountsDir, "claude-mcp.json"), "ro"),
        bind("/workspace/.codex", path.join(mountsDir, "project-codex-mask"), "ro"),
        bind("/etc/proxy-ca", proxyCaCertDir, "ro"),
      ],
    },
    {
      Id: "proxy-id",
      HostConfig: {
        Tmpfs: {
          "/run/runfree-proxy-audit": "",
          "/run/runfree-proxy-audit-spool": "",
          "/run/runfree-proxy-secrets": "",
          "/run/runfree-proxy-status": "",
          "/run/runfree-sessions": "",
          "/run/runfree-approvals/pending": "",
          "/run/runfree-approvals/decisions": "",
        },
      },
      Mounts: [
        bind("/ca/private", proxyCaKeyDir, "rw"),
        bind("/ca/public", proxyCaCertDir, "rw"),
        bind("/app/runfree-effective", projectControlPaths(options.stateDir).controlProxyDir, "ro"),
        bind("/app/proxy/mcp-operation-policy.json", mcpOperationPolicyPath, "ro"),
      ],
    },
  ]);
}

function dockerSecurityContractProbeShell(): string {
  return `
  case "$*" in
    *runfree_security_contract_probe*)
      case "$*" in
        *agent-id*)
          printf '%s\\n' \
            'mount\t/workspace\t0\t/workspace\text4\trw,relatime' \
            'mount\t/runfree/inbox\t0\t/runfree/inbox\text4\tro,relatime' \
            'mount\t/runfree/mcp/claude.json\t0\t/runfree/mcp/claude.json\text4\tro,relatime' \
            'mount\t/workspace/.codex\t0\t/workspace/.codex\text4\tro,relatime' \
            'mount\t/etc/proxy-ca\t0\t/etc/proxy-ca\text4\tro,relatime' \
            'content\t/runfree/mcp/claude.json\t0\td8e397af03b5b032f21d0aa967086f0c78b33c87b76f2e9898ae0a144df7de02' \
            'directory\t/workspace/.codex\t0\t1' \
            'absence\t/ca/private/proxy-ca.key\t0'
          exit 0
          ;;
        *proxy-id*)
          printf '%s\\n' \
            'mount\t/ca/private\t0\t/ca/private\text4\trw,relatime' \
            'mount\t/ca/public\t0\t/ca/public\text4\trw,relatime' \
            'mount\t/app/runfree-effective\t0\t/app/runfree-effective\text4\tro,relatime' \
            'mount\t/app/proxy/mcp-operation-policy.json\t0\t/app/proxy/mcp-operation-policy.json\text4\tro,relatime' \
            'mount\t/run/runfree-proxy-secrets\t0\t/run/runfree-proxy-secrets\ttmpfs\trw,nosuid,nodev,noexec,relatime' \
            'mount\t/run/runfree-proxy-audit\t0\t/run/runfree-proxy-audit\ttmpfs\trw,nosuid,nodev,noexec,relatime' \
            'mount\t/run/runfree-proxy-audit-spool\t0\t/run/runfree-proxy-audit-spool\ttmpfs\trw,nosuid,nodev,noexec,relatime' \
            'mount\t/run/runfree-proxy-status\t0\t/run/runfree-proxy-status\ttmpfs\trw,nosuid,nodev,noexec,relatime' \
            'mount\t/run/runfree-sessions\t0\t/run/runfree-sessions\ttmpfs\trw,nosuid,nodev,noexec,relatime' \
            'mount\t/run/runfree-approvals/pending\t0\t/run/runfree-approvals/pending\ttmpfs\trw,nosuid,nodev,noexec,relatime' \
            'mount\t/run/runfree-approvals/decisions\t0\t/run/runfree-approvals/decisions\ttmpfs\trw,nosuid,nodev,noexec,relatime' \
            'stat\t/run/runfree-proxy-secrets\t0\t1001:1001:700' \
            'stat\t/run/runfree-proxy-audit\t0\t0:0:755' \
            'stat\t/run/runfree-proxy-audit-spool\t0\t1001:1001:755' \
            'stat\t/run/runfree-proxy-status\t0\t0:0:755' \
            'stat\t/run/runfree-proxy-status/request-proxy\t0\t1001:1001:755' \
            'stat\t/run/runfree-sessions\t0\t0:0:755' \
            'stat\t/run/runfree-sessions/sessions\t0\t0:0:755' \
            'stat\t/run/runfree-approvals/pending\t0\t1001:1001:700' \
            'stat\t/run/runfree-approvals/decisions\t0\t0:0:755'
          exit 0
          ;;
      esac
      ;;
  esac
`;
}

test("runAdminWithState executes against a prebuilt admin state", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-admin-state-"));
  onTestFinished(() => fs.rmSync(root, { recursive: true, force: true }));
  const projectRoot = path.join(root, "project");
  const home = path.join(root, "home");
  const stateDir = path.join(root, "state");
  const policyPath = path.join(projectRoot, ".runfree", "network-policy.json");
  fs.mkdirSync(path.dirname(policyPath), { recursive: true });
  fs.writeFileSync(policyPath, `${JSON.stringify({ hosts: ["state.example"], tokens: {} }, null, 2)}\n`);

  const state = createAdminState({
    env: {
      HOME: home,
      PATH: process.env.PATH,
      XDG_CONFIG_HOME: path.join(home, ".config"),
      XDG_STATE_HOME: path.join(home, ".local", "state"),
    },
    policyPath,
    projectRoot,
    stateDir,
  });
  const output: string[] = [];
  consoleLogSpy = vi.spyOn(console, "log").mockImplementation((message) => {
    output.push(String(message));
  });

  const status = await runAdminAction(state, () => domainList());

  expect(status).toBe(0);
  expect(output).toContain("state.example");
});

test("token sync times out a stalled 1Password read with a clear failure", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-admin-op-timeout-"));
  onTestFinished(() => fs.rmSync(root, { recursive: true, force: true }));
  const projectRoot = path.join(root, "project");
  const fakeBin = path.join(root, "fake-bin");
  const home = path.join(root, "home");
  const stateDir = path.join(root, "state");
  const policyPath = path.join(projectRoot, ".runfree", "network-policy.json");
  const tokenConfigPath = path.join(root, "config", "tokens.json");
  fs.mkdirSync(path.dirname(policyPath), { recursive: true });
  fs.mkdirSync(path.dirname(tokenConfigPath), { recursive: true });
  fs.mkdirSync(fakeBin, { recursive: true });
  writeExecutable(path.join(fakeBin, "op"), "#!/bin/sh\n/bin/sleep 1\n");
  fs.writeFileSync(policyPath, `${JSON.stringify({
    hosts: ["api.github.com"],
    tokens: {
      github: {
        description: "GitHub token",
        credentials: [{ host: "api.github.com", header: "Authorization", scheme: "bearer" }],
      },
    },
  }, null, 2)}\n`);
  fs.writeFileSync(tokenConfigPath, `${JSON.stringify({
    github: { source: "1password", ref: "op://Private/GitHub/token" },
  }, null, 2)}\n`);

  const state = createAdminState({
    env: {
      HOME: home,
      PATH: fakeBin,
      RUNFREE_TEST_FAKE_DOCKER: "1",
      RUNFREE_TEST_OP_READ_TIMEOUT_MS: "20",
      XDG_CONFIG_HOME: path.join(home, ".config"),
      XDG_STATE_HOME: path.join(home, ".local", "state"),
    },
    policyPath,
    projectRoot,
    stateDir,
    tokenConfigPath,
  });
  const errors: string[] = [];
  consoleErrorSpy = vi.spyOn(console, "error").mockImplementation((message) => {
    errors.push(String(message));
  });

  const status = await runAdminAction(state, () => credentialSyncIntent({ verbose: false, watch: false, quiet: false, delayFirstSync: false, cacheSourceSecrets: true }));

  expect(status).toBe(1);
  expect(errors.join("\n")).toContain("resolving 1Password credential source");
  expect(errors.join("\n")).toContain("op read timed out waiting for 1Password");
});

test("token sync can reuse a runtime validation proof from startup", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-admin-prevalidated-"));
  onTestFinished(() => fs.rmSync(root, { recursive: true, force: true }));
  const projectRoot = path.join(root, "project");
  const home = path.join(root, "home");
  const stateDir = path.join(root, "state");
  const policyPath = path.join(projectRoot, ".runfree", "network-policy.json");
  const runtimeDigest = "sha256:prevalidated";
  fs.mkdirSync(path.dirname(policyPath), { recursive: true });
  fs.writeFileSync(policyPath, `${JSON.stringify({ hosts: ["api.github.com"], tokens: {} }, null, 2)}\n`);
  const contractOptions = {
    policyPath,
    projectRoot,
    runtimeDigest,
    stateDir,
    tokenConfigPath: path.join(root, "config", "tokens.json"),
  };
  const contractHash = expectedAdminContractHash(contractOptions);
  const components = expectedAdminContractComponents(contractOptions);

  // The prevalidated proof skips the full evidence probes, but the live store
  // generation is still read from the container (validation marker +
  // StartedAt): a fabricated generation is exactly what the deterministic
  // store-generation rule forbids.
  const fakeBin = path.join(root, "fake-bin");
  const dockerLogPath = path.join(root, "docker-calls.log");
  const markerPath = path.join(root, "runtime-validation.json");
  fs.mkdirSync(fakeBin, { recursive: true });
  fs.writeFileSync(markerPath, `${JSON.stringify({ marker: "prevalidated" })}\n`);
  writeExecutable(path.join(fakeBin, "docker"), `#!/bin/sh
printf '%s\\n' "$*" >> ${JSON.stringify(dockerLogPath)}
${dockerComponentEvidenceShell(contractOptions)}
${dockerCredentialObservationShell({ markerPath, secretsDir: path.join(root, "proxy-secrets") })}
if [ "$1" = "exec" ] && [ "$5" = "cat" ]; then
  /bin/cat ${JSON.stringify(markerPath)}
  exit 0
fi
if [ "$1" = "inspect" ] && [ "$2" = "--format" ]; then
  case "$3" in
    *"State.StartedAt"*)
      printf '%s\\n' '2026-06-18T00:00:00.000000000Z'
      exit 0
      ;;
  esac
fi
if [ "$1" = "exec" ]; then
  /bin/cat >/dev/null
  exit 0
fi
exit 0
`);
  const state = createAdminState({
    env: {
      HOME: home,
      PATH: fakeBin,
      RUNFREE_PROJECT_ID: "0123456789ab",
      RUNFREE_RUNTIME_DIGEST: runtimeDigest,
      XDG_CONFIG_HOME: path.join(home, ".config"),
      XDG_STATE_HOME: path.join(home, ".local", "state"),
    },
    policyPath,
    projectRoot,
    stateDir,
    validatedRuntime: {
      components,
      contractHash,
      mcpOAuthCallbackPort: mcpOAuthCallbackPort(projectRoot),
      mcpOAuthCallbackTopologyVersion: 2,
      proofVersion: 4,
      projectId: "0123456789ab",
      proxyId: "proxy-id",
    },
  });
  const errors: string[] = [];
  consoleErrorSpy = vi.spyOn(console, "error").mockImplementation((message) => {
    errors.push(String(message));
  });
  consoleLogSpy = vi.spyOn(console, "log").mockImplementation(() => {});

  const status = await runAdminAction(state, () => credentialSyncIntent({ verbose: true, watch: false, quiet: false, delayFirstSync: false, cacheSourceSecrets: true }));

  expect(status).toBe(0);
  expect(errors.join("\n")).toContain("proxy runtime state is ready");
  // Proof reuse: no live security-contract probe ran.
  expect(fs.readFileSync(dockerLogPath, "utf8")).not.toContain("runfree_security_contract_probe");
});

test("startup token receipts use the marker generation imported by detached watch", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-admin-receipt-handoff-"));
  onTestFinished(() => fs.rmSync(root, { recursive: true, force: true }));
  const projectRoot = path.join(root, "project");
  const fakeBin = path.join(root, "fake-bin");
  const home = path.join(root, "home");
  const stateDir = path.join(root, "state");
  const policyPath = path.join(projectRoot, ".runfree", "network-policy.json");
  const tokenConfigPath = path.join(root, "config", "tokens.json");
  const markerPath = path.join(root, "runtime-validation.json");
  const dockerLogPath = path.join(root, "docker-calls.log");
  const opLogPath = path.join(root, "op-calls.log");
  const receiptsPath = path.join(root, "startup-receipts.json");
  const secretsDir = path.join(root, "proxy-secrets");
  const runtimeDigest = "sha256:handoff";
  const composeProject = "runfree-test";
  const startedAt = "2026-06-18T00:00:00.000000000Z";
  const projectId = projectHash(projectRoot);
  fs.mkdirSync(path.dirname(policyPath), { recursive: true });
  fs.mkdirSync(path.dirname(tokenConfigPath), { recursive: true });
  fs.mkdirSync(fakeBin, { recursive: true });
  fs.mkdirSync(secretsDir, { recursive: true });
  fs.writeFileSync(policyPath, `${JSON.stringify({
    hosts: ["api.github.com"],
    tokens: {
      github: {
        description: "GitHub token",
        credentials: [{ host: "api.github.com", header: "Authorization", scheme: "bearer" }],
      },
    },
  }, null, 2)}\n`);
  fs.writeFileSync(tokenConfigPath, `${JSON.stringify({
    github: { source: "1password", ref: "op://Private/GitHub/token" },
  }, null, 2)}\n`);
  const contractOptions = { policyPath, projectRoot, runtimeDigest, stateDir, tokenConfigPath };
  const contractHash = expectedAdminContractHash(contractOptions);
  const components = expectedAdminContractComponents(contractOptions);
  const marker = {
    components,
    contractHash,
    mcpOAuthCallbackPort: mcpOAuthCallbackPort(projectRoot),
    mcpOAuthCallbackTopologyVersion: 2,
    projectId,
    proofVersion: 4,
    proxyId: "proxy-id",
    validatedAt: "2026-06-18T00:00:00.000Z",
  };
  fs.writeFileSync(markerPath, `${JSON.stringify(marker)}\n`);
  writeExecutable(path.join(fakeBin, "op"), `#!/bin/sh
printf '%s\\n' "$*" >> ${JSON.stringify(opLogPath)}
if [ -z "$OP_SERVICE_ACCOUNT_TOKEN" ]; then
  exit 3
fi
printf 'ghp_secret\\n'
`);
  writeExecutable(path.join(fakeBin, "docker"), `#!/bin/sh
printf '%s\\n' "$*" >> ${JSON.stringify(dockerLogPath)}
${dockerComponentEvidenceShell(contractOptions, startedAt)}
${dockerCredentialObservationShell({ markerPath, secretsDir, startedAt })}
if [ "$1" = "info" ]; then
  exit 0
fi
if [ "$1" = "ps" ]; then
  case " $* " in
    *"com.docker.compose.service=agent"*|*"io.runfree.project-id=${projectId}"*)
      printf '%s\\n' agent-id
      ;;
    *"com.docker.compose.service=proxy"*)
      printf '%s\\n' proxy-id
      ;;
  esac
  exit 0
fi
if [ "$1" = "inspect" ] && [ "$2" = "--format" ]; then
  case "$3" in
    *"State.StartedAt"*)
      printf '%s\\n' ${JSON.stringify(startedAt)}
      exit 0
      ;;
    *"State.Running"*)
      printf '%s\\n' true
      exit 0
      ;;
    *"com.docker.compose.project"*)
      printf '%s\\n' ${JSON.stringify(composeProject)}
      exit 0
      ;;
  esac
fi
if [ "$1" = "inspect" ] && [ "$2" = "agent-id" ]; then
  printf '%s\\n' ${JSON.stringify(dockerInspectSecurityEvidence({ policyPath, projectRoot, stateDir }))}
  exit 0
fi
if [ "$1" = "exec" ]; then
${dockerSecurityContractProbeShell()}
  case "$*" in
    *"ls -1 '/run/runfree-proxy-secrets'"*)
      /bin/ls -1 ${JSON.stringify(secretsDir)} 2>/dev/null
      exit 0
      ;;
  esac
  if [ "$2" = "--user" ] && [ "$3" = "0:0" ] && [ "$5" = "cat" ]; then
    /bin/cat ${JSON.stringify(markerPath)}
    exit 0
  fi
  if [ "$2" = "--interactive" ] && [ "$3" = "--user" ] && [ "$4" = "1001:1001" ]; then
    /bin/cat >/dev/null
    : > ${JSON.stringify(path.join(secretsDir, "github"))}
    exit 0
  fi
  /bin/cat >/dev/null
  exit 0
fi
exit 0
`);
  const commonState = {
    policyPath,
    projectRoot,
    stateDir,
    tokenConfigPath,
  };
  const commonEnv: NodeJS.ProcessEnv = {
    HOME: home,
    PATH: fakeBin,
    RUNFREE_COMPOSE_PROJECT_NAME: composeProject,
    RUNFREE_PROJECT_ID: projectId,
    RUNFREE_RUNTIME_DIGEST: runtimeDigest,
    RUNFREE_TEST_FAKE_DOCKER: "1",
    XDG_CONFIG_HOME: path.join(home, ".config"),
    XDG_STATE_HOME: path.join(home, ".local", "state"),
  };
  const startupState = createAdminState({
    ...commonState,
    env: {
      ...commonEnv,
      OP_SERVICE_ACCOUNT_TOKEN: "op-session",
    },
    validatedRuntime: {
      components,
      contractHash,
      mcpOAuthCallbackPort: mcpOAuthCallbackPort(projectRoot),
      mcpOAuthCallbackTopologyVersion: 2,
      projectId,
      proofVersion: 4,
      proxyId: "proxy-id",
    },
  });
  consoleLogSpy = vi.spyOn(console, "log").mockImplementation(() => {});
  consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});

  const startupStatus = await runAdminAction(startupState, () => credentialSyncIntent({ verbose: false, watch: false, quiet: false, delayFirstSync: false, cacheSourceSecrets: true }));
  const receipts = takeLastTokenSyncReceipts(startupState);
  fs.writeFileSync(receiptsPath, `${JSON.stringify(receipts)}\n`);
  const expectedGeneration = sha256Json({
    proxyId: "proxy-id",
    startedAt,
    validationIdentity: sha256Json(marker),
  });

  expect(startupStatus).toBe(0);
  expect(receipts).toHaveLength(1);
  expect(receipts[0].proxyStoreGeneration).toBe(expectedGeneration);

  const receiptFd = fs.openSync(receiptsPath, "r");
  try {
    const watchState = createAdminState({
      ...commonState,
      env: {
        ...commonEnv,
        RUNFREE_TEST_TOKEN_SYNC_WATCH_ITERATIONS: "1",
        RUNFREE_TOKEN_SYNC_RECEIPT_FD: String(receiptFd),
      },
    });

    const watchStatus = await runAdminAction(watchState, () => credentialSyncIntent({ verbose: false, watch: true, quiet: true, delayFirstSync: false, cacheSourceSecrets: true }));

    expect(watchStatus).toBe(0);
    expect(fs.readFileSync(opLogPath, "utf8").trim().split(/\n+/)).toEqual([
      "read op://Private/GitHub/token",
    ]);
  } finally {
    fs.closeSync(receiptFd);
  }
});

// The refused reload must leave state that a clean reload then accepts.
test("policy reload rejects source drift before restart, then preserves receipts once the drift is gone", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-admin-reload-receipts-"));
  onTestFinished(() => fs.rmSync(root, { recursive: true, force: true }));
  const projectRoot = path.join(root, "project");
  const fakeBin = path.join(root, "fake-bin");
  const home = path.join(root, "home");
  const stateDir = path.join(root, "state");
  const policyPath = path.join(projectRoot, ".runfree", "network-policy.json");
  const tokenConfigPath = path.join(root, "config", "tokens.json");
  const markerPath = path.join(root, "runtime-validation.json");
  const dockerLogPath = path.join(root, "docker-calls.log");
  const driftTrigger = path.join(root, "change-source-while-queued");
  fs.writeFileSync(driftTrigger, "enabled");
  const runtimeDigest = "sha256:reload-receipts";
  const composeProject = "runfree-test";
  const startedAt = "2026-06-18T00:01:00.000000000Z";
  const projectId = projectHash(projectRoot);
  fs.mkdirSync(path.dirname(policyPath), { recursive: true });
  fs.mkdirSync(path.dirname(tokenConfigPath), { recursive: true });
  fs.mkdirSync(fakeBin, { recursive: true });
  fs.writeFileSync(policyPath, `${JSON.stringify({
    hosts: ["api.github.com"],
    tokens: {
      github: {
        description: "GitHub token",
        credentials: [{ host: "api.github.com", header: "Authorization", scheme: "bearer" }],
      },
    },
  }, null, 2)}\n`);
  fs.writeFileSync(tokenConfigPath, `${JSON.stringify({
    github: { source: "env", env: "GITHUB_TOKEN" },
  }, null, 2)}\n`);
  const contractOptions = { policyPath, projectRoot, runtimeDigest, stateDir, tokenConfigPath };
  const contractHash = expectedAdminContractHash(contractOptions);
  const components = expectedAdminContractComponents(contractOptions);
  const marker = {
    components,
    contractHash,
    mcpOAuthCallbackPort: mcpOAuthCallbackPort(projectRoot),
    mcpOAuthCallbackTopologyVersion: 2,
    projectId,
    proofVersion: 4,
    proxyId: "proxy-id",
    validatedAt: "2026-06-18T00:00:00.000Z",
  };
  fs.writeFileSync(markerPath, `${JSON.stringify(marker)}\n`);
  writeExecutable(path.join(fakeBin, "docker"), `#!/bin/sh
printf '%s\\n' "$*" >> ${JSON.stringify(dockerLogPath)}
${dockerComponentEvidenceShell(contractOptions, startedAt)}
${dockerCredentialObservationShell({ markerPath, secretsDir: path.join(root, "proxy-secrets"), startedAt })}
if [ "$1" = "info" ]; then
  exit 0
fi
if [ "$1" = "ps" ]; then
  if [ -f ${JSON.stringify(driftTrigger)} ] && [ -d ${JSON.stringify(path.join(stateDir, "runtime-lifecycle.lock"))} ]; then
    printf '%s\\n' '{"github":{"source":"env","env":"CHANGED_TOKEN"}}' > ${JSON.stringify(tokenConfigPath)}
  fi
  case " $* " in
    *"com.docker.compose.service=proxy"*)
      printf '%s\\n' proxy-id
      ;;
    *)
      printf '%s\\n' agent-id
      ;;
  esac
  exit 0
fi
if [ "$1" = "inspect" ] && [ "$2" = "--format" ]; then
  case "$3" in
    *"State.StartedAt"*)
      printf '%s\\n' ${JSON.stringify(startedAt)}
      exit 0
      ;;
    *"State.Running"*)
      printf '%s\\n' true
      exit 0
      ;;
    *"com.docker.compose.project"*)
      printf '%s\\n' ${JSON.stringify(composeProject)}
      exit 0
      ;;
  esac
fi
if [ "$1" = "container" ] && [ "$2" = "restart" ]; then
  exit 0
fi
if [ "$1" = "exec" ]; then
  case "$*" in
    *"request-proxy.json"*)
      printf '%s\\n' '{"generation":"sha256:test-generation","rulesetVerified":true,"appliedAt":"2026-06-18T00:01:01.000Z"}'
      printf '%s\\n' '{"generation":"sha256:test-generation","appliedAt":"2026-06-18T00:01:01.000Z"}'
      exit 0
      ;;
  esac
  if [ "$2" = "--user" ] && [ "$3" = "0:0" ] && [ "$5" = "cat" ]; then
    /bin/cat ${JSON.stringify(markerPath)}
    exit 0
  fi
  /bin/cat >/dev/null
  exit 0
fi
exit 0
`);
  const state = createAdminState({
    env: {
      GITHUB_TOKEN: "ghp_secret",
      HOME: home,
      PATH: fakeBin,
      RUNFREE_COMPOSE_PROJECT_NAME: composeProject,
      RUNFREE_PROJECT_ID: projectId,
      RUNFREE_RUNTIME_DIGEST: runtimeDigest,
      RUNFREE_TEST_FAKE_DOCKER: "1",
      XDG_CONFIG_HOME: path.join(home, ".config"),
      XDG_STATE_HOME: path.join(home, ".local", "state"),
    },
    policyPath,
    projectRoot,
    stateDir,
    tokenConfigPath,
    validatedRuntime: {
      components,
      contractHash,
      mcpOAuthCallbackPort: mcpOAuthCallbackPort(projectRoot),
      mcpOAuthCallbackTopologyVersion: 2,
      projectId,
      proofVersion: 4,
      proxyId: "proxy-id",
    },
  });
  consoleLogSpy = vi.spyOn(console, "log").mockImplementation(() => {});
  consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});

  await expect(runAdminAction(state, () => reloadProxy())).rejects.toThrow("before disruption");
  expect(fs.readFileSync(dockerLogPath, "utf8").split("\n").some((line) => line.startsWith("container restart ") || line.startsWith("container start "))).toBe(false);
  fs.unlinkSync(driftTrigger);
  fs.writeFileSync(tokenConfigPath, JSON.stringify({ github: { source: "env", env: "GITHUB_TOKEN" } }));
  const status = await runAdminAction(state, () => reloadProxy());
  const receipts = takeLastTokenSyncReceipts(state);

  expect(status).toBe(0);
  expect(receipts).toHaveLength(1);
  expect(receipts[0]).toMatchObject({
    tokenName: "github",
    proxyStoreGeneration: sha256Json({
      proxyId: "proxy-id",
      startedAt,
      validationIdentity: sha256Json(marker),
    }),
  });
});

test("direct token sync rejects a stale runtime security contract before writing proxy tokens", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-admin-stale-contract-"));
  onTestFinished(() => fs.rmSync(root, { recursive: true, force: true }));
  const projectRoot = path.join(root, "project");
  const fakeBin = path.join(root, "fake-bin");
  const home = path.join(root, "home");
  const stateDir = path.join(root, "state");
  const policyPath = path.join(projectRoot, ".runfree", "network-policy.json");
  const tokenConfigPath = path.join(root, "config", "tokens.json");
  const markerPath = path.join(root, "runtime-validation.json");
  const dockerLogPath = path.join(root, "docker-calls.log");
  const runtimeDigest = "sha256:stale-contract";
  const composeProject = "runfree-test";
  const projectId = projectHash(projectRoot);
  fs.mkdirSync(path.dirname(policyPath), { recursive: true });
  fs.mkdirSync(path.dirname(tokenConfigPath), { recursive: true });
  fs.mkdirSync(fakeBin, { recursive: true });
  ensureClaudeMcpConfigFile(path.join(stateDir, "mounts", "claude-mcp.json"));
  fs.writeFileSync(path.join(projectRoot, ".runfree", "runfree.json"), `${JSON.stringify({ version: 4, runtime: { dependencyOverlays: "off" } }, null, 2)}\n`);
  fs.writeFileSync(policyPath, `${JSON.stringify({
    hosts: ["api.github.com"],
    tokens: {
      github: {
        description: "GitHub token",
        credentials: [{ host: "api.github.com", header: "Authorization", scheme: "bearer" }],
      },
    },
  }, null, 2)}\n`);
  fs.writeFileSync(tokenConfigPath, `${JSON.stringify({
    github: { source: "env", env: "GITHUB_TOKEN" },
  }, null, 2)}\n`);
  const components = expectedAdminContractComponents({ policyPath, projectRoot, runtimeDigest, stateDir, tokenConfigPath });
  fs.writeFileSync(markerPath, `${JSON.stringify({
    components,
    contractHash: "sha256:stale",
    mcpOAuthCallbackPort: mcpOAuthCallbackPort(projectRoot),
    mcpOAuthCallbackTopologyVersion: 2,
    projectId,
    proofVersion: 4,
    proxyId: "proxy-id",
    validatedAt: "2026-06-18T00:00:00.000Z",
  })}\n`);
  writeExecutable(path.join(fakeBin, "docker"), `#!/bin/sh
printf '%s\\n' "$*" >> ${JSON.stringify(dockerLogPath)}
${dockerCredentialObservationShell({ markerPath, secretsDir: path.join(root, "proxy-secrets") })}
if [ "$1" = "info" ]; then
  exit 0
fi
if [ "$1" = "ps" ]; then
  case " $* " in
    *"com.docker.compose.service=agent"*|*"io.runfree.project-id=${projectId}"*)
      printf '%s\\n' agent-id
      ;;
    *"com.docker.compose.service=proxy"*)
      printf '%s\\n' proxy-id
      ;;
  esac
  exit 0
fi
if [ "$1" = "inspect" ] && [ "$2" = "--format" ]; then
  case "$3" in
    *"State.StartedAt"*)
      printf '%s\\n' "2026-06-18T00:00:00.000000000Z"
      exit 0
      ;;
    *"State.Running"*)
      printf '%s\\n' true
      exit 0
      ;;
    *"com.docker.compose.project"*)
      printf '%s\\n' ${JSON.stringify(composeProject)}
      exit 0
      ;;
  esac
fi
if [ "$1" = "exec" ]; then
${dockerSecurityContractProbeShell()}
  if [ "$2" = "--user" ] && [ "$3" = "0:0" ] && [ "$5" = "cat" ]; then
    /bin/cat ${JSON.stringify(markerPath)}
    exit 0
  fi
  /bin/cat >/dev/null
  exit 0
fi
exit 0
`);
  const errors: string[] = [];
  consoleLogSpy = vi.spyOn(console, "log").mockImplementation(() => {});
  consoleErrorSpy = vi.spyOn(console, "error").mockImplementation((message) => {
    errors.push(String(message));
  });

  const status = await runAdminAction(createAdminState({
    env: {
      GITHUB_TOKEN: "ghp_secret",
      HOME: home,
      PATH: fakeBin,
      RUNFREE_COMPOSE_PROJECT_NAME: composeProject,
      RUNFREE_PROJECT_ID: projectId,
      RUNFREE_RUNTIME_DIGEST: runtimeDigest,
      RUNFREE_RUNTIME_ROOT: path.join(process.cwd(), "packages/agent-runtime"),
      RUNFREE_TEST_FAKE_DOCKER: "1",
      XDG_CONFIG_HOME: path.join(home, ".config"),
      XDG_STATE_HOME: path.join(home, ".local", "state"),
    },
    policyPath,
    projectRoot,
    stateDir,
    tokenConfigPath,
  }), () => credentialSyncIntent({ verbose: false, watch: false, quiet: false, delayFirstSync: false, cacheSourceSecrets: true }));

  expect(status).toBe(1);
  expect(errors.join("\n")).toContain("runtime validation marker is stale for runtime security contract");
  // The token write exec's shape (flag order) is an implementation detail;
  // what must never happen is the proxy-runtime-user exec reaching the
  // token-write script (its command text names the secrets directory), in
  // any flag order.
  const dockerLogLines = fs.readFileSync(dockerLogPath, "utf8").split("\n");
  expect(dockerLogLines.some((line) => line.includes("1001:1001") && line.includes("/run/runfree-proxy-secrets"))).toBe(false);
});

// A watch over one 1Password credential whose every pass reads `op` (logged
// to opLogPath). With `runtime`, a validated runtime receives the value; its
// empty store makes the first sync due at once. Without it, the first sync
// is due one refresh interval later. Each sleep lasts 1 ms.
function credentialWatchFixture(options: { iterations: number; runtime: boolean }) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-admin-watch-"));
  const projectRoot = path.join(root, "project");
  const fakeBin = path.join(root, "fake-bin");
  const home = path.join(root, "home");
  const stateDir = path.join(root, "state");
  const policyPath = path.join(projectRoot, ".runfree", "network-policy.json");
  const tokenConfigPath = path.join(root, "config", "tokens.json");
  const dockerLogPath = path.join(root, "docker-calls.log");
  const opLogPath = path.join(root, "op-calls.log");
  const runtimeDigest = "sha256:quiet-watch";
  const projectId = projectHash(projectRoot);
  fs.mkdirSync(path.dirname(policyPath), { recursive: true });
  fs.mkdirSync(path.dirname(tokenConfigPath), { recursive: true });
  fs.mkdirSync(fakeBin, { recursive: true });
  fs.writeFileSync(policyPath, `${JSON.stringify({
    hosts: ["api.github.com"],
    tokens: {
      github: {
        description: "GitHub token",
        credentials: [{ host: "api.github.com", header: "Authorization", scheme: "bearer" }],
      },
    },
  }, null, 2)}\n`);
  fs.writeFileSync(tokenConfigPath, `${JSON.stringify({
    github: { source: "1password", ref: "op://Private/GitHub/token", refreshEverySeconds: 1 },
  }, null, 2)}\n`);
  const contractOptions = { policyPath, projectRoot, runtimeDigest, stateDir, tokenConfigPath };
  const contractHash = expectedAdminContractHash(contractOptions);
  const components = expectedAdminContractComponents(contractOptions);
  writeExecutable(path.join(fakeBin, "op"), `#!/bin/sh
if [ "$1" = "read" ]; then
  printf '%s\\n' "$*" >> ${JSON.stringify(opLogPath)}
  printf 'ghp_secret\\n'
  exit 0
fi
exit 1
`);
  // A prevalidated proof leaves the marker unparsed; its bytes only name the store generation.
  fs.writeFileSync(path.join(root, "runtime-validation.json"), "{}\n");
  if (options.runtime) writeExecutable(path.join(fakeBin, "docker"), `#!/bin/sh
stdin="$(/bin/cat)"
printf '%s\\t%s\\n' "$*" "$stdin" >> ${JSON.stringify(dockerLogPath)}
${dockerComponentEvidenceShell(contractOptions)}
${dockerCredentialObservationShell({ markerPath: path.join(root, "runtime-validation.json"), secretsDir: path.join(root, "proxy-secrets") })}
case "$*" in
  *"State.StartedAt"*)
    printf '%s\\n' '2026-06-18T00:00:00.000000000Z'
    ;;
esac
exit 0
`);

  // No RUNFREE_TOKEN_SYNC_WATCH_PARENT_PID: the parent counts as alive, so
  // the watch stops only after its test iteration count.
  const state = createAdminState({
    env: {
      HOME: home,
      PATH: fakeBin,
      RUNFREE_PROJECT_ID: projectId,
      RUNFREE_RUNTIME_DIGEST: runtimeDigest,
      RUNFREE_TEST_FAKE_DOCKER: "1",
      RUNFREE_TEST_TOKEN_SYNC_WATCH_ITERATIONS: String(options.iterations),
      RUNFREE_TEST_TOKEN_SYNC_WATCH_SLEEP_MS: "1",
      XDG_CONFIG_HOME: path.join(home, ".config"),
      XDG_STATE_HOME: path.join(home, ".local", "state"),
    },
    policyPath,
    projectRoot,
    stateDir,
    tokenConfigPath,
    ...(options.runtime ? { validatedRuntime: {
      components,
      contractHash,
      mcpOAuthCallbackPort: mcpOAuthCallbackPort(projectRoot),
      mcpOAuthCallbackTopologyVersion: 2,
      proofVersion: 4,
      projectId,
      proxyId: "proxy-id",
    } } : {}),
  });
  const opReads = () => (fs.existsSync(opLogPath) ? fs.readFileSync(opLogPath, "utf8").trim().split("\n") : []);
  return { root, state, dockerLogPath, opReads };
}

// Two passes, so every routine line (cache mode, 1Password prompt notice,
// per-credential sync, next-sync delay) has a chance to print; the
// non-quiet run proves each one does.
test.each([true, false])("token sync watch quiet=%s controls routine watch output", async (quiet) => {
  const fixture = credentialWatchFixture({ iterations: 2, runtime: true });
  const output: string[] = [];
  const errors: string[] = [];
  consoleLogSpy = vi.spyOn(console, "log").mockImplementation((message) => {
    output.push(String(message));
  });
  consoleErrorSpy = vi.spyOn(console, "error").mockImplementation((message) => {
    errors.push(String(message));
  });
  try {
    const status = await runAdminAction(fixture.state, () => credentialSyncIntent({ verbose: false, watch: true, quiet, delayFirstSync: false, cacheSourceSecrets: true }));

    expect(status).toBe(0);
    const routineOutput = ["source secret cache: memory-only", "github: synced to proxy tmpfs from 1password", "next credential sync in"];
    for (const line of routineOutput) expect(output.some((logged) => logged.includes(line))).toBe(!quiet);
    expect(errors.some((logged) => logged.includes("resolving 1Password credential source"))).toBe(!quiet);
    expect(fixture.opReads()).toHaveLength(2);
    expect(fs.readFileSync(fixture.dockerLogPath, "utf8")).toContain("ghp_secret");
  } finally { fs.rmSync(fixture.root, { recursive: true, force: true }); }
});

// The watch logs "next credential sync in …" just before each sleep. With a
// delayed first sync, the first such line comes before any source read; then
// the one pass after the delay reads the source.
test("token sync watch delay-first-sync waits before reading token sources", async () => {
  const fixture = credentialWatchFixture({ iterations: 1, runtime: false });
  const readsAtEachSleep: number[] = [];
  consoleLogSpy = vi.spyOn(console, "log").mockImplementation((message) => {
    if (String(message).startsWith("next credential sync in")) readsAtEachSleep.push(fixture.opReads().length);
  });
  consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
  try {
    const status = await runAdminAction(fixture.state, () => credentialSyncIntent({ verbose: false, watch: true, quiet: false, delayFirstSync: true, cacheSourceSecrets: true }));

    expect(status).toBe(0);
    expect(readsAtEachSleep).toEqual([0]);
    expect(fixture.opReads()).toHaveLength(1);
  } finally { fs.rmSync(fixture.root, { recursive: true, force: true }); }
});

test("prepared credentials refuse stale admission, then bind one fresh operation without extending it on repeated checks", async () => {
  const { prepareRuntimeTokenSources, admitPreparedRuntimeTokenSources, clearPreparedRuntimeTokenSources } = await import("./admin-core.ts");
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-prepared-credentials-"));
  const projectRoot = path.join(root, "project");
  const policyPath = path.join(projectRoot, ".runfree/network-policy.json");
  const stateDir = path.join(root, "state");
  const tokenConfigPath = path.join(root, "tokens.json");
  fs.mkdirSync(path.dirname(policyPath), { recursive: true });
  fs.writeFileSync(policyPath, JSON.stringify({ hosts: [], tokens: {} }));
  fs.writeFileSync(tokenConfigPath, "{}");
  const project = adminTestProjectInfo({ projectRoot, policyPath, stateDir, tokenConfigPath });
  prepareSelectedAdminControls(projectRoot, project, policyPath);
  const state = createAdminState({ projectRoot, policyPath, stateDir, tokenConfigPath,
    env: { HOME: root, PATH: process.env.PATH }, runtimeContext: { projectRoot, project, runtimeRoot: "/runtime" } });
  const clock = vi.spyOn(Date, "now");
  let now = Date.now(); clock.mockImplementation(() => now);
  try {
    expect(await runAdminAction(state, () => prepareRuntimeTokenSources())).toBe(0);
    now += 120_000;
    expect(() => admitPreparedRuntimeTokenSources(project)).toThrow("before disruption");
    expect(await runAdminAction(state, () => prepareRuntimeTokenSources())).toBe(0);
    now += 119_000;
    admitPreparedRuntimeTokenSources(project);
    now += 119_000;
    expect(() => admitPreparedRuntimeTokenSources(project)).not.toThrow();
    now += 1001;
    expect(() => admitPreparedRuntimeTokenSources(project)).toThrow("before disruption");
  } finally { clock.mockRestore(); clearPreparedRuntimeTokenSources(project); fs.rmSync(root, { recursive: true, force: true }); }
});

test("a warm convergence preparation with no credential to read asks Docker nothing", async () => {
  const { prepareRuntimeTokenSources, clearPreparedRuntimeTokenSources } = await import("./admin-core.ts");
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-prepared-no-tokens-"));
  const projectRoot = path.join(root, "project");
  const policyPath = path.join(projectRoot, ".runfree/network-policy.json");
  const stateDir = path.join(root, "state");
  const tokenConfigPath = path.join(root, "tokens.json");
  fs.mkdirSync(path.dirname(policyPath), { recursive: true });
  fs.writeFileSync(policyPath, JSON.stringify({ hosts: [], tokens: {} }));
  fs.writeFileSync(tokenConfigPath, "{}");
  const project = adminTestProjectInfo({ projectRoot, policyPath, stateDir, tokenConfigPath });
  prepareSelectedAdminControls(projectRoot, project, policyPath);
  const processes = vi.fn(() => ({ status: 1, stdout: "", stderr: "", pid: 1, signal: null, output: [] }));
  const state = createAdminState({ projectRoot, policyPath, stateDir, tokenConfigPath,
    env: { HOME: root, PATH: process.env.PATH }, processRunner: processes,
    runtimeContext: { projectRoot, project, runtimeRoot: "/runtime" } });
  try {
    expect(await runAdminAction(state, () => prepareRuntimeTokenSources({ mode: "convergence" }))).toBe(0);
    expect(processes).not.toHaveBeenCalled();
  } finally { clearPreparedRuntimeTokenSources(project); fs.rmSync(root, { recursive: true, force: true }); }
});

// Drift names itself; malformed metadata fails its own validation. Each row
// names its refusal, so a crash with any other message fails the row.
test.each([
  ["binding", /before disruption/],
  ["required-removal", /before disruption/],
  ["optional-addition", /before disruption/],
  ["named-change", /before disruption/],
  ["named-removal", /before disruption/],
  ["named-malformed", /sources\.json must be a JSON object$/],
  ["malformed", /"not-json" is not valid JSON$/],
] as const)(
  "prepared credential admission refuses %s with its own reason and accepts restored metadata without another source read", async (change, refusal) => {
    const { prepareRuntimeTokenSources, admitPreparedRuntimeTokenSources, clearPreparedRuntimeTokenSources } = await import("./admin-core.ts");
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-prepared-source-drift-"));
    const projectRoot = path.join(root, "project");
    const policyPath = path.join(projectRoot, ".runfree/network-policy.json");
    const stateDir = path.join(root, "state");
    const tokenConfigPath = path.join(root, "tokens.json");
    const sourceConfigPath = path.join(root, "sources.json");
    fs.mkdirSync(path.dirname(policyPath), { recursive: true });
    const credentials = [{ host: "api.github.com", header: "Authorization", scheme: "bearer" }];
    fs.writeFileSync(policyPath, JSON.stringify({ hosts: ["api.github.com"], tokens: {
      github: { description: "Required fixture", credentials }, optional: { description: "Optional fixture", allowAnonymous: true, credentials: [{ ...credentials[0], header: "X-Optional" }] },
    } }));
    const named = change.startsWith("named-");
    const config = { github: named ? { source: "named", name: "fixture" } : { source: "env", env: "GITHUB_TOKEN" } };
    const registry = { fixture: { type: "command", argv: [fs.realpathSync(process.execPath), "--version"],
      displayArgv: ["node", "--version"], createdAt: "2026-09-06T00:00:00.000Z" } };
    fs.writeFileSync(tokenConfigPath, JSON.stringify(config));
    fs.writeFileSync(sourceConfigPath, JSON.stringify(registry));
    const project = adminTestProjectInfo({ projectRoot, policyPath, stateDir, tokenConfigPath });
    prepareSelectedAdminControls(projectRoot, project, policyPath);
    const sourceReads = vi.fn(() => ({ status: 0, stdout: "fixture-token\n", stderr: "", pid: 1, signal: null, output: [] }));
    const state = createAdminState({ projectRoot, policyPath, stateDir, tokenConfigPath, sourceConfigPath,
      env: { HOME: root, PATH: process.env.PATH, GITHUB_TOKEN: "fixture-token" }, processRunner: sourceReads,
      runtimeContext: { projectRoot, project, runtimeRoot: "/runtime" } });
    try {
      expect(await runAdminAction(state, () => prepareRuntimeTokenSources())).toBe(0);
      const readsBeforeAdmission = sourceReads.mock.calls.length;
      expect(readsBeforeAdmission).toBe(named ? 1 : 0);
      if (change === "binding") fs.writeFileSync(tokenConfigPath, JSON.stringify({ github: { source: "env", env: "OTHER_TOKEN" } }));
      if (change === "required-removal") fs.writeFileSync(tokenConfigPath, "{}");
      if (change === "optional-addition") fs.writeFileSync(tokenConfigPath, JSON.stringify({ ...config, optional: { source: "env", env: "GITHUB_TOKEN" } }));
      if (change === "named-change") fs.writeFileSync(sourceConfigPath, JSON.stringify({ fixture: { ...registry.fixture, argv: [fs.realpathSync(process.execPath), "--help"] } }));
      if (change === "named-removal") fs.writeFileSync(sourceConfigPath, "{}");
      if (change === "named-malformed") fs.writeFileSync(sourceConfigPath, "[]");
      if (change === "malformed") fs.writeFileSync(tokenConfigPath, "not-json");
      expect(() => admitPreparedRuntimeTokenSources(project)).toThrow(refusal);
      expect(sourceReads).toHaveBeenCalledTimes(readsBeforeAdmission);
      fs.writeFileSync(tokenConfigPath, JSON.stringify(config));
      fs.writeFileSync(sourceConfigPath, JSON.stringify(registry));
      expect(() => admitPreparedRuntimeTokenSources(project)).not.toThrow();
      expect(sourceReads).toHaveBeenCalledTimes(readsBeforeAdmission);
    } finally { clearPreparedRuntimeTokenSources(project); fs.rmSync(root, { recursive: true, force: true }); }
  },
);

// The admin paths validate against the effective runtime generation only.
// Each refusal below names its cause and happens before any proxy restart or
// credential source read.
function validationTargetFixture(options: { tokenConfig?: string; selectGeneration?: boolean } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-admin-validation-target-"));
  const projectRoot = path.join(root, "project");
  const policyPath = path.join(projectRoot, ".runfree", "network-policy.json");
  const stateDir = path.join(root, "state");
  const tokenConfigPath = path.join(root, "config", "tokens.json");
  const sourceConfigPath = path.join(root, "config", "sources.json");
  fs.mkdirSync(path.dirname(policyPath), { recursive: true });
  fs.mkdirSync(path.dirname(tokenConfigPath), { recursive: true });
  const credentials = [{ host: "api.github.com", header: "Authorization", scheme: "bearer" }];
  fs.writeFileSync(policyPath, JSON.stringify({ hosts: ["api.github.com"], tokens: { github: { description: "GitHub", credentials } } }));
  fs.writeFileSync(tokenConfigPath, options.tokenConfig ?? JSON.stringify({ github: { source: "named", name: "fixture" } }));
  fs.writeFileSync(sourceConfigPath, JSON.stringify({ fixture: { type: "command", argv: [fs.realpathSync(process.execPath), "--version"],
    displayArgv: ["node", "--version"], createdAt: "2026-09-06T00:00:00.000Z" } }));
  const runtimeDigest = "sha256:validation-target";
  const contractOptions = { policyPath, projectRoot, runtimeDigest, stateDir, tokenConfigPath };
  const expected = options.selectGeneration === false ? undefined : expectedAdminTarget(contractOptions);
  if (options.selectGeneration === false) {
    fs.mkdirSync(projectRoot, { recursive: true });
    prepareSelectedAdminControls(projectRoot, adminTestProjectInfo(contractOptions), policyPath);
  }
  // A stale pre-generation runtime tree whose Compose file interpolates a
  // variable no current topology classifies: never a validation input.
  fs.mkdirSync(path.join(stateDir, "runtime", "agent"), { recursive: true });
  fs.writeFileSync(path.join(stateDir, "runtime", "agent", "compose.yaml"),
    "services:\n  proxy:\n    environment:\n      X: ${RUNFREE_MCP_OPERATION_POLICY_HOST_PATH:?required}\n");
  const calls: Array<{ command: string; args: string[] }> = [];
  const processes = vi.fn((command: string, args: string[]) => {
    calls.push({ command, args: [...args] });
    const reply = (stdout: string) => ({ status: 0, stdout, stderr: "", pid: 1, signal: null, output: [] });
    if (command !== "docker") return reply("");
    if (args[0] === "ps") return reply(args.join(" ").includes("com.docker.compose.service=proxy") ? "proxy-id\n" : "agent-id\n");
    if (args[0] === "inspect" && args.join(" ").includes("com.docker.compose.project")) return reply("runfree-test\n");
    // A stopped proxy: reload-policy goes straight to its restart path.
    if (args[0] === "inspect") return reply("false\n");
    return reply("");
  });
  const state = createAdminState({ projectRoot, policyPath, stateDir, tokenConfigPath, sourceConfigPath, processRunner: processes,
    env: {
      HOME: root,
      PATH: process.env.PATH,
      RUNFREE_RUNTIME_DIGEST: runtimeDigest,
      RUNFREE_RUNTIME_ROOT: path.join(process.cwd(), "packages/agent-runtime"),
      XDG_CONFIG_HOME: path.join(root, ".config"),
      XDG_STATE_HOME: path.join(root, ".local", "state"),
    } });
  const disruptions = () => calls.filter((call) => call.command === "docker"
    && (call.args.includes("restart") || call.args.includes("start") || call.args[0] === "exec"));
  const sourceReads = () => calls.filter((call) => call.command !== "docker" && commandExistsTarget(call.command, call.args) === undefined);
  return { root, projectRoot, stateDir, state, expected, disruptions, sourceReads };
}

/** Every backquoted `runfree …` command in a message, in order. */
function runfreeCommands(message: string): string[] {
  return [...message.matchAll(/`(runfree [^`]+)`/g)].map((match) => match[1] ?? "");
}

async function targetCause(state: ReturnType<typeof createAdminState>): Promise<string | undefined> {
  let cause: string | undefined;
  await runAdminAction(state, () => {
    const resolved = currentRuntimeValidationTarget();
    cause = resolved.ok ? undefined : resolved.cause;
  });
  return cause;
}

test("the admin validation target ignores a stale legacy runtime tree and hashes the effective generation", async () => {
  const fixture = validationTargetFixture();
  try {
    let hash: string | undefined;
    expect(await runAdminAction(fixture.state, () => {
      const resolved = currentRuntimeValidationTarget();
      if (!resolved.ok) throw new Error(resolved.cause);
      hash = resolved.target.contract.contractHash;
    })).toBe(0);
    expect(hash).toBe(fixture.expected?.contract.contractHash);
  } finally { fs.rmSync(fixture.root, { recursive: true, force: true }); }
});

test.each([
  ["a named source", undefined],
  ["a malformed host credential config", "{ SENTINEL-CREDENTIAL-CONFIG"],
])("with no effective runtime generation, reload-policy refuses naming runfree up before restart or source read (%s)", async (_label, tokenConfig) => {
  const fixture = validationTargetFixture({ selectGeneration: false, ...(tokenConfig ? { tokenConfig } : {}) });
  consoleLogSpy = vi.spyOn(console, "log").mockImplementation(() => {});
  consoleErrorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
  try {
    expect(await targetCause(fixture.state)).toBe("no effective runtime generation");
    const status = await runAdminAction(fixture.state, () => reloadProxy());
    const errors = consoleErrorSpy.mock.calls.flat().join("\n");
    expect(status).not.toBe(0);
    expect(errors).toContain("no effective runtime generation");
    expect(runfreeCommands(errors)).toEqual(["runfree up"]);
    expect(errors).not.toContain("SENTINEL");
    expect(fixture.disruptions()).toEqual([]);
    expect(fixture.sourceReads()).toEqual([]);
  } finally { fs.rmSync(fixture.root, { recursive: true, force: true }); }
});

test("a generation selected for another project is refused before any Docker call", async () => {
  const fixture = validationTargetFixture();
  try {
    // Another project sharing this state dir selects its own generation.
    fs.rmSync(path.join(fixture.stateDir, "runtime", "effective.json"));
    const otherRoot = path.join(fixture.root, "other");
    const otherPolicy = path.join(otherRoot, ".runfree", "network-policy.json");
    fs.mkdirSync(path.dirname(otherPolicy), { recursive: true });
    fs.writeFileSync(otherPolicy, JSON.stringify({ hosts: [], tokens: {} }));
    expectedAdminTarget({ policyPath: otherPolicy, projectRoot: otherRoot, runtimeDigest: "sha256:other",
      stateDir: fixture.stateDir, tokenConfigPath: path.join(fixture.root, "config", "tokens.json") });
    expect(await targetCause(fixture.state)).toBe("selected runtime generation belongs to another project");
    expect(fixture.disruptions()).toEqual([]);
    expect(fixture.sourceReads()).toEqual([]);
  } finally { fs.rmSync(fixture.root, { recursive: true, force: true }); }
});

test("an injected topology-digest failure is named in the refusal", async () => {
  const fixture = validationTargetFixture();
  try {
    topologyFault.message = "compose interpolation RUNFREE_INJECTED_FAULT is unclassified";
    expect(await targetCause(fixture.state)).toBe("compose interpolation RUNFREE_INJECTED_FAULT is unclassified");
  } finally { fs.rmSync(fixture.root, { recursive: true, force: true }); }
});

test("a refusal cause keeps our own words and drops JSON parser text and control characters", async () => {
  const fixture = validationTargetFixture();
  try {
    fs.writeFileSync(path.join(fixture.stateDir, "dependency-overlays.json"), "SENTINEL-OVERLAY\u001b[2J");
    const cause = await targetCause(fixture.state);
    expect(cause).toContain(`dependency overlay record ${path.join(fixture.stateDir, "dependency-overlays.json")} is unreadable`);
    expect(cause).toContain("(not valid JSON)");
    expect(cause).not.toContain("SENTINEL");
    expect(cause).not.toMatch(/[\u0000-\u001f\u007f-\u009f]/);
  } finally { fs.rmSync(fixture.root, { recursive: true, force: true }); }
});

// A cause that already names its remedy is not given a second one. The
// wording around the cause is not a contract: the cause and the commands are.
test.each([
  ["a cause with its own remedy", "malformed", "runtime effective selection is malformed", ["runfree destroy --force", "runfree up"]],
  ["a cause without a remedy", "fault", "compose interpolation RUNFREE_INJECTED_FAULT is unclassified", ["runfree up"]],
] as const)("the refusal names one remedy (%s)", async (_label, shape, cause, commands) => {
  const fixture = validationTargetFixture();
  try {
    if (shape === "malformed") fs.writeFileSync(path.join(fixture.stateDir, "runtime", "effective.json"), "{ torn");
    else topologyFault.message = "compose interpolation RUNFREE_INJECTED_FAULT is unclassified";
    const validatedRuntime = {
      components: fixture.expected?.contract.components, contractHash: fixture.expected?.contract.contractHash,
      mcpOAuthCallbackPort: mcpOAuthCallbackPort(fixture.projectRoot), mcpOAuthCallbackTopologyVersion: 2,
      projectId: projectHash(fixture.projectRoot), proofVersion: 4, proxyId: "proxy-id",
    } as NonNullable<ReturnType<typeof createAdminState>["validatedRuntime"]>;
    let message: string | undefined;
    await runAdminAction({ ...fixture.state, validatedRuntime }, () => {
      message = proxyRuntime().validationMessage;
    });
    expect(message).toContain(cause);
    expect(runfreeCommands(message ?? "")).toEqual(commands);
  } finally { fs.rmSync(fixture.root, { recursive: true, force: true }); }
});
