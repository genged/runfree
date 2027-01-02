// Shared fixture for the admin credential test files: the temp project and
// home, the in-process Docker and command fakes, and the admin runners.
// `tmp`, `home` and `tmpBase` are reassigned before each case; importers
// read them through the live binding.
import childProcess from "node:child_process";
import type { SpawnSyncOptions, SpawnSyncReturns } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import util from "node:util";
import { afterEach, beforeEach, expect, } from "vitest";

import { type PolicyJson } from "@runfree/runtime-contracts/network-policy";
import { commandExistsTarget } from "../packages/cli/src/command-exists.ts";
import { defaultConfig, projectControlPaths, type ProjectInfo } from "../packages/cli/src/config.ts";
import { approveNetworkCandidate, approveRuntimeIsolationControl } from "../packages/cli/src/control/approvals.ts";
import { captureDesiredPolicyCandidate } from "../packages/cli/src/control/candidates.ts";
import {
  publishEffectivePolicyGeneration,
} from "../packages/cli/src/control/effective.ts";
import { RUNFREE_RUNTIME_DIGEST } from "../packages/cli/src/embedded-assets.generated.ts";
import { projectHash } from "../packages/cli/src/project-identity.ts";
import { mcpOAuthCallbackPort } from "../packages/cli/src/runtime/mcp.ts";
import { selectEffectiveRuntimeGenerationForTest } from "../packages/cli/src/runtime/effective-generation.test-harness.ts";
import { createRuntimeSecurityContract } from "../packages/cli/src/runtime/security-contract.ts";
import { CREDENTIAL_OBSERVATION_BATCH_HEADER } from "../packages/cli/src/admin/credential-observation.ts";
import { createAdminState } from "../packages/cli/src/admin/context.ts";
import {
  runAdminAction,
  sourceAddJwtIntent,
  credentialSetSourceIntent,
} from "../packages/cli/src/admin/options.ts";
import { flushWarnings } from "../packages/cli/src/warnings.ts";
import { runCliInProcess, spawnCli } from "../tests/support/in-process-cli.ts";
import { withoutFsync } from "../tests/support/without-fsync.ts";

export const repoRoot = path.resolve(new URL("..", import.meta.url).pathname);

export let tmpBase: string;
export let tmp: string;
export let home: string;

export type AdminRunResult = {
  status: number;
  stderr: string;
  stdout: string;
};

export type FakeCommandHandler = (
  args: string[],
  options: SpawnSyncOptions,
  commandPath: string,
) => SpawnSyncReturns<string>;

export const fakeCommandHandlers = new Map<string, FakeCommandHandler>();

export function spawnResult(options: {
  error?: Error;
  signal?: NodeJS.Signals;
  status?: number | null;
  stderr?: string;
  stdout?: string;
} = {}): SpawnSyncReturns<string> {
  const stdout = options.stdout ?? "";
  const stderr = options.stderr ?? "";
  return {
    error: options.error,
    output: [null, stdout, stderr],
    pid: 0,
    signal: options.signal ?? null,
    status: options.status === undefined ? 0 : options.status,
    stderr,
    stdout,
  };
}

export function spawnTimeoutResult(command: string): SpawnSyncReturns<string> {
  const error = new Error(`spawnSync ${command} ETIMEDOUT`) as NodeJS.ErrnoException;
  error.code = "ETIMEDOUT";
  return spawnResult({ error, status: null });
}

export function envFromSpawnOptions(options: SpawnSyncOptions): NodeJS.ProcessEnv {
  return (options.env ?? process.env) as NodeJS.ProcessEnv;
}

export function spawnInputText(input: SpawnSyncOptions["input"]): string {
  if (input === undefined) return "";
  if (typeof input === "string") return input;
  if (Buffer.isBuffer(input)) return input.toString("utf8");
  if (input instanceof Uint8Array) return Buffer.from(input).toString("utf8");
  return String(input);
}

export function realExecutableForRunner(command: string, env: NodeJS.ProcessEnv): string | undefined {
  const candidates = command.includes("/") || path.isAbsolute(command)
    ? [path.resolve(command)]
    : (env.PATH ?? "").split(path.delimiter)
      .filter((entry) => entry.trim() !== "")
      .map((entry) => path.join(entry, command));
  for (const candidate of candidates) {
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return fs.realpathSync(candidate);
    } catch {
      // Not executable: try the next PATH entry.
    }
  }
  return undefined;
}

export function fakeProcessRunner(command: string, args: string[], options: SpawnSyncOptions): SpawnSyncReturns<string> {
  const env = envFromSpawnOptions(options);
  const probed = commandExistsTarget(command, args);
  if (probed !== undefined) {
    return spawnResult({ status: realExecutableForRunner(probed, env) ? 0 : 1 });
  }
  const realPath = realExecutableForRunner(command, env);
  const handler = realPath ? fakeCommandHandlers.get(realPath) : undefined;
  if (handler && realPath) return handler(args, options, realPath);
  return childProcess.spawnSync(command, args, options) as SpawnSyncReturns<string>;
}

export function writeExecutableStub(filePath: string): string {
  fs.writeFileSync(filePath, "#!/bin/sh\nexit 127\n");
  fs.chmodSync(filePath, 0o755);
  return fs.realpathSync(filePath);
}

export function registerFakeCommand(filePath: string, handler: FakeCommandHandler): void {
  fakeCommandHandlers.set(writeExecutableStub(filePath), handler);
}

export function writeFixtureRepo(policy: unknown): void {
  fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
  fs.mkdirSync(path.join(tmp, "scripts"), { recursive: true });
  fs.symlinkSync(path.join(repoRoot, "node_modules"), path.join(tmp, "node_modules"), "dir");
  fs.writeFileSync(path.join(tmp, ".runfree/network-policy.json"), `${JSON.stringify(policy, null, 2)}\n`);
}

export async function runAdmin(
  action: () => void | Promise<void>,
  extraEnv: NodeJS.ProcessEnv = {},
  stateOverrides: Readonly<{
    policyAccess?: "effective-read-only";
    validatedRuntime?: ReturnType<typeof tokenSyncValidatedRuntime>;
    controlLockWait?: boolean;
  }> = {},
): Promise<AdminRunResult> {
  fs.mkdirSync(home, { recursive: true });
  const env = {
    ...process.env,
    HOME: home,
    // Isolate every host config/state/data root so a developer's real
    // XDG_CONFIG_HOME / CODEX_HOME does not redirect the admin config root
    // (sources.json, tokens.json) away from the test's <home>/.config.
    XDG_CONFIG_HOME: path.join(home, ".config"),
    XDG_DATA_HOME: path.join(home, ".local/share"),
    XDG_STATE_HOME: path.join(home, ".local/state"),
    CODEX_HOME: path.join(home, ".codex"),
    RUNFREE_PACKAGE_ROOT: tmp,
    RUNFREE_RUNTIME_ROOT: path.join(repoRoot, "packages/agent-runtime"),
    RUNFREE_PROJECT_ID: projectHash(tmp),
    RUNFREE_RUNTIME_DIGEST,
    RUNFREE_TEST_FAKE_DOCKER: "1",
    ...extraEnv,
  };
  let stderr = "";
  let stdout = "";
  const originalConsoleError = console.error;
  const originalConsoleLog = console.log;
  const originalStdoutWrite = process.stdout.write.bind(process.stdout);
  const originalStderrWrite = process.stderr.write.bind(process.stderr);
  const capture = (append: (text: string) => void) =>
    (chunk: string | Uint8Array, encoding?: BufferEncoding | ((error?: Error | null) => void), callback?: (error?: Error | null) => void): boolean => {
      append(Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk));
      const cb = typeof encoding === "function" ? encoding : callback;
      if (cb) queueMicrotask(() => cb(null));
      return true;
    };
  process.stdout.write = capture((text) => { stdout += text; }) as typeof process.stdout.write;
  process.stderr.write = capture((text) => { stderr += text; }) as typeof process.stderr.write;
  console.log = (...values: unknown[]) => {
    stdout += `${util.format(...values)}\n`;
  };
  console.error = (...values: unknown[]) => {
    stderr += `${util.format(...values)}\n`;
  };
  try {
    let status: number;
    try {
      ensureSelectedEffectiveControls();
      status = await runAdminAction(createAdminState({
        env,
        packageRoot: tmp,
        projectRoot: tmp,
        processRunner: fakeProcessRunner,
        runtimeContext: tokenSyncRuntimeContext(env),
        stateDir: path.join(home, ".local/state/runfree"),
        ...stateOverrides,
      }), action);
    } catch (error) {
      status = typeof (error as { status?: unknown }).status === "number"
        ? (error as { status: number }).status
        : 1;
      console.error(error instanceof Error ? error.message : String(error));
    }
    flushWarnings();
    return { status, stderr, stdout };
  } finally {
    console.log = originalConsoleLog;
    console.error = originalConsoleError;
    process.stdout.write = originalStdoutWrite as typeof process.stdout.write;
    process.stderr.write = originalStderrWrite as typeof process.stderr.write;
  }
}

// Driver for the typed `runfree` CLI entry (yargs grammar), run inside this
// worker (tests/support/in-process-cli.ts); a call that pipes stdin runs as a
// real subprocess of the prebuilt bundle. Used only for tests that exercise
// parser-level behavior the typed intents do not model (e.g. rejecting a
// mistyped flag): those failures live in the yargs strict parser, not in any
// intent, so they cannot be reproduced by calling an intent. Env isolation
// mirrors runAdmin's in-process state.
export async function runAdminCli(args: string[], options: { input?: string; extraEnv?: NodeJS.ProcessEnv } = {}): Promise<AdminRunResult> {
  fs.mkdirSync(home, { recursive: true });
  const env = {
    ...process.env,
    HOME: home,
    XDG_CONFIG_HOME: path.join(home, ".config"),
    XDG_DATA_HOME: path.join(home, ".local/share"),
    XDG_STATE_HOME: path.join(home, ".local/state"),
    CODEX_HOME: path.join(home, ".codex"),
    RUNFREE_PACKAGE_ROOT: tmp,
    RUNFREE_RUNTIME_ROOT: path.join(repoRoot, "packages/agent-runtime"),
    RUNFREE_PROJECT_ID: projectHash(tmp),
    RUNFREE_RUNTIME_DIGEST,
    RUNFREE_TEST_FAKE_DOCKER: "1",
    ...options.extraEnv,
  };
  const run = options.input === undefined ? runCliInProcess : spawnCli;
  const result = await run(["--workspace", tmp, ...args], { cwd: repoRoot, env, input: options.input });
  return {
    status: result.status ?? 1,
    stderr: result.stderr,
    stdout: result.stdout,
  };
}

export function readPolicy(): PolicyJson {
  return JSON.parse(fs.readFileSync(path.join(tmp, ".runfree/network-policy.json"), "utf8")) as PolicyJson;
}

export function tokenConfigPath(): string {
  return path.join(home, ".config/runfree/projects", projectHash(tmp), "tokens.json");
}

export function writeTokenConfig(value: unknown): void {
  const filePath = tokenConfigPath();
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, `${JSON.stringify(value, null, 2)}\n`);
}

export function readTokenConfig(): unknown {
  return JSON.parse(fs.readFileSync(tokenConfigPath(), "utf8")) as unknown;
}

export function readSourceRegistry(): unknown {
  return JSON.parse(fs.readFileSync(path.join(home, ".config/runfree/sources.json"), "utf8")) as unknown;
}

export type TokenStatusRecordForTest = { message: string; ok: boolean; source?: string; state?: string; heldValueResolvedAt?: string; cause?: string; expiresAt?: string; syncedAt?: string };

// A watcher log line starts with its ISO time when stderr is not a terminal.
export const WATCH_LOG_STAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z /;

export function unstampWatchLine(line: string): string {
  return line.replace(WATCH_LOG_STAMP, "");
}

export function readTokenStatus(): Record<string, TokenStatusRecordForTest> {
  return JSON.parse(fs.readFileSync(path.join(home, ".local/state/runfree/token-sync-status.json"), "utf8")) as Record<string, TokenStatusRecordForTest>;
}

export function adminStateDir(): string {
  return path.join(home, ".local/state/runfree");
}

export function adminProjectInfoForTokenSync(): ProjectInfo {
  const stateDir = adminStateDir();
  const runfreeDir = path.join(tmp, ".runfree");
  const mountsDir = path.join(stateDir, "mounts");
  return {
    config: defaultConfig(),
    paths: {
      runfreeDir,
      agentEnvPath: path.join(runfreeDir, "config", "agent.env"),
      claudeConfigPath: path.join(stateDir, "claude.json"),
      claudeMcpConfigPath: path.join(mountsDir, "claude-mcp.json"),
      claudeDir: path.join(stateDir, "claude"),
      codexDir: path.join(stateDir, "codex"),
      configPath: path.join(runfreeDir, "runfree.json"),
      ...projectControlPaths(stateDir),
      gitConfigPath: path.join(stateDir, "gitconfig"),
      inboxDir: path.join(stateDir, "inbox"),
      projectCodexDirMaskPath: path.join(mountsDir, "project-codex-mask"),
      mcpOperationPolicyPath: path.join(stateDir, "mcp-operation-policy.json"),
      mcpOAuthPolicyPath: path.join(stateDir, "oauth-mediation-policy.json"),
      proxyCaCertDir: path.join(stateDir, "proxy-ca", "public"),
      proxyCaKeyDir: path.join(stateDir, "proxy-ca", "private"),
      policyPath: path.join(runfreeDir, "network-policy.json"),
      sessionsDir: path.join(stateDir, "sessions"),
      stateDir,
      tokenConfigPath: tokenConfigPath(),
    },
  };
}

export function tokenSyncRuntimeContext(env: NodeJS.ProcessEnv = {}) {
  return {
    projectRoot: tmp,
    project: adminProjectInfoForTokenSync(),
    runtimeRoot: path.join(repoRoot, "packages/agent-runtime"),
    env,
  };
}

// Runtime environment generation requires a selected effective control
// generation. The generation's compiled policy content is irrelevant to these
// token tests (the admin state reads the project policy file directly), so a
// minimal empty desired policy is captured, approved, and published once per
// test project — swapping the project policy file back afterwards so each
// test's own policy fixture is untouched.
// Fixture publication only: it runs without fsync (about a quarter of this
// suite). The admin action under test runs outside it and keeps its real
// fsyncs.

export function ensureSelectedEffectiveControls(): void {
  const project = adminProjectInfoForTokenSync();
  if (fs.existsSync(path.join(project.paths.controlProxyDir, "active.json"))) return;
  const policyPath = project.paths.policyPath;
  const original = fs.existsSync(policyPath) ? fs.readFileSync(policyPath, "utf8") : undefined;
  fs.mkdirSync(path.dirname(policyPath), { recursive: true });
  fs.writeFileSync(policyPath, '{"version":2,"hosts":[]}\n');
  try {
    withoutFsync(() => {
      const candidate = captureDesiredPolicyCandidate(tmp, project.paths.controlCandidatesDir);
      approveNetworkCandidate(tmp, project, candidate, "network-project", "interactive");
      approveNetworkCandidate(tmp, project, candidate, "network-local", "interactive");
      approveRuntimeIsolationControl(tmp, project, "interactive");
      publishEffectivePolicyGeneration(tmp, project);
    });
  } finally {
    if (original === undefined) fs.rmSync(policyPath, { force: true });
    else fs.writeFileSync(policyPath, original);
  }
}

// Launch preparation reads the *selected effective* policy (never the project
// file), so the D4 tests select one compiled from the test's own policy
// fixture, which the admin sync then agrees with.
export function selectEffectiveControlsFromProjectPolicy(): void {
  const project = adminProjectInfoForTokenSync();
  const policyPath = project.paths.policyPath;
  const original = fs.readFileSync(policyPath, "utf8");
  // The admin fixtures predate desired-policy v2; the effective generation is
  // compiled from the same hosts and tokens with the version stamp added.
  fs.writeFileSync(policyPath, `${JSON.stringify({ version: 2, ...JSON.parse(original) }, null, 2)}\n`);
  try {
    withoutFsync(() => {
      const candidate = captureDesiredPolicyCandidate(tmp, project.paths.controlCandidatesDir);
      approveNetworkCandidate(tmp, project, candidate, "network-project", "interactive");
      approveNetworkCandidate(tmp, project, candidate, "network-local", "interactive");
      approveRuntimeIsolationControl(tmp, project, "interactive");
      publishEffectivePolicyGeneration(tmp, project);
    });
  } finally {
    fs.writeFileSync(policyPath, original);
  }
}

export function expectedTokenSyncActivePlan() {
  fs.mkdirSync(tmp, { recursive: true });
  const project = adminProjectInfoForTokenSync();
  fs.mkdirSync(path.dirname(project.paths.claudeMcpConfigPath), { recursive: true });
  if (!fs.existsSync(project.paths.claudeMcpConfigPath)) {
    fs.writeFileSync(project.paths.claudeMcpConfigPath, '{\n  "mcpServers": {}\n}\n');
  }
  ensureSelectedEffectiveControls();
  // The faked running proxy was started from an effective runtime generation:
  // admin validation reads only that generation.
  return selectEffectiveRuntimeGenerationForTest(tokenSyncRuntimeContext());
}

export function expectedTokenSyncContract() {
  return createRuntimeSecurityContract(expectedTokenSyncActivePlan());
}

export function expectedTokenSyncContractHash(): string {
  return expectedTokenSyncContract().contractHash ?? "";
}

export function expectedTokenSyncComponents() {
  return expectedTokenSyncContract().components;
}

// The startup-provided validation proof a warm launch hands the admin state.
export function tokenSyncValidatedRuntime(proxyId = "proxy-id") {
  const contract = expectedTokenSyncContract();
  return {
    components: contract.components,
    contractHash: contract.contractHash ?? "",
    mcpOAuthCallbackPort: mcpOAuthCallbackPort(tmp),
    mcpOAuthCallbackTopologyVersion: 2 as const,
    projectId: projectHash(tmp),
    proofVersion: 4 as const,
    proxyId,
  };
}

export function expectedTokenSyncComponentRows(ids: readonly string[], proxyId = "proxy-id"): string {
  const plan = expectedTokenSyncActivePlan();
  return `${ids.map((id) => {
    const service = id === proxyId || id.includes("proxy") ? "proxy" : id.includes("callback") ? "mcp_callback" : "agent";
    return [
      id,
      service,
      "1",
      service === "agent" ? plan.components.selectedAgentImageInputDigest : "<no value>",
      service !== "agent" ? plan.components.proxyImageInputDigest : "<no value>",
      plan.components.topologyDigest,
      "<no value>",
      service === "agent" ? plan.activeRuntime.agentImage : plan.activeRuntime.proxyImage,
      "true",
      plan.projectId,
      plan.composeProjectName,
    ].join("\t");
  }).join("\n")}\n`;
}

export function dockerInspectSecurityEvidence(ids?: readonly string[], proxyId = "proxy-id"): string {
  const project = adminProjectInfoForTokenSync();
  const bind = (Destination: string, Source: string, mode: "ro" | "rw") => ({
    Destination,
    Mode: mode,
    RW: mode === "rw",
    Source,
    Type: "bind",
  });
  const entries = [
    {
      Id: "agent-id",
      HostConfig: {},
      Mounts: [
        bind("/runfree/inbox", project.paths.inboxDir, "ro"),
        bind("/runfree/mcp/claude.json", project.paths.claudeMcpConfigPath, "ro"),
        bind("/workspace/.codex", project.paths.projectCodexDirMaskPath, "ro"),
        bind("/etc/proxy-ca", project.paths.proxyCaCertDir, "ro"),
      ],
    },
    {
      Id: proxyId,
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
        bind("/ca/private", project.paths.proxyCaKeyDir, "rw"),
        bind("/ca/public", project.paths.proxyCaCertDir, "rw"),
        bind("/app/runfree-effective", project.paths.controlProxyDir, "ro"),
        bind(
          "/app/proxy/mcp-operation-policy.json",
          project.paths.mcpOperationPolicyPath ?? path.join(project.paths.stateDir, "mcp-operation-policy.json"),
          "ro",
        ),
      ],
    },
  ];
  // Return only the requested containers: post-cutover the security contract is
  // proxy-only, so the token-sync evidence probe inspects just the proxy.
  const selected = ids ? entries.filter((entry) => ids.includes(entry.Id)) : entries;
  return JSON.stringify(selected);
}

export function readJsonLines(filePath: string): Array<Record<string, unknown>> {
  if (!fs.existsSync(filePath)) return [];
  return fs.readFileSync(filePath, "utf8").trim().split(/\n+/).filter(Boolean)
    .map((line) => JSON.parse(line) as Record<string, unknown>);
}

export function decodeJwtPart(part: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(part, "base64url").toString("utf8")) as Record<string, unknown>;
}

export function verifyEs256Jwt(jwt: string, publicKeyPem: string): { header: Record<string, unknown>; payload: Record<string, unknown> } {
  const parts = jwt.split(".");
  expect(parts).toHaveLength(3);
  const signature = Buffer.from(parts[2], "base64url");
  expect(signature).toHaveLength(64);
  const verified = crypto.verify(
    "sha256",
    Buffer.from(`${parts[0]}.${parts[1]}`),
    { key: publicKeyPem, dsaEncoding: "ieee-p1363" },
    signature,
  );
  expect(verified).toBe(true);
  return {
    header: decodeJwtPart(parts[0]),
    payload: decodeJwtPart(parts[1]),
  };
}

// `proxyId` and `composeProject` are parameterized for the tests that need the
// live proxy identity to be a real Docker object id (the control-plane rebind
// journal only records 64-hex container ids and `runfree-<projectId>` compose
// projects); every other caller keeps the short stand-ins.
export function installTokenSyncDockerFake(options: {
  composeProject?: string;
  /** Per observation batch: true omits the validation marker and "stale" serves an outdated one, so the runtime is refused. */
  markerRefused?: (script: string) => boolean | "stale";
  onMarkerSwap?: () => void;
  onTokenWrite?: (tokenName: string) => void;
  proxyId?: string;
} = {}): { dockerLog: string; fakeBin: string; heldTokens: Set<string> } {
  const proxyId = options.proxyId ?? "proxy-id";
  const markerRefused = options.markerRefused;
  const onMarkerSwap = options.onMarkerSwap;
  const onTokenWrite = options.onTokenWrite;
  const composeProjectLabel = options.composeProject ?? "fake-project";
  const fakeBin = path.join(tmp, "fake-bin");
  const dockerLog = path.join(tmp, "docker-token-sync.jsonl");
  // Emulated proxy tmpfs token store: token writes/removes over docker exec
  // update this set, and the batched possession listing reads it, so
  // receipt-gated skips and keep-last-good behave like a real proxy.
  const fakeProxySecretStore = new Set<string>();
  // Tmpfs writes seen per token, for FAKE_DOCKER_MARKER_SWAP_ON_WRITE.
  const fakeProxyWriteCounts = new Map<string, number>();
  // One contract for both fields: each `expectedTokenSync*` call rebuilds the
  // whole runtime plan.
  const expectedContract = expectedTokenSyncContract();
  const validationMarkerJson = JSON.stringify({
    components: expectedContract.components,
    contractHash: expectedContract.contractHash ?? "",
    mcpOAuthCallbackPort: mcpOAuthCallbackPort(tmp),
    mcpOAuthCallbackTopologyVersion: 2,
    proofVersion: 4,
    projectId: projectHash(tmp),
    proxyId,
  });
  fs.mkdirSync(fakeBin, { recursive: true });
  // The credential observation batch runs for real: its script executes in
  // the host's POSIX shell against a scratch tree laid out like the proxy's
  // /run, materialized from this fake's state, so the parser reads exactly
  // the bytes a proxy would emit.
  const fakeCredentialObservationBatch = (script: string, env: NodeJS.ProcessEnv): SpawnSyncReturns<string> => {
    // The locked sync's exact re-observation before an effect reads the
    // marker alone. FAKE_DOCKER_FENCE: `timeout` cuts that call at its time
    // bound; `marker-swap` serves a replaced store's marker to it; `restart`
    // restarts the proxy (FAKE_DOCKER_RESTART_ON_STATUS_ARM, a path that must
    // not exist) while it is read.
    const fence = !script.includes("held-token-names") && !script.includes("firewall-status") ? env.FAKE_DOCKER_FENCE : undefined;
    if (fence === "timeout") return spawnTimeoutResult("docker");
    // FAKE_DOCKER_PREFLIGHT=timeout cuts the credential preflight's batch (the
    // consumers' acknowledgements with the marker) at its time bound.
    if (env.FAKE_DOCKER_PREFLIGHT === "timeout" && script.includes("firewall-status")) return spawnTimeoutResult("docker");
    if (fence === "restart" && env.FAKE_DOCKER_RESTART_ON_STATUS_ARM) fs.writeFileSync(`${env.FAKE_DOCKER_RESTART_ON_STATUS_ARM}.restarted`, "");
    // A transient failure of the exec that lists the held tokens.
    if (env.FAKE_DOCKER_SECRET_LIST_STATUS && script.includes("held-token-names")) {
      return spawnResult({ status: Number(env.FAKE_DOCKER_SECRET_LIST_STATUS), stderr: "transient exec failure\n" });
    }
    if (script.includes("held-token-names") && env.FAKE_DOCKER_RESTART_ON_LISTING_ARM && fs.existsSync(env.FAKE_DOCKER_RESTART_ON_LISTING_ARM)) {
      fs.writeFileSync(`${env.FAKE_DOCKER_RESTART_ON_LISTING_ARM}.restarted`, "");
    }
    if (script.includes("held-token-names") && env.FAKE_DOCKER_REPLACE_ON_LISTING_ARM && fs.existsSync(env.FAKE_DOCKER_REPLACE_ON_LISTING_ARM)) {
      fs.writeFileSync(`${env.FAKE_DOCKER_REPLACE_ON_LISTING_ARM}.replaced`, "");
    }
    if (script.includes("request-proxy-status") && env.FAKE_DOCKER_RESTART_ON_STATUS_ARM && fs.existsSync(env.FAKE_DOCKER_RESTART_ON_STATUS_ARM)) {
      fs.writeFileSync(`${env.FAKE_DOCKER_RESTART_ON_STATUS_ARM}.restarted`, "");
    }
    const root = fs.mkdtempSync(path.join(tmpBase, "fake-proxy-run-"));
    try {
      const at = (absolute: string): string => {
        const file = path.join(root, absolute);
        fs.mkdirSync(path.dirname(file), { recursive: true });
        return file;
      };
      const refusal = markerRefused?.(script) ?? false;
      if (env.FAKE_DOCKER_VALIDATION_MARKER !== "missing" && refusal !== true) {
        // Simulates the proxy's token store being replaced once the trigger
        // file exists (the fake `op` creates its log on first resolution).
        const swapTrigger = env.FAKE_DOCKER_MARKER_SWAP_AFTER ?? env.FAKE_DOCKER_MARKER_SWAP_FLAG;
        fs.writeFileSync(at("/run/runfree-runtime-validation.json"), refusal === "stale" || fence === "marker-swap" || (swapTrigger && fs.existsSync(swapTrigger))
          ? JSON.stringify({ ...JSON.parse(validationMarkerJson), proofVersion: 999 })
          : env.FAKE_DOCKER_VALIDATION_MARKER_JSON ?? validationMarkerJson);
      }
      const generation = env.FAKE_PROXY_STATUS_GENERATION ?? "";
      if (generation) {
        // Effective-control acknowledgement: both consumers name the selected
        // effective policy generation as well as the network policy generation.
        const control = env.FAKE_PROXY_STATUS_CONTROL_GENERATION
          ? { controlGeneration: env.FAKE_PROXY_STATUS_CONTROL_GENERATION, policyGeneration: generation }
          : {};
        fs.writeFileSync(at("/run/runfree-proxy-status/firewall.json"), `${JSON.stringify({ generation, ...control, rulesetVerified: true, appliedAt: "2026-06-18T00:00:00.000Z" })}\n`);
        fs.writeFileSync(at("/run/runfree-proxy-status/request-proxy/request-proxy.json"), `${JSON.stringify({ generation, ...control, appliedAt: "2026-06-18T00:00:00.000Z" })}\n`);
      }
      const secretDir = path.join(root, "run/runfree-proxy-secrets");
      fs.mkdirSync(secretDir, { recursive: true });
      for (const name of fakeProxySecretStore) fs.writeFileSync(path.join(secretDir, name), "fake-held-value");
      const result = childProcess.spawnSync("/bin/sh", ["-c", script.replaceAll("'/run/", `'${root}/run/`)], { encoding: "utf8" });
      // A proxy that answered with a damaged batch, while the arm exists.
      const corrupt = env.FAKE_DOCKER_OBSERVATION_CORRUPT_ARM && fs.existsSync(env.FAKE_DOCKER_OBSERVATION_CORRUPT_ARM)
        ? env.FAKE_DOCKER_OBSERVATION_CORRUPT
        : undefined;
      let stdout = result.stdout;
      if (corrupt === "truncated") stdout = stdout.slice(0, Math.max(0, stdout.length - 12));
      if (corrupt === "duplicate") stdout = stdout.replace(/\nend\n$/, `\n${stdout.split("\n").slice(1, 3).join("\n")}\nend\n`);
      if (corrupt === "missing") stdout = `${stdout.split("\n")[0]}\nend\n`;
      return spawnResult({ status: result.status ?? 1, stdout, stderr: result.stderr });
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  };
  registerFakeCommand(path.join(fakeBin, "docker"), (args, options) => {
    const env = envFromSpawnOptions(options);
    const stdin = spawnInputText(options.input);
    if (env.FAKE_DOCKER_LOG) {
      fs.appendFileSync(env.FAKE_DOCKER_LOG, `${JSON.stringify({
        args,
        env: {
          COMPOSE_PROJECT_NAME: env.COMPOSE_PROJECT_NAME,
          DOCKER_CLI_HINTS: env.DOCKER_CLI_HINTS,
          OP_SERVICE_ACCOUNT_TOKEN: env.OP_SERVICE_ACCOUNT_TOKEN,
          RUNFREE_PROJECT_ROOT: env.RUNFREE_PROJECT_ROOT,
        },
        stdin,
      })}\n`);
    }
    const text = args.join(" ");
    // A proxy replaced after an armed held-token listing: its exact ID no
    // longer names a container.
    if (env.FAKE_DOCKER_REPLACE_ON_LISTING_ARM && fs.existsSync(`${env.FAKE_DOCKER_REPLACE_ON_LISTING_ARM}.replaced`)
      && (args[0] === "exec" || args[0] === "inspect") && args.includes(proxyId)) {
      return spawnResult({ status: 1, stderr: `Error: No such container: ${proxyId}\n` });
    }
    // The proxy's incarnation as Docker reports it now: undefined models a
    // reading that fails (FAKE_DOCKER_STARTED_AT_STATUS).
    const startedAt = (): string | undefined => {
      if (env.FAKE_DOCKER_STARTED_AT_STATUS) return undefined;
      // A proxy restart that lands after an armed held-token listing, or
      // after an armed precheck status-file read.
      if ((env.FAKE_DOCKER_RESTART_ON_LISTING_ARM && fs.existsSync(`${env.FAKE_DOCKER_RESTART_ON_LISTING_ARM}.restarted`))
        || (env.FAKE_DOCKER_RESTART_ON_STATUS_ARM && fs.existsSync(`${env.FAKE_DOCKER_RESTART_ON_STATUS_ARM}.restarted`))) {
        return "2026-06-18T00:00:01.000000000Z";
      }
      return env.FAKE_DOCKER_STARTED_AT ?? "2026-06-18T00:00:00.000000000Z";
    };
    if (args[0] === "info") return spawnResult();
    if (args[0] === "ps") {
      // Per-session runtime: no shared agent or Compose mcp_callback container.
      if (text.includes("com.docker.compose.service=agent")) return spawnResult();
      if (text.includes("com.docker.compose.service=mcp_callback")) return spawnResult();
      // The proxy answers both its own service query and the project-wide
      // listing (composeProject / runtimeContainers): it is the only fixed
      // container after the cutover.
      return spawnResult({ stdout: `${proxyId}\n` });
    }
    if (args[0] === "inspect") {
      if (args[1] === "--format" && text.includes("io.runfree.agent-image-input-digest")) {
        if (env.FAKE_DOCKER_COMPONENT_INSPECT_STATUS === "timeout") {
          // spawnSync killed the call at its timeout.
          return spawnResult({ status: null, signal: "SIGTERM", error: Object.assign(new Error("spawnSync docker ETIMEDOUT"), { code: "ETIMEDOUT" }) });
        }
        if (env.FAKE_DOCKER_COMPONENT_INSPECT_STATUS) {
          return spawnResult({ status: Number(env.FAKE_DOCKER_COMPONENT_INSPECT_STATUS), stderr: "Error response from daemon: context deadline exceeded\nsecond line\n" });
        }
        let rows = expectedTokenSyncComponentRows(args.slice(3), proxyId);
        // The incarnation grouped into the component inspect.
        if (text.includes("{{.State.StartedAt}}") && env.FAKE_DOCKER_COMPONENT_ROW_SHAPE !== "without-started-at") {
          rows = rows.replace(/\n/g, `\t${startedAt() ?? ""}\n`);
        }
        return spawnResult({
          stdout: env.FAKE_RUNTIME_COMPONENT_TAMPER === "1"
            // Container labels carry the composite v1 digests; the contract
            // components are control-plane-scoped, so tamper the label digest.
            ? rows.replace(expectedTokenSyncActivePlan().components.topologyDigest, `sha256:${"0".repeat(64)}`)
            : rows,
        });
      }
      if (args[1] === proxyId || (args[1] === "agent-id" && args[2] === proxyId)) {
        if (env.FAKE_DOCKER_CONTRACT_INSPECT_STATUS) {
          return spawnResult({ status: Number(env.FAKE_DOCKER_CONTRACT_INSPECT_STATUS), stderr: "Error response from daemon: \u001b[31mbusy\n" });
        }
        return spawnResult({ stdout: dockerInspectSecurityEvidence(args.slice(1), proxyId) });
      }
      if (text.includes(".State.Running") && text.includes(".State.StartedAt")) {
        return spawnResult({ stdout: `true\t${startedAt() ?? ""}\n` });
      }
      if (text.includes(".State.Running")) return spawnResult({ stdout: "true\n" });
      if (text.includes(".State.StartedAt")) {
        const value = startedAt();
        if (value === undefined) {
          return spawnResult({ status: Number(env.FAKE_DOCKER_STARTED_AT_STATUS), stderr: "transient inspect failure\n" });
        }
        return spawnResult({ stdout: `${value}\n` });
      }
      if (text.includes("com.docker.compose.project")) return spawnResult({ stdout: `${composeProjectLabel}\n` });
      return spawnResult();
    }
    if (args[0] !== "exec") return spawnResult();
    if (text.includes(CREDENTIAL_OBSERVATION_BATCH_HEADER)) {
      return fakeCredentialObservationBatch(String(args.at(-1)), env);
    }
    if (text.includes("ls -1 '/run/runfree-proxy-secrets'")) {
      if (env.FAKE_DOCKER_SECRET_LIST_STATUS) {
        return spawnResult({ status: Number(env.FAKE_DOCKER_SECRET_LIST_STATUS), stderr: "transient exec failure\n" });
      }
      if (env.FAKE_DOCKER_RESTART_ON_LISTING_ARM && fs.existsSync(env.FAKE_DOCKER_RESTART_ON_LISTING_ARM)) {
        fs.writeFileSync(`${env.FAKE_DOCKER_RESTART_ON_LISTING_ARM}.restarted`, "");
      }
      const held = Array.from(fakeProxySecretStore).sort();
      return spawnResult({ stdout: held.length > 0 ? `${held.join("\n")}\n` : "" });
    }
    if (text.includes("request-proxy.json")) {
      // A proxy restart that lands after the precheck's policy-acknowledgement
      // status-file read, before the sync's own held-token listing runs.
      if (env.FAKE_DOCKER_RESTART_ON_STATUS_ARM && fs.existsSync(env.FAKE_DOCKER_RESTART_ON_STATUS_ARM)) {
        fs.writeFileSync(`${env.FAKE_DOCKER_RESTART_ON_STATUS_ARM}.restarted`, "");
      }
      const generation = env.FAKE_PROXY_STATUS_GENERATION ?? "";
      if (!generation) return spawnResult({ stdout: "{}\n{}\n" });
      // Effective-control acknowledgement: both consumers name the selected
      // effective policy generation as well as the network policy generation.
      const control = env.FAKE_PROXY_STATUS_CONTROL_GENERATION
        ? { controlGeneration: env.FAKE_PROXY_STATUS_CONTROL_GENERATION, policyGeneration: generation }
        : {};
      return spawnResult({ stdout: `${JSON.stringify({ generation, ...control, rulesetVerified: true, appliedAt: "2026-06-18T00:00:00.000Z" })}\n${JSON.stringify({ generation, ...control, appliedAt: "2026-06-18T00:00:00.000Z" })}\n` });
    }
    {
      const writeMatch = /mv "\$tmp" '\/run\/runfree-proxy-secrets\/([^']+)'/.exec(text);
      if (writeMatch && env.FAKE_DOCKER_TOKEN_WRITE_STATUS
        && (!env.FAKE_DOCKER_TOKEN_WRITE_STATUS_TOKEN || env.FAKE_DOCKER_TOKEN_WRITE_STATUS_TOKEN === writeMatch[1])) {
        // A write whose client failed or was killed at its time bound.
        return spawnResult({ status: Number(env.FAKE_DOCKER_TOKEN_WRITE_STATUS), stderr: "token write timed out\n" });
      }
      if (writeMatch) {
        fakeProxySecretStore.add(writeMatch[1]);
        onTokenWrite?.(writeMatch[1]);
        // The remote write landed, but its client was killed (or timed out)
        // before it could report.
        if (env.FAKE_DOCKER_TOKEN_WRITE_KILL === "timeout") return spawnTimeoutResult("docker");
        if (env.FAKE_DOCKER_TOKEN_WRITE_KILL) return spawnResult({ signal: env.FAKE_DOCKER_TOKEN_WRITE_KILL as NodeJS.Signals, status: null });
        const writes = (fakeProxyWriteCounts.get(writeMatch[1]) ?? 0) + 1;
        fakeProxyWriteCounts.set(writeMatch[1], writes);
        // Simulates the proxy's token store being replaced right after the
        // Nth write of the named token (default: its first write).
        if (env.FAKE_DOCKER_MARKER_SWAP_FLAG && writeMatch[1] === env.FAKE_DOCKER_MARKER_SWAP_ON_WRITE
          && writes === Number(env.FAKE_DOCKER_MARKER_SWAP_ON_WRITE_COUNT ?? "1")) {
          onMarkerSwap?.();
          fs.writeFileSync(env.FAKE_DOCKER_MARKER_SWAP_FLAG, "");
        }
      }
      const removeMatch = /rm -f '\/run\/runfree-proxy-secrets\/([^']+)' '\/run\/runfree-proxy-secrets\/[^']*'/.exec(text);
      if (removeMatch) fakeProxySecretStore.delete(removeMatch[1]);
    }
    if (text.includes("runfree_security_contract_probe")) {
      if (args.includes("agent-id")) {
        return spawnResult({ stdout: `${[
          "mount\t/workspace\t0\t/workspace\text4\trw,relatime",
          "mount\t/runfree/inbox\t0\t/runfree/inbox\text4\tro,relatime",
          "mount\t/runfree/mcp/claude.json\t0\t/runfree/mcp/claude.json\text4\tro,relatime",
          "mount\t/workspace/.codex\t0\t/workspace/.codex\text4\tro,relatime",
          "mount\t/etc/proxy-ca\t0\t/etc/proxy-ca\text4\tro,relatime",
          "content\t/runfree/mcp/claude.json\t0\td8e397af03b5b032f21d0aa967086f0c78b33c87b76f2e9898ae0a144df7de02",
          "directory\t/workspace/.codex\t0\t1",
          "absence\t/ca/private/proxy-ca.key\t0",
        ].join("\n")}\n` });
      }
      if (args.includes(proxyId)) {
        return spawnResult({ stdout: `${[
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
        ].join("\n")}\n` });
      }
    }
    if (text.includes("cat /run/runfree-runtime-validation.json")) {
      if (env.FAKE_DOCKER_VALIDATION_MARKER === "missing") {
        return spawnResult({ status: 1, stderr: "missing runtime validation marker\n" });
      }
      // Simulates the proxy's token store being replaced once the trigger file
      // exists (the fake `op` creates its log on first resolution).
      const swapTrigger = env.FAKE_DOCKER_MARKER_SWAP_AFTER ?? env.FAKE_DOCKER_MARKER_SWAP_FLAG;
      if (swapTrigger && fs.existsSync(swapTrigger)) {
        return spawnResult({ stdout: JSON.stringify({ ...JSON.parse(validationMarkerJson), proofVersion: 999 }) });
      }
      return spawnResult({ stdout: env.FAKE_DOCKER_VALIDATION_MARKER_JSON ?? validationMarkerJson });
    }
    if (env.FAKE_DOCKER_EXEC_STATUS) {
      return spawnResult({
        status: Number(env.FAKE_DOCKER_EXEC_STATUS),
        stderr: env.FAKE_DOCKER_EXEC_STDERR ?? "",
      });
    }
    return spawnResult();
  });
  return { dockerLog, fakeBin, heldTokens: fakeProxySecretStore };
}

export function installFakeOp(
  fakeBin: string,
  options: { exitCode?: number; logPath?: string; output?: string; stderr?: string; onCall?: (args: readonly string[]) => void } = {},
): void {
  registerFakeCommand(path.join(fakeBin, "op"), (args, spawnOptions) => {
    options.onCall?.(args);
    if (options.logPath !== undefined) fs.appendFileSync(options.logPath, `${JSON.stringify({ args })}\n`);
    const env = envFromSpawnOptions(spawnOptions);
    if (args[0] !== "read") return spawnResult({ status: 2 });
    if (!env.HOME || !env.OP_SERVICE_ACCOUNT_TOKEN) return spawnResult({ status: 3 });
    if (options.exitCode !== undefined) {
      return spawnResult({ status: options.exitCode, stderr: options.stderr ?? "" });
    }
    return spawnResult({ stderr: options.stderr ?? "", stdout: options.output ?? "onepassword-secret\n" });
  });
}

export function installFakeDocumentOp(fakeBin: string, options: { documentOutput: string; logPath: string }): void {
  registerFakeCommand(path.join(fakeBin, "op"), (args, spawnOptions) => {
    fs.appendFileSync(options.logPath, `${JSON.stringify({ args })}\n`);
    const env = envFromSpawnOptions(spawnOptions);
    if (!env.HOME || !env.OP_SERVICE_ACCOUNT_TOKEN) return spawnResult({ status: 3 });
    if (args[0] === "read") {
      return spawnResult({ status: 1, stderr: "not a field secret reference\n" });
    }
    if (args[0] === "document" && args[1] === "get" && args[2] === "AuthKey_KEY123" && args[3] === "--vault" && args[4] === "Private") {
      return spawnResult({ stdout: options.documentOutput });
    }
    return spawnResult({ status: 2, stderr: `unexpected op args: ${args.join(" ")}\n` });
  });
}

export async function configureAppStoreJwtFixture(options: { refreshEvery?: string } = {}): Promise<{
  fakeDocker: { dockerLog: string; fakeBin: string };
  hostOpBin: string;
  opLogPath: string;
  privateKeyPem: string;
  publicKeyPem: string;
}> {
  writeFixtureRepo({
    hosts: ["api.appstoreconnect.apple.com"],
    tokens: {
      "appstore-connect": {
        description: "App Store Connect token",
        credentials: [
          { host: "api.appstoreconnect.apple.com", header: "Authorization", scheme: "bearer" },
        ],
      },
    },
  });
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const privateKeyPem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const publicKeyPem = publicKey.export({ format: "pem", type: "spki" }).toString();
  const fakeDocker = installTokenSyncDockerFake();
  const hostOpBin = path.join(tmpBase, `appstore-op-${Math.random().toString(16).slice(2)}`);
  const opLogPath = path.join(tmpBase, `appstore-op-${Math.random().toString(16).slice(2)}.jsonl`);
  fs.mkdirSync(hostOpBin);
  installFakeDocumentOp(hostOpBin, {
    documentOutput: privateKeyPem,
    logPath: opLogPath,
  });

  const add = await runAdmin(() => sourceAddJwtIntent({
    name: "appstore-connect-jwt",
    replaceSource: false,
    alg: "ES256",
    privateKeyRef: "op://Private/AuthKey_KEY123",
    ttl: "19m",
    claims: ["iss=ISSUER123", "aud=appstoreconnect-v1"],
    headers: ["kid=KEY123"],
  }), {
    OP_SERVICE_ACCOUNT_TOKEN: "op-session",
    PATH: `${fakeDocker.fakeBin}${path.delimiter}${hostOpBin}${path.delimiter}${process.env.PATH ?? ""}`,
  });
  expect(add.status, add.stderr).toBe(0);

  const bind = await runAdmin(() => credentialSetSourceIntent({
    name: "appstore-connect",
    tokenSource: { kind: "named", name: "appstore-connect-jwt" },
    refreshEvery: options.refreshEvery,
    replaceSource: false,
    sync: false,
  }));
  expect(bind.status, bind.stderr).toBe(0);

  return { fakeDocker, hostOpBin, opLogPath, privateKeyPem, publicKeyPem };
}

export function installFakeCommandSource(options: {
  block?: boolean;
  exitCode?: number;
  name?: string;
  output?: string;
  stderr?: string;
  directory?: string;
} = {}): { commandPath: string; fakeBin: string; logPath: string } {
  const fakeBin = options.directory ?? path.join(tmpBase, "host-bin");
  const commandName = options.name ?? "gh";
  const commandPath = path.join(fakeBin, commandName);
  const logPath = path.join(tmpBase, `${commandName}-source-log.jsonl`);
  fs.mkdirSync(fakeBin, { recursive: true });
  registerFakeCommand(commandPath, (args, spawnOptions, realPath) => {
    const env = envFromSpawnOptions(spawnOptions);
    const cwd = typeof spawnOptions.cwd === "string" ? fs.realpathSync(spawnOptions.cwd) : String(spawnOptions.cwd ?? process.cwd());
    fs.appendFileSync(logPath, `${JSON.stringify({
      argv: [realPath, ...args],
      cwd,
      env: {
        BUN_OPTIONS: env.BUN_OPTIONS,
        HOME: env.HOME,
        HTTPS_PROXY: env.HTTPS_PROXY,
        INIT_CWD: env.INIT_CWD,
        NODE_OPTIONS: env.NODE_OPTIONS,
        OLDPWD: env.OLDPWD,
        PATH: env.PATH,
        PWD: env.PWD,
        RUNFREE_PACKAGE_ROOT: env.RUNFREE_PACKAGE_ROOT,
        RUNFREE_PROJECT_ROOT: env.RUNFREE_PROJECT_ROOT,
      },
    })}\n`);
    if (options.block) return spawnTimeoutResult(commandName);
    if (options.exitCode !== undefined) {
      return spawnResult({ status: options.exitCode, stderr: options.stderr ?? "" });
    }
    return spawnResult({ stderr: options.stderr ?? "", stdout: options.output ?? "command-secret\n" });
  });
  return { commandPath, fakeBin, logPath };
}

export function sourceRegistryPath(): string {
  return path.join(home, ".config/runfree/sources.json");
}

export function rewriteFakeCommandSource(commandPath: string, options: { block?: boolean; exitCode?: number; output?: string } = {}): void {
  registerFakeCommand(commandPath, () => {
    if (options.block) return spawnTimeoutResult(path.basename(commandPath));
    if (options.exitCode !== undefined) return spawnResult({ status: options.exitCode });
    return spawnResult({ stdout: options.output ?? "command-secret\n" });
  });
}

export function readCommandSourceLog(logPath: string): Array<Record<string, unknown>> {
  return readJsonLines(logPath);
}

export function dockerExecCalls(logPath: string): Array<Record<string, unknown>> {
  return readJsonLines(logPath)
    .filter((entry) => {
      if (!Array.isArray(entry.args) || entry.args[0] !== "exec") return false;
      const args = entry.args.join(" ");
      return !args.includes("/run/runfree-runtime-validation.json")
        && !args.includes("/ca/private/proxy-ca.key")
        && !args.includes("runfree_security_contract_probe")
        // Possession listing and generation status reads are sync bookkeeping,
        // not token traffic.
        && !args.includes(CREDENTIAL_OBSERVATION_BATCH_HEADER)
        && !args.includes("ls -1 '/run/runfree-proxy-secrets'")
        && !args.includes("request-proxy.json");
    });
}

export function proxyTokenRemovalIndexes(logPath: string, tokenName?: string): number[] {
  return readJsonLines(logPath).flatMap((entry, index) => {
    if (!Array.isArray(entry.args) || entry.args[0] !== "exec") return [];
    const script = String(entry.args.at(-1));
    const removes = tokenName === undefined
      ? script.includes("rm -f '/run/runfree-proxy-secrets/")
      : script.includes(`rm -f '/run/runfree-proxy-secrets/${tokenName}'`);
    return removes ? [index] : [];
  });
}

export function proxyTokenWriteIndexes(logPath: string, tokenName: string): number[] {
  return readJsonLines(logPath).flatMap((entry, index) => Array.isArray(entry.args) && entry.args[0] === "exec"
    && String(entry.args.at(-1)).includes(`mv "$tmp" '/run/runfree-proxy-secrets/${tokenName}'`) ? [index] : []);
}

export function tokenReceiptsFilePath(): string {
  return path.join(adminStateDir(), `token-resolution-receipts-${projectHash(tmp)}.json`);
}

export function tokenStatusFilePath(): string {
  return path.join(adminStateDir(), "token-sync-status.json");
}

export function exampleTokenPolicy(names: string[]): { hosts: string[]; tokens: Record<string, unknown> } {
  return {
    hosts: names.map((name) => `${name}.example.com`),
    tokens: Object.fromEntries(names.map((name) => [name, {
      description: `${name} token`,
      credentials: [{ host: `${name}.example.com`, header: "Authorization", scheme: "bearer" }],
    }])),
  };
}

export function expectProxyTokenRemoval(logPath: string, tokenName = "github"): void {
  expect(dockerExecCalls(logPath).some((entry) => {
    const args = entry.args as string[];
    return args.includes("sh")
      && args.includes("-c")
      && String(args.at(-1)).includes(`rm -f '/run/runfree-proxy-secrets/${tokenName}'`);
  })).toBe(true);
}
/** Registers the per-case temp project and home. Call once at the top of a test file. */
export function installAdminTestFixture(): void {
  beforeEach(() => {
    fakeCommandHandlers.clear();
    tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), "agent-admin-tests-"));
    tmp = path.join(tmpBase, "project");
    home = path.join(tmpBase, "home");
    fs.mkdirSync(tmp, { recursive: true });
    fs.mkdirSync(home, { recursive: true });
  });

  afterEach(() => {
    fs.rmSync(tmpBase, { recursive: true, force: true });
  });
}
