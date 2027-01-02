import { isDeepStrictEqual } from "node:util";
// Shared admin enforcement core (Phase 6 split of options.ts): ambient
// admin-state access, the network-policy and host-owned token/source stores,
// proxy-runtime + security-contract validation, token sync, and reloadProxy.
// This is the one tightly-coupled base module the focused per-family
// enforcement modules import from; it never imports them (no cycles).

import { AsyncLocalStorage } from "node:async_hooks";
import childProcess from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { claudeJsonPath } from "../claude-json.ts";
import { commandExistsArgv } from "../command-exists.ts";
import { LIFECYCLE_OPERATION_BUDGET_MS, withLifecycleOperationBudget } from "../runtime/lifecycle-operation-budget.ts";
import { assertSessionDisruptionAuthorized } from "../runtime/session-disruption.ts";
import { tryAcquireProjectLifecycleLockWithRetry, type ProjectLifecycleLock } from "../runtime/sessions.ts";
import {
  type CredentialPolicyJson,
  type LoadedNetworkPolicy,
  type PolicyJson,
  READ_ONLY_METHODS,
  type RequestPolicyJson,
  TOKEN_NAME_PATTERN,
  type WriteAction,
  assertTokenName,
  describeRequestRule,
  isTokenName,
  normalizeHostname,
  normalizePathPrefix,
  validateNetworkPolicy,
} from "@runfree/runtime-contracts/network-policy";
import {
  firewallStatusPath,
  parseGenerationStatusLine,
  requestProxyStatusPath,
  type ParsedGenerationStatus,
} from "@runfree/runtime-contracts/proxy-status";
import {
  RUNFREE_PLACEHOLDER_VALUE,
  SERVICES,
  USER_SERVICE_PREFIX,
  isUserServiceId,
  type Service,
  type ServiceOAuthCredential,
  service,
  serviceAgentEnvNames,
  serviceHasCredential,
  serviceHasOAuthCredential,
  serviceParameters,
  serviceHostNames,
} from "../../../../scripts/services.ts";
import {
  agentEnvOwnedByUserServices,
} from "../user-services.ts";
import {
  isPathInsideByRealpath,
  isPathInside,
  safeReadProjectFile,
  safeReplaceProjectFile,
} from "../safe-fs.ts";
import {
  regularExecutableRealpath as hostRegularExecutableRealpath,
  resolveHostExecutable as hostResolveHostExecutable,
  sanitizedHostExecutionEnv,
} from "../host-path.ts";
import { flushWarnings, runfreeError, runfreeLog, warn } from "../warnings.ts";
import {
  assertGoogleServiceAccountTtl,
  GOOGLE_SA_CLIENT_EMAIL_RE,
  GOOGLE_SA_TTL_MAX_SECONDS,
  GOOGLE_SA_TTL_MIN_SECONDS,
  type GoogleServiceAccountKey,
  type GoogleServiceAccountSource,
  googleServiceAccountFailure,
  normalizeGoogleServiceAccountScopes,
  parseGoogleServiceAccountKeyJson,
  signGoogleServiceAccountJwt,
} from "./google-service-account.ts";
import {
  CACHE_FOR_RANGE,
  type CacheTime,
  effectiveCacheTime,
  isCacheForSeconds,
  isWithinAge,
  parseCredentialDefaults,
} from "./credential-cache.ts";
import {
  mcpApprovalPath,
  mcpInventory,
  mcpOAuthCallbackPort,
  writeOAuthMediationPolicy,
  type McpAgent,
  type McpSourceScope,
  type OAuthMediationPolicyForWrite,
  type OAuthProviderPolicyForWrite,
} from "../runtime/mcp.ts";
import { projectControlPaths, projectInfo, readRawProjectConfig, type ProjectInfo } from "../config.ts";
import {
  readActiveControlSelection,
  readActiveEffectiveControl,
  readConvergedPolicyReceipt,
} from "../control/effective.ts";
import { ControlLockBusyError, controlLockPath, tryAcquireControlLock, type ControlLock, waitWhileControlLockBusy } from "../control/lock.ts";
import { projectRunfreePath } from "../runfree-consumer-registry.ts";
import {
  compareHostBootId,
  compareHostProcessStart,
  hostBootId,
  hostProcessStart,
} from "../runtime/host-identity.ts";
import { activeRuntimePlanFromContext, resolveActiveRuntimeForContext, runtimeContextForActiveRuntime } from "../runtime/plan.ts";
import type { ActiveRuntimePlan } from "../runtime/plan.ts";
import {
  composeServiceContainerFilters,
  corroboratedComposeProjectContainerFilters,
} from "../runtime/container-inventory.ts";
import {
  filterValues,
  parseRuntimeContainerInspectRows,
  runtimeContainerInspectFormat,
} from "../runtime/docker.ts";
import { createDockerClient, type DockerClient } from "../runtime/docker-client.ts";
import { spawnSyncLinked } from "../runtime/docker-link.ts";
import { type CredentialRuntimeTarget, runtimeBackend, runtimeBackendName } from "../runtime/backend.ts";
import { observeVmProxy, type VmCredentialDeps, vmCredentialDeps } from "../vm/credential-runtime.ts";
import type { SyncSpawn } from "../vm/projectd/client.ts";
import {
  LOCK_PIDLESS_GRACE_MS,
  lockAgeMs,
  lockWrittenOnPreviousBoot,
  processAlive,
  stampLockOwner,
} from "../runtime/sessions.ts";
import {
  createRuntimeSecurityContract,
  parseRuntimeSecurityContractProbe,
  runtimeSecurityContractProbeScript,
  validateRuntimeSecurityContractEvidence,
  type RuntimeContainerContract,
  type RuntimeSecurityContract,
  type RuntimeSecurityContractEvidence,
} from "../runtime/security-contract.ts";
import type { CaptureResult, DockerContainerInspect, RuntimeContext, RuntimeIO } from "../runtime/types.ts";
import { failClosedSpawnStatus } from "../runtime/spawn-status.ts";
import {
  effectiveControlPlaneComponentEvidenceIssue,
  runtimeComponentEvidenceIssue,
} from "../runtime/upgrade-classification.ts";
import { readEffectiveControlPlaneV2 } from "../runtime/component-state-v2.ts";
import { readControlPlaneRebindTransaction, serializeControlPlaneRebindTransaction, CONTROL_PLANE_REBIND_PHASES } from "../runtime/control-plane-rebind.ts";
import {
  AdminExit,
  createAdminState,
} from "./context.ts";
import type { AdminState } from "./types.ts";
import {
  TokenResolutionError,
  isTransientTokenResolutionError,
  type TokenResolutionLedger,
  type TokenResolutionReceipt,
} from "../token-resolution.ts";
import {
  ChildSignaledError,
  CredentialCancellationError,
  type CredentialLifetime,
  isHostStopSignal,
  settleHostSignals,
} from "./credential-cancellation.ts";
import { type CredentialReadInput, type CredentialReadResult, readCredentialSource } from "./credential-source-reader.ts";
import {
  type CredentialObservation,
  type ProxyValidationMarker,
  type CredentialObservationPhase,
  type CredentialObservationResult,
  type ProxyObservationPaths,
  type ProxyObservationSection,
  STARTED_AT_INSPECT_FIELD,
  lockedHeldTokenNames,
  observeCredentialRuntime,
  inspectOutputRows,
  readProxyObservationSections,
  splitTrailingStartedAt,
} from "./credential-observation.ts";
import { stableJsonDroppingUndefined as stableJson, sha256Hex, isRecord } from "../strict-primitives.ts";
import { remedy } from "../remedies.ts";
import { headlessCallOptions, headlessTerminalModeActive } from "../terminal-mode.ts";
import {
  ConnectionSetupError,
  KEYCHAIN_CALL_TIMEOUT_MS,
  KEYCHAIN_LOCK_CHECK_TIMEOUT_MS,
  KEYCHAIN_LOCKED_SETUP_MESSAGE,
  KEYCHAIN_SERVICE,
  type KeychainItem,
  keychainDeleteArgs,
  keychainDeleteStep,
  keychainExecutable,
  keychainItemForSource,
  keychainLockCheckArgs,
  keychainLockCheckExecutable,
  keychainLockedError,
  keychainLockStateFromExit,
  type KeychainLockState,
  keychainPlatformAvailable,
  keychainReadArgs,
  keychainReadStep,
  keychainWriteCheckStep,
  keychainWriteRequest,
} from "./keychain-login.ts";
import {
  connectionSourceNames,
  CredentialInteractionForbiddenError,
  credentialInteractionForbidden,
  unattendedReadVerdict,
  unattendedRefusalLines,
} from "./credential-interaction.ts";
import { selectedTokens } from "./credential-selection.ts";
import {
  APP_LOGIN,
  connectionOpEnv,
  loginIdentity,
  type OnePasswordLogin,
  opVaultListArgs,
  opWhoamiArgs,
  parseServiceAccountWhoami,
  parseVaultNames,
  redactLogin,
} from "./onepassword-connection.ts";


export type TokenSource =
  | ({ source: "env"; env: string } & TokenRefreshConfig)
  // `via` names the 1password connection source the binding reads through;
  // absent means the app.
  | ({ source: "1password"; ref: string; via?: string } & TokenRefreshConfig)
  | ({ source: "named"; name: string; via?: string } & TokenRefreshConfig)
  // Legacy config from the pre-tmpfs implementation. Kept so status/unset can
  // handle old metadata without silently reading plaintext local secret files.
  | ({ source: "file"; path: string } & TokenRefreshConfig)
  | ({ source: "cmd"; command: string } & TokenRefreshConfig);

type TokenRefreshConfig = {
  refreshEverySeconds?: number;
  /** How long a value read from 1Password is used before the next read; absent means the host default. */
  cacheForSeconds?: number;
  runfreeUserServiceOwner?: string;
};

type TokenSourceConfig = Record<string, TokenSource>;

export type CommandSource = {
  type: "command";
  argv: string[];
  displayArgv: string[];
  createdAt: string;
};

type SecretRef = { source: "1password"; ref: string };

export type JwtAlgorithm = "ES256";

export type JwtSource = {
  type: "jwt";
  alg: JwtAlgorithm;
  privateKey: SecretRef;
  headers: Record<string, string>;
  claims: Record<string, string>;
  ttlSeconds: number;
  createdAt: string;
};

export type { GoogleServiceAccountSource };

/**
 * A connection source: a login that never asks (a 1Password service account)
 * kept in the macOS login Keychain. The registry holds the Keychain item name,
 * never the login itself.
 */
export type OnePasswordConnectionSource = {
  type: "1password";
  keychain: KeychainItem;
  createdAt: string;
};

export type NamedSource = CommandSource | JwtSource | GoogleServiceAccountSource | OnePasswordConnectionSource;

export function isConnectionSource(source: NamedSource | undefined): source is OnePasswordConnectionSource {
  return source?.type === "1password";
}

export function connectionNotValueMessage(name: string): string {
  return `${name} is a 1password connection source; bind an op:// reference through it: --from-1password op://<vault>/<item>/<field> --via ${name}`;
}

export type SourceRegistry = Record<string, NamedSource>;

type TokenSyncState = "ok" | "stale" | "failed";

type TokenSyncRecord = {
  source?: string;
  ok: boolean;
  // Tri-state sync outcome. Absent in records written by older CLIs (derive
  // from `ok`). "stale" means a classified-transient resolution failure kept a
  // receipt-proven proxy tmpfs value (see heldValueResolvedAt).
  state?: TokenSyncState;
  heldValueResolvedAt?: string;
  /**
   * A "stale" record a watcher wrote because the runtime refused its pass:
   * the refusal, from our own runtime-state readers. Absent for a stale
   * record kept by a source failure, and in records of older CLIs.
   */
  cause?: string;
  /** When the held value of a signed source (jwt, google-service-account) stops working. */
  expiresAt?: string;
  syncedAt: string;
  message: string;
};

type TokenSyncStatus = Record<string, TokenSyncRecord>;
export type ProxyRuntimeState = "ready" | "not-running" | "docker-unavailable" | "validation-required" | "proxy-unreachable";
export type ProxyRuntime = {
  id?: string;
  /**
   * VM backend only: the control generation the request proxy confirmed in
   * the observed boot; a token push is bound to it with the boot id (CRED-3).
   */
  controlGeneration?: string;
  storeGeneration?: string;
  /** The incarnation the store generation binds; a later observation must see the same one. */
  startedAt?: string;
  state: ProxyRuntimeState;
  validationMessage?: string;
};
// One map for every signed source type, so each existing clear point clears
// them all (spec 2026-10-24 google-service-account-source §4.4, review M2).
// The entry never holds a signed token.
export type JwtPrivateKeyCacheEntry =
  | { kind: "jwt"; fingerprint: string; key: crypto.KeyObject }
  | { kind: "google-service-account"; fingerprint: string; key: crypto.KeyObject; keyId: string; readAt: number };

type SourceSecretCache = {
  jwtPrivateKeys: Map<string, JwtPrivateKeyCacheEntry>;
};

type TokenResolutionOptions = {
  quiet?: boolean;
  sourceRegistry?: SourceRegistry;
  sourceSecretCache?: SourceSecretCache;
  /** Bound on a cached Google key's age (the binding's cache time); absent means no cached key is used. */
  signingKeyCacheMs?: number;
  verbose?: boolean;
};

// Sync modes (see the convergent proxy token store design spec):
// - "source-truth" (default): re-read every configured source. This is the
//   path that observes vault deletion, env unsets, source removal, and
//   rotation. Explicit `runfree credential sync`, startup/full syncs, and due
//   scheduled refreshes run here.
// - "convergence": receipt-gated. A token whose persisted receipt matches the
//   current source fingerprint and live store generation — and whose tmpfs
//   file the proxy provably holds — is skipped without re-resolving. Used by
//   policy-convergence and quiet admin reloads so an unrelated
//   `runfree host`/`service`/`token` command never re-prompts for held
//   credentials. Receipts are advisory for skipping work, never for granting
//   it; convergence intentionally does not claim source-revocation detection.
export type TokenSyncMode = "source-truth" | "convergence";

type TokenSyncOptions = TokenResolutionOptions & {
  exitOnFailure?: boolean;
  resolutionLedger?: TokenResolutionLedger;
  mode?: TokenSyncMode;
  /**
   * Resolve nothing: every due token must already have a resolved prepared
   * value (launch plan D4, reuse saved credentials on a warm launch). Anything
   * else — no prepared set, a due token the preparation skipped, a busy
   * control or token-store lock, a runtime that is not ready, unreadable
   * source config, an expired or rebound preparation — throws
   * `TokenSyncDeferredError` before any proxy write or removal, so the caller
   * can take the unlocked source-truth order instead. A proxy write that
   * fails, and a spent total time budget, also defer: earlier writes of
   * freshly re-read values may have landed, and nothing is removed.
   */
  preparedOnly?: boolean;
  /**
   * A source-truth sync that resolves nothing (a cold launch handing its
   * lifecycle lock to admission): every policy token is written from the
   * complete source-truth preparation made before the lock, with the age of
   * that read. Distinct from `preparedOnly`, which is receipt-gated: this
   * pass skips nothing and keeps source-truth semantics (dropped-token
   * deletion, every token due). It defers (`TokenSyncDeferredError`) before
   * any effect on the same conditions as `preparedOnly`, and also when the
   * preparation is missing, incomplete (a skipped entry, a required token
   * with no source) or no longer binds the current sources.
   */
  preparedSourceTruth?: boolean;
  /**
   * Keep the last good proxy value on an unclassified source-resolution
   * failure too, not only a transient one (still bounded by the keep-last-good
   * age). The watcher's first source-truth pass after a receipt-gated launch
   * runs detached and non-interactive, so a source that needs a prompt must
   * not delete a value the session is using. A classified definitive failure
   * (how a revocation at the source shows) still deletes, as do config-level
   * changes (source removed, fingerprint changed, token dropped from policy).
   */
  keepLastGoodOnAnyResolutionFailure?: boolean;
  /**
   * Watcher passes only. Checked before every effect (each token write and
   * removal, the persistence in `finish()`): once the watch is cancelled the
   * pass stops with `CredentialCancellationError` and dispatches nothing more.
   */
  lifetime?: CredentialLifetime;
  /**
   * Watcher passes only: the sources read before the lock. A due token takes
   * its value or its source failure from here and never resolves a source
   * under the lock; a due token with no current entry is skipped and listed
   * in `unprepared`, for the watcher to read before its next locked pass.
   */
  watchPreparation?: WatchTokenPreparation;
  /** Watcher passes only: the runtime the preparation observed, used instead of a second observation. */
  observedRuntime?: ProxyRuntime;
};

/**
 * A prepared-only sync that could not proceed without resolving a source,
 * waiting on a lock, or exceeding its time bounds. Never followed by a removal.
 */
export class TokenSyncDeferredError extends Error {
  /**
   * `preparation`: the sources read before the lock are the reason (none,
   * incomplete, expired, or no longer the current sources), so the caller
   * must read them again. `runtime`: anything else (a busy lock, a proxy that
   * is not ready, a failed write, a spent budget); the preparation still holds.
   */
  readonly deferredFor: "preparation" | "runtime";
  constructor(message: string, deferredFor: "preparation" | "runtime" = "runtime") {
    super(message);
    this.name = "TokenSyncDeferredError";
    this.deferredFor = deferredFor;
  }
}

/**
 * The credential precheck's refusal when the proxy does not run the project's
 * selected policy generation (no selection, no convergence, a runtime that is
 * not ready, or consumers that have not acknowledged it). Thrown before any
 * source read or proxy write. It is an `AdminExit`, so a caller that does not
 * handle it exits with the message as before.
 */
export class CredentialSyncNotConvergedError extends AdminExit {
  constructor(message: string) {
    super(message);
    this.name = "CredentialSyncNotConvergedError";
  }
}

/**
 * How long a receipt-gated warm launch may keep a value it did not re-read
 * from its source (sub-second launch plan Task 5, review H4). A plain
 * 1Password value uses its cache time instead (`sourceReadAges`). The watcher's
 * first source-truth pass normally re-reads within seconds of the launch; this
 * bound keeps a lost watcher from stretching that to the proxy's lifetime.
 */
export const WARM_TOKEN_SOURCE_READ_MAX_AGE_MS = 15 * 60 * 1000;
export type EffectiveTokenRefresh =
  | { mode: "manual" }
  | { mode: "explicit"; seconds: number; sourceName?: string; ttlSeconds?: number }
  | { mode: "derived"; seconds: number; sourceName: string; ttlSeconds: number };

type TokenDueDecision =
  | { due: true; key?: string; reason: string; sourceFingerprint?: string }
  | { due: false; key: string; nextDueAt?: number; reason: string; sourceFingerprint: string };

// Built on first use, not at import: a hidden subcommand that never touches
// admin (the VM dialer, under an empty env with no home folder) must load.
let defaultAdminStateValue: AdminState | undefined;
function defaultAdminState(): AdminState {
  defaultAdminStateValue ??= createAdminState();
  return defaultAdminStateValue;
}
// Blocking sleep for the synchronous admin flows (lock waits, readiness and
// convergence polls). One shared buffer; the value never changes, so wait
// always times out after ms.
const sleepSyncBuffer = new Int32Array(new SharedArrayBuffer(4));
function sleepSyncMs(ms: number): void {
  Atomics.wait(sleepSyncBuffer, 0, 0, ms);
}

// Test-only millisecond override, honored only under the fake-docker harness.
function fakeDockerMsOverride(value: string | undefined): number | undefined {
  if (childEnv().RUNFREE_TEST_FAKE_DOCKER === "1" && value && /^[0-9]{1,6}$/.test(value)) return Number(value);
  return undefined;
}
const adminStateStorage = new AsyncLocalStorage<AdminState>();
const CONTAINER_SECRET_DIR = "/run/runfree-proxy-secrets";
const RUNTIME_VALIDATION_MARKER_PATH = "/run/runfree-runtime-validation.json";
const PROXY_RUNTIME_USER = "1001:1001";
const SERVICE_AGENT_ENV_NAMES = new Set(serviceAgentEnvNames(SERVICES));

export function currentAdminState(): AdminState {
  return adminStateStorage.getStore() ?? defaultAdminState();
}

export function projectRoot(): string {
  return currentAdminState().projectRoot;
}

export function policyPath(): string {
  return currentAdminState().policyPath;
}

function projectId(): string {
  return currentAdminState().projectId;
}

function tokenConfigPath(): string {
  return currentAdminState().tokenConfigPath;
}

export function sourceConfigPath(): string {
  return currentAdminState().sourceConfigPath;
}

function credentialDefaultsPath(): string {
  return currentAdminState().credentialDefaultsPath;
}

/** The host-wide cache time, or undefined when no defaults file exists. An invalid file refuses. */
export function loadHostCacheDefault(): number | undefined {
  try {
    const raw = readJsonFile<unknown>(credentialDefaultsPath(), undefined);
    return raw === undefined ? undefined : parseCredentialDefaults(raw);
  } catch (error) {
    die(`${credentialDefaultsPath()}: ${error instanceof Error ? error.message : String(error)}\nfix: runfree credential defaults --cache-for 24h`);
  }
}

/** Never reads the old file, so it also repairs an invalid one. Refuses a symlink, hard link or special file. */
export function saveHostCacheDefault(seconds: number): void {
  assertCacheForSeconds(seconds, "--cache-for");
  const directory = path.dirname(credentialDefaultsPath());
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  safeReplaceProjectFile(directory, credentialDefaultsPath(), `${JSON.stringify({ cacheForSeconds: seconds }, null, 2)}\n`, 0o600);
}

export function assertCacheForSeconds(seconds: number, label: string): void {
  if (!isCacheForSeconds(seconds)) die(`${label} must be ${CACHE_FOR_RANGE}`);
}

/** A `--cache-for` value: a duration of at most 30d, or 0 to turn the cache off. */
export function parseCacheFor(value: string): number {
  if (/^0[smhd]?$/.test(value.trim())) return 0;
  const seconds = parseDurationSeconds(value, "--cache-for");
  if (!isCacheForSeconds(seconds)) die("--cache-for must be at most 30d (0 turns the cache off)");
  return seconds;
}

function agentEnvPath(): string {
  return currentAdminState().agentEnvPath;
}

export function stateDir(): string {
  return currentAdminState().stateDir;
}

function syncStatusPath(): string {
  return currentAdminState().syncStatusPath;
}

function composeProjectNameForAdmin(): string {
  return currentAdminState().composeProjectName;
}

function validatedRuntime(): AdminState["validatedRuntime"] {
  return currentAdminState().validatedRuntime;
}

export function childEnv(): NodeJS.ProcessEnv {
  return currentAdminState().env.child;
}

function dockerChildEnv(): NodeJS.ProcessEnv {
  return currentAdminState().env.dockerClient;
}

// Refusal inside an admin action: rendered once by `runAdminAction` (or by
// `main()` if it escapes a command prologue), after any buffered warnings.
export function die(message: string): never {
  throw new AdminExit(message);
}

export function readJsonFile<T>(filePath: string, fallback: T): T {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8")) as T;
  } catch (error) {
    if (error && typeof error === "object" && "code" in error && error.code === "ENOENT") return fallback;
    throw error;
  }
}

export function writeJsonFile(filePath: string, value: unknown, mode = 0o600): void {
  if (isPathInside(projectRoot(), filePath)) {
    safeReplaceProjectFile(projectRoot(), filePath, `${JSON.stringify(value, null, 2)}\n`, mode);
    return;
  }
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(value, null, 2)}\n`, { mode });
  fs.renameSync(tmp, filePath);
  fs.chmodSync(filePath, mode);
}

function writeSafeTextFile(filePath: string, contents: string, mode: number): void {
  if (isPathInside(projectRoot(), filePath)) {
    safeReplaceProjectFile(projectRoot(), filePath, contents, mode);
    return;
  }
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const tmp = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, contents, { mode });
  fs.renameSync(tmp, filePath);
  fs.chmodSync(filePath, mode);
}

export function policyJson(value: unknown): string {
  return JSON.stringify(value, null, 2);
}


export { isRecord };

function sha256Json(value: unknown): string {
  return sha256Hex(stableJson(value));
}

export function loadPolicy(): LoadedNetworkPolicy {
  if (currentAdminState().policyAccess === "effective-read-only"
    && !currentAdminState().effectiveControlSelected) {
    die([
      "no effective policy generation is selected for this project yet",
      "start the runtime to review and select controls: runfree up",
      "inspect approval state with: runfree policy status",
    ].join("\n"));
  }
  try {
    return validateNetworkPolicy(readJsonFile<PolicyJson>(policyPath(), { hosts: [], tokens: {} }), policyPath());
  } catch (error) {
    die(error instanceof Error ? error.message : String(error));
  }
}


export function parseDurationSeconds(value: string, optionName: string): number {
  const match = /^([1-9][0-9]*)([smhd]?)$/.exec(value.trim());
  if (!match) die(`${optionName} must be a positive duration like 30s, 18m, 1h, or 150d`);
  const amount = Number(match[1]);
  const unit = match[2] || "s";
  const multiplier = unit === "d" ? 86400 : unit === "h" ? 3600 : unit === "m" ? 60 : 1;
  const seconds = amount * multiplier;
  if (!Number.isSafeInteger(seconds) || seconds <= 0) die(`${optionName} is too large`);
  return seconds;
}

export function formatDurationSeconds(seconds: number): string {
  if (seconds % 86400 === 0) return `${seconds / 86400}d`;
  if (seconds % 3600 === 0) return `${seconds / 3600}h`;
  if (seconds % 60 === 0) return `${seconds / 60}m`;
  return `${seconds}s`;
}

export function credentialRefsForHost(policy: PolicyJson, host: string): Array<{ tokenName: string; credential: CredentialPolicyJson }> {
  const refs: Array<{ tokenName: string; credential: CredentialPolicyJson }> = [];
  for (const [tokenName, tokenPolicy] of Object.entries(policy.tokens ?? {})) {
    for (const credential of tokenPolicy.credentials) {
      if (credential.host === host) refs.push({ tokenName, credential });
    }
  }
  return refs;
}

export function normalizeCliHost(input: string): string {
  try {
    return normalizeHostname(input);
  } catch (error) {
    die(error instanceof Error ? error.message : String(error));
  }
}

// A typed request-rule selection (which restriction flags the user chose):
// `--read-only`, repeatable `--method`, repeatable `--request-path-prefix` (a
// request *permission* scope, unlike the credential `--path-prefix` injection
// scope), and `--deny-git-push`. The yargs `host` command module builds this
// directly; `buildRequestRule` normalizes it into a requests entry.
export type RequestRuleInput = {
  readOnly: boolean;
  methods: string[];
  pathPrefixes: string[];
  denyGitPush: boolean;
};

export function describeRequestRules(rule: RequestPolicyJson | undefined): string {
  return describeRequestRule(rule);
}

function _rulesPermitWriteMethods(policy: PolicyJson, host: string): boolean {
  const methods = policy.requests?.[host]?.methods;
  if (!methods) return true;
  return methods.some((method) => !(READ_ONLY_METHODS as readonly string[]).includes(method));
}

// --- Host: typed intents + enforcement ----------------------------------------
//
// Enforcement re-validates intent (normalizeCliHost) and mutates policy. Per the
// intent-vs-enforcement principle, these take typed intent and know nothing about
// argv. `ensureDomainAllowed` is shared with host/token/service; the removed
// `--category`/`--note` options are excluded by the yargs grammar, so no
// option-map is threaded through.

export type DomainAddInput = {
  host: string;
  requestRule?: RequestRuleInput;
  reloadProxy: boolean;
};
export type DomainRemoveInput = { host: string; reloadProxy: boolean };
export type DomainExplainInput = { host: string };
export type DomainRulesInput = {
  host: string;
  clear: boolean;
  write?: WriteAction;
  requestRule?: RequestRuleInput;
  reloadProxy: boolean;
};
export type DomainMigrateInput = { reloadProxy: boolean };

export function ensureStateDirs(): void {
  fs.mkdirSync(path.dirname(tokenConfigPath()), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.dirname(sourceConfigPath()), { recursive: true, mode: 0o700 });
  fs.mkdirSync(stateDir(), { recursive: true, mode: 0o700 });
}

function parseBindingVia(tokenName: string, value: Record<string, unknown>): string | undefined {
  if (!Object.hasOwn(value, "via")) return undefined;
  if (typeof value.via !== "string" || !isTokenName(value.via)) die(`${tokenName}: via must be a source name`);
  return value.via;
}

/** The registry entries a binding's identity and read depend on: its named source and its connection. */
export function tokenSourceRegistryNames(source: TokenSource | undefined): string[] {
  if (!source) return [];
  const names: string[] = [];
  if (source.source === "named") names.push(source.name);
  if ((source.source === "named" || source.source === "1password") && source.via !== undefined) names.push(source.via);
  return names;
}

/** Whether a binding needs the source registry (a named source, or a `via` connection). */
export function tokenSourceReadsRegistry(source: TokenSource | undefined): boolean {
  return tokenSourceRegistryNames(source).length > 0;
}

// On disk a binding with `via` has its own source kind. A CLI from before
// `via` refuses a kind it does not know ("unsupported credential source"),
// but on "1password" or "named" it would drop `via` and read through the
// desktop app. Bindings without `via` keep their stored shape.
const STORED_VIA_KINDS = { "1password": "1password-via", named: "named-via" } as const;

function viaKindOfStoredSource(stored: string): "1password" | "named" | undefined {
  if (stored === STORED_VIA_KINDS["1password"]) return "1password";
  if (stored === STORED_VIA_KINDS.named) return "named";
  return undefined;
}

/** The on-disk form of a host binding config: see `STORED_VIA_KINDS`. */
function storedTokenSourceConfig(config: TokenSourceConfig): Record<string, unknown> {
  const stored: Record<string, unknown> = {};
  for (const [tokenName, source] of Object.entries(config)) {
    stored[tokenName] = (source.source === "1password" || source.source === "named") && source.via !== undefined
      ? { ...source, source: STORED_VIA_KINDS[source.source] }
      : source;
  }
  return stored;
}

export function parseTokenSourceConfig(raw: unknown, sourcePath: string): TokenSourceConfig {
  if (!isRecord(raw)) die(`${displayProjectPath(sourcePath)} must be a JSON object`);
  const config: TokenSourceConfig = {};
  for (const [tokenName, value] of Object.entries(raw)) {
    assertValidTokenName(tokenName);
    if (!isRecord(value) || typeof value.source !== "string") {
      die(`${tokenName}: credential source entry must be an object`);
    }
    const refresh = parseRefreshEverySeconds(tokenName, value);
    const via = parseBindingVia(tokenName, value);
    const viaKind = viaKindOfStoredSource(value.source);
    if (via !== undefined && viaKind === undefined) {
      die(`${tokenName}: via applies only to 1password-via and named-via credential sources`);
    }
    if (viaKind !== undefined && via === undefined) die(`${tokenName}: ${value.source} credential source requires via`);
    const viaField = via === undefined ? {} : { via };
    const kind = viaKind ?? value.source;
    if (kind === "env") {
      if (typeof value.env !== "string" || value.env.trim() === "") die(`${tokenName}: env credential source requires env`);
      config[tokenName] = { source: "env", env: value.env, ...refresh };
      continue;
    }
    if (kind === "1password") {
      if (typeof value.ref !== "string" || value.ref.trim() === "") die(`${tokenName}: 1password credential source requires ref`);
      config[tokenName] = { source: "1password", ref: value.ref, ...viaField, ...refresh };
      continue;
    }
    if (kind === "named") {
      if (typeof value.name !== "string" || !isTokenName(value.name)) die(`${tokenName}: named credential source requires a valid source name`);
      config[tokenName] = { source: "named", name: value.name, ...viaField, ...refresh };
      continue;
    }
    if (value.source === "file") {
      if (typeof value.path !== "string" || value.path.trim() === "") die(`${tokenName}: legacy file credential source requires path`);
      config[tokenName] = { source: "file", path: value.path, ...refresh };
      continue;
    }
    if (value.source === "cmd") {
      const command = typeof value.command === "string" ? value.command : "";
      config[tokenName] = { source: "cmd", command, ...refresh };
      continue;
    }
    die(`${tokenName}: unsupported credential source ${(value as { source: string }).source}`);
  }
  return config;
}

export function loadTokenConfig(): TokenSourceConfig {
  return parseTokenSourceConfig(readJsonFile<unknown>(tokenConfigPath(), {}), tokenConfigPath());
}

export function readAgentEnv(): Record<string, string> {
  try {
    const entries: Record<string, string> = {};
    const source = isPathInside(projectRoot(), agentEnvPath())
      ? safeReadProjectFile(projectRoot(), agentEnvPath()) ?? ""
      : fs.readFileSync(agentEnvPath(), "utf8");
    for (const line of source.split(/\r?\n/)) {
      if (line.trim() === "" || line.trimStart().startsWith("#")) continue;
      const match = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line);
      if (!match) die(`invalid agent env line in ${agentEnvPath()}: ${line}`);
      entries[match[1]] = match[2];
    }
    return entries;
  } catch (error) {
    if (error && typeof error === "object" && "code" in error && error.code === "ENOENT") return {};
    throw error;
  }
}

export function saveAgentEnv(entries: Record<string, string>): void {
  const lines = Object.entries(entries)
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([key, value]) => `${key}=${value}`);
  // Every line must read back through readAgentEnv's line regex; otherwise
  // one bad value wedges every later enable, explain, and publication.
  for (const line of lines) {
    if (!/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.test(line)) {
      die(`agent env ${line.slice(0, line.indexOf("=") === -1 ? line.length : line.indexOf("="))} cannot be written as a single line`);
    }
  }
  writeSafeTextFile(agentEnvPath(), `${lines.join("\n")}${lines.length > 0 ? "\n" : ""}`, 0o600);
}

export function ensureAgentEnvPlaceholders(envNames: string[]): { added: string[]; unchanged: string[] } {
  const entries = readAgentEnv();
  const added: string[] = [];
  const unchanged: string[] = [];

  for (const envName of envNames) {
    if (entries[envName] === RUNFREE_PLACEHOLDER_VALUE) {
      unchanged.push(envName);
      continue;
    }
    entries[envName] = RUNFREE_PLACEHOLDER_VALUE;
    added.push(envName);
  }

  if (added.length > 0) saveAgentEnv(entries);
  return { added, unchanged };
}

export function normalizeAgentEnvPlaceholders(): void {
  const entries = readAgentEnv();
  const oauthVisibleEnv = serviceHostOwnedAgentEnvValues(entries);
  let changed = false;
  const serviceEnvNames = new Set([
    ...SERVICE_AGENT_ENV_NAMES,
    ...agentEnvOwnedByUserServices(projectRoot(), childEnv()),
  ]);
  const customNames: string[] = [];
  for (const envName of Object.keys(entries)) {
    const oauthValue = oauthVisibleEnv[envName];
    if (oauthValue !== undefined) {
      if (entries[envName] !== oauthValue) {
        entries[envName] = oauthValue;
        changed = true;
      }
      continue;
    }
    if (!serviceEnvNames.has(envName)) customNames.push(envName);
    if (entries[envName] === RUNFREE_PLACEHOLDER_VALUE) continue;
    entries[envName] = RUNFREE_PLACEHOLDER_VALUE;
    changed = true;
  }
  if (changed) saveAgentEnv(entries);
  if (customNames.length > 0) {
    customNames.sort((left, right) => left.localeCompare(right));
    const currentAgentEnvPath = agentEnvPath();
    const displayAgentEnvPath = path.isAbsolute(currentAgentEnvPath) && isPathInside(projectRoot(), currentAgentEnvPath)
      ? path.relative(projectRoot(), currentAgentEnvPath)
      : currentAgentEnvPath;
    warn(`custom agent env entries in ${displayAgentEnvPath} are exposed as placeholders only: ${customNames.join(", ")}`);
  }
}

export function loadTokenStatus(): TokenSyncStatus {
  return readJsonFile<TokenSyncStatus>(syncStatusPath(), {});
}

export function saveTokenConfig(config: TokenSourceConfig): void {
  writeJsonFile(tokenConfigPath(), storedTokenSourceConfig(config), 0o600);
}

export function saveTokenStatus(status: TokenSyncStatus): void {
  writeJsonFile(syncStatusPath(), status, 0o600);
}

function parseRefreshEverySeconds(owner: string, value: Record<string, unknown>): TokenRefreshConfig {
  const config: TokenRefreshConfig = {};
  if (value.refreshEverySeconds !== undefined) {
    if (typeof value.refreshEverySeconds !== "number" || !Number.isInteger(value.refreshEverySeconds) || value.refreshEverySeconds <= 0) {
      die(`${owner}: refreshEverySeconds must be a positive integer`);
    }
    config.refreshEverySeconds = value.refreshEverySeconds;
  }
  if (value.cacheForSeconds !== undefined) {
    if (!isCacheForSeconds(value.cacheForSeconds)) die(`${owner}: cacheForSeconds must be ${CACHE_FOR_RANGE}`);
    config.cacheForSeconds = value.cacheForSeconds;
  }
  if (value.runfreeUserServiceOwner !== undefined) {
    if (typeof value.runfreeUserServiceOwner !== "string" || !isUserServiceId(value.runfreeUserServiceOwner)) {
      die(`${owner}: runfreeUserServiceOwner must be a valid user-defined service id`);
    }
    config.runfreeUserServiceOwner = value.runfreeUserServiceOwner;
  }
  return config;
}

function validateKeyValueRecord(owner: string, value: unknown): Record<string, string> {
  if (!isRecord(value)) die(`${owner} must be an object`);
  const output: Record<string, string> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (typeof entry !== "string") die(`${owner}.${key} must be a string`);
    output[key] = entry;
  }
  return output;
}

function validateJwtSource(name: string, value: Record<string, unknown>): JwtSource {
  if (value.alg !== "ES256") die(`${name}: jwt alg must be ES256`);
  if (!isRecord(value.privateKey) || value.privateKey.source !== "1password" || typeof value.privateKey.ref !== "string" || !value.privateKey.ref.startsWith("op://")) {
    die(`${name}: jwt privateKey must be a 1Password reference`);
  }
  if (typeof value.ttlSeconds !== "number" || !Number.isInteger(value.ttlSeconds) || value.ttlSeconds <= 0) {
    die(`${name}: jwt ttlSeconds must be a positive integer`);
  }
  if (typeof value.createdAt !== "string" || value.createdAt.trim() === "") die(`${name}: createdAt must be a string`);
  const headers = validateKeyValueRecord(`${name}: jwt headers`, value.headers ?? {});
  if (headers.alg !== undefined) die(`${name}: jwt header alg is reserved`);
  const claims = validateKeyValueRecord(`${name}: jwt claims`, value.claims ?? {});
  if (claims.iat !== undefined) die(`${name}: jwt claim iat is reserved`);
  if (claims.exp !== undefined) die(`${name}: jwt claim exp is reserved`);
  return {
    type: "jwt",
    alg: "ES256",
    privateKey: { source: "1password", ref: value.privateKey.ref },
    headers,
    claims,
    ttlSeconds: value.ttlSeconds,
    createdAt: value.createdAt,
  };
}

const GOOGLE_SA_REGISTRY_FIELDS = new Set(["type", "keyJson", "clientEmail", "scopes", "ttlSeconds", "createdAt"]);

// The §4.2 add-time rules again (§4.1): a hand-edited entry is held to them,
// and a mix of source shapes fails closed. No message shows a field value.
function validateGoogleServiceAccountSource(name: string, value: Record<string, unknown>): GoogleServiceAccountSource {
  for (const key of Object.keys(value)) {
    if (!GOOGLE_SA_REGISTRY_FIELDS.has(key)) die(`${name}: google-service-account has unknown field ${JSON.stringify(key)}`);
  }
  if (!isRecord(value.keyJson) || value.keyJson.source !== "1password" || typeof value.keyJson.ref !== "string" || !value.keyJson.ref.startsWith("op://")
    || Object.keys(value.keyJson).some((key) => key !== "source" && key !== "ref")) {
    die(`${name}: google-service-account keyJson must be a 1Password reference`);
  }
  if (typeof value.clientEmail !== "string" || !GOOGLE_SA_CLIENT_EMAIL_RE.test(value.clientEmail)) {
    die(`${name}: google-service-account clientEmail must be a service account email`);
  }
  const scopes = value.scopes;
  let normalizedScopes: string[] | undefined;
  if (Array.isArray(scopes) && scopes.every((scope) => typeof scope === "string")) {
    try {
      normalizedScopes = normalizeGoogleServiceAccountScopes(scopes);
    } catch {
      normalizedScopes = undefined;
    }
  }
  if (!normalizedScopes || !isDeepStrictEqual(normalizedScopes, scopes)) {
    die(`${name}: google-service-account scopes must be a sorted, unique, non-empty list of allowed scopes`);
  }
  if (typeof value.ttlSeconds !== "number") die(`${name}: google-service-account ttlSeconds must be a number`);
  const ttlSeconds = value.ttlSeconds;
  try {
    assertGoogleServiceAccountTtl(ttlSeconds);
  } catch {
    die(`${name}: google-service-account ttlSeconds must be a whole number from ${GOOGLE_SA_TTL_MIN_SECONDS} to ${GOOGLE_SA_TTL_MAX_SECONDS}`);
  }
  if (typeof value.createdAt !== "string" || value.createdAt.trim() === "") die(`${name}: createdAt must be a string`);
  return {
    type: "google-service-account",
    keyJson: { source: "1password", ref: value.keyJson.ref },
    clientEmail: value.clientEmail,
    scopes: normalizedScopes,
    ttlSeconds,
    createdAt: value.createdAt,
  };
}

const CONNECTION_REGISTRY_FIELDS = new Set(["type", "keychain", "createdAt"]);

// A hand-edited entry may only name the one Keychain item runfree itself
// would create for this source; no other field (a token above all) is allowed.
function validateOnePasswordConnectionSource(name: string, value: Record<string, unknown>): OnePasswordConnectionSource {
  for (const key of Object.keys(value)) {
    if (!CONNECTION_REGISTRY_FIELDS.has(key)) die(`${name}: 1password source has unknown field ${JSON.stringify(key)}`);
  }
  const keychain = value.keychain;
  if (!isRecord(keychain) || keychain.service !== KEYCHAIN_SERVICE || keychain.account !== name || Object.keys(keychain).length !== 2) {
    die(`${name}: 1password source keychain must be {"service":"${KEYCHAIN_SERVICE}","account":"${name}"}`);
  }
  if (typeof value.createdAt !== "string" || value.createdAt.trim() === "") die(`${name}: createdAt must be a string`);
  return { type: "1password", keychain: keychainItemForSource(name), createdAt: value.createdAt };
}

function validateSourceRegistry(raw: unknown, registryPath = sourceConfigPath()): SourceRegistry {
  if (!isRecord(raw)) die(`${displayProjectPath(registryPath)} must be a JSON object`);
  const registry: SourceRegistry = {};
  for (const [name, value] of Object.entries(raw)) {
    if (!isTokenName(name)) die(`invalid source name in registry: ${name}`);
    if (!isRecord(value) || typeof value.type !== "string") die(`${name}: source must be an object`);
    if (value.type === "jwt") {
      registry[name] = validateJwtSource(name, value);
      continue;
    }
    if (value.type === "google-service-account") {
      registry[name] = validateGoogleServiceAccountSource(name, value);
      continue;
    }
    if (value.type === "1password") {
      registry[name] = validateOnePasswordConnectionSource(name, value);
      continue;
    }
    if (value.type !== "command") die(`${name}: source must be a command, jwt, google-service-account, or 1password object`);
    if (!Array.isArray(value.argv) || value.argv.length === 0 || !value.argv.every((item) => typeof item === "string")) {
      die(`${name}: argv must be a non-empty string array`);
    }
    if (!Array.isArray(value.displayArgv) || value.displayArgv.length === 0 || !value.displayArgv.every((item) => typeof item === "string")) {
      die(`${name}: displayArgv must be a non-empty string array`);
    }
    if (typeof value.createdAt !== "string" || value.createdAt.trim() === "") die(`${name}: createdAt must be a string`);
    registry[name] = {
      type: "command",
      argv: value.argv,
      displayArgv: value.displayArgv,
      createdAt: value.createdAt,
    };
  }
  return registry;
}

export function loadSourceRegistry(): SourceRegistry {
  return validateSourceRegistry(readJsonFile<unknown>(sourceConfigPath(), {}));
}

export function assertKnownSourceName(name: string): void {
  if (!isTokenName(name)) die(`invalid source name: ${name} (must match ${TOKEN_NAME_PATTERN.source})`);
}

// Sanitized host PATH rules are shared with init-wizard helper detection in
// packages/cli/src/host-path.ts.
export function regularExecutableRealpath(candidatePath: string): string | undefined {
  return hostRegularExecutableRealpath(projectRoot(), candidatePath);
}

export function resolveHostExecutable(command: string): string | undefined {
  return hostResolveHostExecutable(projectRoot(), childEnv(), command);
}

function pathLikeSourceArgCandidates(arg: string): string[] {
  const candidates = [arg];
  const equalsIndex = arg.indexOf("=");
  if (equalsIndex > 0 && equalsIndex < arg.length - 1) candidates.push(arg.slice(equalsIndex + 1));
  return candidates.filter((candidate) => {
    return path.isAbsolute(candidate)
      || candidate.startsWith(".")
      || candidate.includes("/")
      || candidate.includes("\\");
  });
}

export function assertSourceArgumentsOutsideProject(args: string[]): void {
  for (const arg of args) {
    for (const candidate of pathLikeSourceArgCandidates(arg)) {
      const resolved = path.resolve(hostOwnedSourceCwd(), candidate);
      if (isPathInsideByRealpath(projectRoot(), resolved)) {
        throw new Error(`source command argument must not reference project-controlled path: ${arg}`);
      }
    }
  }
}

function sourceExecutionEnv(): NodeJS.ProcessEnv {
  return sanitizedHostExecutionEnv(projectRoot(), childEnv());
}

function hostOwnedSourceCwd(): string {
  fs.mkdirSync(path.dirname(sourceConfigPath()), { recursive: true, mode: 0o700 });
  return path.dirname(sourceConfigPath());
}

function commandSourceTimeoutMs(): number {
  const override = childEnv().RUNFREE_TEST_COMMAND_SOURCE_TIMEOUT_MS;
  if (childEnv().RUNFREE_TEST_FAKE_DOCKER === "1" && override && /^[1-9][0-9]{0,5}$/.test(override)) {
    return Number(override);
  }
  return 10_000;
}

function opReadTimeoutMs(): number {
  const testOverride = childEnv().RUNFREE_TEST_OP_READ_TIMEOUT_MS;
  if (childEnv().RUNFREE_TEST_FAKE_DOCKER === "1" && testOverride && /^[1-9][0-9]{0,5}$/.test(testOverride)) {
    return Number(testOverride);
  }
  const override = childEnv().RUNFREE_OP_READ_TIMEOUT_MS;
  if (override && /^[1-9][0-9]{3,5}$/.test(override)) return Number(override);
  return 60_000;
}

function sanitizedStderrFirstLine(stderr: unknown): string | undefined {
  if (typeof stderr !== "string") return undefined;
  const line = stderr.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "").split(/\r?\n/).map((entry) => entry.trim()).find(Boolean);
  if (!line) return undefined;
  const redacted = line.replace(
    /\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|[A-Za-z0-9_-]{40,})\b/g,
    "[redacted]",
  );
  return redacted.length > 200 ? `${redacted.slice(0, 200)}...` : redacted;
}

function opReadFailureMessage(stderr: unknown): string {
  const detail = sanitizedStderrFirstLine(stderr);
  return detail ? `op read failed: ${detail}` : "op read failed";
}

function opDocumentGetFailureMessage(stderr: unknown): string {
  const detail = sanitizedStderrFirstLine(stderr);
  return detail ? `op document get failed: ${detail}` : "op document get failed";
}

function adminVerbose(options: { verbose?: boolean } | undefined, message: string): void {
  if (options?.verbose) runfreeLog(`verbose: ${message}`);
}

type OnePasswordDocumentRef = {
  item: string;
  vault: string;
};

function decodeOnePasswordRefPart(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    throw new Error("1Password document references must use valid URI escaping");
  }
}

function parseOnePasswordDocumentRef(ref: string): OnePasswordDocumentRef | undefined {
  if (!ref.startsWith("op://") || ref.includes("?") || ref.includes("#")) return undefined;
  const parts = ref.slice("op://".length).split("/");
  if (parts.length !== 2 || parts.some((part) => part === "")) return undefined;
  return {
    vault: decodeOnePasswordRefPart(parts[0]),
    item: decodeOnePasswordRefPart(parts[1]),
  };
}

/**
 * What one provider run produced: an exit, or the host's own verdict on it
 * (it timed out, or could not run or overran its output bound). Shared by the
 * synchronous adapter below and the watcher's owned asynchronous reader, so
 * both classify a provider exactly the same way.
 */
export type ProviderExit = Readonly<{
  status: number | null;
  signal: NodeJS.Signals | null;
  stdout: string;
  stderr: string;
  failure?: Readonly<{ kind: "timeout" }> | Readonly<{ kind: "spawn"; message: string }>;
}>;

// Under the rerun after a signal-ended child (see `syncTokensSettlingSignals`)
// the synchronous adapters classify a signal-ended provider as before the
// cancellation contract: `status ?? 1`, so a provider's own signal still revokes.
const classifySignaledProviders = new AsyncLocalStorage<boolean>();

function providerExitFromSpawnSync(result: childProcess.SpawnSyncReturns<string>): ProviderExit {
  const errorCode = (result.error as NodeJS.ErrnoException | undefined)?.code;
  const failure = result.error
    ? errorCode === "ETIMEDOUT" ? { kind: "timeout" as const } : { kind: "spawn" as const, message: result.error.message }
    : undefined;
  const exit: ProviderExit = {
    status: result.status ?? null,
    signal: result.signal ?? null,
    stdout: typeof result.stdout === "string" ? result.stdout : "",
    stderr: typeof result.stderr === "string" ? result.stderr : "",
    ...(failure ? { failure } : {}),
  };
  // A synchronous provider that ended by a stop signal may have been ended by
  // a terminal Ctrl-C reaching the whole foreground group: never classified
  // here, where the host's own handler cannot have run yet.
  if (!exit.failure && isHostStopSignal(exit.signal) && classifySignaledProviders.getStore() !== true) {
    throw new ChildSignaledError("provider", exit.signal);
  }
  return exit;
}

/**
 * Runs a provider through the in-process test seam (`AdminState.processRunner`)
 * when one is installed, synchronously, exactly as the synchronous resolver
 * would; undefined otherwise, and the caller runs the real process.
 */
export function providerExitThroughTestSeam(
  command: string,
  args: readonly string[],
  options: Readonly<{ cwd?: string; env: NodeJS.ProcessEnv; timeoutMs: number }>,
): ProviderExit | undefined {
  if (!currentAdminState().processRunner) return undefined;
  return providerExitFromSpawnSync(adminSpawnSync(command, [...args], {
    ...(options.cwd === undefined ? {} : { cwd: options.cwd }),
    encoding: "utf8",
    env: options.env,
    maxBuffer: PROVIDER_OUTPUT_MAX_BYTES,
    shell: false,
    timeout: options.timeoutMs,
  }));
}

function readSpawnedOpOutput(result: ProviderExit, emptyMessage: string): string {
  const value = result.stdout.replace(/\r?\n$/, "");
  if (!value) {
    throw new TokenResolutionError({
      classification: "definitive",
      sourceKind: "1password",
      code: "empty-value",
      safeMessage: emptyMessage,
    });
  }
  return value;
}

// Provider adapter for `op` diagnostics: 1Password only exposes text stderr,
// so the transient/definitive mapping lives here (with exact fixture tests in
// scripts/admin-token-policy.test.ts), never in the syncTokens catch block.
// Definitive patterns win: a revocation-shaped message (item/vault not found,
// authorization denied) is fail-closed even when the same line also mentions
// signing in. Unmatched diagnostics are definitive (fail closed).
export function classifyOnePasswordFailure(stderr: unknown): "transient" | "definitive" {
  const line = sanitizedStderrFirstLine(stderr) ?? "";
  const definitive = /not found|no such|does ?n[o']t exist|nonexistent|isn'?t an? (item|vault)|is not an? (item|vault)|doesn'?t look like|invalid (secret )?reference|invalid (item|vault|field)|ambiguous|more than one|unauthorized|access denied|forbidden|does ?n[o']t have access|no vault/i;
  if (definitive.test(line)) return "definitive";
  const transient = /signed in|sign ?in|locked|biometric|authorization prompt|desktop app|time[d ]?out|connection (reset|refused|closed)|network|temporar|unavailable|deadline exceeded|i\/o timeout|session expired|no active session/i;
  if (transient.test(line)) return "transient";
  return "definitive";
}

function opTransportError(code: string, safeMessage: string): TokenResolutionError {
  return new TokenResolutionError({
    classification: "transient",
    sourceKind: "1password",
    code,
    safeMessage,
  });
}

function opExitError(code: string, stderr: unknown, safeMessage: string): TokenResolutionError {
  return new TokenResolutionError({
    classification: classifyOnePasswordFailure(stderr),
    sourceKind: "1password",
    code,
    safeMessage,
  });
}

export type OnePasswordRead = Readonly<{
  executable: string;
  ref: string;
  env: NodeJS.ProcessEnv;
  /** A host-owned directory: `op` never runs in the project checkout. */
  cwd: string;
  timeoutMs: number;
  quiet: boolean;
  /** How `op` logs in: the desktop app (may ask) or a connection's stored login. */
  login: OnePasswordLogin;
}>;

/**
 * The environment the `op` child runs with. A connection read gets only an
 * allowlisted environment plus its own login (`connectionOpEnv`): no host
 * `OP_*` session or account selection reaches it.
 */
export function opExecutionEnv(read: OnePasswordRead, token: string | undefined): NodeJS.ProcessEnv {
  if (read.login.kind === "app") return read.env;
  if (token === undefined) throw new Error("internal error: a connection read needs its login");
  return connectionOpEnv(read.env, token);
}

export const PROVIDER_OUTPUT_MAX_BYTES = 128 * 1024;

export function onePasswordReadArgs(read: OnePasswordRead): string[] {
  return ["read", read.ref];
}

export function onePasswordDocumentArgs(documentRef: OnePasswordDocumentRef): string[] {
  return ["document", "get", documentRef.item, "--vault", documentRef.vault];
}

export function announceOnePasswordRead(read: OnePasswordRead): void {
  // A connection read never asks, so it has no prompt to announce.
  if (!read.quiet && read.login.kind === "app") runfreeLog("resolving 1Password credential source (Touch ID/passphrase prompt may appear)");
}

/**
 * The first `op read` step: a value, or the document fallback to run. The
 * fallback is never entered after a read the host ended (a timeout kill) or
 * one that ended by a signal.
 */
export function onePasswordReadStep(
  read: OnePasswordRead,
  exit: ProviderExit,
): Readonly<{ kind: "value"; value: string }> | Readonly<{ kind: "document"; documentRef: OnePasswordDocumentRef }> {
  if (exit.failure?.kind === "timeout") {
    throw opTransportError("op-timeout", `op read timed out waiting for 1Password after ${Math.round(read.timeoutMs / 1000)}s; unlock 1Password or run \`op signin\` and retry`);
  }
  if (exit.failure) throw opTransportError("op-spawn-failed", `op read failed: ${exit.failure.message}`);
  if ((exit.status ?? 1) === 0) return { kind: "value", value: readSpawnedOpOutput(exit, "op read returned an empty value") };
  const documentRef = exit.signal === null ? parseOnePasswordDocumentRef(read.ref) : undefined;
  if (!documentRef) throw opExitError("op-read-failed", exit.stderr, opReadFailureMessage(exit.stderr));
  return { kind: "document", documentRef };
}

/** The `op document get` fallback's verdict, given the failed read before it. */
export function onePasswordDocumentStep(read: OnePasswordRead, readExit: ProviderExit, documentExit: ProviderExit): string {
  if (documentExit.failure?.kind === "timeout") {
    throw opTransportError("op-timeout", `op document get timed out waiting for 1Password after ${Math.round(read.timeoutMs / 1000)}s; unlock 1Password or run \`op signin\` and retry`);
  }
  if (documentExit.failure) throw opTransportError("op-spawn-failed", `op document get failed: ${documentExit.failure.message}`);
  if ((documentExit.status ?? 1) !== 0) {
    const combined = `${opReadFailureMessage(readExit.stderr)}; ${opDocumentGetFailureMessage(documentExit.stderr)}`;
    // A document fallback is transient only when both stages look transient.
    throw new TokenResolutionError({
      classification: classifyOnePasswordFailure(readExit.stderr) === "transient" && classifyOnePasswordFailure(documentExit.stderr) === "transient"
        ? "transient"
        : "definitive",
      sourceKind: "1password",
      code: "op-document-get-failed",
      safeMessage: combined,
    });
  }
  return readSpawnedOpOutput(documentExit, "op document get returned an empty value");
}

/**
 * The base environment of an `op` child. A connection read starts from the
 * sanitized host environment (no project PATH entries, no project HOME or
 * XDG roots). An app read keeps the host's `OP_*` account and session
 * selection, which the desktop app read depends on, but gets the sanitized
 * PATH too.
 */
function opBaseEnv(login: OnePasswordLogin): NodeJS.ProcessEnv {
  const sanitized = sanitizedHostExecutionEnv(projectRoot(), childEnv());
  if (login.kind === "connection") return Object.freeze(sanitized);
  const { PATH: _hostPath, ...rest } = childEnv();
  return Object.freeze(sanitized.PATH === undefined ? rest : { ...rest, PATH: sanitized.PATH });
}

function onePasswordRead(opPath: string, ref: string, options: { quiet?: boolean } = {}, login: OnePasswordLogin = APP_LOGIN): OnePasswordRead {
  return { executable: opPath, ref, env: opBaseEnv(login), cwd: hostOwnedSourceCwd(), timeoutMs: opReadTimeoutMs(), quiet: options.quiet === true, login };
}

/** Removes a connection login from `op` stderr before any classifier or message sees it. */
export function scrubOnePasswordExit(exit: ProviderExit, token: string | undefined): ProviderExit {
  return token === undefined ? exit : { ...exit, stderr: redactLogin(exit.stderr, token) };
}

/**
 * The executor-level guard of the never-ask rule: while a run holds the
 * rule, no 1Password app read and no command source starts, whoever the
 * caller is. It runs before any announcement, Keychain read, or spawn.
 * Connection reads, and the run preflight's service-account login check, do
 * not pass through it and stay allowed.
 */
export function assertProviderMayRun(kind: "1password-app" | "command"): void {
  if (!credentialInteractionForbidden()) return;
  throw new CredentialInteractionForbiddenError(
    `a run never starts a provider that may ask (${kind === "command" ? "command source" : "1Password app read"})`,
    kind === "command" ? "command" : "1password",
  );
}

function runOnePasswordReadSync(read: OnePasswordRead): string {
  if (read.login.kind === "app") assertProviderMayRun("1password-app");
  announceOnePasswordRead(read);
  // A Keychain failure throws its classified error here: `op` never runs.
  const token = read.login.kind === "connection" ? readConnectionLoginSync(read.login.sourceName, read.login.keychain) : undefined;
  const spawnOptions = {
    cwd: read.cwd,
    encoding: "utf8" as const,
    env: opExecutionEnv(read, token),
    maxBuffer: PROVIDER_OUTPUT_MAX_BYTES,
    shell: false,
    timeout: read.timeoutMs,
  };
  const readExit = scrubOnePasswordExit(providerExitFromSpawnSync(adminSpawnSync(read.executable, onePasswordReadArgs(read), spawnOptions)), token);
  const step = onePasswordReadStep(read, readExit);
  if (step.kind === "value") return step.value;
  const documentExit = scrubOnePasswordExit(providerExitFromSpawnSync(adminSpawnSync(read.executable, onePasswordDocumentArgs(step.documentRef), spawnOptions)), token);
  return onePasswordDocumentStep(read, readExit, documentExit);
}

export function readOnePasswordRef(opPath: string, ref: string, options: { quiet?: boolean } = {}, login: OnePasswordLogin = APP_LOGIN): string {
  return runOnePasswordReadSync(onePasswordRead(opPath, ref, options, login));
}

function viaError(code: string, safeMessage: string): TokenResolutionError {
  return new TokenResolutionError({ classification: "definitive", sourceKind: "named", code, safeMessage });
}

export function viaNotConnectionMessage(viaName: string): string {
  return `${viaName} is not a 1password connection source; --via names a source added with: ${remedy.credentialSourceOnePassword(viaName)}`;
}

export function viaNotSupportedMessage(sourceName: string, type: string): string {
  return `${sourceName} is a ${type} source; --via applies to 1password references and jwt or google-service-account sources`;
}

/**
 * The login a binding's `via` names. Throws a definitive
 * `TokenResolutionError` with fixed text before any spawn: an unknown name,
 * a source that is not a connection, or a host without the macOS Keychain.
 */
export function connectionLoginFor(viaName: string, registry: SourceRegistry): OnePasswordLogin {
  const source = registry[viaName];
  if (!source) throw viaError("unknown-via", `unknown source: ${viaName}`);
  if (!isConnectionSource(source)) throw viaError("via-not-connection", viaNotConnectionMessage(viaName));
  if (!keychainPlatformAvailable(childEnv())) {
    throw new TokenResolutionError({
      classification: "definitive",
      sourceKind: "keychain",
      code: "keychain-platform",
      safeMessage: "1password connection sources need the macOS login Keychain",
    });
  }
  return Object.freeze({ kind: "connection", sourceName: viaName, keychain: source.keychain });
}

export type CommandSourceInvocation = Readonly<{
  executable: string;
  args: readonly string[];
  cwd: string;
  env: NodeJS.ProcessEnv;
  timeoutMs: number;
  commandName: string;
}>;

function commandSourceError(classification: "transient" | "definitive", code: string, safeMessage: string): TokenResolutionError {
  return new TokenResolutionError({ classification, sourceKind: "command", code, safeMessage });
}

/** Everything checked before a command source runs; throws the same refusals the run would. */
export function commandSourceInvocation(source: CommandSource): CommandSourceInvocation {
  const executable = source.argv[0];
  const commandName = path.basename(executable);
  const realPath = regularExecutableRealpath(executable);
  if (!realPath || realPath !== executable) {
    throw commandSourceError("definitive", "command-missing", `${commandName} executable is missing or no longer canonical`);
  }
  assertSourceArgumentsOutsideProject(source.argv.slice(1));
  return {
    executable,
    args: source.argv.slice(1),
    cwd: hostOwnedSourceCwd(),
    env: Object.freeze(sourceExecutionEnv()),
    timeoutMs: commandSourceTimeoutMs(),
    commandName,
  };
}

/** A command source run's verdict: its value, or the classified failure. */
export function commandSourceStep(invocation: CommandSourceInvocation, exit: ProviderExit): string {
  const { commandName } = invocation;
  if (exit.failure?.kind === "timeout") throw commandSourceError("transient", "command-timeout", `command source timed out: ${commandName}`);
  if (exit.failure) throw commandSourceError("definitive", "command-spawn-failed", `command source failed: ${commandName}: ${exit.failure.message}`);
  if ((exit.status ?? 1) !== 0) {
    const stderr = sanitizedStderrFirstLine(exit.stderr);
    throw commandSourceError("definitive", "command-nonzero", `command source exited nonzero: ${commandName} status ${exit.status ?? 1}${stderr ? `: ${stderr}` : ""}`);
  }
  const value = exit.stdout.replace(/\r?\n$/, "");
  if (value === "") throw commandSourceError("definitive", "empty-value", "command source returned an empty value");
  return value;
}

export function runCommandSource(source: CommandSource): string {
  assertProviderMayRun("command");
  const invocation = commandSourceInvocation(source);
  const exit = providerExitFromSpawnSync(adminSpawnSync(invocation.executable, [...invocation.args], {
    cwd: invocation.cwd,
    encoding: "utf8",
    env: invocation.env,
    maxBuffer: PROVIDER_OUTPUT_MAX_BYTES,
    shell: false,
    timeout: invocation.timeoutMs,
  }));
  return commandSourceStep(invocation, exit);
}

function connectionSetupExit(command: string, args: string[], options: childProcess.SpawnSyncOptions): ProviderExit {
  return providerExitFromSpawnSync(adminSpawnSync(command, args, {
    encoding: "utf8",
    maxBuffer: PROVIDER_OUTPUT_MAX_BYTES,
    shell: false,
    ...options,
  }));
}

// The only way a connection login reaches `op`: the sanitized host env cut
// down to the service-account allowlist (the token, biometric unlock off, no
// host `OP_*` account or session selection), a host-owned cwd, and the read
// timeout. With that env `op` cannot fall back to the desktop app.
function connectionOpSpawnOptions(token: string): Readonly<{ cwd: string; env: NodeJS.ProcessEnv; timeout: number }> {
  return { cwd: hostOwnedSourceCwd(), env: connectionOpEnv(sanitizedHostExecutionEnv(projectRoot(), childEnv()), token), timeout: opReadTimeoutMs() };
}

function connectionCheckError(classification: "transient" | "definitive", code: string, safeMessage: string): TokenResolutionError {
  return new TokenResolutionError({ classification, sourceKind: "1password", code, safeMessage });
}

/** The code of a connection check that 1Password answered with a refusal: a new login fixes it. */
export const CONNECTION_LOGIN_REJECTED = "connection-login-rejected";

/**
 * The run preflight's check of a connection login: one `op whoami` with the
 * service account token only, so it never asks a person and is allowed while
 * a run holds the never-ask rule. Throws a classified `TokenResolutionError`
 * with fixed text or token-scrubbed `op` stderr. Code
 * `CONNECTION_LOGIN_REJECTED` means 1Password refused the login (revoked or
 * invalid token); every other code means the check could not finish (no `op`,
 * no answer, a network failure), which a new login would not fix.
 */
export function checkConnectionLoginForRun(sourceName: string, token: string): void {
  const opPath = resolveHostExecutable("op");
  if (!opPath) throw connectionCheckError("definitive", "op-missing", `source "${sourceName}": op CLI not found on sanitized host PATH`);
  const exit = scrubOnePasswordExit(connectionSetupExit(opPath, opWhoamiArgs(), connectionOpSpawnOptions(token)), token);
  if (exit.failure?.kind === "timeout") {
    throw connectionCheckError("transient", "connection-check-timeout", `1Password did not answer the login check for source "${sourceName}"`);
  }
  if (exit.failure) throw connectionCheckError("definitive", "connection-check-spawn-failed", `the login check for source "${sourceName}" could not run op`);
  if (exit.status !== 0) {
    const detail = sanitizedStderrFirstLine(exit.stderr);
    const suffix = detail ? `: ${detail}` : "";
    if (classifyOnePasswordFailure(exit.stderr) === "transient") {
      throw connectionCheckError("transient", "connection-check-unavailable", `1Password could not check the login for source "${sourceName}"${suffix}`);
    }
    throw connectionCheckError("definitive", CONNECTION_LOGIN_REJECTED, `1Password refused the login for source "${sourceName}"${suffix}`);
  }
  try {
    parseServiceAccountWhoami(exit.stdout);
  } catch {
    throw connectionCheckError("definitive", CONNECTION_LOGIN_REJECTED, `1Password did not confirm a service account login for source "${sourceName}"`);
  }
}

/**
 * Checks a service account token with 1Password before it is stored; returns
 * the vault names it can read. The token reaches only the `op` child's
 * environment; every message is fixed text or `op` stderr with the exact token
 * removed.
 */
export function verifyConnectionLogin(token: string): string[] {
  const opPath = resolveHostExecutable("op");
  if (!opPath) throw new ConnectionSetupError("op CLI not found on sanitized host PATH");
  const options = connectionOpSpawnOptions(token);
  const whoami = connectionSetupExit(opPath, opWhoamiArgs(), options);
  if (whoami.failure || whoami.status !== 0) {
    const detail = sanitizedStderrFirstLine(redactLogin(whoami.stderr, token));
    throw new ConnectionSetupError(`1Password refused the service account token${detail ? `: ${detail}` : ""}`);
  }
  parseServiceAccountWhoami(whoami.stdout);
  const vaults = connectionSetupExit(opPath, opVaultListArgs(), options);
  if (vaults.failure || vaults.status !== 0) throw new ConnectionSetupError("1Password could not list the service account's vaults");
  return parseVaultNames(vaults.stdout);
}

// A `security` call of an interactive setup command (`credential source
// 1password`, `login`, `check`, `remove`): no timeout, so Runfree waits for
// it to exit. The call can wait on a macOS dialog (an unlock, or an access
// change on an item), and killing `security` while that dialog is open can
// leave securityd asking for the Keychain in a loop. A command that waits is
// better than a wedged Keychain, so this holds without a terminal too. Runs
// and syncs never ask and keep the bounded wait of
// `connectionKeychainInvocation`.
function connectionSetupSecurityExit(args: string[], input?: string): ProviderExit {
  return connectionSetupExit(keychainExecutable(childEnv()), args, {
    env: sanitizedHostExecutionEnv(projectRoot(), childEnv()),
    ...(input === undefined ? {} : { input }),
  });
}

/**
 * Saves a connection login: deletes any item with the same name, adds the new
 * one (never `-U`, see `keychainWriteRequest`), and reads it back; the token
 * goes on stdin only. The caller checks the token with 1Password first. A
 * refused delete changes nothing. `rotation` names the source whose old login
 * a failure after the delete leaves missing: its message says so and names
 * the fix. A leftover item on a first save has no registry entry, so its
 * delete needs no notice.
 */
export function writeConnectionLogin(item: KeychainItem, token: string, rotation?: Readonly<{ sourceName: string }>): void {
  const request = keychainWriteRequest(item, token);
  assertKeychainNotLockedForSetup();
  let previous: "deleted" | "absent";
  try {
    previous = keychainDeleteStep(connectionSetupSecurityExit(keychainDeleteArgs(item)));
  } catch (error) {
    if (error instanceof ConnectionSetupError) throw new ConnectionSetupError("the macOS Keychain refused to delete the old login; nothing was changed");
    throw error;
  }
  const lost = rotation && previous === "deleted"
    ? `; the old login is already deleted, so source "${rotation.sourceName}" has no login until you run: ${remedy.credentialSourceLogin(rotation.sourceName)}`
    : "";
  const exit = connectionSetupSecurityExit(request.args, request.input);
  if (exit.failure || exit.status !== 0) throw new ConnectionSetupError(`the macOS Keychain refused to save the login${lost}`);
  // `security -i` can report success for a line it did not store whole.
  try {
    keychainWriteCheckStep(connectionSetupSecurityExit(keychainReadArgs(item)), token);
  } catch (error) {
    if (error instanceof ConnectionSetupError) throw new ConnectionSetupError(`${error.message}${lost}`);
    throw error;
  }
}

/**
 * Reads a connection login from the macOS Keychain. Throws a classified
 * `TokenResolutionError` with fixed text: a read's stdout is the login.
 * `wait: "setup"` is for an interactive setup command: no timeout (see
 * `connectionSetupSecurityExit`). Runs and syncs use the bounded default.
 */
export function readConnectionLoginSync(sourceName: string, item: KeychainItem, wait: "bounded" | "setup" = "bounded"): string {
  if (connectionKeychainLockStateSync() === "locked") throw keychainLockedError(sourceName);
  if (wait === "setup") return keychainReadStep(sourceName, connectionSetupSecurityExit(keychainReadArgs(item)));
  const invocation = connectionKeychainInvocation(item);
  const exit = connectionSetupExit(invocation.executable, [...invocation.args], { env: invocation.env, timeout: invocation.timeoutMs });
  return keychainReadStep(sourceName, exit);
}

export type KeychainInvocation = Readonly<{ executable: string; args: readonly string[]; env: NodeJS.ProcessEnv; timeoutMs: number }>;

/** The bounded `security` read of a connection login in runs and syncs, for the synchronous and the watcher's owned reader alike. */
export function connectionKeychainInvocation(item: KeychainItem): KeychainInvocation {
  return {
    executable: keychainExecutable(childEnv()),
    args: keychainReadArgs(item),
    env: Object.freeze(sanitizedHostExecutionEnv(projectRoot(), childEnv())),
    timeoutMs: KEYCHAIN_CALL_TIMEOUT_MS,
  };
}

/**
 * The lock check run before a connection login's `security` call, for the
 * synchronous and the watcher's owned reader alike; undefined when there is
 * no check to run (the test seam without a fake), which reads as unknown.
 */
export function connectionKeychainLockCheck(): KeychainInvocation | undefined {
  const executable = keychainLockCheckExecutable(childEnv());
  if (!executable) return undefined;
  return {
    executable,
    args: keychainLockCheckArgs(),
    env: Object.freeze(sanitizedHostExecutionEnv(projectRoot(), childEnv())),
    timeoutMs: KEYCHAIN_LOCK_CHECK_TIMEOUT_MS,
  };
}

function connectionKeychainLockStateSync(): KeychainLockState {
  const check = connectionKeychainLockCheck();
  if (!check) return "unknown";
  return keychainLockStateFromExit(connectionSetupExit(check.executable, [...check.args], { env: check.env, timeout: check.timeoutMs }));
}

function assertKeychainNotLockedForSetup(): void {
  if (connectionKeychainLockStateSync() === "locked") throw new ConnectionSetupError(KEYCHAIN_LOCKED_SETUP_MESSAGE);
}

/** Deletes a connection login; an item that is already gone counts as done. Waits for `security`. */
export function deleteConnectionLogin(item: KeychainItem): "deleted" | "absent" {
  assertKeychainNotLockedForSetup();
  return keychainDeleteStep(connectionSetupSecurityExit(keychainDeleteArgs(item)));
}

/** A refusal before `op` runs. Its message is fixed text, never a value read. */
class SecretRefReadPrecheckError extends Error {}

function jwtPrivateKeyRead(
  ref: SecretRef,
  options: { quiet?: boolean; verbose?: boolean } = {},
  label = "JWT private key",
  login: OnePasswordLogin = APP_LOGIN,
): OnePasswordRead {
  if (ref.source !== "1password") throw new SecretRefReadPrecheckError("unsupported secret reference");
  if (!ref.ref.startsWith("op://")) throw new SecretRefReadPrecheckError("1Password references must start with op://");
  const opPath = resolveHostExecutable("op");
  if (!opPath) throw new SecretRefReadPrecheckError("op CLI not found on sanitized host PATH");
  adminVerbose(options, `reading ${label} from 1Password`);
  return onePasswordRead(opPath, ref.ref, options, login);
}

function readSecretRef(ref: SecretRef, options: { quiet?: boolean; verbose?: boolean } = {}): string {
  return runOnePasswordReadSync(jwtPrivateKeyRead(ref, options));
}

function base64UrlJson(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function jwtSourceFingerprint(source: JwtSource): string {
  return crypto.createHash("sha256").update(policyJson({
    alg: source.alg,
    privateKey: source.privateKey,
    headers: source.headers,
    claims: source.claims,
    ttlSeconds: source.ttlSeconds,
  })).digest("hex");
}

function googleServiceAccountSourceFingerprint(source: GoogleServiceAccountSource): string {
  return crypto.createHash("sha256").update(policyJson({
    type: source.type,
    keyJson: source.keyJson,
    clientEmail: source.clientEmail,
    scopes: source.scopes,
    ttlSeconds: source.ttlSeconds,
  })).digest("hex");
}

/** A cached signing key for this exact JWT source, if the watcher holds one. */
function cachedJwtSigningKey(source: JwtSource, options: TokenResolutionOptions & { sourceName?: string }): crypto.KeyObject | undefined {
  const cache = options.sourceSecretCache;
  if (!cache || !options.sourceName) return undefined;
  const cached = cache.jwtPrivateKeys.get(options.sourceName);
  // The kind check keeps a service-account key from ever signing a JWT source.
  if (cached?.kind !== "jwt" || cached.fingerprint !== jwtSourceFingerprint(source)) return undefined;
  adminVerbose(options, `using cached JWT private key for source ${options.sourceName}`);
  return cached.key;
}

/** The signing key from a freshly read PEM, cached in watcher memory when caching is on. */
export function jwtSigningKeyFromPem(source: JwtSource, privateKeyPem: string, options: TokenResolutionOptions & { sourceName?: string }): string | crypto.KeyObject {
  const cache = options.sourceSecretCache;
  if (!cache || !options.sourceName) return privateKeyPem;
  const key = crypto.createPrivateKey(privateKeyPem);
  cache.jwtPrivateKeys.set(options.sourceName, { kind: "jwt", fingerprint: jwtSourceFingerprint(source), key });
  return key;
}

/**
 * §4.4: a cached service-account key for this exact source config, read from
 * 1Password within the binding's cache time. Past that age the entry is a
 * miss, so the watcher sees a rotated or removed key within the cache time
 * plus one ttl. A cache time of 0 never uses a cached key.
 */
function cachedGoogleServiceAccountKey(
  source: GoogleServiceAccountSource,
  options: TokenResolutionOptions & { sourceName?: string },
): Pick<GoogleServiceAccountKey, "key" | "keyId"> | undefined {
  const cache = options.sourceSecretCache;
  if (!cache || !options.sourceName) return undefined;
  const cached = cache.jwtPrivateKeys.get(options.sourceName);
  if (cached?.kind !== "google-service-account" || cached.fingerprint !== googleServiceAccountSourceFingerprint(source)) return undefined;
  if (!isWithinAge(tokenSyncWatchNowMs() - cached.readAt, options.signingKeyCacheMs)) return undefined;
  adminVerbose(options, `using cached service account key for source ${options.sourceName}`);
  return { key: cached.key, keyId: cached.keyId };
}

/**
 * §4.3 steps 2-3 against the pinned client_email, then the §4.4 cache update:
 * the same `private_key_id` keeps the cached key and resets its age; a new
 * one replaces it. Throws GoogleServiceAccountKeyError; callers run it inside
 * the catch-all.
 */
export function googleServiceAccountKeyFromJson(
  source: GoogleServiceAccountSource,
  keyJsonText: string,
  options: TokenResolutionOptions & { sourceName?: string },
): GoogleServiceAccountKey {
  const parsed = parseGoogleServiceAccountKeyJson(keyJsonText, source.clientEmail);
  const cache = options.sourceSecretCache;
  if (!cache || !options.sourceName) return parsed;
  const fingerprint = googleServiceAccountSourceFingerprint(source);
  const readAt = tokenSyncWatchNowMs();
  const cached = cache.jwtPrivateKeys.get(options.sourceName);
  if (cached?.kind === "google-service-account" && cached.fingerprint === fingerprint && cached.keyId === parsed.keyId) {
    cache.jwtPrivateKeys.set(options.sourceName, { ...cached, readAt });
    return { ...parsed, key: cached.key };
  }
  cache.jwtPrivateKeys.set(options.sourceName, { kind: "google-service-account", fingerprint, key: parsed.key, keyId: parsed.keyId, readAt });
  return parsed;
}

/**
 * The 1Password read stage of a service-account signature (review L6): a
 * classified `op` failure keeps its own safe message, a precheck refusal its
 * fixed text, and anything else a fixed read message. No key JSON exists yet
 * at this stage, and no other error's text is read.
 */
function keyJsonReadFailure(error: unknown): TokenResolutionError {
  if (error instanceof TokenResolutionError) return error;
  const precheck = error instanceof SecretRefReadPrecheckError;
  return new TokenResolutionError({
    classification: "definitive",
    sourceKind: "1password",
    code: precheck ? "op-read-precheck" : "op-read-unexpected",
    safeMessage: precheck ? error.message : "1Password read of the service account key JSON failed",
  });
}

export type GoogleServiceAccountPlan = Extract<CredentialReadPlan, { kind: "google-service-account" }>;

/**
 * The §4.3 catch-all (review M4), shared by the synchronous and the watcher
 * executors: from the key JSON parse to the signature every failure is a
 * definitive TokenResolutionError with a fixed message. The 1Password read
 * ran before this call and keeps its own classification. `keyJsonText` is
 * undefined when the plan holds a cached key.
 */
export function googleServiceAccountStep(plan: GoogleServiceAccountPlan, keyJsonText: string | undefined): string {
  try {
    const key = keyJsonText === undefined
      ? cachedPlanKey(plan)
      : googleServiceAccountKeyFromJson(plan.source, keyJsonText, plan.options);
    return signGoogleServiceAccountJwt(plan.source, key, Math.floor(tokenSyncWatchNowMs() / 1000));
  } catch (error) {
    throw googleServiceAccountFailure(error, plan.options.sourceName);
  }
}

function cachedPlanKey(plan: GoogleServiceAccountPlan): Pick<GoogleServiceAccountKey, "key" | "keyId"> {
  if (plan.signingKey.kind !== "cached") throw new Error("service account plan has no cached key");
  return { key: plan.signingKey.key, keyId: plan.signingKey.keyId };
}

/**
 * Reads the key JSON from 1Password synchronously and signs one JWT. `pin` is
 * the pinned client_email, or undefined at first add (§4.2), when the key
 * JSON's own client_email is returned to be pinned. Never touches the cache.
 * A 1Password read failure keeps its own classification; everything after it
 * goes through the catch-all.
 */
export function signGoogleServiceAccountSource(
  source: Pick<GoogleServiceAccountSource, "keyJson" | "scopes" | "ttlSeconds">,
  options: TokenResolutionOptions & { sourceName?: string; pin: string | undefined },
): { jwt: string; clientEmail: string } {
  let keyJsonText: string;
  try {
    keyJsonText = runOnePasswordReadSync(jwtPrivateKeyRead(source.keyJson, options, "service account key JSON"));
  } catch (error) {
    throw keyJsonReadFailure(error);
  }
  try {
    const key = parseGoogleServiceAccountKeyJson(keyJsonText, options.pin);
    const jwt = signGoogleServiceAccountJwt({ ...source, clientEmail: key.clientEmail }, key, Math.floor(tokenSyncWatchNowMs() / 1000));
    return { jwt, clientEmail: key.clientEmail };
  } catch (error) {
    throw googleServiceAccountFailure(error, options.sourceName);
  }
}

function jwtSigningKey(source: JwtSource, options: TokenResolutionOptions & { sourceName?: string } = {}): string | crypto.KeyObject {
  return cachedJwtSigningKey(source, options) ?? jwtSigningKeyFromPem(source, readSecretRef(source.privateKey, options), options);
}

export function signJwtSource(source: JwtSource, options: TokenResolutionOptions & { sourceName?: string } = {}): string {
  return signJwtWithKey(source, jwtSigningKey(source, options));
}

export function signJwtWithKey(source: JwtSource, privateKey: string | crypto.KeyObject): string {
  const now = Math.floor(tokenSyncWatchNowMs() / 1000);
  const header = {
    typ: "JWT",
    ...source.headers,
    alg: source.alg,
  };
  const payload = {
    ...source.claims,
    iat: now,
    exp: now + source.ttlSeconds,
  };
  const signingInput = `${base64UrlJson(header)}.${base64UrlJson(payload)}`;
  const signingInputBuffer = Buffer.from(signingInput);
  const signature = typeof privateKey === "string"
    ? crypto.sign("sha256", signingInputBuffer, { key: privateKey, dsaEncoding: "ieee-p1363" })
    : crypto.sign("sha256", signingInputBuffer, { key: privateKey, dsaEncoding: "ieee-p1363" });
  if (signature.length !== 64) throw new Error("ES256 signing did not produce a 64-byte signature");
  return `${signingInput}.${signature.toString("base64url")}`;
}

/**
 * One source read, decided up to the point a provider would run. The
 * synchronous resolver and the watcher's owned asynchronous reader both
 * execute it, so the prechecks and their refusals are the same in both.
 * `failure` holds a refusal decided without running anything (rethrown as
 * is, so its classification is unchanged); `value` a value that needed no
 * provider (a host environment source).
 */
export type CredentialReadPlan =
  | Readonly<{ kind: "value"; value: string }>
  | Readonly<{ kind: "failure"; error: unknown }>
  | Readonly<{ kind: "1password"; read: OnePasswordRead }>
  | Readonly<{ kind: "command"; invocation: CommandSourceInvocation }>
  | Readonly<{
    kind: "jwt";
    source: JwtSource;
    options: TokenResolutionOptions & { sourceName?: string };
    signingKey: Readonly<{ kind: "cached"; key: crypto.KeyObject }> | Readonly<{ kind: "read"; read: OnePasswordRead }>;
  }>
  | Readonly<{
    kind: "google-service-account";
    source: GoogleServiceAccountSource;
    options: TokenResolutionOptions & { sourceName?: string };
    signingKey: Readonly<{ kind: "cached"; key: crypto.KeyObject; keyId: string }> | Readonly<{ kind: "read"; read: OnePasswordRead }>;
  }>;

function planStep(build: () => CredentialReadPlan): CredentialReadPlan {
  try {
    return build();
  } catch (error) {
    return { kind: "failure", error };
  }
}

// `login` is the binding's `via` connection (resolved by the caller), or the
// app; it selects how a jwt or google-service-account key is read.
function namedSourceReadPlan(
  source: NamedSource,
  options: TokenResolutionOptions & { sourceName?: string },
  login: OnePasswordLogin = APP_LOGIN,
): CredentialReadPlan {
  switch (source.type) {
    case "command":
      return planStep(() => ({ kind: "command", invocation: commandSourceInvocation(source) }));
    case "jwt": {
      const cachedKey = cachedJwtSigningKey(source, options);
      if (cachedKey) return { kind: "jwt", source, options, signingKey: { kind: "cached", key: cachedKey } };
      return planStep(() => ({ kind: "jwt", source, options, signingKey: { kind: "read", read: jwtPrivateKeyRead(source.privateKey, options, undefined, login) } }));
    }
    case "google-service-account": {
      const cached = cachedGoogleServiceAccountKey(source, options);
      if (cached) return { kind: "google-service-account", source, options, signingKey: { kind: "cached", key: cached.key, keyId: cached.keyId } };
      return planStep(() => ({
        kind: "google-service-account",
        source,
        options,
        signingKey: { kind: "read", read: jwtPrivateKeyRead(source.keyJson, options, "service account key JSON", login) },
      }));
    }
    case "1password":
      // A connection reads references; it has no value of its own.
      return {
        kind: "failure",
        error: new TokenResolutionError({
          classification: "definitive",
          sourceKind: "named",
          code: "connection-not-value",
          safeMessage: connectionNotValueMessage(options.sourceName ?? "source"),
        }),
      };
    default: {
      const unknownSource: never = source;
      throw new Error(`unsupported named source type: ${String((unknownSource as { type?: unknown }).type)}`);
    }
  }
}

function semanticNamedSource(sourceName: string, registry: SourceRegistry | undefined): unknown {
  const source = registry?.[sourceName];
  if (!source) throw new Error(`unknown source: ${sourceName}`);
  switch (source.type) {
    case "command":
      return {
        type: "command",
        argv: source.argv,
        displayArgv: source.displayArgv,
      };
    case "jwt":
      return {
        type: "jwt",
        alg: source.alg,
        privateKey: source.privateKey,
        headers: source.headers,
        claims: source.claims,
        ttlSeconds: source.ttlSeconds,
      };
    case "google-service-account":
      // A change to only the scopes or only the reference changes the
      // token's fingerprint, so its receipt no longer proves the held value.
      return {
        type: "google-service-account",
        keyJson: source.keyJson,
        clientEmail: source.clientEmail,
        scopes: source.scopes,
        ttlSeconds: source.ttlSeconds,
      };
    case "1password":
      // The Keychain item only: a login rotation never changes a fingerprint.
      return { type: "1password", keychain: source.keychain };
    default: {
      const unknownSource: never = source;
      throw new Error(`unsupported named source type: ${String((unknownSource as { type?: unknown }).type)}`);
    }
  }
}

// `cacheForSeconds` is left out on purpose: a new cache time applies to the
// value already held and must not void its receipt.
export function tokenSourceFingerprint(source: TokenSource, registry: SourceRegistry | undefined): string {
  const base = {
    refreshEverySeconds: source.refreshEverySeconds,
    runfreeUserServiceOwner: source.runfreeUserServiceOwner,
    source: source.source,
  };
  if (source.source === "env") return sha256Json({ ...base, env: source.env });
  // The connection's semantic identity (type and Keychain item), never its
  // login: a rotation keeps receipts valid, a replaced connection does not.
  // Keys appear only when `via` is set, so other fingerprints are unchanged.
  const via = (source.source === "1password" || source.source === "named") && source.via !== undefined
    ? { via: source.via, viaSource: semanticNamedSource(source.via, registry) }
    : {};
  if (source.source === "1password") return sha256Json({ ...base, ref: source.ref, ...via });
  if (source.source === "named") {
    return sha256Json({
      ...base,
      name: source.name,
      namedSource: semanticNamedSource(source.name, registry),
      ...via,
    });
  }
  if (source.source === "cmd") return sha256Json({ ...base, command: source.command });
  return sha256Json({ ...base, path: source.path });
}

export function assertValidTokenName(name: string): void {
  if (!isTokenName(name)) die(`invalid credential name: ${name} (must match ${TOKEN_NAME_PATTERN.source})`);
}

export function assertNotReservedUserTokenName(name: string, command: string): void {
  if (!name.startsWith(USER_SERVICE_PREFIX)) return;
  die(`runfree ${command} cannot mutate reserved user-service token ${name}; use runfree service enable ${name} or runfree service disable ${name}`);
}

export function tokenSourceUserServiceOwner(source: TokenSource | undefined): string | undefined {
  return source?.runfreeUserServiceOwner;
}

export function isUserServiceOwnedTokenSource(source: TokenSource | undefined, id: string): boolean {
  return tokenSourceUserServiceOwner(source) === id;
}

// Typed credential fields (the --header/--scheme/--path-prefix shape), shared by
// token add/link and host add. `host` is already normalized by the caller.
export type CredentialFieldsInput = { host?: string; header?: string; scheme?: string; pathPrefix?: string };

export { describeCredential, describeCredentialScope } from "./credential-describe.ts";

function childEnvForCommand(command: string): NodeJS.ProcessEnv {
  return command === "docker" ? dockerChildEnv() : childEnv();
}

const adminLifecycleDeadline = new AsyncLocalStorage<number>();
// A per-call bound for a sync that runs while the project lifecycle lock is
// held (the receipt-gated warm-launch sync): each child process gets at most
// this long, and a timed-out call is a failed observation, never a success.
// With a total, the whole sync is bounded too: past it the next child process
// is not started and the sync defers (`TokenSyncDeferredError`).
const adminCallTimeoutMs = new AsyncLocalStorage<Readonly<{ callMs: number; deadline?: number }>>();

/**
 * Runs `action` with every admin child process bounded to `timeoutMs`, and,
 * with `totalMs`, every child bounded by what is left of that total.
 */
export function withAdminCallTimeout<T>(timeoutMs: number, action: () => T, totalMs?: number): T {
  return adminCallTimeoutMs.run(
    { callMs: timeoutMs, ...(totalMs === undefined ? {} : { deadline: performance.now() + totalMs }) },
    action,
  );
}

function adminSpawnSync(
  command: string,
  args: string[],
  callerOptions: childProcess.SpawnSyncOptions = {},
): childProcess.SpawnSyncReturns<string> {
  const options = headlessTerminalModeActive() ? headlessCallOptions(command, args, callerOptions) ?? callerOptions : callerOptions;
  const deadline = adminLifecycleDeadline.getStore();
  const remaining = deadline === undefined ? undefined : deadline - performance.now();
  if (remaining !== undefined && remaining <= 0) throw new Error("proxy reload lifecycle budget ended; sessions were preserved; retry runtime reload-policy --force");
  const deadlineBounded = remaining === undefined ? options : { ...options, timeout: Math.max(1, Math.floor(Math.min(options.timeout || remaining, remaining))) };
  const callBound = adminCallTimeoutMs.getStore();
  let callLimit = callBound?.callMs;
  // Whether the sync's total, not the per-call limit, bounds this call.
  let boundByTotal = false;
  if (callBound?.deadline !== undefined) {
    const left = callBound.deadline - performance.now();
    if (left <= 0) throw new TokenSyncDeferredError("the locked credential sync used its time budget");
    boundByTotal = left < callBound.callMs;
    callLimit = Math.min(callLimit as number, left);
  }
  const bounded = callLimit === undefined
    ? deadlineBounded
    : { ...deadlineBounded, timeout: Math.max(1, Math.floor(Math.min(deadlineBounded.timeout || callLimit, callLimit))) };
  const result = currentAdminState().processRunner?.(command, args, bounded)
    ?? spawnSyncLinked(command, args, bounded);
  if (deadline !== undefined && performance.now() >= deadline) throw new Error("proxy reload lifecycle budget ended; sessions were preserved; retry runtime reload-policy --force");
  // A call the total cut short says nothing about what it observed: a
  // timed-out docker inspect must defer like the check above, never read as a
  // runtime that failed validation. The unlocked order observes again. The
  // timeout flag, not the clock: a rounded kill can land just before the total.
  if (boundByTotal && (result.error as NodeJS.ErrnoException | undefined)?.code === "ETIMEDOUT") {
    throw new TokenSyncDeferredError("the locked credential sync used its time budget");
  }
  return result;
}

function commandExists(command: string): boolean {
  const [shell, args] = commandExistsArgv(command);
  const result = adminSpawnSync(shell, args, {
    stdio: "ignore",
    env: childEnvForCommand(command),
  });
  return result.status === 0;
}

export function runCapture(command: string, args: string[], options: childProcess.SpawnSyncOptions = {}): CaptureResult {
  const result = adminSpawnSync(command, args, {
    encoding: "utf8",
    env: childEnvForCommand(command),
    ...options,
  });
  return {
    ...failClosedSpawnStatus(result),
    stdout: typeof result.stdout === "string" ? result.stdout : "",
    stderr: typeof result.stderr === "string" ? result.stderr : "",
  };
}

// The Docker client admin enforcement builds every docker argv through. Its
// IO is admin's own runner (`runCapture`), which keeps the lifecycle
// deadline, the per-call time bounds, the `processRunner` test seam, and the
// Docker-specific env `childEnvForCommand` selects — never runtime IO, never
// a raw spawnSync.
export function adminDockerClient(): DockerClient {
  return createDockerClient({ capture: runCapture });
}

// A stored 1Password reference is host-written text that is only checked for
// its `op://` prefix. Replace terminal control bytes and bidirectional
// overrides so printing it cannot rewrite or reorder the terminal.
export function printableSecretRef(ref: string): string {
  return ref.replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/gu, "?");
}

export type DescribeSourceOptions = { showRefs?: boolean };

export function describeSource(source: TokenSource | undefined, options: DescribeSourceOptions = {}): string {
  if (!source) return "unconfigured";
  if (source.source === "env") return `env ${source.env}`;
  const via = (source.source === "1password" || source.source === "named") && source.via !== undefined ? ` via ${source.via}` : "";
  if (source.source === "1password") return `1password${options.showRefs ? ` ${printableSecretRef(source.ref)}` : ""}${via}`;
  if (source.source === "named") return `source ${source.name}${via}`;
  if (source.source === "cmd") return "legacy command (unsupported)";
  return "legacy local-file (unsupported)";
}

export function displayProjectPath(filePath: string): string {
  const relative = path.relative(projectRoot(), filePath);
  if (relative && !relative.startsWith("..") && !path.isAbsolute(relative)) return relative;
  return filePath;
}

export function suggestedTokenEnvName(tokenName: string): string {
  return `${tokenName.toUpperCase().replaceAll("-", "_")}_TOKEN`;
}

function missingRequiredTokenSourceMessage(tokenName: string): string {
  const bindCommand = isUserServiceId(tokenName)
    ? `set ${suggestedTokenEnvName(tokenName)} in the host shell, then run: runfree service enable ${tokenName} --from-env ${suggestedTokenEnvName(tokenName)}`
    : `set ${suggestedTokenEnvName(tokenName)} in the host shell, then run: runfree credential set-source ${tokenName} --from-env ${suggestedTokenEnvName(tokenName)}`;
  return [
    "missing required credential source",
    `${displayProjectPath(policyPath())} declares tokens.${tokenName}`,
    `${displayProjectPath(tokenConfigPath())} has no ${tokenName} entry`,
    bindCommand,
    `override only if anonymous access is intended: set tokens.${tokenName}.allowAnonymous=true`,
  ].join("; ");
}

function commandSourceExample(tokenName: string): { command: string; name: string } {
  if (tokenName === "github") return { command: "gh auth token", name: "github-cli" };
  return { command: "<trusted-host-command>", name: "<source-name>" };
}

function commandSourceMigrationInstructions(tokenName: string, prefix: string): string {
  const example = commandSourceExample(tokenName);
  return [
    prefix,
    `run: runfree credential source add ${example.name} -- ${example.command}`,
    `then: runfree credential set-source ${tokenName} --from-source ${example.name}`,
  ].join("; ");
}

function registryForInteractionCheck(options: TokenResolutionOptions): SourceRegistry | undefined {
  if (options.sourceRegistry) return options.sourceRegistry;
  try {
    return loadSourceRegistry();
  } catch {
    return undefined;
  }
}

function credentialOwnerForMessage(tokenName: string): CredentialOwner | undefined {
  try {
    return credentialOwner(tokenName);
  } catch {
    return undefined;
  }
}

/**
 * The plan-level guard of the never-ask rule: while a run holds it, a binding
 * that may ask fails here with its own refusal and fix, before the signing-key
 * cache is consulted (a run's answer never depends on cache state) and before
 * any provider. Undefined when the read may go on.
 */
function interactionForbiddenPlan(tokenName: string, source: TokenSource, options: TokenResolutionOptions): CredentialReadPlan | undefined {
  if (!credentialInteractionForbidden()) return undefined;
  const registry = tokenSourceReadsRegistry(source) || source.source === "1password" ? registryForInteractionCheck(options) : undefined;
  const verdict = unattendedReadVerdict(source, registry);
  if (verdict.kind === "never-asks") return undefined;
  const message = unattendedRefusalLines({
    tokenName,
    source,
    reason: verdict.reason,
    owner: credentialOwnerForMessage(tokenName),
    connections: connectionSourceNames(registry),
  }).join("\n");
  return { kind: "failure", error: new CredentialInteractionForbiddenError(message, verdict.reason === "command" ? "command" : source.source === "named" ? "named" : "1password") };
}

/** Decides one source read up to the provider run (see `CredentialReadPlan`). */
export function credentialReadPlan(tokenName: string, source: TokenSource, options: TokenResolutionOptions = {}): CredentialReadPlan {
  const forbidden = interactionForbiddenPlan(tokenName, source, options);
  if (forbidden) return forbidden;
  if (source.source === "env") {
    adminVerbose(options, `${tokenName}: reading host environment source ${source.env}`);
    const value = childEnv()[source.env];
    if (!value) {
      return {
        kind: "failure",
        error: new TokenResolutionError({
          classification: "definitive",
          sourceKind: "env",
          code: "env-unset",
          safeMessage: `${source.env} is unset or empty`,
        }),
      };
    }
    return { kind: "value", value };
  }

  if (source.source === "1password") {
    if (!source.ref.startsWith("op://")) {
      return {
        kind: "failure",
        error: new TokenResolutionError({
          classification: "definitive",
          sourceKind: "1password",
          code: "invalid-reference",
          safeMessage: "1Password references must start with op://",
        }),
      };
    }
    const opPath = resolveHostExecutable("op");
    if (!opPath) {
      // The op binary disappearing from PATH is a host-tooling problem, not a
      // revocation gesture: the vault item may be untouched.
      return {
        kind: "failure",
        error: new TokenResolutionError({
          classification: "transient",
          sourceKind: "1password",
          code: "op-unavailable",
          safeMessage: "op CLI not found on sanitized host PATH",
        }),
      };
    }
    return planStep(() => {
      const login = source.via === undefined ? APP_LOGIN : connectionLoginFor(source.via, options.sourceRegistry ?? loadSourceRegistry());
      adminVerbose(options, `${tokenName}: reading 1Password source with op CLI${source.via === undefined ? "" : ` through ${source.via}`}`);
      return { kind: "1password", read: onePasswordRead(opPath, source.ref, options, login) };
    });
  }

  if (source.source === "named") {
    adminVerbose(options, `${tokenName}: reading host named source ${source.name}`);
    let registry: SourceRegistry;
    try {
      registry = options.sourceRegistry ?? loadSourceRegistry();
    } catch (error) {
      return { kind: "failure", error };
    }
    const namedSource = registry[source.name];
    if (!namedSource) {
      return {
        kind: "failure",
        error: new TokenResolutionError({
          classification: "definitive",
          sourceKind: "named",
          code: "unknown-source",
          safeMessage: `unknown source: ${source.name}`,
        }),
      };
    }
    let login: OnePasswordLogin = APP_LOGIN;
    if (source.via !== undefined) {
      if (namedSource.type === "command") {
        return { kind: "failure", error: viaError("via-not-supported", viaNotSupportedMessage(source.name, namedSource.type)) };
      }
      try {
        login = connectionLoginFor(source.via, registry);
      } catch (error) {
        return { kind: "failure", error };
      }
    }
    return namedSourceReadPlan(namedSource, { ...options, sourceName: source.name }, login);
  }

  if (source.source === "cmd") {
    return { kind: "failure", error: new Error(commandSourceMigrationInstructions(tokenName, "unsupported command credential source in token config")) };
  }

  return { kind: "failure", error: new Error("legacy local-file credential source is unsupported; reconfigure with --from-1password or --from-env") };
}

function runCredentialReadPlanSync(plan: CredentialReadPlan): string {
  switch (plan.kind) {
    case "value":
      return plan.value;
    case "failure":
      throw plan.error;
    case "1password":
      return runOnePasswordReadSync(plan.read);
    case "command": {
      assertProviderMayRun("command");
      const { invocation } = plan;
      const exit = providerExitFromSpawnSync(adminSpawnSync(invocation.executable, [...invocation.args], {
        cwd: invocation.cwd,
        encoding: "utf8",
        env: invocation.env,
        maxBuffer: PROVIDER_OUTPUT_MAX_BYTES,
        shell: false,
        timeout: invocation.timeoutMs,
      }));
      return commandSourceStep(invocation, exit);
    }
    case "jwt": {
      const key = plan.signingKey.kind === "cached"
        ? plan.signingKey.key
        : jwtSigningKeyFromPem(plan.source, runOnePasswordReadSync(plan.signingKey.read), plan.options);
      return signJwtWithKey(plan.source, key);
    }
    case "google-service-account": {
      const keyJsonText = plan.signingKey.kind === "read" ? runOnePasswordReadSync(plan.signingKey.read) : undefined;
      return googleServiceAccountStep(plan, keyJsonText);
    }
  }
}

function resolveTokenSource(tokenName: string, source: TokenSource, options: TokenResolutionOptions = {}): string {
  return runCredentialReadPlanSync(credentialReadPlan(tokenName, source, options));
}

/**
 * Identifies one direct 1Password resolution's context for sharing within a
 * preparation: the resolved provider executable, the exact reference
 * bytes (no alias normalization), and the login identity (the app, or one
 * connection's Keychain item; never the login itself). The rest of the account/context selection — anything
 * in the provider's environment, `OP_ACCOUNT`, a service-account token, a
 * Connect host/token — is not part of this key's bytes (nothing is hashed or
 * logged); instead the owning scope binds to one exact environment (see
 * `createCredentialPreparationScope`) and never shares across a difference
 * in it, so two different accounts can never collide on the same key.
 */
export type ProviderReadKey = Readonly<{ executable: string; ref: string; login: string }>;

/** One successful direct 1Password read, kept only long enough to share it with later destinations in the same preparation pass. */
export type SuccessfulProviderRead = Readonly<{ value: string; resolvedAt: number }>;

function providerReadKeyString(key: ProviderReadKey): string {
  // A NUL byte cannot appear in a real executable path or an op:// reference,
  // so the pair joins into one exact, collision-free string key.
  return `${key.executable}\u0000${key.ref}\u0000${key.login}`;
}

/**
 * Whether two provider environments are the identical account/context
 * selection: same keys, same values. A plain in-memory comparison, never
 * hashed or logged; used only to decide whether a read may be shared, never
 * surfaced to a caller.
 */
function sameProviderEnvironment(a: NodeJS.ProcessEnv, b: NodeJS.ProcessEnv): boolean {
  if (a === b) return true;
  const aKeys = Object.keys(a);
  if (aKeys.length !== Object.keys(b).length) return false;
  return aKeys.every((name) => a[name] === b[name]);
}

/**
 * One preparation pass's shared-read cache. A successful direct 1Password
 * read is reused for every later destination in the same pass with the
 * identical resolved executable, exact reference, and account/context
 * selection; a source failure or a cancelled read is never stored, so every
 * destination still gets its own attempt, classification, fingerprint and
 * receipt. Arbitrary named commands and JWT private-key/signing reads are
 * never shared (F01 covers direct 1Password resolution only). Create one
 * fresh scope per preparation pass — launch preparation, or one watcher
 * pass's reads before its lock — and dispose it with that pass; never share
 * or persist one across passes or module-level.
 */
export type CredentialPreparationScope = Readonly<{
  /** For a synchronous preparation pass (launch preparation). Throws exactly as the plan's own synchronous run would; a thrown failure is never cached. */
  readSync(plan: CredentialReadPlan): string;
  /** For the watcher's owned asynchronous reads. A `source-failure` or `cancelled` result is never cached. */
  read(input: CredentialReadInput, lifetime: CredentialLifetime): Promise<CredentialReadResult>;
  /** Drops every shared value this scope holds. Idempotent; call once the pass that owns the scope is done with it (success, failure, cancellation, policy drift or expiration alike). */
  dispose(): void;
}>;

export function createCredentialPreparationScope(): CredentialPreparationScope {
  // Separate caches: a synchronous preparation pass has no read-start time
  // worth keeping (its `resolved` entries have never carried one — the
  // publish step always re-stamps its own clock), so `readSync`'s cache
  // holds bare values. The watcher's `read` keeps the original `resolvedAt`
  // it shares across destinations (receipt/keep-last-good ages on it).
  const syncSuccesses = new Map<string, string>();
  const asyncSuccesses = new Map<string, SuccessfulProviderRead>();
  // Bound lazily to the first 1Password read's exact environment. A later
  // read whose environment differs in any key or value never shares: it
  // always runs its own read, uncached, rather than mixing accounts.
  let boundEnvironment: NodeJS.ProcessEnv | undefined;
  function sharedKeyFor(read: OnePasswordRead): string | undefined {
    if (boundEnvironment === undefined) boundEnvironment = read.env;
    else if (!sameProviderEnvironment(boundEnvironment, read.env)) return undefined;
    // An app read and a connection read of one reference are different
    // logins, so they never share a value.
    return providerReadKeyString({ executable: read.executable, ref: read.ref, login: loginIdentity(read.login) });
  }
  return Object.freeze({
    readSync(plan: CredentialReadPlan): string {
      if (plan.kind !== "1password") return runCredentialReadPlanSync(plan);
      const key = sharedKeyFor(plan.read);
      if (key === undefined) return runCredentialReadPlanSync(plan);
      const cached = syncSuccesses.get(key);
      if (cached !== undefined) return cached;
      const value = runCredentialReadPlanSync(plan);
      syncSuccesses.set(key, value);
      return value;
    },
    async read(input: CredentialReadInput, lifetime: CredentialLifetime): Promise<CredentialReadResult> {
      if (input.plan.kind !== "1password") return readCredentialSource(input, lifetime);
      const key = sharedKeyFor(input.plan.read);
      if (key === undefined) return readCredentialSource(input, lifetime);
      const cached = asyncSuccesses.get(key);
      if (cached) return { kind: "success", value: cached.value, resolvedAt: cached.resolvedAt };
      const result = await readCredentialSource(input, lifetime);
      if (result.kind === "success") asyncSuccesses.set(key, { value: result.value, resolvedAt: result.resolvedAt });
      return result;
    },
    dispose(): void {
      syncSuccesses.clear();
      asyncSuccesses.clear();
    },
  });
}

// A typed token-source selection (which `--from-*` the user chose), independent
// of argv. The yargs command modules build this directly via
// `credentialSourceSelectionFromArgs`.
export type TokenSourceSelection =
  | { kind: "none" }
  | { kind: "stdin" }
  | { kind: "env"; env: string }
  | { kind: "named"; name: string; via?: string }
  | { kind: "1password"; ref: string; via?: string };

/** `connectionLoginFor` for a binding command: its refusal is the command's error. */
export function selectionConnectionLogin(viaName: string, registry: SourceRegistry): OnePasswordLogin {
  assertKnownSourceName(viaName);
  try {
    return connectionLoginFor(viaName, registry);
  } catch (error) {
    if (error instanceof TokenResolutionError) die(error.safeMessage);
    throw error;
  }
}

// Enforcement: resolve a typed selection into a stored TokenSource, re-validating
// that the underlying secret actually resolves (env set, source known, op://
// readable). Flag-agnostic and shared by both front-ends. (Distinct from
// `resolveTokenSource`, which fetches a stored TokenSource's secret value.)
export function tokenSourceFromSelection(selection: TokenSourceSelection, required: boolean): TokenSource | undefined {
  switch (selection.kind) {
    case "none":
      if (required) die("plaintext local token storage is disabled; use --from-1password, --from-env, or --from-source");
      return undefined;
    case "stdin":
      return die("plaintext local token storage is disabled; use --from-1password, --from-env, or --from-source");
    case "env": {
      const value = childEnv()[selection.env];
      if (!value) die(`${selection.env} is unset or empty`);
      return { source: "env", env: selection.env };
    }
    case "named": {
      assertKnownSourceName(selection.name);
      const registry = loadSourceRegistry();
      const namedSource = registry[selection.name];
      if (!namedSource) die(`unknown source: ${selection.name}`);
      if (isConnectionSource(namedSource)) die(connectionNotValueMessage(selection.name));
      if (selection.via === undefined) return { source: "named", name: selection.name };
      // Stored without a read, as a plain --from-source: the key is read
      // through the connection at sync. Every refusal is before any write.
      if (namedSource.type === "command") die(viaNotSupportedMessage(selection.name, namedSource.type));
      selectionConnectionLogin(selection.via, registry);
      return { source: "named", name: selection.name, via: selection.via };
    }
    case "1password": {
      if (!selection.ref.startsWith("op://")) die("1Password references must start with op://");
      const login = selection.via === undefined ? APP_LOGIN : selectionConnectionLogin(selection.via, loadSourceRegistry());
      const opPath = resolveHostExecutable("op");
      if (!opPath) die("op CLI not found on sanitized host PATH");
      try {
        readOnePasswordRef(opPath, selection.ref, {}, login);
      } catch (error) {
        die(error instanceof Error ? error.message : String(error));
      }
      return selection.via === undefined ? { source: "1password", ref: selection.ref } : { source: "1password", ref: selection.ref, via: selection.via };
    }
  }
}

/**
 * The named source that signs a token with an expiry, if any: it sets the
 * derived refresh and the `--refresh-every` bound. Each source type answers
 * here explicitly, so a new type cannot fall to `manual` unnoticed.
 */
function namedSignedSource(source: TokenSource | undefined, registry?: SourceRegistry): { name: string; ttlSeconds: number } | undefined {
  if (!source || source.source !== "named") return undefined;
  const sourceRegistry = registry ?? loadSourceRegistry();
  const namedSource = sourceRegistry[source.name];
  if (!namedSource) return undefined;
  switch (namedSource.type) {
    case "command":
    case "1password":
      return undefined;
    case "jwt":
    case "google-service-account":
      return { name: source.name, ttlSeconds: namedSource.ttlSeconds };
    default: {
      const unknownSource: never = namedSource;
      throw new Error(`unsupported named source type: ${String((unknownSource as { type?: unknown }).type)}`);
    }
  }
}

/**
 * When a value from a signed source expires: the `exp` claim the host signer
 * wrote at signing time, which can be later than the read start. Undefined for
 * any other source, or when the value carries no numeric `exp`. Reads only
 * that claim; the value itself is never returned or logged.
 */
export function signedValueExpiresAt(source: TokenSource | undefined, registry: SourceRegistry | undefined, value: string): string | undefined {
  try {
    if (!namedSignedSource(source, registry)) return undefined;
    const payload = value.split(".")[1];
    if (!payload) return undefined;
    const exp: unknown = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"))?.exp;
    return typeof exp === "number" && Number.isSafeInteger(exp) && exp > 0 ? new Date(exp * 1000).toISOString() : undefined;
  } catch {
    return undefined;
  }
}

export function effectiveTokenRefresh(source: TokenSource | undefined, registry?: SourceRegistry): EffectiveTokenRefresh {
  if (!source) return { mode: "manual" };
  const signed = namedSignedSource(source, registry);
  if (source.refreshEverySeconds !== undefined) {
    return {
      mode: "explicit",
      seconds: source.refreshEverySeconds,
      sourceName: signed?.name,
      ttlSeconds: signed?.ttlSeconds,
    };
  }
  if (!signed) return { mode: "manual" };
  const seconds = signed.ttlSeconds - 60;
  if (seconds <= 0) return { mode: "manual" };
  return {
    mode: "derived",
    seconds,
    sourceName: signed.name,
    ttlSeconds: signed.ttlSeconds,
  };
}

export function assertRefreshBeforeJwtExpiry(refresh: EffectiveTokenRefresh): void {
  if (refresh.mode === "explicit" && refresh.ttlSeconds !== undefined && refresh.seconds >= refresh.ttlSeconds) {
    throw new Error(`--refresh-every must be shorter than source ttl ${formatDurationSeconds(refresh.ttlSeconds)}`);
  }
}

function clearCachedSourceSecret(source: TokenSource | undefined, cache: SourceSecretCache | undefined): void {
  if (!cache || source?.source !== "named") return;
  cache.jwtPrivateKeys.delete(source.name);
}

// Source identity plus refresh cadence and user-service ownership: the same
// comparison the binding refusal (`assertTokenSourceCanBeSaved`) uses, so a
// caller that wants to predict "would this bind be a no-op or a refusal" gets
// the enforcement's own answer rather than a display-string comparison.
export function tokenSourcesEqual(left: TokenSource | undefined, right: TokenSource | undefined): boolean {
  if (!left || !right) return left === right;
  if (left.source !== right.source) return false;
  if ((left.refreshEverySeconds ?? 0) !== (right.refreshEverySeconds ?? 0)) return false;
  // 0 (never cache) differs from absent (the host default).
  if (left.cacheForSeconds !== right.cacheForSeconds) return false;
  if (left.runfreeUserServiceOwner !== right.runfreeUserServiceOwner) return false;
  if (left.source === "env" && right.source === "env") return left.env === right.env;
  if (left.source === "1password" && right.source === "1password") return left.ref === right.ref && (left.via ?? "") === (right.via ?? "");
  if (left.source === "named" && right.source === "named") return left.name === right.name && (left.via ?? "") === (right.via ?? "");
  if (left.source === "file" && right.source === "file") return left.path === right.path;
  if (left.source === "cmd" && right.source === "cmd") return left.command === right.command;
  return false;
}

export function assertTokenSourceCanBeSaved(name: string, source: TokenSource, opts: { replaceSource: boolean }): void {
  const existing = loadTokenConfig()[name];
  if (existing && !tokenSourcesEqual(existing, source) && !opts.replaceSource) {
    die(`${name} credential source is already ${describeSource(existing)}; pass --replace-source to change it`);
  }
}

function saveTokenSourceInternal(name: string, source: TokenSource, opts: { replaceSource: boolean }): { changed: boolean } {
  ensureStateDirs();
  assertTokenSourceCanBeSaved(name, source, opts);
  const config = loadTokenConfig();
  const existing = config[name];
  if (tokenSourcesEqual(existing, source)) return { changed: false };

  config[name] = source;
  saveTokenConfig(config);
  return { changed: true };
}

export function saveTokenSource(name: string, source: TokenSource, opts: { replaceSource: boolean }): { changed: boolean } {
  assertNotReservedUserTokenName(name, "credential source commands");
  return saveTokenSourceInternal(name, source, opts);
}

export function saveUserServiceTokenSource(name: string, source: TokenSource, opts: { replaceSource: boolean }): { changed: boolean } {
  if (!isUserServiceId(name)) die(`internal error: ${name} is not a user-defined service id`);
  return saveTokenSourceInternal(name, { ...source, runfreeUserServiceOwner: name }, opts);
}

export function removeUserServiceTokenSource(name: string): boolean {
  if (!isUserServiceId(name)) die(`internal error: ${name} is not a user-defined service id`);
  const config = loadTokenConfig();
  const existing = config[name];
  if (!existing || !isUserServiceOwnedTokenSource(existing, name)) return false;
  delete config[name];
  saveTokenConfig(config);
  return true;
}

function shellSingleQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

function assertTokenFilename(name: string): void {
  assertTokenName(name);
}

// `--no-trunc` keeps this lookup on the same exact 64-hex container identity the
// runtime validation marker records; a `docker ps -q` short ID would fail the
// marker's agent/proxy identity comparison in proxyRuntimeValidationIssue.
function serviceContainerId(project: string, service: string, options: { runningOnly?: boolean } = {}): string | undefined {
  const ps = adminDockerClient().listContainers({
    all: !options.runningOnly,
    quiet: true,
    noTrunc: true,
    filters: filterValues(composeServiceContainerFilters(project, service)),
  });
  return ps.stdout.trim().split(/\s+/).filter(Boolean)[0];
}

function proxyObservationPaths(): ProxyObservationPaths {
  return {
    validationMarker: RUNTIME_VALIDATION_MARKER_PATH,
    firewallStatus: firewallStatusPath(),
    requestProxyStatus: requestProxyStatusPath(),
    secretDir: CONTAINER_SECRET_DIR,
  };
}

/**
 * A proxy runtime state and, when it is ready, the observation that proved it.
 * `timedOut`: a Docker call was cut at its time bound, so the state proves
 * nothing either way.
 */
type ProxyRuntimeObservation = Readonly<{ runtime: ProxyRuntime; observation?: CredentialObservation; timedOut?: true }>;

// The store generation must be deterministic for an unchanged container: a
// transient docker-exec failure reading the validation marker (or a failed
// StartedAt inspect, or a restart inside the observation) must fail the sync
// run without fabricating a different generation — a fabricated generation
// would spuriously invalidate receipts and flip a keep-last-good decision into
// a delete. "proxy-unreachable" makes syncTokens report and change nothing.
function proxyRuntimeFromObservation(result: CredentialObservationResult, proxyId: string): ProxyRuntimeObservation {
  if (result.kind === "refused") return { runtime: { state: "validation-required", id: proxyId, validationMessage: result.message } };
  if (result.kind !== "observed" || result.observation.storeGeneration === undefined) {
    return { runtime: { state: "proxy-unreachable", id: proxyId }, ...(result.kind === "unavailable" && result.timedOut ? { timedOut: true as const } : {}) };
  }
  const { observation } = result;
  return {
    runtime: { state: "ready", id: proxyId, storeGeneration: observation.storeGeneration, startedAt: observation.startedAt },
    observation,
  };
}

/**
 * Observes the project's proxy for a credential operation of one phase: its
 * validation, its incarnation, and, in the same root exec as the validation
 * marker, any further proxy file the caller needs (consumer
 * acknowledgements, held token names).
 */
function observeProxyRuntime(
  phase: CredentialObservationPhase,
  extraSections: readonly ProxyObservationSection[] = [],
): ProxyRuntimeObservation {
  if (runtimeBackendName() === "vm") return observeVmProxyRuntime(phase, extraSections);
  const sections: ProxyObservationSection[] = ["validation-marker", ...extraSections];
  const observe = (proxyId: string, before: string, after?: Parameters<typeof observeCredentialRuntime>[0]["after"]) => proxyRuntimeFromObservation(observeCredentialRuntime({
    phase,
    proxyId,
    sections,
    paths: proxyObservationPaths(),
    docker: adminDockerClient(),
    isTokenName,
    before,
    ...(after ? { after } : {}),
  }), proxyId);
  const prevalidatedRuntime = validatedRuntime();
  if (prevalidatedRuntime
    && prevalidatedRuntime.projectId === projectId()
    && validatedRuntimeCallbackProofMatches(prevalidatedRuntime)) {
    const validation = validatedRuntimeSecurityContractIssue(prevalidatedRuntime);
    if ("issue" in validation) {
      return { runtime: { state: "validation-required", id: prevalidatedRuntime.proxyId, validationMessage: validation.issue } };
    }
    // The component inspect that proved the container also read its
    // incarnation: the batch below must see the same one after it.
    if (!validation.startedAt) return { runtime: { state: "proxy-unreachable", id: prevalidatedRuntime.proxyId } };
    return observe(prevalidatedRuntime.proxyId, validation.startedAt);
  }
  if (!dockerAvailable()) return { runtime: { state: "docker-unavailable" } };
  const project = composeProject();
  if (!project) return { runtime: { state: "not-running" } };
  // The per-session runtime has no shared agent service; token sync validates
  // the proxy control plane, and each session is validated by admission.
  const agentId = undefined;
  const id = proxyContainerId(project);
  if (!id) return { runtime: { state: "not-running" } };
  const running = adminDockerClient().inspect([id], { format: `{{.State.Running}}\t${STARTED_AT_INSPECT_FIELD}` });
  if (running.timedOut) return { runtime: { state: "proxy-unreachable", id }, timedOut: true };
  const runningRows = running.status === 0 ? inspectOutputRows(running.stdout) : [];
  const runningRow = runningRows.length === 1 ? splitTrailingStartedAt(runningRows[0], 1) : undefined;
  if (runningRow?.head !== "true") return { runtime: { state: "not-running" } };
  if (!runningRow.startedAt) return { runtime: { state: "proxy-unreachable", id } };
  // Validation runs on the batch's marker; its own component inspect is the
  // incarnation reading after the batch.
  return observe(id, runningRow.startedAt, (observed) => {
    const validation = proxyRuntimeValidationIssue(project, id, agentId, observed.validationMarker);
    if ("issue" in validation) return { kind: "refused", message: validation.issue };
    return validation.startedAt
      ? { kind: "started", startedAt: validation.startedAt }
      : { kind: "unavailable", reason: "proxy StartedAt could not be inspected" };
  });
}

export function proxyRuntime(): ProxyRuntime {
  return observeProxyRuntime("preparation").runtime;
}

/** The VM backend's token sync reaches projectd through this CLI's bounded one-shot (plan D-3, S11). */
export function adminVmCredentialDeps(project?: Readonly<{ projectRoot: string; env?: NodeJS.ProcessEnv }>): VmCredentialDeps {
  return vmCredentialDeps({
    projectRoot: project?.projectRoot ?? projectRoot(),
    env: project === undefined ? childEnv() : { ...(project.env ?? process.env), DOCKER_CLI_HINTS: "false" },
    spawnSync: (command, args, options) => adminSpawnSync(command, [...args], options) as ReturnType<SyncSpawn>,
  });
}

/**
 * The VM backend's credential runtime (plan WP6.3 decisions): projectd's
 * `status`. The store generation is the proxy VM's boot (a fresh boot holds
 * no token); the held names are the ones projectd pushed into that boot;
 * the request proxy's confirmed generation is the consumer acknowledgement
 * (the dialer takes the allowlist first, so there is no firewall to ack).
 */
function observeVmProxyRuntime(phase: CredentialObservationPhase, extraSections: readonly ProxyObservationSection[]): ProxyRuntimeObservation {
  const observed = observeVmProxy(adminVmCredentialDeps());
  if (observed.kind === "not-running") return { runtime: { state: "not-running" } };
  if (observed.kind === "unreachable") return { runtime: { state: "proxy-unreachable" }, ...(observed.timedOut ? { timedOut: true as const } : {}) };
  const storeGeneration = `vm-boot:${observed.bootId}`;
  const runtime: ProxyRuntime = { state: "ready", id: observed.bootId, controlGeneration: observed.controlGeneration, storeGeneration, startedAt: observed.bootId };
  const observation: CredentialObservation = {
    phase,
    proxyId: observed.bootId,
    startedAt: observed.bootId,
    storeGeneration,
    ...(extraSections.includes("request-proxy-status")
      ? { requestProxyStatus: { generation: observed.controlGeneration, controlGeneration: observed.controlGeneration } }
      : {}),
    ...(extraSections.includes("held-token-names") ? { heldTokenNames: observed.tokens } : {}),
  };
  return { runtime, observation };
}

/** The observed runtime a token write or removal is bound to. */
export function credentialRuntimeTarget(id: string, runtime: ProxyRuntime): CredentialRuntimeTarget {
  return { id, ...(runtime.controlGeneration === undefined ? {} : { controlGeneration: runtime.controlGeneration }) };
}

/**
 * Re-observes the exact proxy a locked sync is acting on. The baseline's
 * incarnation is the reading before the batch, so a restart since the
 * baseline was proved cannot pass. `timedOut`: a Docker call was cut at its
 * time bound, so the reading proves nothing either way (a failed call, such
 * as one naming a container that is gone, is not this).
 */
function observeExactProxyRuntime(baseline: ProxyRuntime): Readonly<{ runtime: ProxyRuntime; timedOut: boolean }> {
  if (runtimeBackendName() === "vm") {
    const observed = observeVmProxyRuntime("locked-sync", []);
    return { runtime: observed.runtime, timedOut: observed.timedOut === true };
  }
  if (!baseline.id || !baseline.startedAt) {
    return { runtime: { state: "proxy-unreachable", ...(baseline.id ? { id: baseline.id } : {}) }, timedOut: false };
  }
  const result = observeCredentialRuntime({
    phase: "locked-sync",
    proxyId: baseline.id,
    sections: ["validation-marker"],
    paths: proxyObservationPaths(),
    docker: adminDockerClient(),
    isTokenName,
    before: baseline.startedAt,
  });
  return { runtime: proxyRuntimeFromObservation(result, baseline.id).runtime, timedOut: result.kind === "unavailable" && result.timedOut === true };
}

function runtimeStateMessage(state: ProxyRuntimeState, validationMessage?: string): string {
  if (state === "ready") return "synced to proxy tmpfs";
  if (state === "validation-required") {
    return validationMessage ?? `runtime validation required before proxy token sync; run \`${remedy.up()}\``;
  }
  if (state === "docker-unavailable") return "source verified; docker unavailable";
  if (state === "proxy-unreachable") {
    return runtimeBackendName() === "vm"
      ? "proxy VM could not be inspected over the project daemon; token store left unchanged"
      : "proxy runtime could not be inspected (docker exec failed); token store left unchanged";
  }
  return "source verified; proxy not running";
}

function validatedRuntimeCallbackProofMatches(proof: NonNullable<AdminState["validatedRuntime"]>): boolean {
  return proof.mcpOAuthCallbackTopologyVersion === 2
    && proof.mcpOAuthCallbackPort === mcpOAuthCallbackPort(projectRoot());
}

function adminProjectInfo(): ProjectInfo {
  const base = projectInfo(projectRoot(), childEnv());
  const adminState = currentAdminState();
  const adminStateDir = stateDir();
  const mountsDir = path.join(adminStateDir, "mounts");
  return {
    ...base,
    paths: {
      ...base.paths,
      ...projectControlPaths(adminStateDir),
      agentEnvPath: adminState.agentEnvPath,
      claudeConfigPath: childEnv().RUNFREE_CLAUDE_JSON ?? claudeJsonPath(adminStateDir),
      claudeMcpConfigPath: childEnv().RUNFREE_CLAUDE_MCP_CONFIG_HOST_PATH
        ?? path.join(mountsDir, "claude-mcp.json"),
      claudeDir: childEnv().RUNFREE_CLAUDE_DIR ?? path.join(adminStateDir, "claude"),
      codexDir: childEnv().RUNFREE_CODEX_HOME ?? path.join(adminStateDir, "codex"),
      gitConfigPath: childEnv().RUNFREE_GIT_CONFIG ?? path.join(adminStateDir, "gitconfig"),
      inboxDir: childEnv().RUNFREE_INBOX_DIR ?? path.join(adminStateDir, "inbox"),
      mcpOperationPolicyPath: childEnv().RUNFREE_MCP_OPERATION_POLICY_HOST_PATH
        ?? path.join(adminStateDir, "mcp-operation-policy.json"),
      mcpOAuthPolicyPath: childEnv().RUNFREE_OAUTH_POLICY_HOST_PATH
        ?? childEnv().RUNFREE_MCP_OAUTH_POLICY_HOST_PATH
        ?? path.join(adminStateDir, "oauth-mediation-policy.json"),
      policyPath: adminState.policyPath,
      projectCodexDirMaskPath: path.join(mountsDir, "project-codex-mask"),
      proxyCaCertDir: childEnv().RUNFREE_PROXY_CA_CERT_DIR ?? path.join(adminStateDir, "proxy-ca", "public"),
      proxyCaKeyDir: childEnv().RUNFREE_PROXY_CA_KEY_DIR ?? path.join(adminStateDir, "proxy-ca", "private"),
      sessionsDir: path.join(adminStateDir, "sessions"),
      stateDir: adminStateDir,
      tokenConfigPath: adminState.tokenConfigPath,
    },
  };
}

type RuntimeValidationTarget = Readonly<{ contract: RuntimeSecurityContract; plan: ActiveRuntimePlan; context: RuntimeContext }>;

// V8's JSON.parse messages quote the bytes they failed on; a cause keeps the
// text before them (our own words: a path or a field) and drops the rest.
const JSON_PARSE_DETAIL = /(?:Unexpected (?:token|end|non-whitespace)|Expected |Bad (?:control|escaped)|Unterminated string)[\s\S]*JSON/;

/**
 * A refusal cause shown to the host user and written to the watcher log. It
 * comes from our own runtime-state readers (paths, variable names), never
 * from a credential source: those are read only after the target is built.
 */
function runtimeValidationCause(error: unknown): string {
  if (error instanceof SyntaxError) return "a runtime input is not valid JSON";
  const message = (error instanceof Error ? error.message : String(error))
    .replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ");
  const jsonAt = message.search(JSON_PARSE_DETAIL);
  const own = (jsonAt >= 0 ? `${message.slice(0, jsonAt).trimEnd()} (not valid JSON)` : message).trim() || "unknown error";
  return own.length > 300 ? `${own.slice(0, 300)}...` : own;
}

/**
 * Why a Docker call on the validation path failed: its exit status (124 is
 * our own timeout) and its first stderr line, cleaned like any other cause.
 * Docker's own words only: these calls carry no credential.
 */
function dockerCallCause(call: string, result: Readonly<{ status: number; stderr: string }>): string {
  const firstLine = result.stderr.trim().split("\n", 1)[0] ?? "";
  return runtimeValidationCause(`${call} exit ${result.status}${firstLine ? `: ${firstLine}` : ""}`);
}

// A cause from our own runtime-state readers may already name its remedy
// (a damaged selection names `runfree destroy --force`, then `runfree up`).
const NAMED_REMEDY = /`runfree [^`]+`/;

function runtimeContractUncheckable(cause: string): string {
  if (NAMED_REMEDY.test(cause)) return `runtime security contract cannot be checked: ${cause}`;
  return `runtime security contract cannot be checked (${cause}); run \`${remedy.up()}\``;
}

/**
 * The runtime the credential paths validate against: the effective runtime
 * generation only (`resolveActiveRuntime`), rendered from the package
 * runtime. No generation is a refusal; `runfree up` creates one.
 */
export function currentRuntimeValidationTarget():
  | Readonly<{ ok: true; target: RuntimeValidationTarget }>
  | Readonly<{ ok: false; cause: string }> {
  try {
    const supplied = currentAdminState().runtimeContext;
    const base: RuntimeContext = supplied ?? {
      projectRoot: projectRoot(),
      project: adminProjectInfo(),
      // The package runtime is the render source. RUNFREE_RUNTIME_ROOT can
      // name a generation's materialization (a watcher inherits the launch
      // environment), which is rendered output, not a source.
      runtimeRoot: currentAdminState().packageRoot,
      env: childEnv(),
    };
    const resolved = resolveActiveRuntimeForContext(base);
    if (resolved.kind === "none") return { ok: false, cause: resolved.reason };
    const plan = activeRuntimePlanFromContext(base, resolved);
    const contract = createRuntimeSecurityContract(plan);
    if (!contract.contractHash) return { ok: false, cause: "the runtime security contract has no hash" };
    return { ok: true, target: { contract, plan, context: runtimeContextForActiveRuntime(base, resolved) } };
  } catch (error) {
    return { ok: false, cause: runtimeValidationCause(error) };
  }
}

/** A refusal, or the proved components' incarnation (undefined when Docker did not report it). */
type RuntimeValidationOutcome = Readonly<{ issue: string }> | Readonly<{ startedAt?: string }>;

const RUNTIME_CONTAINER_INSPECT_FIELDS = 11;

function liveRuntimeComponentValidationIssue(
  proof: Record<string, unknown>,
  target: RuntimeValidationTarget,
): RuntimeValidationOutcome {
  const agentId = typeof proof.agentId === "string" ? proof.agentId : undefined;
  const proxyId = typeof proof.proxyId === "string" ? proof.proxyId : undefined;
  // Shape-exact: the per-session proof binds no shared agent or retired relay
  // sidecar. A proof carrying either is stale, not merely malformed.
  if (agentId !== undefined || proof.mcpOAuthCallbackSidecarId !== undefined) {
    return { issue: `runtime component identity is stale for the per-session runtime shape; run \`${remedy.up()}\`` };
  }
  if (!proxyId) return { issue: `runtime component container identity is malformed; run \`${remedy.up()}\`` };
  const ids = [proxyId];
  // The incarnation is grouped into the component inspect: the credential
  // observation needs it, and this call already names the exact container.
  const inspect = adminDockerClient().inspect(ids, { format: `${runtimeContainerInspectFormat()}\t${STARTED_AT_INSPECT_FIELD}` });
  if (inspect.status !== 0) return { issue: `runtime component labels cannot be inspected (${dockerCallCause("docker inspect", inspect)}); run \`${remedy.up()}\`` };
  const rows = inspectOutputRows(inspect.stdout).map((line) => splitTrailingStartedAt(line, RUNTIME_CONTAINER_INSPECT_FIELDS));
  const containers = parseRuntimeContainerInspectRows(rows.map((row) => row?.head ?? "").join("\n"));
  const observedIds = new Set(containers.map((container) => container.id));
  if (rows.some((row) => row === undefined) || containers.length !== ids.length || ids.some((id) => !observedIds.has(id))) {
    return { issue: `runtime component container identities changed; run \`${remedy.up()}\`` };
  }
  if (containers.some((container) => container.running !== true)) {
    return { issue: `runtime component container is not running; run \`${remedy.up()}\`` };
  }
  const identity = {
    composeProject: target.plan.composeProjectName,
    projectId: target.plan.projectId,
  };
  // A same-generation effective selection keeps the already-proved schema-v2
  // container and image identity as current authority; the composite topology
  // label is migration evidence only and changes whenever a session-only input
  // changes, so it must not invalidate a live control plane after a roll.
  const effectiveControlPlane = readEffectiveControlPlaneV2(target.plan.paths.stateDir);
  const issue = effectiveControlPlane
      && effectiveControlPlane.manifest.generation.controlPlaneGenerationDigest
        === target.plan.generationV2.controlPlane.controlPlaneGenerationDigest
    ? effectiveControlPlaneComponentEvidenceIssue(containers, effectiveControlPlane, identity)
    : runtimeComponentEvidenceIssue(containers, target.plan.activeRuntime.manifest?.components ?? target.plan.components, {
        agent: target.plan.activeRuntime.agentImage,
        proxy: target.plan.activeRuntime.proxyImage,
      }, identity);
  if (!issue) return { startedAt: rows[0]?.startedAt };
  // `runfree up` repairs a missing container by recreating the composition, but
  // it refuses duplicated or contradictory evidence by design, so pointing
  // those at `up` would name a command that fails the same way every time.
  const remedyLine = issue.kind === "missing" ? `run \`${remedy.up()}\`` : `run \`${remedy.rebuild()}\``;
  return { issue: `${issue.message}; ${remedyLine}` };
}

function inspectById(inspects: DockerContainerInspect[] | undefined, id: string): DockerContainerInspect | undefined {
  return inspects?.find((inspect) => inspect.Id === id);
}

function contractContainer(contract: RuntimeSecurityContract, name: "agent" | "proxy"): RuntimeContainerContract | undefined {
  return contract.containers.find((container) => container.name === name);
}

function runtimeSecurityContractContainerEvidence(
  containerId: string,
  inspect: DockerContainerInspect,
  contract: RuntimeContainerContract | undefined,
): NonNullable<RuntimeSecurityContractEvidence["agent"]> {
  if (!contract) return { inspect };
  const probe = adminDockerClient().exec(containerId, ["sh", "-c", runtimeSecurityContractProbeScript(contract)]);
  if (probe.status !== 0) return { inspect };
  return {
    inspect,
    ...parseRuntimeSecurityContractProbe(probe.stdout),
  };
}

function runtimeSecurityContractEvidence(
  contract: RuntimeSecurityContract,
  agentId: string | undefined,
  proxyId: string,
): Readonly<{ evidence: RuntimeSecurityContractEvidence }> | Readonly<{ cause: string }> {
  const client = adminDockerClient();
  const evidence: RuntimeSecurityContractEvidence = {};
  const inspectIds = agentId !== undefined ? [agentId, proxyId] : [proxyId];
  const inspectResult = client.inspect(inspectIds);
  if (inspectResult.status !== 0) return { cause: dockerCallCause("docker inspect", inspectResult) };
  let parsed: unknown;
  try {
    parsed = JSON.parse(inspectResult.stdout) as unknown;
  } catch {
    return { cause: "docker inspect output is not valid JSON" };
  }
  const inspects = Array.isArray(parsed) ? parsed as DockerContainerInspect[] : undefined;
  // No shared agent to inspect in the per-session shape: its security contract
  // is proven per session by admission, not by startup evidence.
  if (agentId !== undefined) {
    const agentInspect = inspectById(inspects, agentId) ?? inspects?.[0];
    if (agentInspect) {
      evidence.agent = runtimeSecurityContractContainerEvidence(agentId, agentInspect, contractContainer(contract, "agent"));
      if (!evidence.agent.presentPaths) {
        const privateCaProbe = client.exec(agentId, ["sh", "-c", "test ! -e /ca/private/proxy-ca.key"]);
        evidence.agent.presentPaths = privateCaProbe.status === 0 ? [] : ["/ca/private/proxy-ca.key"];
      }
    }
  }
  const proxyInspect = inspectById(inspects, proxyId) ?? inspects?.[agentId !== undefined ? 1 : 0];
  if (proxyInspect) {
    evidence.proxy = runtimeSecurityContractContainerEvidence(proxyId, proxyInspect, contractContainer(contract, "proxy"));
  }
  return { evidence };
}

function runtimeSecurityContractValidationIssue(
  marker: Record<string, unknown>,
  agentId: string | undefined,
  proxyId: string,
  contract: RuntimeSecurityContract,
): string | undefined {
  if (runtimeValidationComponentsIssue(marker.components, contract.components)) {
    return `runtime validation marker is stale for runtime components; run \`${remedy.up()}\``;
  }
  if (marker.contractHash !== contract.contractHash) {
    return `runtime validation marker is stale for runtime security contract; run \`${remedy.up()}\``;
  }
  const evidence = runtimeSecurityContractEvidence(contract, agentId, proxyId);
  if ("cause" in evidence) return runtimeContractUncheckable(evidence.cause);
  const proof = validateRuntimeSecurityContractEvidence(
    contract,
    evidence.evidence,
    { requireLiveProbes: true, scope: "startup" },
  );
  if (proof.ok) return undefined;
  const issue = proof.issues[0];
  if (!issue) return `runtime security contract validation failed; run \`${remedy.up()}\``;
  return `runtime security contract validation failed (${runtimeValidationCause(`${issue.container}: ${issue.code}: ${issue.detail}`)}); run \`${remedy.up()}\``;
}

function validatedRuntimeSecurityContractIssue(proof: NonNullable<AdminState["validatedRuntime"]>): RuntimeValidationOutcome {
  if (proof.proofVersion !== 4 || typeof proof.contractHash !== "string" || proof.contractHash === "") {
    return { issue: runtimeContractUncheckable("the startup validation proof has no current contract hash") };
  }
  const resolved = currentRuntimeValidationTarget();
  if (!resolved.ok) return { issue: runtimeContractUncheckable(resolved.cause) };
  const { target } = resolved;
  if (runtimeValidationComponentsIssue(proof.components, target.contract.components)) {
    return { issue: `runtime validation marker is stale for runtime components; run \`${remedy.up()}\`` };
  }
  if (proof.contractHash !== target.contract.contractHash) {
    return { issue: `runtime validation marker is stale for runtime security contract; run \`${remedy.up()}\`` };
  }
  return liveRuntimeComponentValidationIssue(proof, target);
}

function runtimeValidationComponentsIssue(
  value: unknown,
  expected: RuntimeSecurityContract["components"],
): string | undefined {
  if (!isRecord(value)) return "malformed";
  for (const [key, expectedValue] of Object.entries(expected)) {
    if (value[key] !== expectedValue) return "mismatch";
  }
  return undefined;
}

function proxyRuntimeValidationIssue(project: string, proxyId: string, agentId: string | undefined, marker: ProxyValidationMarker | undefined): RuntimeValidationOutcome {
  if (!marker) return { issue: `runtime validation required before proxy token sync; run \`${remedy.up()}\`` };
  const parsed = marker.parsed;
  if (parsed === undefined) return { issue: `runtime validation marker is malformed; run \`${remedy.up()}\`` };
  if (!isRecord(parsed)) return { issue: `runtime validation marker is malformed; run \`${remedy.up()}\`` };
  if (parsed.proofVersion !== 4) return { issue: `runtime validation marker has stale proof version; run \`${remedy.up()}\`` };
  if (parsed.projectId !== projectId()) return { issue: `runtime validation marker belongs to another project; run \`${remedy.up()}\`` };
  // Shape-exact: the per-session marker names no agent, so one carrying an
  // agent id was written for a different runtime shape than the one running.
  if (parsed.agentId !== undefined) {
    return { issue: `runtime validation marker is stale for the per-session runtime shape; run \`${remedy.up()}\`` };
  }
  if (typeof parsed.proxyId !== "string" || parsed.proxyId === "") {
    return { issue: `runtime validation marker is malformed; run \`${remedy.up()}\`` };
  }
  if (parsed.proxyId !== proxyId) {
    return { issue: `runtime validation marker belongs to another proxy container; run \`${remedy.up()}\`` };
  }
  if (parsed.mcpOAuthCallbackTopologyVersion !== 2) {
    return { issue: `runtime validation marker is stale for MCP OAuth callback topology; run \`${remedy.up()}\`` };
  }
  if (parsed.mcpOAuthCallbackPort !== mcpOAuthCallbackPort(projectRoot())) {
    return { issue: `runtime validation marker is stale for MCP OAuth callback port; run \`${remedy.up()}\`` };
  }
  // A marker or live Compose service from the retired relay generation was
  // minted by an older binary; refuse it so the runtime revalidates.
  if (
    serviceContainerId(project, "mcp_callback", { runningOnly: false })
    || parsed.mcpOAuthRequiresCallbackBridge !== undefined
    || parsed.mcpOAuthCallbackSidecarId !== undefined
    || parsed.mcpOAuthCallbackSidecarIp !== undefined
    || parsed.mcpOAuthCallbackSidecarService !== undefined
  ) {
    return { issue: `runtime validation marker is stale for MCP OAuth callback sidecar; run \`${remedy.up()}\`` };
  }
  const resolved = currentRuntimeValidationTarget();
  if (!resolved.ok) return { issue: runtimeContractUncheckable(resolved.cause) };
  const securityContractValidation = runtimeSecurityContractValidationIssue(parsed, agentId, proxyId, resolved.target.contract);
  if (securityContractValidation) return { issue: securityContractValidation };
  return liveRuntimeComponentValidationIssue(parsed, resolved.target);
}

/**
 * The proxy-side token write. The value arrives only on stdin; the host
 * declares its byte length, and the temporary file replaces the token only
 * when exactly that many bytes arrived. A Docker client killed mid-stdin can
 * hand the remote `cat` an early end of file; that short value is discarded
 * and never installed. Each write has its own temporary file: a killed
 * client's remote shell may still be writing, and a later write never opens,
 * removes, or installs that file.
 */
export function proxyTokenWriteScript(tokenFile: string, byteLength: number): string {
  if (!Number.isSafeInteger(byteLength) || byteLength <= 0) throw new Error("internal: a proxy token write needs a positive byte length");
  const tmpFile = `${tokenFile}.tmp.${crypto.randomBytes(8).toString("hex")}`;
  return [
    "set -e",
    "umask 077",
    `tmp=${shellSingleQuote(tmpFile)}`,
    // Every exit, refusal or error, removes this write's temporary file; after
    // the rename there is nothing left to remove.
    `trap 'rm -f "$tmp"' EXIT`,
    "trap 'exit 1' HUP INT TERM",
    `cat > "$tmp"`,
    // Fails closed: a count that cannot be read (an empty substitution makes
    // the test itself fail) refuses the write exactly like a wrong count.
    `[ "$(wc -c < "$tmp")" -eq ${byteLength} ] || { echo 'proxy token write incomplete; the partial value was discarded' >&2; exit 1; }`,
    `chmod 600 "$tmp"`,
    `mv "$tmp" ${shellSingleQuote(tokenFile)}`,
  ].join("; ");
}

/**
 * A token write whose Docker client was killed (any signal, including the
 * host's own timeout kill) has an unknown remote outcome. The write script
 * never deletes the held token, so the proxy holds either the old or the new
 * value: the token is never removed for it, but its receipt no longer proves
 * which, so the destination is prepared afresh by the next pass.
 */
export class ProxyTokenWriteOutcomeUnknown extends Error {
  readonly tokenName: string;

  constructor(tokenName: string, cause: string) {
    super(`${tokenName}: proxy token write ended by ${cause}; its outcome is unknown and the next sync re-reads it`);
    this.name = "ProxyTokenWriteOutcomeUnknown";
    this.tokenName = tokenName;
  }
}

// A Docker client that ended by a stop signal may have been ended by the
// host's own Ctrl-C or stop: the pass ends before any verdict
// (`ChildSignaledError`). Any other kill of a write client is an unknown
// outcome within the pass. Neither is ever compensated by a removal.
function assertDockerClientNotSignaled(result: CaptureResult, write?: Readonly<{ tokenName: string }>): void {
  if (!result.timedOut && isHostStopSignal(result.signal)) throw new ChildSignaledError("proxy-client", result.signal, write?.tokenName);
  if (write && (result.timedOut || result.signal)) throw new ProxyTokenWriteOutcomeUnknown(write.tokenName, result.timedOut ? "its time bound" : result.signal as string);
}

export function writeProxyRuntimeToken(proxyId: string, name: string, value: string): void {
  assertTokenFilename(name);
  const command = proxyTokenWriteScript(`${CONTAINER_SECRET_DIR}/${name}`, Buffer.byteLength(value, "utf8"));
  // The token reaches the process only through `input` (stdin), never argv
  // or env; `adminDockerClient()` is the same client every other admin
  // docker call builds through.
  const result = adminDockerClient().exec(
    proxyId,
    ["sh", "-c", command],
    { interactive: true, user: PROXY_RUNTIME_USER },
    { input: value },
  );
  assertDockerClientNotSignaled(result, { tokenName: name });
  if (result.status !== 0) {
    throw new Error(result.stderr.trim() || `failed to write ${name} token into proxy tmpfs`);
  }
}

export function removeProxyRuntimeToken(proxyId: string, name: string): void {
  assertTokenFilename(name);
  const tokenFile = `${CONTAINER_SECRET_DIR}/${name}`;
  // Also any temporary file a killed write left behind (`.tmp` is the name
  // older binaries used).
  const command = `rm -f ${shellSingleQuote(tokenFile)} ${shellSingleQuote(`${tokenFile}.tmp`)} ${shellSingleQuote(`${tokenFile}.tmp.`)}*`;
  const result = adminDockerClient().exec(proxyId, ["sh", "-c", command]);
  assertDockerClientNotSignaled(result);
  if (result.status !== 0) throw new Error(result.stderr.trim() || `failed to remove ${name} token from proxy tmpfs`);
}

function tokenConfigNamesForCleanup(): string[] {
  try {
    const raw = readJsonFile<unknown>(tokenConfigPath(), {});
    if (!isRecord(raw)) return [];
    return Object.keys(raw).filter((name) => isTokenName(name));
  } catch {
    return [];
  }
}

function cleanupProxyRuntimeTokens(target: CredentialRuntimeTarget, tokenNames: Iterable<string>): boolean {
  let changed = false;
  for (const tokenName of Array.from(new Set(tokenNames)).sort((left, right) => left.localeCompare(right))) {
    runtimeBackend().removeToken(target, tokenName);
    changed = true;
  }
  return changed;
}

export function tokenResolutionLedgerKey(tokenName: string, sourceFingerprint: string, proxyStoreGeneration: string): string {
  return `${tokenName}\0${sourceFingerprint}\0${proxyStoreGeneration}`;
}

export function newTokenResolutionLedger(startupReceipts: TokenResolutionReceipt[] = []): TokenResolutionLedger {
  return {
    importedStartupReceipts: new Set<string>(),
    lastResolvedAt: new Map<string, number>(),
    retryAfterFailureAt: new Map<string, number>(),
    startupReceipts,
  };
}

export function isTokenResolutionReceipt(value: unknown): value is TokenResolutionReceipt {
  return isRecord(value)
    && typeof value.tokenName === "string"
    && isTokenName(value.tokenName)
    && typeof value.sourceFingerprint === "string"
    && value.sourceFingerprint !== ""
    && typeof value.proxyStoreGeneration === "string"
    && value.proxyStoreGeneration !== ""
    && typeof value.resolvedAt === "number"
    && Number.isFinite(value.resolvedAt)
    && value.resolvedAt > 0;
}

// Keep-last-good is bounded: past this wall-clock age (measured from the
// receipt's resolvedAt, or from the end of a cached value's cache time) a
// transient failure deletes instead of keeping. Fixed by design —
// deliberately not project-configurable.
const TOKEN_STALE_KEEP_BOUND_MS = 24 * 60 * 60 * 1000;

/** The credential's cache time: its own, else the host default, else 24 h. */
export function tokenCacheTime(source: TokenSource, hostDefault: number | undefined): CacheTime {
  return effectiveCacheTime(source.cacheForSeconds, hostDefault);
}

type SourceReadAges = Readonly<{
  cached: boolean;
  /** A launch may reuse a held value younger than this. */
  launchMs: number;
  /** A held value falls due at this age; absent means never by itself. */
  dueMs?: number;
  /** A short source failure keeps a held value up to this age. */
  keepMs: number;
}>;

/**
 * Every age bound on a held value, in one place. Only a plain 1Password value
 * (a `--from-1password` binding) has a cache time: a signed source's receipt
 * is stamped at signing, not at an `op` read, so it proves nothing about when
 * the key was read. A cached value falls due when its cache time ends, with or
 * without a refresh interval, so a long session notices a removed item too.
 */
function sourceReadAges(source: TokenSource, refresh: EffectiveTokenRefresh, hostDefault: number | undefined): SourceReadAges {
  const refreshMs = refresh.mode === "manual" ? undefined : refresh.seconds * 1000;
  const cacheMs = source.source === "1password" ? tokenCacheTime(source, hostDefault).seconds * 1000 : 0;
  if (cacheMs > 0) {
    return {
      cached: true,
      launchMs: cacheMs,
      dueMs: Math.max(refreshMs ?? 0, cacheMs),
      keepMs: cacheMs + TOKEN_STALE_KEEP_BOUND_MS,
    };
  }
  return {
    cached: false,
    launchMs: Math.min(WARM_TOKEN_SOURCE_READ_MAX_AGE_MS, refreshMs ?? Number.POSITIVE_INFINITY),
    ...(refreshMs === undefined ? {} : { dueMs: refreshMs }),
    keepMs: TOKEN_STALE_KEEP_BOUND_MS,
  };
}

/** Whether reading this source starts the 1Password app, which can show a prompt. */
export function readsOnePasswordApp(source: TokenSource, registry: SourceRegistry | undefined): boolean {
  const verdict = unattendedReadVerdict(source, registry);
  return verdict.kind === "may-ask" && verdict.reason !== "command";
}

/**
 * When a watcher reads a source again after a failed read. A read that can
 * show a 1Password prompt is never repeated on a timer: while the old value is
 * kept it is asked for once more, just past the keep bound, so that failure
 * drops the value; without a kept value it is not asked for again. A launch,
 * `runfree credential sync`, or a peer session's receipt starts afresh.
 */
export function retryReadAt(input: Readonly<{ app: boolean; keptUntil: number | undefined; nowMs: number; retryDelayMs: number }>): number {
  if (!input.app) return input.nowMs + input.retryDelayMs;
  return input.keptUntil === undefined ? Number.POSITIVE_INFINITY : input.keptUntil + 1;
}

/** When a held value's source is next read, or undefined for never by itself. A cached value read "in the future" is due now. */
export function nextSourceReadAt(input: Readonly<{
  source: TokenSource;
  refresh: EffectiveTokenRefresh;
  hostCacheDefault: number | undefined;
  resolvedAt: number;
  nowMs: number;
}>): number | undefined {
  const ages = sourceReadAges(input.source, input.refresh, input.hostCacheDefault);
  if (ages.cached && !(input.nowMs >= input.resolvedAt)) return input.nowMs;
  return ages.dueMs === undefined ? undefined : input.resolvedAt + ages.dueMs;
}

/**
 * Whether a source-truth watcher pass may leave this token alone: a plain
 * 1Password value whose receipt (already seeded into the ledger, so its
 * fingerprint and store generation match) is inside its cache time. The
 * ordinary due decision then still checks that the proxy holds the value.
 */
function cachedInLedger(input: Readonly<{
  tokenName: string;
  source: TokenSource;
  sourceRegistry: SourceRegistry | undefined;
  refresh: EffectiveTokenRefresh;
  hostCacheDefault: number | undefined;
  ledger: TokenResolutionLedger;
  storeGeneration: string | undefined;
  nowMs: number;
}>): boolean {
  const ages = sourceReadAges(input.source, input.refresh, input.hostCacheDefault);
  if (!ages.cached || !input.storeGeneration) return false;
  const key = tokenResolutionLedgerKey(input.tokenName, tokenSourceFingerprint(input.source, input.sourceRegistry), input.storeGeneration);
  const resolvedAt = input.ledger.lastResolvedAt.get(key);
  return resolvedAt !== undefined && isWithinAge(input.nowMs - resolvedAt, ages.launchMs);
}

// The keep-last-good decision, pure and in one place: a classified-transient
// failure carries no revocation information, so the receipt is returned (keep
// the tmpfs value, mark `stale`) only when it proves the current, unchanged-
// source, live-held value within the staleness bound. Everything else —
// definitive or unclassifiable error, no receipt, changed fingerprint, dead
// generation, out of bound, value not held — returns undefined (fail-closed
// delete).
function keepLastGoodReceipt(input: {
  error: unknown;
  receipt: TokenResolutionReceipt | undefined;
  sourceFingerprint: string | undefined;
  storeGeneration: string | undefined;
  held: boolean;
  nowMs: number;
  keepMs: number;
  anyFailure?: boolean;
}): TokenResolutionReceipt | undefined {
  // A classified definitive failure is how a revocation at the source shows,
  // so it never keeps a value; `anyFailure` widens only to unclassified ones.
  if (!isTransientTokenResolutionError(input.error)
    && (!input.anyFailure || input.error instanceof TokenResolutionError)) return undefined;
  if (input.storeGeneration === undefined || input.sourceFingerprint === undefined) return undefined;
  const receipt = input.receipt;
  if (receipt === undefined) return undefined;
  if (receipt.proxyStoreGeneration !== input.storeGeneration) return undefined;
  if (receipt.sourceFingerprint !== input.sourceFingerprint) return undefined;
  if (!(input.nowMs - receipt.resolvedAt <= input.keepMs)) return undefined;
  if (!input.held) return undefined;
  return receipt;
}

// --- Persisted token resolution receipts --------------------------------------
//
// Secret-free proof-of-possession claims (token name, source fingerprint,
// store generation, resolvedAt — hashes and timestamps only) persisted in host
// XDG state next to the sync status file so receipt-gated convergence syncs in
// later CLI processes can skip re-resolving values the proxy already holds.
// The generation half of every comparison is recomputed live from docker
// inspect + the validation marker, never trusted from this file. A corrupted
// file degrades to "no receipts" (fail-open to re-resolution, never to
// skipping validation).

type PersistedTokenReceiptsFile = {
  schemaVersion: 1;
  receipts: TokenResolutionReceipt[];
};

function tokenReceiptsPath(): string {
  return path.join(path.dirname(syncStatusPath()), `token-resolution-receipts-${projectId()}.json`);
}

function loadPersistedTokenReceipts(): Map<string, TokenResolutionReceipt> {
  const receipts = new Map<string, TokenResolutionReceipt>();
  let raw: unknown;
  try {
    raw = readJsonFile<unknown>(tokenReceiptsPath(), undefined);
  } catch {
    return receipts;
  }
  if (!isRecord(raw) || raw.schemaVersion !== 1 || !Array.isArray(raw.receipts)) return receipts;
  for (const entry of raw.receipts) {
    if (isTokenResolutionReceipt(entry)) receipts.set(entry.tokenName, entry);
  }
  return receipts;
}

function savePersistedTokenReceipts(receipts: Map<string, TokenResolutionReceipt>): void {
  const payload: PersistedTokenReceiptsFile = {
    schemaVersion: 1,
    receipts: Array.from(receipts.values()).sort((left, right) => left.tokenName.localeCompare(right.tokenName)),
  };
  writeJsonFile(tokenReceiptsPath(), payload, 0o600);
}

// Advisory snapshot of the persisted receipts for scheduling decisions (the
// watcher's next-delay computation). Read without the token-store lock: a
// racing writer costs at most one redundant wake-up or re-resolution, never a
// skipped validation — the lock-guarded load inside syncTokens still governs
// every skip/keep decision.
export function loadPersistedTokenReceiptsSnapshot(): TokenResolutionReceipt[] {
  return Array.from(loadPersistedTokenReceipts().values());
}

// Retract every receipt for a token (used by delete paths outside syncTokens,
// e.g. `token unset`). Deletion does not change the store generation, so
// generation pruning alone cannot cover retraction.
export function retractPersistedTokenReceipts(tokenName: string): void {
  withTokenStoreLock(() => {
    const receipts = loadPersistedTokenReceipts();
    if (receipts.delete(tokenName)) savePersistedTokenReceipts(receipts);
  });
}

// --- Per-project token-store lock ----------------------------------------------
//
// Serializes receipt load, the batched possession listing, token
// writes/removes, and status/receipt writes across concurrent host CLI
// processes: without it, a second process could delete a token between another
// sync's possession listing and its receipt write, resurrecting a receipt for
// a value the proxy no longer holds. Same host-owned PID-file pattern as the
// runtime lifecycle lock (runtime/sessions.ts). Reentrant within one process
// so token-affecting mutations can hold it through their cleanup/sync step.

const heldTokenStoreLockDepths = new Map<string, number>();

function tokenStoreLockPath(): string {
  return path.join(stateDir(), `token-store-sync-${projectId()}.lock`);
}

function tokenStoreLockWaitMs(): number {
  return fakeDockerMsOverride(childEnv().RUNFREE_TEST_TOKEN_STORE_LOCK_WAIT_MS) ?? 10_000;
}

function removeStaleTokenStoreLock(lockPath: string): boolean {
  // A lock stamped with a different boot cannot be held: PIDs are reissued from
  // low numbers after a reboot, so the PID check alone can match an unrelated
  // process and wedge every token sync for this project. Same rule as the
  // runtime lifecycle lock.
  if (lockWrittenOnPreviousBoot(lockPath, childEnv())) {
    fs.rmSync(lockPath, { recursive: true, force: true });
    return true;
  }
  let pid: number | undefined;
  try {
    pid = Number.parseInt(fs.readFileSync(path.join(lockPath, "pid"), "utf8").trim(), 10);
  } catch {
    pid = undefined;
  }
  if (pid !== undefined && Number.isInteger(pid) && pid !== process.pid && processAlive(pid)) {
    let recordedBootId: string | undefined;
    let recordedProcessStart: string | undefined;
    try {
      recordedBootId = fs.readFileSync(path.join(lockPath, "boot"), "utf8").trim();
      recordedProcessStart = fs.readFileSync(path.join(lockPath, "process-start"), "utf8").trim();
    } catch {
      // Older or partially stamped locks retain the PID-only behavior.
    }
    const boot = compareHostBootId(recordedBootId, childEnv());
    // The first previous-boot check already handles the normal case. Repeat the
    // decisive mismatch rule here because the stamp may have changed between
    // reads; unknown identity still retains the live-PID fallback.
    if (boot !== "mismatch" && (
      boot !== "match"
      || compareHostProcessStart(recordedProcessStart, pid, childEnv()) !== "mismatch"
    )) return false;
  }
  // A missing or garbled pid under host-owned state is stale — unless the lock
  // is young enough to be another process mid-acquisition (pid write pending).
  if ((pid === undefined || !Number.isInteger(pid)) && lockAgeMs(lockPath) < LOCK_PIDLESS_GRACE_MS) {
    return false;
  }
  // Same pre-existing check-then-remove race as the runtime lifecycle lock; see
  // `removeStaleLifecycleLock` for why it is not closable at this layer.
  fs.rmSync(lockPath, { recursive: true, force: true });
  return true;
}

function acquireTokenStoreLock(lockPath: string, wait = true, onBusy: "die" | "defer" = "die"): void {
  fs.mkdirSync(path.dirname(lockPath), { recursive: true, mode: 0o700 });
  // Resolved once, before any mkdir, and never inside the acquisition window.
  // On macOS this spawns `sysctl`; between our mkdir and the pid write that
  // spawn would leave the lock pid-less for the length of the probe, and a
  // contender is entitled to remove a pid-less lock older than the grace. That
  // is two writers in the critical section this lock exists to prevent.
  const bootId = hostBootId(childEnv());
  const processStart = hostProcessStart(process.pid, childEnv());
  const deadline = Date.now() + (wait ? tokenStoreLockWaitMs() : 0);
  while (true) {
    try {
      fs.mkdirSync(lockPath, { mode: 0o700 });
    } catch (error) {
      if (!(error instanceof Error) || !("code" in error) || error.code !== "EEXIST") throw error;
      if (removeStaleTokenStoreLock(lockPath)) continue;
      if (Date.now() >= deadline) {
        if (onBusy === "defer") throw new TokenSyncDeferredError("another runfree command holds the token store lock");
        die(`timed out waiting for the token store lock; another runfree command is syncing tokens for this project (lock: ${lockPath})`);
      }
      sleepSyncMs(100);
      continue;
    }
    try {
      stampLockOwner(lockPath, bootId, processStart);
      return;
    } catch {
      // The lock dir was stolen between our mkdir and the pid write (a
      // contender past the pid-less grace). Drop any remnant of our claim and
      // contend again instead of crashing the sync.
      fs.rmSync(lockPath, { recursive: true, force: true });
    }
  }
}

export function withTokenStoreLock<T>(action: () => T, options: { wait?: boolean; onBusy?: "die" | "defer" } = {}): T {
  const lockPath = tokenStoreLockPath();
  const depth = heldTokenStoreLockDepths.get(lockPath) ?? 0;
  if (depth > 0) {
    heldTokenStoreLockDepths.set(lockPath, depth + 1);
    try {
      return action();
    } finally {
      heldTokenStoreLockDepths.set(lockPath, depth);
    }
  }
  acquireTokenStoreLock(lockPath, options.wait, options.onBusy);
  heldTokenStoreLockDepths.set(lockPath, 1);
  try {
    return action();
  } finally {
    heldTokenStoreLockDepths.delete(lockPath);
    fs.rmSync(lockPath, { recursive: true, force: true });
  }
}

// Possession check: one batched listing of the proxy secret directory per sync
// run (never one exec per token), over the same trusted host→proxy channel as
// the token write path. Names only, never a value. Returns undefined when the
// listing itself fails — the caller must then treat the proxy as unreachable
// rather than infer absence.
//
// Read under the token-store lock, after the baseline observation and before
// the fence that precedes every effect and every persistence: those two
// incarnation readings bracket it.
function listProxyRuntimeTokensUnderLock(proxyId: string): Set<string> | undefined {
  if (runtimeBackendName() === "vm") {
    // The names projectd pushed into this boot; another boot is no evidence.
    const observed = observeVmProxy(adminVmCredentialDeps());
    return observed.kind === "ready" && observed.bootId === proxyId ? new Set(observed.tokens) : undefined;
  }
  const read = readProxyObservationSections({
    proxyId,
    sections: ["held-token-names"],
    paths: proxyObservationPaths(),
    docker: adminDockerClient(),
    isTokenName,
  });
  if (!read.ok || !read.sections.heldTokenNames) return undefined;
  return new Set(read.sections.heldTokenNames);
}

export function importStartupTokenResolutionReceipts(input: {
  config: TokenSourceConfig;
  ledger: TokenResolutionLedger;
  policy: LoadedNetworkPolicy;
  proxyStoreGeneration: string;
  sourceRegistry: SourceRegistry | undefined;
  // Import these receipts instead of the ledger's fd-3 startup receipts (used
  // for persisted receipts loaded from host state). Deduplication still runs
  // through the ledger's importedStartupReceipts set.
  receipts?: TokenResolutionReceipt[];
}): void {
  for (const receipt of input.receipts ?? input.ledger.startupReceipts) {
    const receiptId = `${receipt.tokenName}\0${receipt.sourceFingerprint}\0${receipt.proxyStoreGeneration}\0${receipt.resolvedAt}`;
    if (input.ledger.importedStartupReceipts.has(receiptId)) continue;
    if (receipt.proxyStoreGeneration !== input.proxyStoreGeneration) continue;
    if (!input.policy.tokens[receipt.tokenName]) continue;
    const source = input.config[receipt.tokenName];
    if (!source) continue;
    let sourceFingerprint: string;
    try {
      sourceFingerprint = tokenSourceFingerprint(source, input.sourceRegistry);
    } catch {
      continue;
    }
    if (sourceFingerprint !== receipt.sourceFingerprint) continue;
    const key = tokenResolutionLedgerKey(receipt.tokenName, sourceFingerprint, input.proxyStoreGeneration);
    input.ledger.lastResolvedAt.set(key, receipt.resolvedAt);
    input.ledger.retryAfterFailureAt.delete(key);
    input.ledger.importedStartupReceipts.add(receiptId);
  }
}

// Seed a due-decision ledger from both receipt channels in their documented
// precedence: the fd-3 startup receipts first, then the persisted host-state
// receipts (first import of a receipt id wins via importedStartupReceipts).
// syncTokens passes its lock-guarded, possession-pruned receipt map; advisory
// callers (the watcher's delay computation) default to a fresh snapshot.
export function seedTokenResolutionLedger(input: {
  config: TokenSourceConfig;
  ledger: TokenResolutionLedger;
  policy: LoadedNetworkPolicy;
  proxyStoreGeneration: string;
  sourceRegistry: SourceRegistry | undefined;
  persistedReceipts?: TokenResolutionReceipt[];
}): void {
  importStartupTokenResolutionReceipts(input);
  importStartupTokenResolutionReceipts({
    ...input,
    receipts: input.persistedReceipts ?? loadPersistedTokenReceiptsSnapshot(),
  });
}

function tokenRetryDelayMs(config: TokenSourceConfig, registry: SourceRegistry | undefined): number {
  const intervals = Object.values(config)
    .map((source) => {
      const refresh = effectiveTokenRefresh(source, registry);
      return refresh.mode === "manual" ? undefined : refresh.seconds * 1000;
    })
    .filter((value): value is number => value !== undefined);
  if (intervals.length === 0) return 60_000;
  return Math.min(Math.min(...intervals), 60_000);
}

export function formatDelayMs(delayMs: number): string {
  return formatDurationSeconds(Math.max(1, Math.ceil(delayMs / 1000)));
}

function tokenDueDecision(input: {
  // Live possession listing of the proxy secret dir; undefined when the proxy
  // is not ready. A ledger skip is honored only when the proxy provably holds
  // the token's tmpfs file, so a resurrected receipt (concurrent writer) can
  // only cause a redundant re-resolution, never a skip for an absent value.
  heldTokens: Set<string> | undefined;
  hostCacheDefault: number | undefined;
  ledger: TokenResolutionLedger | undefined;
  nowMs: number;
  proxyStoreGeneration: string | undefined;
  refresh: EffectiveTokenRefresh;
  source: TokenSource;
  sourceRegistry: SourceRegistry | undefined;
  tokenName: string;
}): TokenDueDecision {
  if (!input.ledger || !input.proxyStoreGeneration) {
    return { due: true, reason: "no current-generation ledger" };
  }
  const sourceFingerprint = tokenSourceFingerprint(input.source, input.sourceRegistry);
  const key = tokenResolutionLedgerKey(input.tokenName, sourceFingerprint, input.proxyStoreGeneration);
  const retryAt = input.ledger.retryAfterFailureAt.get(key);
  if (retryAt !== undefined) {
    if (input.nowMs < retryAt) {
      return {
        due: false,
        key,
        nextDueAt: retryAt,
        reason: Number.isFinite(retryAt)
          ? `retry pending (next in ${formatDelayMs(retryAt - input.nowMs)})`
          : "the last 1Password read failed; read again at the next launch or credential sync",
        sourceFingerprint,
      };
    }
    return { due: true, key, reason: "retry after failure", sourceFingerprint };
  }

  const lastResolvedAt = input.ledger.lastResolvedAt.get(key);
  if (lastResolvedAt === undefined) {
    return { due: true, key, reason: "current token-store generation unpopulated", sourceFingerprint };
  }

  if (!input.heldTokens?.has(input.tokenName)) {
    return { due: true, key, reason: "resolved before but proxy does not hold the value", sourceFingerprint };
  }

  const dueAt = nextSourceReadAt({ ...input, resolvedAt: lastResolvedAt });
  if (dueAt === undefined) {
    return {
      due: false,
      key,
      reason: "manual current token-store generation already populated",
      sourceFingerprint,
    };
  }

  if (input.nowMs >= dueAt) return { due: true, key, reason: "due", sourceFingerprint };
  return {
    due: false,
    key,
    nextDueAt: dueAt,
    reason: `not due (next in ${formatDelayMs(dueAt - input.nowMs)})`,
    sourceFingerprint,
  };
}

export function tokenSyncWatchNowMs(): number {
  const value = childEnv().RUNFREE_TEST_TOKEN_SYNC_WATCH_NOW_MS;
  if (childEnv().RUNFREE_TEST_FAKE_DOCKER === "1" && value && /^[0-9]{1,13}$/.test(value)) return Number(value);
  return Date.now();
}

export type TokenSyncResult = {
  failed: string[];
  // Tokens whose resolution failed transiently but whose receipt-proven proxy
  // value was kept (status `stale`). Separate from `failed` so quiet
  // convergence flows (policy mutations, session startup) can treat them as
  // warnings — the proxy still injects a working value and the watcher
  // retries — while explicit `runfree credential sync` still reports failure.
  stale: string[];
  failedMessages: Record<string, string>;
  changed: boolean;
  receipts: TokenResolutionReceipt[];
  runtimeState: ProxyRuntimeState;
  /** Due tokens a watcher pass skipped because nothing was read for them before the lock. */
  unprepared: string[];
  // Advisory snapshot for schedulers (the watcher's delay computation), so a
  // caller that just synced does not re-derive the runtime via docker.
  storeGeneration?: string;
};

export function syncTokens(options: TokenSyncOptions = {}): TokenSyncResult {
  if (options.preparedOnly && options.mode !== "convergence") {
    throw new Error("a prepared-only token sync is receipt-gated convergence");
  }
  if (options.preparedSourceTruth && (options.mode !== "source-truth" || options.preparedOnly || options.resolutionLedger || options.watchPreparation)) {
    throw new Error("a prepared source-truth token sync is a one-shot source-truth pass");
  }
  const deferring = options.preparedOnly === true || options.preparedSourceTruth === true;
  const effective = assertEffectiveControlConvergedBeforeCredentialResolution({
    onBusy: deferring ? "defer" : "die",
    phase: "locked-sync",
  });
  try {
    const policy = effective
      ? validateNetworkPolicy(effective.policy, effective.networkPolicyPath)
      : loadPolicy();
    ensureStateDirs();
    return withTokenStoreLock(
      () => syncTokensUnderLock(options, policy, effective),
      deferring ? { wait: false, onBusy: "defer" } : {},
    );
  } finally {
    effective?.lock.release();
  }
}

/** Drops a token's resolutions from a ledger, so its next due decision reads it. */
export function forgetLedgerResolutions(ledger: TokenResolutionLedger | undefined, tokenName: string): void {
  if (!ledger) return;
  for (const map of [ledger.lastResolvedAt, ledger.retryAfterFailureAt]) {
    for (const key of [...map.keys()]) if (key.startsWith(`${tokenName}\0`)) map.delete(key);
  }
}

/**
 * `syncTokens` for a foreground, one-shot caller. A synchronous provider or
 * Docker client that ended by SIGINT, SIGTERM or SIGHUP leaves the sync
 * before any verdict on it (`ChildSignaledError`). After two immediates the
 * host's own signal handler has run if the signal was the host's: the CLI then
 * exits 130/143 there, with nothing changed. Still running means the signal
 * came from somewhere else. A provider's own signal is then classified as it
 * always was, by one rerun; a Docker client's outcome stays unknown and the
 * command fails without compensating for it.
 */
export async function syncTokensSettlingSignals(options: TokenSyncOptions = {}): Promise<TokenSyncResult> {
  const unknownOutcome = (error: ChildSignaledError): Error => {
    // Not the host's own stop (that exits during the settle): the write's
    // outcome is unknown, so its receipt no longer proves the held value.
    if (error.tokenName) retractPersistedTokenReceipts(error.tokenName);
    return new Error(`${error.message}; run \`runfree credential sync\` to re-observe the proxy`);
  };
  try {
    return syncTokens(options);
  } catch (error) {
    if (!(error instanceof ChildSignaledError)) throw error;
    await settleHostSignals();
    if (error.childKind === "proxy-client") throw unknownOutcome(error);
  }
  try {
    return classifySignaledProviders.run(true, () => syncTokens(options));
  } catch (error) {
    if (error instanceof ChildSignaledError) throw unknownOutcome(error);
    throw error;
  }
}

/** The sources a watcher pass reads before its lock, and the runtime it observed to decide them. */
export type WatchCredentialReads = Readonly<{
  observedRuntime?: ProxyRuntime;
  reads: readonly CredentialReadInput[];
}>;

/**
 * Decides, without the token-store lock, which sources a watcher pass reads
 * before it: every token in a source-truth pass except a plain 1Password
 * value inside its cache time, the tokens named in `only`
 * for a follow-up pass, and otherwise the tokens the ledger says are due
 * (assuming the proxy holds what it last held; the locked pass sees the live
 * listing and reports anything else as unprepared). No source is read for a
 * runtime that needs validation or cannot be observed.
 */
export async function planWatchCredentialReads(input: Readonly<{
  ledger: TokenResolutionLedger;
  mode?: TokenSyncMode;
  only?: ReadonlySet<string>;
  snapshot?: Readonly<{ runtimeState: ProxyRuntimeState; storeGeneration?: string }>;
  quiet?: boolean;
  verbose?: boolean;
  sourceSecretCache?: SourceSecretCache;
  /** The watch's lifetime: a wait for a busy control lock ends with it. */
  lifetime?: CredentialLifetime;
}>): Promise<WatchCredentialReads> {
  let observation: ProxyRuntimeObservation | undefined;
  let observedRuntime: ProxyRuntime | undefined;
  let runtimeState: ProxyRuntimeState;
  let storeGeneration: string | undefined;
  if (input.snapshot) {
    runtimeState = input.snapshot.runtimeState;
    storeGeneration = input.snapshot.storeGeneration;
  } else {
    // The consumers' acknowledgements ride along: the convergence check below
    // reads them from here instead of proving the same proxy again.
    observation = observeProxyRuntime("preparation", ["firewall-status", "request-proxy-status"]);
    observedRuntime = observation.runtime;
    runtimeState = observedRuntime.state;
    storeGeneration = observedRuntime.storeGeneration;
  }
  if (runtimeState === "validation-required") {
    return { observedRuntime, reads: [] };
  }
  if (runtimeState === "proxy-unreachable") return { observedRuntime, reads: [] };
  let policy: LoadedNetworkPolicy;
  let config: TokenSourceConfig;
  let hostCacheDefault: number | undefined;
  try {
    policy = loadPolicy();
    config = loadTokenConfig();
    hostCacheDefault = loadHostCacheDefault();
  } catch {
    // The locked pass reports an unreadable policy or source config.
    return { observedRuntime, reads: [] };
  }
  let registry: SourceRegistry | undefined;
  let registryReadable = true;
  if (Object.values(config).some((source) => tokenSourceReadsRegistry(source))) {
    try {
      registry = loadSourceRegistry();
    } catch {
      registryReadable = false;
    }
  }
  if (storeGeneration && registryReadable) {
    seedTokenResolutionLedger({ config, ledger: input.ledger, policy, proxyStoreGeneration: storeGeneration, sourceRegistry: registry });
  }
  const nowMs = tokenSyncWatchNowMs();
  const assumedHeld = new Set(Object.keys(policy.tokens));
  const reads: CredentialReadInput[] = [];
  for (const tokenName of Object.keys(selectedTokens(policy.tokens))) {
    if (input.only && !input.only.has(tokenName)) continue;
    const source = config[tokenName];
    if (!source || tokenSourceReadsRegistry(source) && !registryReadable) continue;
    const sourceRegistry = tokenSourceReadsRegistry(source) ? registry : undefined;
    try {
      const fingerprint = tokenSourceFingerprint(source, sourceRegistry);
      const refresh = effectiveTokenRefresh(source, sourceRegistry);
      if (!input.only && input.mode === "source-truth"
        && cachedInLedger({ tokenName, source, sourceRegistry, refresh, hostCacheDefault, ledger: input.ledger, storeGeneration, nowMs })) continue;
      if (!input.only && input.mode !== "source-truth") {
        assertRefreshBeforeJwtExpiry(refresh);
        const due = tokenDueDecision({
          heldTokens: assumedHeld,
          hostCacheDefault,
          ledger: input.ledger,
          nowMs,
          proxyStoreGeneration: storeGeneration,
          refresh,
          source,
          sourceRegistry,
          tokenName,
        });
        if (!due.due) continue;
      }
      reads.push({
        tokenName,
        fingerprint,
        plan: credentialReadPlan(tokenName, source, {
          quiet: input.quiet,
          verbose: input.verbose,
          sourceRegistry,
          sourceSecretCache: input.sourceSecretCache,
          signingKeyCacheMs: tokenCacheTime(source, hostCacheDefault).seconds * 1000,
        }),
      });
    } catch {
      // The locked pass meets the same failure and owns its verdict.
    }
  }
  if (reads.length > 0 && currentAdminState().policyAccess === "effective-read-only") {
    // The same precheck the locked pass repeats: no source is read for a
    // selection the proxy has not converged on.
    const effective = await withLaunchControlLockWait(() => {
      input.lifetime?.assertActive();
      // Good for the first try only: past a busy lock, the proxy is observed again.
      const observed = observation;
      observation = undefined;
      return assertEffectiveControlConvergedBeforeCredentialResolution({
        onBusy: "die", phase: "preparation", ...(observed ? { observed } : {}),
      });
    });
    effective?.lock.release();
    observedRuntime ??= effective?.runtime;
  }
  return { observedRuntime, reads };
}

/**
 * Records a refused watcher pass under the token-store lock: each token whose
 * last receipted value fell due by its refresh interval is `stale`, with the
 * refusal as its cause and that value's resolve time. The receipt is not
 * re-proved against the live proxy, which may have restarted since. Nothing else
 * changes; no source, proxy, or receipt is touched. An unreadable policy,
 * credential config, or source registry records nothing: its own error text
 * never becomes a cause. Returns the tokens it marked.
 */
export function recordWatchCredentialRefusal(cause: string): string[] {
  return withTokenStoreLock(() => {
    let policy: LoadedNetworkPolicy;
    let config: TokenSourceConfig;
    let registry: SourceRegistry | undefined;
    let hostCacheDefault: number | undefined;
    try {
      policy = loadPolicy();
      config = loadTokenConfig();
      hostCacheDefault = loadHostCacheDefault();
      registry = Object.values(config).some((source) => tokenSourceReadsRegistry(source)) ? loadSourceRegistry() : undefined;
    } catch {
      return [];
    }
    const nowMs = tokenSyncWatchNowMs();
    const receipts = loadPersistedTokenReceipts();
    const status = loadTokenStatus();
    const marked: string[] = [];
    for (const tokenName of Object.keys(selectedTokens(policy.tokens))) {
      const source = config[tokenName];
      const receipt = receipts.get(tokenName);
      if (!source || !receipt) continue;
      const sourceRegistry = tokenSourceReadsRegistry(source) ? registry : undefined;
      let refresh: EffectiveTokenRefresh;
      try {
        refresh = effectiveTokenRefresh(source, sourceRegistry);
      } catch {
        continue;
      }
      const dueAt = nextSourceReadAt({ source, refresh, hostCacheDefault, resolvedAt: receipt.resolvedAt, nowMs });
      if (dueAt === undefined || dueAt > nowMs) continue;
      // The held value's expiry, recorded when it was written.
      const expiresAt = status[tokenName]?.expiresAt;
      status[tokenName] = {
        source: source.source,
        ok: false,
        state: "stale",
        heldValueResolvedAt: new Date(receipt.resolvedAt).toISOString(),
        syncedAt: new Date(nowMs).toISOString(),
        message: "refresh refused; the proxy may no longer hold the last value",
        cause,
        ...(expiresAt ? { expiresAt } : {}),
      };
      marked.push(tokenName);
    }
    if (marked.length > 0) saveTokenStatus(status);
    return marked;
  });
}

type EffectiveCredentialSnapshot = {
  controlGeneration: string;
  networkPolicyPath: string;
  policy: PolicyJson;
  project: ProjectInfo;
  lock: ControlLock;
  runtime: ProxyRuntime;
};

class EffectiveControlSelectionChanged extends Error {}

/**
 * One prepared credential. `skipped` is a receipt-gated warm launch's decision
 * not to re-read a source whose value the proxy provably holds (launch plan
 * D4): it carries no value, so nothing can ever write one from it, and a sync
 * that finds such a token due defers instead of resolving it.
 */
type PreparedTokenSourceEntry =
  | Readonly<{ kind: "resolved"; fingerprint: string; value: string; resolvedAt?: number }>
  | Readonly<{ kind: "skipped"; fingerprint: string }>
  // Watcher preparations only: the read's own verdict, rethrown under the lock
  // so a definitive failure still reaches the per-destination revocation. A
  // cancelled read is never stored as one.
  | Readonly<{ kind: "source-failure"; fingerprint: string; error: unknown }>;

/** A watcher pass's reads, made before the lock (see `TokenSyncOptions.watchPreparation`). */
export type WatchTokenPreparation = Readonly<{
  preparedAt: number;
  entries: Map<string, PreparedTokenSourceEntry>;
}>;

const PREPARED_TOKEN_SOURCE_MAX_AGE_MS = 120_000;

/** The watcher's entry for a due token, if one was read for this exact source and is still fresh. */
function currentWatchPreparedEntry(
  preparation: WatchTokenPreparation,
  tokenName: string,
  source: TokenSource,
  sourceRegistry: SourceRegistry | undefined,
): Extract<PreparedTokenSourceEntry, { kind: "resolved" | "source-failure" }> | undefined {
  const entry = preparation.entries.get(tokenName);
  if (!entry || entry.kind === "skipped") return undefined;
  if (entry.fingerprint !== tokenSourceFingerprint(source, sourceRegistry)) return undefined;
  const age = Date.now() - preparation.preparedAt;
  if (age < 0 || age >= PREPARED_TOKEN_SOURCE_MAX_AGE_MS) return undefined;
  return entry;
}

const preparedRuntimeTokenSources = new Map<string, {
  controlGeneration: string;
  preparedAt: number;
  /** When the first source read began: the age a value read here carries. */
  readsStartedAt: number;
  admittedAt?: number;
  tokenConfigPath: string;
  sourceConfigPath: string;
  values: Map<string, PreparedTokenSourceEntry>;
}>();

export type RuntimeTokenSourcePreparationMode = "source-truth" | "convergence";

/**
 * The tokens a receipt-gated warm launch may skip re-reading: a current
 * receipt (same source fingerprint, same live store generation), a value the
 * proxy provably holds, and an age within the source's launch bound
 * (`sourceReadAges`: the cache time for a plain 1Password value, else the warm
 * bound and the refresh interval). Any observation failure skips nothing.
 */
function warmSkippableTokens(
  policy: LoadedNetworkPolicy,
  config: TokenSourceConfig,
  registry: SourceRegistry | undefined,
  hostCacheDefault: number | undefined,
): ReadonlySet<string> {
  const skippable = new Set<string>();
  let observed: ProxyRuntimeObservation;
  try {
    // Held names come from the same root exec as the validation marker, bound
    // to one incarnation. Preparation evidence: it may spare a read, never
    // authorize a write.
    observed = observeProxyRuntime("preparation", ["held-token-names"]);
  } catch {
    return skippable;
  }
  const runtime = observed.runtime;
  if (runtime.state !== "ready" || !runtime.id || !runtime.storeGeneration) return skippable;
  const held = observed.observation?.heldTokenNames;
  if (!held) return skippable;
  const receipts = loadPersistedTokenReceipts();
  const now = Date.now();
  for (const name of Object.keys(selectedTokens(policy.tokens))) {
    const source = config[name];
    const receipt = receipts.get(name);
    if (!source || !receipt || !held.has(name)) continue;
    const sourceRegistry = tokenSourceReadsRegistry(source) ? registry : undefined;
    let fingerprint: string;
    let refresh: EffectiveTokenRefresh;
    try {
      fingerprint = tokenSourceFingerprint(source, sourceRegistry);
      refresh = effectiveTokenRefresh(source, sourceRegistry);
    } catch {
      continue;
    }
    if (receipt.sourceFingerprint !== fingerprint || receipt.proxyStoreGeneration !== runtime.storeGeneration) continue;
    if (!isWithinAge(now - receipt.resolvedAt, sourceReadAges(source, refresh, hostCacheDefault).launchMs)) continue;
    skippable.add(name);
  }
  return skippable;
}

/** Host-only memory. Resolve prompts before proxy disruption; never stage token files. */
export function prepareRuntimeTokenSources(options: Readonly<{ mode?: RuntimeTokenSourcePreparationMode }> = {}): void {
  const project = currentAdminState().runtimeContext?.project ?? adminProjectInfo();
  preparedRuntimeTokenSources.delete(project.paths.stateDir);
  const readsStartedAt = Date.now();
  const active = readActiveEffectiveControl(project);
  if (!active) throw new Error("runtime credential preparation requires approved effective policy");
  const policy = validateNetworkPolicy(active.policy, active.networkPolicyPath);
  const config = loadTokenConfig();
  const hostCacheDefault = loadHostCacheDefault();
  const registry = Object.values(config).some((source) => tokenSourceReadsRegistry(source)) ? loadSourceRegistry() : undefined;
  // The skip set only ever spares a read, so with no configured source to read
  // there is nothing to spare and no reason to ask the proxy.
  const readsSources = Object.keys(selectedTokens(policy.tokens)).some((name) => config[name] !== undefined);
  const skippable = options.mode === "convergence" && readsSources
    ? warmSkippableTokens(policy, config, registry, hostCacheDefault)
    : new Set<string>();
  const values = new Map<string, PreparedTokenSourceEntry>();
  // Fresh per call, never module-level: several destinations sharing one
  // exact 1Password reference cause one `op` read this pass, released with
  // it. A later preparation pass reads again.
  const scope = createCredentialPreparationScope();
  try {
    for (const [name, tokenPolicy] of Object.entries(selectedTokens(policy.tokens))) {
      const source = config[name];
      if (!source) {
        if (tokenPolicy.allowAnonymous) continue;
        throw new Error(missingRequiredTokenSourceMessage(name));
      }
      const sourceRegistry = tokenSourceReadsRegistry(source) ? registry : undefined;
      const fingerprint = tokenSourceFingerprint(source, sourceRegistry);
      values.set(name, skippable.has(name)
        ? { kind: "skipped", fingerprint }
        : { kind: "resolved", fingerprint, value: scope.readSync(credentialReadPlan(name, source, { quiet: true, sourceRegistry })) });
    }
  } finally {
    // The pass is done with every value it shared, success or failure alike.
    scope.dispose();
  }
  if (readActiveControlSelection(project)?.controlGeneration !== active.controlGeneration) {
    throw new EffectiveControlSelectionChanged("effective policy changed during credential preparation; retry before proxy disruption");
  }
  preparedRuntimeTokenSources.set(project.paths.stateDir, { controlGeneration: active.controlGeneration, preparedAt: Date.now(), readsStartedAt, tokenConfigPath: tokenConfigPath(), sourceConfigPath: sourceConfigPath(), values });
}

/**
 * Whether a receipt-gated warm sync has nothing it could write, delete, or
 * prune: the effective policy names no token, the host token config holds no
 * entry (so no dropped-token cleanup is owed), and no persisted receipt waits
 * to be pruned. Any unreadable input answers false, so the full sync runs and
 * reports it.
 */
export function warmConvergenceSyncIsEmpty(): boolean {
  try {
    const project = currentAdminState().runtimeContext?.project ?? adminProjectInfo();
    const active = readActiveEffectiveControl(project);
    if (!active) return false;
    const policy = validateNetworkPolicy(active.policy, active.networkPolicyPath);
    if (Object.keys(policy.tokens).length > 0) return false;
    if (Object.keys(loadTokenConfig()).length > 0) return false;
    return loadPersistedTokenReceipts().size === 0;
  } catch {
    return false;
  }
}

function assertPreparedTokenSourceInputs(
  prepared: NonNullable<ReturnType<typeof preparedRuntimeTokenSources.get>>,
  policy: LoadedNetworkPolicy,
  config: TokenSourceConfig,
  registry: SourceRegistry | undefined,
): readonly string[] {
  const names = Object.entries(selectedTokens(policy.tokens)).filter(([name, token]) => config[name] || !token.allowAnonymous).map(([name]) => name).sort();
  if (!isDeepStrictEqual([...prepared.values.keys()].sort(), names)) {
    throw new EffectiveControlSelectionChanged("prepared credential set changed before disruption or sync; resolve current sources and retry");
  }
  for (const name of names) {
    const source = config[name];
    if (!source || tokenSourceRegistryNames(source).some((registryName) => !registry?.[registryName])
      || prepared.values.get(name)?.fingerprint !== tokenSourceFingerprint(source, tokenSourceReadsRegistry(source) ? registry : undefined)) {
      throw new EffectiveControlSelectionChanged("prepared credential source changed before disruption or sync; resolve current sources and retry");
    }
  }
  return names;
}

/** Bind one prepared source snapshot to one bounded admitted lifecycle operation. */
export function admitPreparedRuntimeTokenSources(project: ProjectInfo): void {
  const prepared = preparedRuntimeTokenSources.get(project.paths.stateDir);
  if (!prepared) return;
  const now = Date.now();
  const anchor = prepared.admittedAt ?? prepared.preparedAt;
  if (now < anchor || now - anchor >= 120_000
    || readActiveControlSelection(project)?.controlGeneration !== prepared.controlGeneration) {
    throw new EffectiveControlSelectionChanged("prepared credential inputs expired or changed before disruption; resolve them again and retry");
  }
  const active = readActiveEffectiveControl(project);
  if (!active || active.controlGeneration !== prepared.controlGeneration) {
    throw new EffectiveControlSelectionChanged("prepared credential policy changed before disruption; resolve current sources and retry");
  }
  // Admission also runs outside admin ambient state during startup. Read the
  // exact host metadata paths captured by preparation, without resolving any
  // credential or invoking an external source while the lifecycle lock is held.
  const config = parseTokenSourceConfig(readJsonFile<unknown>(prepared.tokenConfigPath, {}), prepared.tokenConfigPath);
  const registry = Object.values(config).some((source) => tokenSourceReadsRegistry(source))
    ? validateSourceRegistry(readJsonFile<unknown>(prepared.sourceConfigPath, {}), prepared.sourceConfigPath) : undefined;
  assertPreparedTokenSourceInputs(prepared, validateNetworkPolicy(active.policy, active.networkPolicyPath), config, registry);
  prepared.admittedAt ??= now;
}

export function clearPreparedRuntimeTokenSources(project: ProjectInfo): void {
  preparedRuntimeTokenSources.delete(project.paths.stateDir);
}

/** The current prepared entry for one token, checked for binding and age; undefined without a preparation. */
function currentPreparedRuntimeTokenSource(
  name: string,
  source: TokenSource,
  options: TokenResolutionOptions,
): PreparedTokenSourceEntry | undefined {
  const project = currentAdminState().runtimeContext?.project ?? adminProjectInfo();
  const prepared = preparedRuntimeTokenSources.get(project.paths.stateDir);
  if (!prepared) return undefined;
  const entry = prepared.values.get(name);
  if (!entry || entry.fingerprint !== tokenSourceFingerprint(source, options.sourceRegistry)
    || readActiveControlSelection(project as ProjectInfo)?.controlGeneration !== prepared.controlGeneration
    || Date.now() < (prepared.admittedAt ?? prepared.preparedAt) || Date.now() - (prepared.admittedAt ?? prepared.preparedAt) >= 120_000) {
    throw new EffectiveControlSelectionChanged("prepared credential inputs changed or expired; rerun runtime recovery to resolve them before disruption");
  }
  return entry;
}

/**
 * The token's value, from the current preparation when there is one, else
 * read now. `preparedReadStartedAt` is set only for a prepared value: the age
 * it carries is that of the read before the lock, whichever sync reuses it.
 */
function resolvePreparedRuntimeTokenSource(
  name: string,
  source: TokenSource,
  options: TokenResolutionOptions,
): Readonly<{ value: string; preparedReadStartedAt?: number }> {
  const entry = currentPreparedRuntimeTokenSource(name, source, options);
  if (!entry) return { value: resolveTokenSource(name, source, options) };
  // A skipped entry holds no value by construction. A due token reaching here
  // with one is a preparation that disagrees with the sync; refuse rather than
  // resolve a source now.
  if (entry.kind !== "resolved") {
    throw new EffectiveControlSelectionChanged("a prepared credential was skipped but is due; resolve current sources and retry");
  }
  const project = currentAdminState().runtimeContext?.project ?? adminProjectInfo();
  return { value: entry.value, preparedReadStartedAt: preparedRuntimeTokenSources.get(project.paths.stateDir)?.readsStartedAt };
}

/** What the current preparation decided for one token, if there is one. */
function preparedTokenEntryKind(name: string): PreparedTokenSourceEntry["kind"] | undefined {
  const project = currentAdminState().runtimeContext?.project ?? adminProjectInfo();
  return preparedRuntimeTokenSources.get(project.paths.stateDir)?.values.get(name)?.kind;
}

/**
 * Throws the deferral before any effect when a prepared-only sync would have
 * to resolve a source: no prepared set, or a due token whose preparation was
 * skipped.
 */
function assertPreparedOnlyCovers(dueTokenNames: readonly string[]): void {
  const project = currentAdminState().runtimeContext?.project ?? adminProjectInfo();
  const prepared = preparedRuntimeTokenSources.get(project.paths.stateDir);
  if (!prepared) throw new TokenSyncDeferredError("no prepared credential set for a prepared-only sync", "preparation");
  for (const name of dueTokenNames) {
    if (prepared.values.get(name)?.kind !== "resolved") {
      throw new TokenSyncDeferredError(`${name} is due and its source was not read before the lock`, "preparation");
    }
  }
}

/**
 * Runs `attempt` (a one-shot source-truth sync, or one step of a watcher
 * pass) again while another operation holds the control lock, when this
 * admin call asked to wait (`AdminState.controlLockWait`). The wait is
 * `waitWhileControlLockBusy`: an async sleep, so the host's signal handlers
 * still run and Ctrl-C or SIGTERM ends the launch at once, on a monotonic
 * clock, bounded by the launch lock window. A busy attempt fails before it
 * reads a source or writes anything. Past the bound it refuses as an
 * unwaited sync does.
 */
export async function withLaunchControlLockWait<T>(attempt: () => T | Promise<T>): Promise<T> {
  if (currentAdminState().controlLockWait !== true) return attempt();
  const project = currentAdminState().runtimeContext?.project ?? adminProjectInfo();
  const windowMs = fakeDockerMsOverride(childEnv().RUNFREE_TEST_CONTROL_LOCK_WAIT_MS);
  try {
    return await waitWhileControlLockBusy(project, attempt, {
      now: () => performance.now(),
      ...(windowMs === undefined ? {} : { windowMs }),
    });
  } catch (error) {
    if (error instanceof ControlLockBusyError) die(CONTROL_LOCK_BUSY_REFUSAL);
    throw error;
  }
}

const CONTROL_LOCK_BUSY_REFUSAL = "credential resolution cannot start while another control operation is in progress";

function assertEffectiveControlConvergedBeforeCredentialResolution(
  options: Readonly<{
    onBusy: "die" | "defer";
    phase: CredentialObservationPhase;
    /**
     * An observation this same step just made, with both consumer statuses.
     * Only the watcher's unlocked planning passes one: what it gates is
     * reading a source. The locked sync that writes always observes the proxy
     * itself, under the lock.
     */
    observed?: ProxyRuntimeObservation;
  }>,
): EffectiveCredentialSnapshot | undefined {
  if (currentAdminState().policyAccess !== "effective-read-only") return undefined;
  const discovered = projectInfo(projectRoot(), childEnv());
  const project: ProjectInfo = {
    ...discovered,
    paths: {
      ...discovered.paths,
      ...projectControlPaths(stateDir()),
      stateDir: stateDir(),
    },
  };
  const lock = tryAcquireControlLock(project, childEnv());
  if (!lock && options.onBusy === "defer") {
    throw new TokenSyncDeferredError("another control operation holds the control lock");
  }
  if (!lock) {
    // A sync that asked to wait is retried by `withLaunchControlLockWait`.
    if (currentAdminState().controlLockWait === true) throw new ControlLockBusyError(controlLockPath(project));
    die(CONTROL_LOCK_BUSY_REFUSAL);
  }
  try {
    const active = readActiveControlSelection(project);
    const converged = readConvergedPolicyReceipt(project);
    // The VM backend writes no Docker convergence receipt (it names a
    // firewall); its consumer acknowledgement is checked below.
    const vm = runtimeBackendName() === "vm";
    if (!active || (!vm && (!converged || converged.controlGeneration !== active.controlGeneration))) {
      throw new CredentialSyncNotConvergedError("credential resolution requires a selected effective policy generation with complete convergence");
    }
    // The consumers' acknowledgements are read in the same root exec as the
    // validation marker, bound to the incarnation the runtime state names.
    const observed = options.observed ?? observeProxyRuntime(options.phase, ["firewall-status", "request-proxy-status"]);
    const runtime = observed.runtime;
    // A sync under the held lifecycle lock bounds every Docker call by what
    // is left of its allowance. An observation cut there proves nothing, so
    // a deferring sync defers before any effect and the unlocked source-truth
    // sync observes the proxy again (as the pre-write re-observation does).
    if (observed.timedOut && options.onBusy === "defer") {
      throw new TokenSyncDeferredError("the proxy could not be observed within its time bound before credential resolution");
    }
    if (runtime.state !== "ready" || !runtime.id) {
      throw new CredentialSyncNotConvergedError(`credential resolution requires a validated running proxy; runtime is ${runtime.state}${runtime.validationMessage ? ` (${runtime.validationMessage})` : ""}`);
    }
    const requestProxy = observed.observation?.requestProxyStatus;
    const firewall = observed.observation?.firewallStatus;
    // VM (plan WP6.3 decisions): the request proxy's confirmation of the
    // selected generation suffices; projectd applies the dialer allowlist
    // before it pushes a generation, and a restarted dialer replays it
    // before it serves (proxy-net.ts).
    const requestProxyMatches = requestProxy?.controlGeneration === active.controlGeneration
      && (vm || requestProxy.policyGeneration === converged?.policyGeneration);
    const firewallMatches = vm || (firewall?.controlGeneration === active.controlGeneration
      && firewall.policyGeneration === converged?.policyGeneration
      && firewall.rulesetVerified === true);
    if (!requestProxyMatches || !firewallMatches) {
      throw new CredentialSyncNotConvergedError("credential resolution requires request-proxy and firewall acknowledgement of the selected effective policy generation");
    }
    const effective = readActiveEffectiveControl(project);
    if (!effective || effective.controlGeneration !== active.controlGeneration) {
      die("selected effective controls changed during credential preflight");
    }
    return {
      controlGeneration: effective.controlGeneration,
      networkPolicyPath: effective.networkPolicyPath,
      policy: effective.policy,
      project,
      lock,
      runtime,
    };
  } catch (error) {
    lock.release();
    throw error;
  }
}

function syncTokensUnderLock(
  options: TokenSyncOptions,
  policy: LoadedNetworkPolicy,
  effective?: EffectiveCredentialSnapshot,
): TokenSyncResult {
  let exactRuntime: ProxyRuntime | undefined;
  // A sync that reads no source under the held lifecycle lock defers, before
  // any effect, wherever a full sync would read, wait, or act on a runtime it
  // cannot write to exactly.
  const deferring = options.preparedOnly === true || options.preparedSourceTruth === true;
  // The journal's identity is always the derived name (its parser refuses any other), so no Docker lookup is needed.
  const rebindProject = { projectId: projectId(), composeProject: `runfree-${projectId()}` };
  const rebindAtStart = readControlPlaneRebindTransaction(stateDir(), rebindProject);
  const rebindReceipt = rebindAtStart ? serializeControlPlaneRebindTransaction(rebindAtStart) : undefined;
  const assertSelection = (): void => {
    if (effective && readActiveControlSelection(effective.project)?.controlGeneration !== effective.controlGeneration) {
      throw new EffectiveControlSelectionChanged("selected effective controls changed during credential sync");
    }
    if (exactRuntime?.state === "ready" && runtimeBackendName() === "vm") {
      // VM: no Docker rebind or control-plane receipts exist on this backend.
      // The same boot and the same confirmed generation, or nothing is written
      // (projectd and the proxy VM check the binding again, CRED-3).
      const { runtime: observed, timedOut } = observeExactProxyRuntime(exactRuntime);
      if (deferring && timedOut) {
        throw new TokenSyncDeferredError("the exact proxy could not be re-observed within its time bound before a credential write");
      }
      if (observed.state !== "ready" || observed.storeGeneration !== exactRuntime.storeGeneration
        || observed.controlGeneration !== exactRuntime.controlGeneration) {
        throw new EffectiveControlSelectionChanged("exact proxy or token store changed during credential resolution; retry sync against fresh runtime evidence");
      }
    } else if (exactRuntime?.state === "ready") {
      const rebind = readControlPlaneRebindTransaction(stateDir(), rebindProject);
      if ((rebind ? serializeControlPlaneRebindTransaction(rebind) : undefined) !== rebindReceipt
        || rebind && (CONTROL_PLANE_REBIND_PHASES.indexOf(rebind.phase) < CONTROL_PLANE_REBIND_PHASES.indexOf("control-selected")
          || rebind.candidateControlPlane?.proxyContainerId !== exactRuntime.id
          || rebind.recovery && (rebind.recovery.allowance.exhausted || Date.now() >= Date.parse(rebind.recovery.allowance.deadlineAt)
            || Date.now() < Date.parse(rebind.recovery.allowance.lastObservedAt)))) {
        throw new EffectiveControlSelectionChanged("proxy replacement receipt or recovery allowance changed before credential write; resume runtime recover");
      }
      const { runtime: observed, timedOut } = observeExactProxyRuntime(exactRuntime);
      // A sync under the held lifecycle lock bounds every Docker call by what
      // is left of its allowance; a re-observation cut there proves no
      // change, so it defers before the effect, and the unlocked source-truth
      // sync re-observes the proxy. A store that did change, a restart, or a
      // proxy that is gone is refused below.
      if (deferring && timedOut) {
        throw new TokenSyncDeferredError("the exact proxy could not be re-observed within its time bound before a credential write");
      }
      if (observed.state !== "ready" || observed.storeGeneration !== exactRuntime.storeGeneration
        || (readEffectiveControlPlaneV2(stateDir())?.selection.proxyContainerId ?? exactRuntime.id) !== exactRuntime.id) {
        throw new EffectiveControlSelectionChanged("exact proxy or token store changed during credential resolution; retry sync against fresh runtime evidence");
      }
    }
  };
  // The watcher's cancellation check runs beside every fence: the
  // linearization point is the check, so nothing is dispatched after a stop.
  const assertActive = (): void => options.lifetime?.assertActive();
  const fence = (): void => {
    assertActive();
    assertSelection();
  };
  fence();
  const status = loadTokenStatus();
  // `runtime` is the precheck's observation, reused rather than re-observed. If the
  // proxy restarted since — including while waiting for the token-store lock above —
  // assertSelection()'s store-generation fence refuses every write, and a retry observes the new proxy.
  // Without one, this phase observes the proxy itself, held names included.
  const baseline = effective?.runtime ?? options.observedRuntime;
  const observed: ProxyRuntimeObservation = baseline
    ? { runtime: baseline }
    : observeProxyRuntime("locked-sync", ["held-token-names"]);
  const runtime = observed.runtime;
  exactRuntime = runtime;
  adminVerbose(options, `proxy runtime state is ${runtime.state}`);

  const failed: string[] = [];
  const stale: string[] = [];
  const failedMessages: Record<string, string> = {};
  const receipts: TokenResolutionReceipt[] = [];
  const unprepared: string[] = [];
  const syncNowMs = options.resolutionLedger ? tokenSyncWatchNowMs() : Date.now();
  let changed = false;

  const persistedReceipts = loadPersistedTokenReceipts();
  let receiptsChanged = false;
  const retractReceipt = (tokenName: string) => {
    if (persistedReceipts.delete(tokenName)) receiptsChanged = true;
  };
  const recordReceipt = (receipt: TokenResolutionReceipt) => {
    persistedReceipts.set(receipt.tokenName, receipt);
    receiptsChanged = true;
  };
  const result = (runtimeState: ProxyRuntimeState): TokenSyncResult => {
    if ((failed.length > 0 || stale.length > 0) && options.exitOnFailure) process.exitCode = 1;
    return { failed, stale, failedMessages, changed, receipts, runtimeState, storeGeneration: runtime.storeGeneration, unprepared };
  };
  const finish = (): TokenSyncResult => {
    assertActive();
    saveTokenStatus(status);
    if (receiptsChanged) savePersistedTokenReceipts(persistedReceipts);
    return result(runtime.state);
  };
  // Shared fail-closed bookkeeping for every per-token failure branch. The
  // unreachable paths below deliberately do NOT use it: they must leave
  // status records untouched.
  const markFailed = (tokenName: string, message: string, extra: { source?: string; syncedAt?: string; report?: string } = {}) => {
    status[tokenName] = {
      ...(extra.source !== undefined ? { source: extra.source } : {}),
      ok: false,
      state: "failed",
      syncedAt: extra.syncedAt ?? new Date().toISOString(),
      message,
    };
    failed.push(tokenName);
    failedMessages[tokenName] = message;
    if (!options.quiet) console.error(`${tokenName}: ${extra.report ?? message}`);
  };
  // "Report, change nothing": the unreachable paths announce the failure and
  // return without touching per-token status records, receipts, or the store —
  // the proxy still holds and injects every value, so rewriting an `ok`/`stale`
  // record to `failed` here would misreport a healthy session.
  const reportRunUnreachable = (): TokenSyncResult => {
    const message = runtimeStateMessage("proxy-unreachable");
    for (const tokenName of Object.keys(selectedTokens(policy.tokens))) {
      failed.push(tokenName);
      failedMessages[tokenName] = message;
      if (!options.quiet) console.error(`${tokenName}: ${message}`);
    }
    return result("proxy-unreachable");
  };

  // A prepared-only sync never acts on a runtime it cannot write to exactly:
  // anything but a ready proxy defers before any effect, including the
  // validation-required wipe below.
  if (deferring && (runtime.state !== "ready" || !runtime.id || !runtime.storeGeneration)) {
    throw new TokenSyncDeferredError(`proxy runtime is ${runtime.state}`);
  }

  // A transient docker-exec failure (validation marker, StartedAt) means the
  // store generation cannot be determined for an unchanged container. Fail the
  // run: report, delete nothing, resolve nothing, write no receipts.
  if (runtime.state === "proxy-unreachable") {
    return reportRunUnreachable();
  }

  // Possession check: the single batched secret-dir listing for this run,
  // read in this phase's own proxy observation when it made one, else alone
  // under the token-store lock. Kept current across writes/removes below so end-of-run receipt pruning
  // sees tokens written this run. A failed listing is a transport failure on
  // the same channel as writes — treated like proxy-unreachable, never as
  // evidence of absence.
  let heldTokens: Set<string> | undefined;
  if (runtime.state === "ready" && runtime.id) {
    if (observed.observation) {
      const held = lockedHeldTokenNames(observed.observation);
      heldTokens = held && new Set(held);
    } else {
      heldTokens = listProxyRuntimeTokensUnderLock(runtime.id);
    }
    if (heldTokens === undefined) {
      if (deferring) throw new TokenSyncDeferredError("the proxy's held-token listing is unavailable");
      return reportRunUnreachable();
    }
  }

  // Prune receipts that no longer prove possession: dead generations (any
  // container restart) and tokens whose tmpfs file is gone (deleted by a
  // concurrent process after this file was written — resurrection guard).
  if (heldTokens && runtime.storeGeneration) {
    for (const [tokenName, receipt] of persistedReceipts) {
      if (receipt.proxyStoreGeneration !== runtime.storeGeneration || !heldTokens.has(tokenName)) {
        retractReceipt(tokenName);
      }
    }
  }

  if (runtime.state === "validation-required") {
    options.sourceSecretCache?.jwtPrivateKeys.clear();
    options.resolutionLedger?.lastResolvedAt.clear();
    options.resolutionLedger?.retryAfterFailureAt.clear();
    const message = runtimeStateMessage(runtime.state, runtime.validationMessage);
    assertActive();
    if (runtime.id) {
      changed = cleanupProxyRuntimeTokens(credentialRuntimeTarget(runtime.id, runtime), [
        ...Object.keys(policy.tokens),
        ...tokenConfigNamesForCleanup(),
      ]) || changed;
    }
    // The wipe removed every tmpfs value, so every possession claim is void.
    if (persistedReceipts.size > 0) {
      persistedReceipts.clear();
      receiptsChanged = true;
    }
    for (const tokenName of Object.keys(policy.tokens)) {
      markFailed(tokenName, message);
    }
    return finish();
  }
  let config: TokenSourceConfig;
  let hostCacheDefault: number | undefined;
  try {
    config = loadTokenConfig();
    hostCacheDefault = loadHostCacheDefault();
  } catch (error) {
    if (deferring) throw new TokenSyncDeferredError("the credential source config is unreadable");
    // Project-reachable parse/validation failure: unconditional fail-closed
    // delete (never keep-last-good), and every removal retracts its receipt.
    options.sourceSecretCache?.jwtPrivateKeys.clear();
    options.resolutionLedger?.lastResolvedAt.clear();
    options.resolutionLedger?.retryAfterFailureAt.clear();
    const message = error instanceof Error ? error.message : String(error);
    fence();
    for (const tokenName of Object.keys(policy.tokens)) {
      assertActive();
      if (runtime.id) {
        try {
          runtimeBackend().removeToken(credentialRuntimeTarget(runtime.id, runtime), tokenName);
          changed = true;
          heldTokens?.delete(tokenName);
        } catch (removalError) {
          if (removalError instanceof ChildSignaledError) throw removalError;
          // Keep the config validation failure as the primary user-facing error.
        }
      }
      retractReceipt(tokenName);
      markFailed(tokenName, message);
    }
    return finish();
  }
  let sourceRegistry: SourceRegistry | undefined;
  let sourceRegistryError: unknown;
  if (Object.values(config).some((source) => tokenSourceReadsRegistry(source))) {
    try {
      sourceRegistry = loadSourceRegistry();
    } catch (error) {
      sourceRegistryError = error;
    }
  }
  // The effective ledger for due decisions. Source-truth syncs run ledger-less
  // (every token due, every source re-read — the revocation/rotation path);
  // convergence syncs get a run-local ledger seeded from persisted receipts;
  // the watcher passes its own long-lived ledger and additionally recovers
  // persisted receipts (so a watcher restart does not re-prompt).
  const ledger = options.resolutionLedger
    ?? (options.mode === "convergence" ? newTokenResolutionLedger() : undefined);
  if (ledger && runtime.storeGeneration && sourceRegistryError === undefined) {
    seedTokenResolutionLedger({
      config,
      ledger,
      policy,
      proxyStoreGeneration: runtime.storeGeneration,
      sourceRegistry,
      persistedReceipts: Array.from(persistedReceipts.values()),
    });
  }
  if (options.preparedOnly) {
    if (sourceRegistryError) throw new TokenSyncDeferredError("the source registry is unreadable");
    // The whole due set is decided before the first effect, so a deferral can
    // never land after a write or a removal this run already made.
    const dueTokenNames: string[] = [];
    for (const tokenName of Object.keys(selectedTokens(policy.tokens))) {
      const source = config[tokenName];
      if (!source) continue;
      const registryForSource = tokenSourceReadsRegistry(source) ? sourceRegistry : undefined;
      const due = tokenDueDecision({
        heldTokens,
        hostCacheDefault,
        ledger,
        nowMs: syncNowMs,
        proxyStoreGeneration: runtime.storeGeneration,
        refresh: effectiveTokenRefresh(source, registryForSource),
        source,
        sourceRegistry: registryForSource,
        tokenName,
      });
      if (due.due && preparedTokenEntryKind(tokenName) !== "resolved") dueTokenNames.push(tokenName);
    }
    assertPreparedOnlyCovers(dueTokenNames);
  }
  if (options.preparedSourceTruth) {
    if (sourceRegistryError) throw new TokenSyncDeferredError("the source registry is unreadable");
    // Every token is due in a source-truth pass, so every configured token
    // needs a value read before the lock, and a required token needs a
    // source: the whole set is decided before the first effect.
    const covered: string[] = [];
    for (const [tokenName, tokenPolicy] of Object.entries(selectedTokens(policy.tokens))) {
      if (config[tokenName]) covered.push(tokenName);
      else if (tokenPolicy.allowAnonymous !== true) {
        throw new TokenSyncDeferredError(`${tokenName} is required and has no source`, "preparation");
      }
    }
    assertPreparedOnlyCovers(covered);
  }
  const prepared = preparedRuntimeTokenSources.get(stateDir());
  if (prepared) {
    if (sourceRegistryError) throw new EffectiveControlSelectionChanged("prepared source registry changed; restore its metadata before retrying sync");
    // Binding and age are checked for every prepared entry, skipped ones too;
    // only a due token ever reads a value (in the loop below). Under the held
    // lock an expired or rebound preparation is a deferral: nothing was
    // written yet, and the source-truth order prepares afresh.
    try {
      const expectedNames = assertPreparedTokenSourceInputs(prepared, policy, config, sourceRegistry);
      for (const name of expectedNames) currentPreparedRuntimeTokenSource(name, config[name], { quiet: true, sourceRegistry: tokenSourceReadsRegistry(config[name]) ? sourceRegistry : undefined });
    } catch (error) {
      if (deferring && error instanceof EffectiveControlSelectionChanged) {
        throw new TokenSyncDeferredError(`the prepared credential set no longer applies: ${error.message}`, "preparation");
      }
      throw error;
    }
  }
  const retryDelayMs = sourceRegistryError === undefined ? tokenRetryDelayMs(config, sourceRegistry) : 60_000;
  // Fences sit before each side-effect phase: the removal below, source
  // resolution, the proxy write, the failure removal, and the post-loop
  // cleanup and persistence. A token that is not due takes no action, so it
  // needs no proxy re-observation. A value read before the lock is taken from
  // memory, which is no effect: the write's own fence is the next
  // observation, and a source failure's removal fences itself.
  // A run's unselected credentials are not visited: their held values,
  // receipts, and status belong to the project's other sessions.
  for (const [tokenName, tokenPolicy] of Object.entries(selectedTokens(policy.tokens))) {
    const source = config[tokenName];
    if (!source) {
      fence();
      // Intentional local state change (source removed): immediate delete and
      // receipt retraction, never receipt-gated.
      if (runtime.id) {
        runtimeBackend().removeToken(credentialRuntimeTarget(runtime.id, runtime), tokenName);
        changed = true;
        heldTokens?.delete(tokenName);
      }
      retractReceipt(tokenName);
      if (tokenPolicy.allowAnonymous === true) {
        status[tokenName] = {
          ok: true,
          syncedAt: new Date().toISOString(),
          message: "unconfigured; anonymous fallback enabled",
        };
      } else {
        markFailed(tokenName, missingRequiredTokenSourceMessage(tokenName));
      }
      continue;
    }

    try {
      if (tokenSourceReadsRegistry(source) && sourceRegistryError !== undefined) {
        throw sourceRegistryError;
      }
      const registryForSource = tokenSourceReadsRegistry(source) ? sourceRegistry : undefined;
      const refresh = effectiveTokenRefresh(source, registryForSource);
      assertRefreshBeforeJwtExpiry(refresh);
      // A value the preparation re-read from its source is always written: the
      // warm bound (and a stale receipt) are why it was re-read at all.
      const forced = (options.mode === "source-truth" && options.resolutionLedger !== undefined
        && !cachedInLedger({
          tokenName, source, sourceRegistry: registryForSource, refresh, hostCacheDefault,
          ledger: options.resolutionLedger, storeGeneration: runtime.storeGeneration, nowMs: syncNowMs,
        }))
        || (options.preparedOnly === true && preparedTokenEntryKind(tokenName) === "resolved");
      const due: TokenDueDecision = forced
        // An explicit source-truth pass with a long-lived ledger (the watcher's
        // first pass after a receipt-gated launch): every token is due except
        // a 1Password value inside its cache time, and the ledger still
        // records what was resolved for the passes after it.
        ? {
            due: true,
            reason: options.preparedOnly ? "re-read before the lock" : "source-truth pass",
            ...(runtime.storeGeneration
              ? (() => {
                  const sourceFingerprint = tokenSourceFingerprint(source, registryForSource);
                  return {
                    key: tokenResolutionLedgerKey(tokenName, sourceFingerprint, runtime.storeGeneration),
                    sourceFingerprint,
                  };
                })()
              : {}),
          }
        : tokenDueDecision({
            heldTokens,
            hostCacheDefault,
            ledger,
            nowMs: syncNowMs,
            proxyStoreGeneration: runtime.storeGeneration,
            refresh,
            source,
            sourceRegistry: registryForSource,
            tokenName,
          });
      if (!due.due) {
        adminVerbose(options, `${tokenName}: skipped (${due.reason})`);
        continue;
      }
      let value: string;
      let resolvedAt = syncNowMs;
      if (options.watchPreparation) {
        const entry = currentWatchPreparedEntry(options.watchPreparation, tokenName, source, registryForSource);
        if (!entry) {
          adminVerbose(options, `${tokenName}: due (${due.reason}); its source is read before the next locked pass`);
          unprepared.push(tokenName);
          continue;
        }
        if (entry.kind === "source-failure") throw entry.error;
        value = entry.value;
        resolvedAt = entry.resolvedAt ?? syncNowMs;
      } else {
        adminVerbose(options, `${tokenName}: resolving ${describeSource(source)} source (${due.reason})`);
        if (preparedTokenEntryKind(tokenName) !== "resolved") {
          // Covered before the first effect; never a source read under the lock.
          if (options.preparedSourceTruth) throw new TokenSyncDeferredError(`${tokenName} has no value read before the lock`, "preparation");
          fence();
        }
        try {
          const resolved = resolvePreparedRuntimeTokenSource(tokenName, source, { ...options, sourceRegistry: registryForSource });
          value = resolved.value;
          // A prepared value is as old as the read before the lock, on every
          // sync that reuses it: reuse never makes it younger. A value read
          // now keeps the sync's start, which precedes the read.
          if (resolved.preparedReadStartedAt !== undefined) resolvedAt = resolved.preparedReadStartedAt;
        } catch (error) {
          // The preparation expired or was rebound between two writes: under
          // the held lock that is a deferral, never a refusal. Earlier writes
          // stand without a receipt; the unlocked order writes them again.
          if (options.preparedSourceTruth && error instanceof EffectiveControlSelectionChanged) {
            throw new TokenSyncDeferredError(`the prepared credential set no longer applies: ${error.message}`, "preparation");
          }
          throw error;
        }
      }
      fence();
      if (runtime.id) {
        adminVerbose(options, `${tokenName}: writing token value to proxy-only tmpfs`);
        try {
          runtimeBackend().setToken(credentialRuntimeTarget(runtime.id, runtime), tokenName, value);
        } catch (error) {
          // A write whose client failed after the watch stopped has an
          // unknown outcome: never compensated, never recorded.
          assertActive();
          // A signal-ended client is an unknown outcome the caller settles.
          if (options.preparedSourceTruth && error instanceof ChildSignaledError) throw error;
          // Under the held lock every call is time-bounded, and a killed
          // client may still land its write: removing now could race it. The
          // unlocked source-truth order retries instead.
          if (deferring) {
            throw new TokenSyncDeferredError(`${tokenName}: proxy token write failed: ${error instanceof Error ? error.message : String(error)}`);
          }
          throw error;
        }
        changed = true;
        heldTokens?.add(tokenName);
        // A write that completed after the watch stopped stands, but its
        // bookkeeping is skipped: the older receipt only brings the next read
        // forward.
        assertActive();
      } else {
        adminVerbose(options, `${tokenName}: source verified; proxy tmpfs write skipped because runtime is ${runtime.state}`);
      }
      if (runtime.storeGeneration) {
        const sourceFingerprint = due.sourceFingerprint ?? tokenSourceFingerprint(source, registryForSource);
        if (due.key) {
          ledger?.lastResolvedAt.set(due.key, resolvedAt);
          ledger?.retryAfterFailureAt.delete(due.key);
        }
        const receipt = {
          tokenName,
          sourceFingerprint,
          proxyStoreGeneration: runtime.storeGeneration,
          resolvedAt,
        };
        receipts.push(receipt);
        recordReceipt(receipt);
      }
      const expiresAt = signedValueExpiresAt(source, registryForSource, value);
      status[tokenName] = {
        source: source.source,
        ok: true,
        state: "ok",
        syncedAt: new Date(syncNowMs).toISOString(),
        message: runtimeStateMessage(runtime.state),
        ...(expiresAt ? { expiresAt } : {}),
      };
      if (!options.quiet) console.log(`${tokenName}: ${runtimeStateMessage(runtime.state, runtime.validationMessage)} from ${describeSource(source)}`);
    } catch (error) {
      // Cancellation and a signal-ended child are not source verdicts: they
      // leave before keep-last-good, the ledger's retry stamp, and the
      // failure removal, and nothing of this pass is persisted.
      if (error instanceof EffectiveControlSelectionChanged || error instanceof TokenSyncDeferredError
        || error instanceof CredentialCancellationError || error instanceof ChildSignaledError) throw error;
      assertActive();
      if (error instanceof ProxyTokenWriteOutcomeUnknown) {
        // Never a removal and never a source verdict: the value is re-read
        // and written again by the next pass, whose due decision no longer
        // finds a resolution for it.
        retractReceipt(tokenName);
        forgetLedgerResolutions(ledger, tokenName);
        failed.push(tokenName);
        failedMessages[tokenName] = error.message;
        if (!options.quiet) console.error(error.message);
        continue;
      }
      clearCachedSourceSecret(source, options.sourceSecretCache);
      let failureFingerprint: string | undefined;
      let failureRefresh: EffectiveTokenRefresh = { mode: "manual" };
      try {
        const registryForSource = tokenSourceReadsRegistry(source) && sourceRegistryError === undefined ? sourceRegistry : undefined;
        failureFingerprint = tokenSourceFingerprint(source, registryForSource);
        failureRefresh = effectiveTokenRefresh(source, registryForSource);
      } catch {
        // The source-resolution failure remains the user-facing diagnostic.
      }
      const message = error instanceof Error ? error.message : String(error);
      // Keep-last-good: scoped strictly to this source-resolution catch block
      // (see keepLastGoodReceipt for the full decision).
      const ages = sourceReadAges(source, failureRefresh, hostCacheDefault);
      const keptReceipt = keepLastGoodReceipt({
        error,
        receipt: persistedReceipts.get(tokenName),
        sourceFingerprint: failureFingerprint,
        storeGeneration: runtime.storeGeneration,
        held: heldTokens?.has(tokenName) === true,
        nowMs: syncNowMs,
        keepMs: ages.keepMs,
        anyFailure: options.keepLastGoodOnAnyResolutionFailure === true,
      });
      const app = readsOnePasswordApp(source, sourceRegistry);
      if (ledger && runtime.storeGeneration && failureFingerprint) {
        ledger.retryAfterFailureAt.set(tokenResolutionLedgerKey(tokenName, failureFingerprint, runtime.storeGeneration), retryReadAt({
          app, keptUntil: keptReceipt && keptReceipt.resolvedAt + ages.keepMs, nowMs: syncNowMs, retryDelayMs,
        }));
      }
      // An app read that would fall due keeps its single later attempt instead:
      // its due time has passed, so without one it would be asked for at once.
      if (keptReceipt && options.keepLastGoodOnAnyResolutionFailure && !(app && ages.dueMs !== undefined)
        && ledger && runtime.storeGeneration && failureFingerprint) {
        // A value kept because this detached pass could not read its source is
        // not retried by the same detached watcher, whose retry would read it
        // just as non-interactively and then delete it. It is read again at the
        // next launch (interactive, before the lock) or when its own refresh
        // interval falls due — the same exposure a held value had before the
        // warm path existed.
        ledger.retryAfterFailureAt.delete(tokenResolutionLedgerKey(tokenName, failureFingerprint, runtime.storeGeneration));
      }
      if (keptReceipt) {
        const heldValueResolvedAt = new Date(keptReceipt.resolvedAt).toISOString();
        const staleMessage = `${message}; keeping last-good proxy value resolved at ${heldValueResolvedAt} (stale)`;
        // The kept value's expiry, recorded when it was written.
        const expiresAt = status[tokenName]?.expiresAt;
        status[tokenName] = {
          source: source.source,
          ok: false,
          state: "stale",
          heldValueResolvedAt,
          syncedAt: new Date(syncNowMs).toISOString(),
          message,
          ...(expiresAt ? { expiresAt } : {}),
        };
        stale.push(tokenName);
        failedMessages[tokenName] = staleMessage;
        if (!options.quiet) console.error(`${tokenName}: sync failed (${staleMessage})`);
        continue;
      }
      // The failure may precede the pre-resolution fence (source registry,
      // refresh, or due checks), so fence the removal itself.
      fence();
      if (runtime.id) {
        try {
          runtimeBackend().removeToken(credentialRuntimeTarget(runtime.id, runtime), tokenName);
          changed = true;
          heldTokens?.delete(tokenName);
        } catch (removalError) {
          if (removalError instanceof ChildSignaledError) throw removalError;
          // Keep the source-resolution failure as the primary user-facing error.
        }
      }
      retractReceipt(tokenName);
      markFailed(tokenName, message, {
        source: source.source,
        syncedAt: new Date(syncNowMs).toISOString(),
        report: `sync failed (${message})`,
      });
    }
  }

  // Skipped tokens take no fence, so re-observe before the dropped-token
  // removals and the status/receipt persistence in finish().
  assertSelection();
  for (const [tokenName, source] of Object.entries(config)) {
    if (policy.tokens[tokenName]) continue;

    // Token dropped from policy: immediate delete plus receipt retraction.
    if (runtime.id) {
      assertActive();
      try {
        runtimeBackend().removeToken(credentialRuntimeTarget(runtime.id, runtime), tokenName);
        changed = true;
        heldTokens?.delete(tokenName);
      } catch (error) {
        if (error instanceof ChildSignaledError) throw error;
        const message = error instanceof Error ? error.message : String(error);
        markFailed(tokenName, message, { source: source.source, report: `cleanup failed (${message})` });
        continue;
      }
    }
    retractReceipt(tokenName);

    status[tokenName] = {
      source: source.source,
      ok: true,
      syncedAt: new Date().toISOString(),
      message: runtime.id
        ? "unused local source; proxy tmpfs token removed"
        : `unused local source; proxy sync pending (${runtime.state})`,
    };
  }

  return finish();
}

// --- Credential: typed intents + enforcement ---------------------------------

export type CredentialAddInput = {
  name: string;
  credential: CredentialFieldsInput;
  description?: string;
  reloadProxy: boolean;
  tokenSource?: TokenSourceSelection;
  refreshEvery?: string;
  cacheForSeconds?: number;
  replaceSource?: boolean;
  sync?: boolean;
};
export type CredentialLinkInput = { name: string; credential: CredentialFieldsInput; reloadProxy: boolean };
export type CredentialUnlinkInput = { name: string; host: string; header?: string; reloadProxy: boolean };
export type CredentialRemoveInput = { name: string; reloadProxy: boolean };
export type CredentialSetSourceInput = { name: string; tokenSource: TokenSourceSelection; refreshEvery?: string; cacheForSeconds?: number; replaceSource: boolean; sync: boolean };
export type CredentialClearSourceInput = { name: string };
export type CredentialStatusInput = { name?: string; showRefs?: boolean };
export type CredentialSyncInput = {
  verbose: boolean;
  watch: boolean;
  quiet: boolean;
  delayFirstSync: boolean;
  cacheSourceSecrets: boolean;
  /** Watch only: re-read every source once before the first wait, except a 1Password value inside its cache time (launch plan D4). */
  initialSourceTruth?: boolean;
  /**
   * Watch only: the watcher of a `runfree run` holds the never-ask rule for
   * its whole life.
   */
  unattended?: boolean;
  /** Watch only: the run's credential selection; the watcher acts on no other credential. */
  onlyCredentials?: readonly string[];
  /**
   * One-shot only, in-process startup. `startup-convergence`: the
   * receipt-gated warm-launch sync. `prepared-source-truth`: a cold launch's
   * source-truth sync under its held lifecycle lock, publishing only the
   * sources read before the lock, by `holdDeadlineMonotonicMs`.
   */
  mode?: "startup-convergence" | "prepared-source-truth";
  /**
   * `prepared-source-truth` only: the `performance.now()` time the startup
   * hold allowance ends, counted from when startup took the lifecycle lock.
   */
  holdDeadlineMonotonicMs?: number;
};

// --- Source: typed intents + enforcement ------------------------------------

export type SourceNameInput = { name: string };
export type SourceShowInput = SourceNameInput & { showRefs?: boolean };

// `source add` typed inputs. The yargs front-end performs the `--` split (command
// form) and flag parsing (jwt form); enforcement re-validates everything. JWT
// scalar fields accept string|string[] so a repeated flag becomes a "given once"
// error in enforcement rather than silently taking the last value.
export type SourceAddCommandInput = {
  name: string | undefined;
  replaceSource: boolean;
  command: string[];
};
export type SourceAddJwtInput = {
  name: string | undefined;
  replaceSource: boolean;
  alg: string | string[] | undefined;
  privateKeyRef: string | string[] | undefined;
  ttl: string | string[] | undefined;
  claims: string[];
  headers: string[];
};
// `credential source add google-service-account <name> ...`. The client_email
// is not an input: it is read from the key JSON at add time and pinned.
export type SourceAddGoogleServiceAccountInput = {
  name: string | undefined;
  replaceSource: boolean;
  keyJsonRef: string | string[] | undefined;
  scopes: string[];
  ttl: string | string[] | undefined;
};

type OAuthSeedHandleStore = {
  schemaVersion: 1;
  providers: Record<string, Partial<Record<ServiceOAuthCredential["seeds"][number]["field"], string>>>;
};

export function oauthMediationPolicyPath(): string {
  return childEnv().RUNFREE_OAUTH_POLICY_HOST_PATH
    ?? childEnv().RUNFREE_MCP_OAUTH_POLICY_HOST_PATH
    ?? path.join(stateDir(), "oauth-mediation-policy.json");
}

export function mcpOperationPolicyPath(): string {
  return childEnv().RUNFREE_MCP_OPERATION_POLICY_HOST_PATH
    ?? path.join(stateDir(), "mcp-operation-policy.json");
}

function oauthSeedHandlesPath(): string {
  return path.join(stateDir(), "oauth-handles.json");
}

export function serviceOAuthProviderId(svc: Service): string {
  return `service:${svc.id}`;
}

export function readOAuthSeedHandleStore(): OAuthSeedHandleStore {
  const raw = readJsonFile<unknown>(oauthSeedHandlesPath(), { schemaVersion: 1, providers: {} });
  if (!isRecord(raw) || raw.schemaVersion !== 1 || !isRecord(raw.providers)) {
    return { schemaVersion: 1, providers: {} };
  }
  const providers: OAuthSeedHandleStore["providers"] = {};
  for (const [providerId, handles] of Object.entries(raw.providers)) {
    if (!isRecord(handles)) continue;
    providers[providerId] = {};
    for (const field of ["refresh_token", "client_secret"] as const) {
      const value = handles[field];
      if (typeof value === "string" && value.startsWith(field === "refresh_token" ? "runfree_oauth_refresh_" : "runfree_oauth_secret_")) {
        providers[providerId][field] = value;
      }
    }
  }
  return { schemaVersion: 1, providers };
}

export function saveOAuthSeedHandleStore(store: OAuthSeedHandleStore): void {
  writeJsonFile(oauthSeedHandlesPath(), store, 0o600);
}

function newOAuthSeedHandle(field: ServiceOAuthCredential["seeds"][number]["field"]): string {
  const prefix = field === "refresh_token" ? "runfree_oauth_refresh_" : "runfree_oauth_secret_";
  return `${prefix}${crypto.randomBytes(32).toString("base64url")}`;
}

function ensureOAuthSeedHandles(providerId: string, oauth: ServiceOAuthCredential): Record<string, string> {
  const store = readOAuthSeedHandleStore();
  store.providers[providerId] ??= {};
  let changed = false;
  const handles: Record<string, string> = {};
  for (const seed of oauth.seeds) {
    const existing = store.providers[providerId][seed.field];
    const handle = existing ?? newOAuthSeedHandle(seed.field);
    if (!existing) {
      store.providers[providerId][seed.field] = handle;
      changed = true;
    }
    handles[seed.field] = handle;
  }
  if (changed) saveOAuthSeedHandleStore(store);
  return handles;
}

export function tokenEndpointParts(endpoint: string): { host: string; path: string } {
  let parsed: URL;
  try {
    parsed = new URL(endpoint);
  } catch {
    die(`invalid OAuth token endpoint in service registry: ${endpoint}`);
  }
  if (parsed.protocol !== "https:") die(`OAuth token endpoint must be HTTPS: ${endpoint}`);
  return {
    host: normalizeHostname(parsed.hostname),
    path: normalizePathPrefix(parsed.pathname || "/"),
  };
}

export function setAgentEnvValues(values: Record<string, string>): { changed: string[]; unchanged: string[] } {
  const entries = readAgentEnv();
  const changed: string[] = [];
  const unchanged: string[] = [];
  for (const [name, value] of Object.entries(values)) {
    if (entries[name] === value) {
      unchanged.push(name);
      continue;
    }
    entries[name] = value;
    changed.push(name);
  }
  if (changed.length > 0) saveAgentEnv(entries);
  return {
    changed: changed.sort(),
    unchanged: unchanged.sort(),
  };
}

export function removeAgentEnvValues(names: string[], expected?: Record<string, string>): string[] {
  const entries = readAgentEnv();
  const removed: string[] = [];
  for (const name of names) {
    if (!(name in entries)) continue;
    if (expected && expected[name] !== undefined && entries[name] !== expected[name]) continue;
    delete entries[name];
    removed.push(name);
  }
  if (removed.length > 0) saveAgentEnv(entries);
  return removed.sort();
}

export function serviceOAuthAgentSeedEnv(svc: Service & { oauthCredential: ServiceOAuthCredential }): Record<string, string> {
  const handles = ensureOAuthSeedHandles(serviceOAuthProviderId(svc), svc.oauthCredential);
  return Object.fromEntries(svc.oauthCredential.seeds.map((seed) => [seed.envVar, handles[seed.field]]));
}

// Agent env values the host keeps as written (never normalized to the
// placeholder): OAuth seed handles for every recorded OAuth service, and the
// recorded value of every declared service parameter.
function serviceHostOwnedAgentEnvValues(entries: Record<string, string>): Record<string, string> {
  const values: Record<string, string> = {};
  const records = loadServiceRecords();
  for (const id of Object.keys(records).sort()) {
    const svc = service(id);
    if (!svc) continue;
    if (serviceHasOAuthCredential(svc)) Object.assign(values, serviceOAuthAgentSeedEnv(svc));
    for (const parameter of serviceParameters(svc)) {
      const current = entries[parameter.envVar];
      if (current !== undefined && current !== RUNFREE_PLACEHOLDER_VALUE) {
        values[parameter.envVar] = current;
      }
    }
  }
  return values;
}

function mergeServiceOAuthProviders(records: ServiceRecords = loadServiceRecords()): Record<string, OAuthProviderPolicyForWrite> {
  const providers: Record<string, OAuthProviderPolicyForWrite> = {};
  for (const id of Object.keys(records).sort()) {
    const svc = service(id);
    if (!svc || !serviceHasOAuthCredential(svc)) continue;
    const providerId = serviceOAuthProviderId(svc);
    const handles = ensureOAuthSeedHandles(providerId, svc.oauthCredential);
    providers[providerId] = {
      kind: "service",
      resourceHost: svc.oauthCredential.resourceHost,
      ...(svc.oauthCredential.resourcePathPrefix ? { resourcePathPrefix: svc.oauthCredential.resourcePathPrefix } : {}),
      tokenEndpoints: [svc.oauthCredential.tokenEndpoint],
      seeds: svc.oauthCredential.seeds.map((seed) => ({
        field: seed.field,
        handle: handles[seed.field],
        secretRef: seed.tokenName,
      })),
    };
  }
  return providers;
}

function readMcpOAuthProvidersForMerge(filePath: string): Record<string, OAuthProviderPolicyForWrite> {
  try {
    const raw = JSON.parse(fs.readFileSync(filePath, "utf8")) as unknown;
    if (!isRecord(raw)) return {};
    const providers: Record<string, OAuthProviderPolicyForWrite> = {};
    if (isRecord(raw.providers)) {
      for (const [providerId, provider] of Object.entries(raw.providers)) {
        if (!isRecord(provider)) continue;
        const kind = provider.kind === undefined ? "mcp" : provider.kind;
        if (kind !== "mcp") continue;
        providers[providerId] = { ...provider, kind: "mcp" } as OAuthProviderPolicyForWrite;
      }
      return providers;
    }
    if (isRecord(raw.servers)) {
      for (const [providerId, provider] of Object.entries(raw.servers)) {
        if (!isRecord(provider)) continue;
        providers[`mcp:${providerId}`] = { ...provider, kind: "mcp" } as OAuthProviderPolicyForWrite;
      }
    }
    return providers;
  } catch {
    return {};
  }
}

export function writeMergedOAuthMediationPolicy(records: ServiceRecords = loadServiceRecords()): void {
  const callbackPort = Number.parseInt(childEnv().RUNFREE_MCP_OAUTH_CALLBACK_PORT ?? "", 10) || mcpOAuthCallbackPort(projectRoot());
  const filePath = oauthMediationPolicyPath();
  const mcpProviders = readMcpOAuthProvidersForMerge(filePath);
  const serviceProviders = mergeServiceOAuthProviders(records);
  const policy: OAuthMediationPolicyForWrite = {
    callback: {
      port: callbackPort,
      url: `http://localhost:${callbackPort}/callback`,
    },
    providers: {
      ...mcpProviders,
      ...serviceProviders,
    },
  };
  writeOAuthMediationPolicy(filePath, policy);
}

export function enabledOAuthEndpointPaths(records: ServiceRecords): Map<string, Set<string>> {
  const result = new Map<string, Set<string>>();
  for (const id of Object.keys(records)) {
    const svc = service(id);
    if (!svc || !serviceHasOAuthCredential(svc)) continue;
    const endpoint = tokenEndpointParts(svc.oauthCredential.tokenEndpoint);
    const paths = result.get(endpoint.host) ?? new Set<string>();
    paths.add(endpoint.path);
    result.set(endpoint.host, paths);
  }
  return result;
}

export function requestRuleEquals(rule: RequestPolicyJson | undefined, methods: string[], pathPrefixes: string[]): boolean {
  if (!rule) return false;
  return JSON.stringify(rule.methods ?? []) === JSON.stringify(methods)
    && JSON.stringify(rule.pathPrefixes ?? []) === JSON.stringify(pathPrefixes)
    && rule.gitPush === undefined
    && rule.writeAction === undefined
    && rule.readPathPrefixes === undefined
    && rule.writePathPrefixes === undefined
    && rule.graphql === undefined;
}

// --- Service: typed intents + enforcement ------------------------------------

export type ServiceEnableInput = {
  id: string;
  tokenSource: TokenSourceSelection;
  fromOnePasswordItem?: string;
  // `--via` with `--from-1password-item`: the 1password connection source the
  // item's fields are read through, saved on every binding it creates.
  fromOnePasswordItemVia?: string;
  // Raw `--param <key>=<value>` arguments (or prompt answers in the same
  // shape); parsed and validated by planDesiredServiceEnable against the
  // service's declared parameters.
  parameters?: string[];
  replaceSource: boolean;
  skipBroad: boolean;
  skipHosts?: string[];
  expectedUserServiceDigest?: string;
  // Tri-state selection for the service's hosts: --read-only => deny,
  // --allow-write => allow, neither/absent => no per-host writeAction (the
  // compiled project default / built-in default applies).
  readOnly?: boolean;
  allowWrite?: boolean;
  // Internal agent bootstrap mode: preserve stricter existing writeAction
  // fields and emit only concise changed-state output.
  automatic?: boolean;
  quiet?: boolean;
  reloadProxy: boolean;
};
export type ServiceDisableInput = { id: string; reloadProxy: boolean };
export type ServiceExplainInput = { id: string };
export type ServiceDiffInput = { apply: boolean; reloadProxy: boolean };
export type ServiceDefineInput = { id: string; fromFile?: string; replace: boolean; yes: boolean };
export type ServiceUndefineInput = { id: string };
export type ServiceConfigureInput = { id: string; reloadProxy: boolean };

// --- MCP: typed intents + enforcement ----------------------------------------

export type McpExplainInput = { agent: McpAgent; server: string; source?: McpSourceScope; json: boolean };
export type McpConfigureInput = { agents?: McpAgent[]; server?: string };
export type McpRevokeInput = { agent: McpAgent; server: string; source?: McpSourceScope };
export type McpEnableInput = {
  agent: McpAgent;
  server: string;
  source?: McpSourceScope;
  tokenSource: TokenSourceSelection;
  replaceSource: boolean;
  // `--oauth-host` values, validated by the intent.
  oauthHosts: string[];
  // false with `--no-discover`: no network call is made.
  discover: boolean;
  // Whether a person can answer the one review prompt (TTY on stdin and stdout).
  interactive: boolean;
};
export type McpRulesInput = { agent: McpAgent; server: string; source?: McpSourceScope; tool?: string; write?: WriteAction };

// --- Services ----------------------------------------------------------------
//
// Services expand to exact hostnames in network-policy.json (and, when a
// credential is configured, proxy token policy); which services are enabled
// (and at which revision) is recorded under the `services` key of
// .runfree/runfree.json. That record is descriptive project content only: no
// code path grants access from it — access comes solely from the policy file.

export type ServiceWriteMode = "read-only" | "allow-write";
export type ServiceRecord = { revision: number; skippedHosts?: string[]; writeMode?: ServiceWriteMode; digest?: string; hosts?: string[] };
export type ServiceRecords = Record<string, ServiceRecord>;

function projectConfigPath(): string {
  return projectRunfreePath(projectRoot(), "config");
}

// The `services` record travels through the raw config object: the typed config
// rebuilt by readConfigResultFromPath drops unknown top-level keys, so reads and
// rewrites must go through readRawProjectConfig (see config.ts).
function loadRawProjectConfig(): Record<string, unknown> {
  try {
    return readRawProjectConfig(projectRoot(), projectConfigPath());
  } catch (error) {
    die(error instanceof Error ? error.message : String(error));
  }
}

// Lenient parse: .runfree/runfree.json is project content, so hostile or
// malformed records are ignored loudly instead of trusted or fatal.
export function parseServiceRecords(raw: Record<string, unknown>): ServiceRecords {
  const records: ServiceRecords = {};
  const value = raw.services;
  if (value === undefined) return records;
  if (!isRecord(value)) {
    warn(".runfree/runfree.json service records must be an object; ignoring it");
    return records;
  }
  for (const [id, entry] of Object.entries(value)) {
    if (!isRecord(entry) || typeof entry.revision !== "number" || !Number.isInteger(entry.revision) || entry.revision < 1) {
      warn(`.runfree/runfree.json service record ${id} is malformed; ignoring it`);
      continue;
    }
    let skippedHosts: string[] | undefined;
    if (entry.skippedHosts !== undefined) {
      if (!Array.isArray(entry.skippedHosts) || !entry.skippedHosts.every((host) => typeof host === "string")) {
        warn(`.runfree/runfree.json service record ${id}.skippedHosts is malformed; ignoring it`);
      } else if (entry.skippedHosts.length > 0) {
        skippedHosts = entry.skippedHosts as string[];
      }
    }
    let writeMode: ServiceWriteMode | undefined;
    if (entry.writeMode !== undefined) {
      if (entry.writeMode !== "read-only" && entry.writeMode !== "allow-write") {
        warn(`.runfree/runfree.json service record ${id}.writeMode is malformed; ignoring it`);
      } else {
        writeMode = entry.writeMode;
      }
    }
    let digest: string | undefined;
    if (entry.digest !== undefined) {
      if (typeof entry.digest !== "string" || !entry.digest.startsWith("sha256:")) {
        warn(`.runfree/runfree.json service record ${id}.digest is malformed; ignoring it`);
      } else {
        digest = entry.digest;
      }
    }
    let hosts: string[] | undefined;
    if (entry.hosts !== undefined) {
      const normalizedHost = (host: unknown): host is string => {
        if (typeof host !== "string") return false;
        try {
          return normalizeHostname(host) === host;
        } catch {
          return false;
        }
      };
      if (!Array.isArray(entry.hosts) || !entry.hosts.every(normalizedHost)) {
        warn(`.runfree/runfree.json service record ${id}.hosts is malformed; ignoring it`);
      } else if (entry.hosts.length > 0) {
        hosts = entry.hosts as string[];
      }
    }
    records[id] = {
      revision: entry.revision,
      ...(skippedHosts ? { skippedHosts } : {}),
      ...(writeMode ? { writeMode } : {}),
      ...(digest ? { digest } : {}),
      ...(hosts ? { hosts } : {}),
    };
  }
  return records;
}

export function loadServiceRecords(): ServiceRecords {
  return parseServiceRecords(loadRawProjectConfig());
}

export type CredentialOwner =
  | { kind: "service"; id: string }
  | { kind: "mcp"; agent: McpAgent; server: string };

// Structural low-level credential edits must not drift state owned by a
// composite workflow. Project service records are accepted only when they
// reconcile with a trusted curated definition; user-* names remain reserved by
// construction. MCP ownership comes from the host-owned approval inventory.
export function credentialOwner(name: string): CredentialOwner | undefined {
  if (isUserServiceId(name)) return { kind: "service", id: name };

  const records = loadServiceRecords();
  for (const id of Object.keys(records).sort()) {
    const svc = service(id);
    if (!svc) continue;
    const names = [
      ...(serviceHasCredential(svc) ? [svc.credential.tokenName] : []),
      ...(serviceHasOAuthCredential(svc) ? svc.oauthCredential.seeds.map((seed) => seed.tokenName) : []),
    ];
    if (names.includes(name)) return { kind: "service", id };
  }

  const inventory = mcpInventory({
    projectRoot: projectRoot(),
    env: childEnv(),
    approvalPath: mcpApprovalPath(stateDir()),
  });
  for (const entry of inventory.entries) {
    if (entry.source !== "project" || entry.decision.status !== "approved") continue;
    if (entry.tokenBindings?.some((binding) => binding.tokenName === name)) {
      return { kind: "mcp", agent: entry.agent, server: entry.name };
    }
  }
  return undefined;
}

export function describeCredentialOwner(owner: CredentialOwner): string {
  return owner.kind === "service"
    ? `service ${owner.id}`
    : `project MCP server ${owner.agent} ${owner.server}`;
}

export function credentialOwnerRemediation(owner: CredentialOwner): string {
  return owner.kind === "service"
    ? `runfree service disable ${owner.id}`
    : `runfree mcp revoke ${owner.agent} ${owner.server}`;
}

export function saveServiceRecords(records: ServiceRecords): void {
  const raw = loadRawProjectConfig();
  if (Object.keys(records).length === 0) {
    if (raw.services === undefined) return;
    delete raw.services;
  } else {
    raw.services = Object.fromEntries(Object.keys(records).sort().map((id) => [id, records[id]]));
  }
  writeSafeTextFile(projectConfigPath(), `${policyJson(raw)}\n`, 0o600);
}

export type ServiceHostKeep = { reason: string; requestRule?: boolean };

// Conservative keep computation for `service disable` and `service diff`
// removals: a host is removed only when nothing else requires it. The
// `requests` check is load-bearing — request rules must reference allowlisted
// hosts, so removing a ruled host would write a policy that fails
// validateNetworkPolicy() and break the next cold start. The credential-mapping
// check independently pins any host carrying an injected credential, which also
// covers services enabled by an older CLI (policy-only, no record).
export function serviceHostKeepReason(
  policy: PolicyJson,
  records: ServiceRecords,
  currentId: string,
  host: string,
  registry: Record<string, Service> = SERVICES,
): ServiceHostKeep | undefined {
  if (policy.requests?.[host]) {
    return { reason: "still has request rules", requestRule: true };
  }
  const credentialRefs = credentialRefsForHost(policy, host);
  if (credentialRefs.length > 0) {
    const tokens = Array.from(new Set(credentialRefs.map(({ tokenName }) => tokenName))).sort();
    return { reason: `required by token credential mapping: ${tokens.join(", ")}` };
  }
  for (const id of Object.keys(records).sort()) {
    if (id === currentId) continue;
    const record = records[id];
    if (record.hosts?.includes(host)) {
      return { reason: `required by enabled service ${id}` };
    }
    const other = registry[id];
    if (!other) continue;
    const skipped = new Set(record.skippedHosts ?? []);
    if (serviceHostNames(other).some((otherHost) => otherHost === host && !skipped.has(otherHost))) {
      return { reason: `required by enabled service ${id}` };
    }
  }
  return undefined;
}

export type ServiceDiffEntry = {
  id: string;
  recordedRevision: number;
  currentRevision: number;
  toAdd: string[];
  toRemove: string[];
  kept: Array<{ host: string } & ServiceHostKeep>;
  recordedDigest?: string;
  currentDigest?: string;
  definitionProblem?: string;
  credentialLinksToAdd?: CredentialPolicyJson[];
  credentialLinksToRemove?: CredentialPolicyJson[];
  tokenDescriptionChanged?: boolean;
  tokenAllowAnonymousChange?: { from: boolean; to: boolean };
  tokenPolicyRemove?: boolean;
  agentEnvToAdd?: string[];
  requestRuleChanges?: Array<{
    host: string;
    field: keyof RequestPolicyJson;
    from?: unknown;
    to: unknown;
    reason: "missing" | "reconcile" | "trusted-migration";
  }>;
  acceptedRequestOverrides?: Array<{
    host: string;
    field: keyof RequestPolicyJson;
    actual: unknown;
    desired: unknown;
  }>;
  requestRuleConflicts?: Array<{
    host: string;
    field: keyof RequestPolicyJson;
    actual: unknown;
    desired: unknown;
  }>;
};

export function dockerAvailable(): boolean {
  if (!commandExists("docker")) return false;
  // No `--format`: with one, Docker exits 0 although the daemon answered with
  // an error, and a caller would then read a running proxy as absent.
  return adminDockerClient().info().status === 0;
}

export function composeProject(): string | undefined {
  const client = adminDockerClient();
  const ps = client.listContainers({
    all: true,
    quiet: true,
    filters: filterValues(corroboratedComposeProjectContainerFilters(currentAdminState().projectId, composeProjectNameForAdmin())),
  });
  const agentId = ps.stdout.trim().split(/\s+/).filter(Boolean)[0];
  if (!agentId) return undefined;
  const inspect = client.inspect([agentId], { format: "{{ index .Config.Labels \"com.docker.compose.project\" }}" });
  const project = inspect.stdout.trim();
  if (inspect.status !== 0 || project === "" || project === "<no value>") return undefined;
  return project;
}

export function proxyContainerId(project: string): string | undefined {
  const ps = adminDockerClient().listContainers({
    all: true,
    quiet: true,
    noTrunc: true,
    filters: filterValues(composeServiceContainerFilters(project, "proxy")),
  });
  return ps.stdout.trim().split(/\s+/).filter(Boolean)[0];
}

function containerRunning(id: string): boolean {
  const running = adminDockerClient().inspect([id], { format: "{{.State.Running}}" });
  return running.status === 0 && running.stdout.trim() === "true";
}

export type DoctorInput = { postFailure: boolean; tail?: string };

// Level-triggered proxy status files (see the convergent proxy token store
// design spec). Each policy consumer maintains its own generation status file
// in a dedicated proxy status tmpfs: the root firewall supervisor writes
// firewall.json, the uid-1001 request proxy writes request-proxy.json into a
// uid-1001-owned subdirectory pre-created by the entrypoint. Paths, shapes,
// and the single-line JSON framing come from the shared
// @runfree/runtime-contracts/proxy-status contract (also used by the proxy
// writers), so the two halves of the ack protocol cannot silently diverge.
// The CLI reads them over the same trusted host→proxy docker-exec channel as
// token writes. No control decision reads the docker log stream; logs are
// diagnostics only.

// One exec per poll: each status file is a single JSON line, emitted in fixed
// order with `{}` standing in for a missing file so the split stays aligned.
function readProxyPolicyStatusFiles(proxyId: string): { firewall?: ParsedGenerationStatus; requestProxy?: ParsedGenerationStatus } | undefined {
  const script = [firewallStatusPath(), requestProxyStatusPath()]
    .map((file) => `if [ -f ${shellSingleQuote(file)} ]; then cat ${shellSingleQuote(file)}; else printf '{}'; fi; echo`)
    .join("; ");
  const result = adminDockerClient().exec(proxyId, ["sh", "-c", script]);
  if (result.status !== 0) return undefined;
  const lines = result.stdout.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  if (lines.length !== 2) return undefined;
  return {
    firewall: parseGenerationStatusLine(lines[0]),
    requestProxy: parseGenerationStatusLine(lines[1]),
  };
}

// Readiness derives from the request proxy's level-triggered status file, not
// a `docker logs` scrape: a missed or rotated log line can no longer produce a
// false timeout, and there is no dependence on the Docker log driver.
function waitForProxy(project: string): void {
  for (let attempt = 0; attempt < 30; attempt += 1) {
    const id = proxyContainerId(project);
    if (id) {
      const statusFiles = readProxyPolicyStatusFiles(id);
      if (statusFiles?.requestProxy) return;
    }
    sleepSyncMs(1000);
  }
  die("proxy did not become ready; run 'runfree logs proxy' for details");
}

export function printTokenSyncFailures(sync: { failed: string[]; stale?: string[]; failedMessages: Record<string, string> }): void {
  for (const tokenName of [...sync.failed, ...(sync.stale ?? [])]) {
    const message = sync.failedMessages[tokenName];
    if (message) console.error(`${tokenName}: ${message}`);
  }
}

type ProxyReloadOptions = { continueOnTokenSyncFailure?: boolean; force?: boolean };

// Quiet token sync plus the shared reporting for the reload/convergence
// flows. Hard failures are fatal (exit 1 unless continueOnTokenSyncFailure);
// stale keeps are warnings only — the proxy still injects a receipt-proven
// value and the watcher/next sync retries — so a missed 1Password prompt on
// an unrelated mutation or session start never fails the command.
async function runQuietTokenSync(mode: TokenSyncMode, options: ProxyReloadOptions, failureSuffix = ""): Promise<{ ok: boolean; sync: TokenSyncResult }> {
  const sync = await syncTokensSettlingSignals({ quiet: true, exitOnFailure: false, mode });
  currentAdminState().tokenResolutionReceipts = sync.receipts;
  printTokenSyncFailures(sync);
  if (sync.failed.length > 0) {
    console.error(`runfree: credential sync failed for: ${sync.failed.join(", ")}${failureSuffix}`);
    if (!options.continueOnTokenSyncFailure) {
      process.exitCode = 1;
      return { ok: false, sync };
    }
  }
  return { ok: true, sync };
}

function printProxyReloadSummary(headline: string, policy: LoadedNetworkPolicy, sync: TokenSyncResult): void {
  console.log(headline);
  console.log(`allowed hosts: ${policy.allowedHosts.length}`);
  console.log(`credential tokens: ${Object.keys(policy.tokens).join(", ") || "none"}`);
  const warnings = [...sync.failed, ...sync.stale];
  if (warnings.length > 0) {
    console.log(`credential sync warnings: ${warnings.join(", ")}`);
  }
}

// Shared "proxy is not there" tail for reload/convergence: verify sources,
// report, and explain that policy and tokens apply on the next runfree. No
// sync mode is threaded through: without a live store generation every token
// is due regardless of mode, so the distinction is meaningless here.
async function syncTokensWithoutRunningProxy(message: string, options: ProxyReloadOptions): Promise<void> {
  if (!(await runQuietTokenSync("source-truth", options)).ok) return;
  console.log(message);
}

// A stale-digest runtime (e.g. a proxy image from before a CLI upgrade)
// cannot be fixed by restarting the container: only `runfree up` recreates
// it, and its image may predate the convergence status files entirely, so a
// restart would wipe the token store and then fail readiness for nothing.
async function reportRuntimeValidationRequired(runtime: ProxyRuntime, options: ProxyReloadOptions): Promise<void> {
  console.error(`runfree: ${runtime.validationMessage ?? "runtime validation required; run \`runfree up\`"}`);
  console.error(`runfree: a proxy restart cannot revalidate this runtime; run \`${remedy.up()}\` to recreate it`);
  // Mode is irrelevant here: validation-required syncs wipe fail-closed
  // before any due decision.
  await runQuietTokenSync("source-truth", options);
}

/**
 * The restore half of `runtime reload-policy --force`. The restore runs the
 * ephemeral helpers itself (it has no validation to reuse), so it gets the
 * budgeted IO for its work and the unbudgeted base IO as the helpers'
 * containment IO: helper reclaim must be able to run after the budget ends
 * (security review C4).
 */
export async function restoreAdmissionAfterProxyRestart(input: {
  plan: ActiveRuntimePlan;
  lifecycleLock: ProjectLifecycleLock;
  proxyId: string;
  deadline: number;
  baseIO: RuntimeIO;
}): Promise<void> {
  const { restoreSameProxySessionAdmission } = await import("../runtime/startup.ts");
  await restoreSameProxySessionAdmission({
    plan: input.plan,
    io: withLifecycleOperationBudget(input.baseIO, () => input.deadline - performance.now()),
    containmentIO: input.baseIO,
    lifecycleLock: input.lifecycleLock,
    proxyId: input.proxyId,
  });
}

async function restartProxyAndSync(project: string, proxyId: string, policy: LoadedNetworkPolicy, options: ProxyReloadOptions): Promise<void> {
  // The live generation is resolved before any source read or proxy restart:
  // a restart this command cannot revalidate is refused while nothing changed.
  const resolvedBefore = currentRuntimeValidationTarget();
  if (!resolvedBefore.ok) die(runtimeContractUncheckable(resolvedBefore.cause));
  const { context } = resolvedBefore.target;
  const hostProject = context.project;
  prepareRuntimeTokenSources();
  try {
  const lifecycleLock = await tryAcquireProjectLifecycleLockWithRetry(context);
  if (!lifecycleLock) die("proxy reload could not acquire the lifecycle lock; retry after the current operation completes");
  try {
    const deadline = performance.now() + LIFECYCLE_OPERATION_BUDGET_MS;
    await adminLifecycleDeadline.run(deadline, async () => {
    assertSessionDisruptionAuthorized({
      stateDir: stateDir(), expectedProject: { projectId: projectId(), composeProject: project },
      lifecycleLock, operation: "runtime reload-policy", force: options.force, env: childEnv(),
    });
    if (proxyContainerId(project) !== proxyId) die("proxy changed before restart; retry runtime reload-policy");
    const wasRunning = containerRunning(proxyId);
    lifecycleLock.assertHeld();
    admitPreparedRuntimeTokenSources(hostProject);
    const dockerClient = adminDockerClient();
    const result = wasRunning
      ? dockerClient.restartContainer(proxyId)
      : dockerClient.startContainer(proxyId);
    if (result.status !== 0) die(result.stderr.trim() || "docker failed while restarting proxy");
    waitForProxy(project);
    lifecycleLock.assertHeld();
    if (proxyContainerId(project) !== proxyId) die("proxy identity changed during restart; use runfree up to recover");
    // The restore pass runs even with no session to restore: the restarted
    // proxy recreated its session-file directory and removed the
    // host-published eligibility with it, and a proxy holding no eligibility
    // serves nothing when its sessions come back. A project with no durable
    // effective selection has no eligibility to republish and nothing that
    // could be serving, so there is nothing for the pass to act on.
    const { readEffectiveControlPlaneV2 } = await import("../runtime/component-state-v2.ts");
    if (readEffectiveControlPlaneV2(stateDir())) {
      const resolved = currentRuntimeValidationTarget();
      if (!resolved.ok) die(`proxy restart needs exact runtime inputs to restore sessions (${resolved.cause}); restore the inputs and retry runtime reload-policy --force`);
      const { nodeRuntimeIO } = await import("../runtime.ts");
      await restoreAdmissionAfterProxyRestart({ plan: resolved.target.plan, lifecycleLock, proxyId, deadline, baseIO: nodeRuntimeIO });
    }
    lifecycleLock.assertHeld();
    console.log("proxy restart: pending requests interrupted; approval grants and remembered denials reset; audit observations may be lost");
    });
  } finally {
    lifecycleLock.release();
  }
  // Credential resolution rechecks the selected policy and exact proxy store.
  // Prompts run after the admission critical section has released its fence.
  const { ok, sync } = await runQuietTokenSync("source-truth", options, "; proxy tmpfs token files were removed");
  if (!ok) return;
  printProxyReloadSummary("proxy reload: done", policy, sync);
  } finally { clearPreparedRuntimeTokenSources(hostProject); }
}

/** The runtime context of this admin state: the supplied one, or one built from the admin project (as the restart path does). */
function adminRuntimeContext(): RuntimeContext {
  const supplied = currentAdminState().runtimeContext;
  if (supplied) return supplied;
  const project = adminProjectInfo();
  // The package runtime, as the credential validation target uses: never a
  // leftover runtime tree under the state dir.
  return { projectRoot: projectRoot(), project, runtimeRoot: currentAdminState().packageRoot, env: childEnv() };
}

/**
 * convergeProxyPolicy on the VM backend: projectd `setPolicy` (it replies
 * once the request proxy reports the generation, so it is the ack), then the
 * same receipt-gated token sync. No daemon → the "not running" tail, which is
 * then true; another build or an unapproved policy → saved, reported.
 */
async function convergeVmProxyPolicy(policy: LoadedNetworkPolicy, options: ProxyReloadOptions): Promise<void> {
  const { nodeRuntimeIO } = await import("../runtime.ts");
  const activation = await runtimeBackend().setPolicy(adminRuntimeContext(), nodeRuntimeIO);
  if (activation.kind === "selected") {
    await syncTokensWithoutRunningProxy("proxy VM not running; policy and tokens will apply on next runfree", options);
    return;
  }
  if (activation.kind !== "converged") {
    // Saved, not applied: a failure, as `runfree policy use-approved` reports it.
    die(`effective policy: saved, not applied: ${activation.reason}`);
  }
  const { ok, sync } = await runQuietTokenSync("convergence", options);
  if (!ok) return;
  printProxyReloadSummary("proxy policy converged (no restart)", policy, sync);
}

// Explicit recovery / big-hammer tool (`runfree runtime reload-policy`): container
// restart plus full source-truth token re-sync. Also required when the proxy
// container is stopped or for changes a running proxy cannot pick up (CA
// material, compose topology). Policy mutations use convergeProxyPolicy.
export async function reloadProxy(options: ProxyReloadOptions = {}): Promise<void> {
  // The VM backend has no proxy container: `reload-policy` is its own
  // setPolicy or proxy VM restart (spec §14), never a Docker probe that
  // would report a running proxy VM as "proxy not running".
  if (runtimeBackendName() === "vm") {
    await runtimeBackend().restart({ force: options.force === true }, adminRuntimeContext);
    return;
  }
  const policy = loadPolicy();

  if (!dockerAvailable()) {
    await syncTokensWithoutRunningProxy("proxy not inspected: docker unavailable; policy and tokens will apply on next runfree", options);
    return;
  }

  const project = composeProject();
  const currentProxy = project ? proxyContainerId(project) : undefined;
  if (!project || !currentProxy) {
    await syncTokensWithoutRunningProxy("proxy not running; policy and tokens will apply on next runfree", options);
    return;
  }

  if (containerRunning(currentProxy)) {
    const runtime = proxyRuntime();
    if (runtime.state === "validation-required") {
      await reportRuntimeValidationRequired(runtime, options);
      return;
    }
  }

  await restartProxyAndSync(project, currentProxy, policy, options);
}

function convergeAckTimeoutMs(): number {
  return fakeDockerMsOverride(childEnv().RUNFREE_TEST_CONVERGE_ACK_TIMEOUT_MS) ?? 10_000;
}

type ProxyPolicyAck =
  | { converged: true }
  | { converged: false; reason: string };

// Wait, bounded, for BOTH policy consumers to report the expected generation
// through their level-triggered status files. Both are required because the
// firewall owns the real egress boundary (nftables allowed_ipv4): a widening
// is not effective, and a removal is not enforced, until the firewall reloads.
// The ack is an observation mechanism only — the proxy's own file watch
// applies policy regardless of whether the CLI observes it.
function awaitProxyPolicyAck(proxyId: string, expectedGeneration: string): ProxyPolicyAck {
  const timeoutMs = convergeAckTimeoutMs();
  const deadline = Date.now() + timeoutMs;
  let lastReason = "no status observed";
  while (true) {
    const statusFiles = readProxyPolicyStatusFiles(proxyId);
    if (statusFiles === undefined) {
      lastReason = "proxy status files could not be read over docker exec";
    } else {
      const firewall = statusFiles.firewall;
      const requestProxy = statusFiles.requestProxy;
      const firewallOk = firewall?.generation === expectedGeneration && firewall.rulesetVerified === true;
      const requestProxyOk = requestProxy?.generation === expectedGeneration;
      if (firewallOk && requestProxyOk) return { converged: true };
      lastReason = !requestProxyOk
        ? `request proxy reports ${requestProxy?.generation ?? "no readable status"}`
        : firewall?.generation !== expectedGeneration
          ? `firewall reports ${firewall?.generation ?? "no readable status"}`
          : "firewall ruleset verification has not passed for the new effective policy generation";
    }
    const remaining = deadline - Date.now();
    if (remaining <= 0) return { converged: false, reason: lastReason };
    sleepSyncMs(Math.min(remaining, 500));
  }
}

// Restart-free policy convergence: the default follow-up for policy-mutating
// admin intents. All three proxy policy consumers hot-reload on their own
// (request proxy file watch, firewall supervisor poll, OAuth mediation mtime
// check); this waits for the generation acks and then runs a receipt-gated
// token sync, so the container is never restarted, the store generation stays
// stable, and held credentials are never re-resolved or re-prompted. On ack
// timeout or exec failure it falls back — loudly — to the restart path.
export async function convergeProxyPolicy(options: ProxyReloadOptions = {}): Promise<void> {
  // Re-load the policy file just written through the shared policyGeneration
  // path so CLI and proxy hash identical normalized bytes.
  const policy = loadPolicy();
  if (runtimeBackendName() === "vm") {
    await convergeVmProxyPolicy(policy, options);
    return;
  }

  if (!dockerAvailable()) {
    await syncTokensWithoutRunningProxy("proxy not inspected: docker unavailable; policy and tokens will apply on next runfree", options);
    return;
  }

  const project = composeProject();
  const currentProxy = project ? proxyContainerId(project) : undefined;
  if (!project || !currentProxy) {
    await syncTokensWithoutRunningProxy("proxy not running; policy and tokens will apply on next runfree", options);
    return;
  }

  if (!containerRunning(currentProxy)) {
    // A stopped proxy cannot hot-reload; starting it is the restart path (the
    // tmpfs store is empty in either case).
    console.error("runfree: proxy container is not running; starting it (credential sources will re-resolve)");
    await restartProxyAndSync(project, currentProxy, policy, options);
    return;
  }

  const ack = awaitProxyPolicyAck(currentProxy, policy.generation);
  if (!ack.converged) {
    // Distinguish a runtime that cannot acknowledge (stale digest — e.g. a
    // proxy image from before this CLI version, which never writes the status
    // files) from a genuinely unresponsive consumer. Restarting the former
    // wipes the token store and then fails readiness for nothing; only
    // `runfree up` fixes it.
    const runtime = proxyRuntime();
    if (runtime.state === "validation-required") {
      console.error(`runfree: proxy did not acknowledge policy generation ${policy.generation} (${ack.reason})`);
      await reportRuntimeValidationRequired(runtime, options);
      return;
    }
    console.error(`runfree: proxy did not acknowledge policy generation ${policy.generation} (${ack.reason}); falling back to a proxy restart`);
    console.error("runfree: the restart resets the proxy token store generation — held credentials will re-resolve from their sources, so source prompts (e.g. 1Password) may reappear");
    await restartProxyAndSync(project, currentProxy, policy, options);
    return;
  }

  // Receipt-gated: only genuinely new or changed tokens resolve. StartedAt is
  // unchanged, the store generation is stable, existing tokens are untouched.
  const { ok, sync } = await runQuietTokenSync("convergence", options);
  if (!ok) return;
  printProxyReloadSummary("proxy policy converged (no restart)", policy, sync);
}

// Run an admin action within the admin state, normalizing its exit code and
// AdminExit handling. Yargs admin command modules (and the in-process runtime
// admin) use this to invoke typed enforcement (intent -> host logic) after
// parsing — it is the single execution wrapper for every admin mutation.
/**
 * Sets `process.exitCode`, clearing it for `undefined` under both runtimes.
 *
 * Under Bun (the compiled CLI) assigning `undefined` keeps the previous exit
 * code, where Node clears it. A deferred sync's 75 then became the status of
 * the successful sync after it, and a cold launch that took the unlocked
 * fallback exited 75. Assigning 0 first clears it under Bun; the `undefined`
 * after it restores Node's unset state. Either way the process exits 0.
 */
function setExitCode(value: typeof process.exitCode): void {
  if (value === undefined) process.exitCode = 0;
  process.exitCode = value;
}

export async function runAdminAction(state: AdminState, action: () => Promise<void> | void): Promise<number> {
  const previousExitCode = process.exitCode;
  setExitCode(undefined);
  state.tokenResolutionReceipts = [];
  try {
    await adminStateStorage.run(state, action);
    const status = typeof process.exitCode === "number" ? process.exitCode : 0;
    setExitCode(previousExitCode);
    return status;
  } catch (error) {
    setExitCode(previousExitCode);
    if (error instanceof AdminExit) {
      // The warnings that explain a refusal render before it (contract D3).
      flushWarnings();
      runfreeError(error.message, error.detail);
      return error.status;
    }
    throw error;
  }
}

export function takeLastTokenSyncReceipts(state: AdminState = currentAdminState()): TokenResolutionReceipt[] {
  const receipts = state.tokenResolutionReceipts ?? [];
  state.tokenResolutionReceipts = [];
  return receipts;
}
