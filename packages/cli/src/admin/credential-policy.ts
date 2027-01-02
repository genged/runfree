// Token typed intents + enforcement and the token-sync watch loop (split from
// options.ts). Shared policy/token-store/proxy machinery lives in admin-core.ts.

import fs from "node:fs";
import type {
  TokenResolutionLedger,
  TokenResolutionReceipt,
} from "../token-resolution.ts";
import { effectiveCacheTime } from "./credential-cache.ts";
import {
  assertCacheForSeconds,
  assertKnownSourceName,
  assertNotReservedUserTokenName,
  assertRefreshBeforeJwtExpiry,
  assertTokenSourceCanBeSaved,
  assertValidTokenName,
  childEnv,
  createCredentialPreparationScope,
  type CredentialAddInput,
  type CredentialClearSourceInput,
  credentialOwner,
  credentialOwnerRemediation,
  type CredentialSetSourceInput,
  type CredentialStatusInput,
  type CredentialSyncInput,
  currentAdminState,
  describeCredential,
  credentialRuntimeTarget,
  describeCredentialOwner,
  describeSource,
  die,
  effectiveTokenRefresh,
  type EffectiveTokenRefresh,
  formatDelayMs,
  formatDurationSeconds,
  forgetLedgerResolutions,
  isConnectionSource,
  isTokenResolutionReceipt,
  type JwtPrivateKeyCacheEntry,
  loadHostCacheDefault,
  loadPolicy,
  loadSourceRegistry,
  loadTokenConfig,
  loadTokenStatus,
  newTokenResolutionLedger,
  nextSourceReadAt,
  parseDurationSeconds,
  planWatchCredentialReads,
  recordWatchCredentialRefusal,
  printTokenSyncFailures,
  type ProxyRuntime,
  readConnectionLoginSync,
  checkConnectionLoginForRun,
  CONNECTION_LOGIN_REJECTED,
  CredentialSyncNotConvergedError,
  proxyRuntime,
  type ProxyRuntimeState,
  retractPersistedTokenReceipts,
  saveHostCacheDefault,
  saveTokenConfig,
  saveTokenSource,
  saveTokenStatus,
  seedTokenResolutionLedger,
  syncTokens,
  syncTokensSettlingSignals,
  withLaunchControlLockWait,
  TokenSyncDeferredError,
  type TokenSyncResult,
  withAdminCallTimeout,
  tokenCacheTime,
  tokenResolutionLedgerKey,
  type SourceRegistry,
  type TokenSource,
  tokenSourceFingerprint,
  tokenSourceReadsRegistry,
  tokenSourceFromSelection,
  type TokenSourceSelection,
  tokenSyncWatchNowMs,
  warmConvergenceSyncIsEmpty,
  type WatchTokenPreparation,
  withTokenStoreLock,
} from "./admin-core.ts";
import { runfreeError, timestampsEnabled } from "../warnings.ts";
import { remedy } from "../remedies.ts";
import { TokenResolutionError } from "../token-resolution.ts";
import { assertKeychainPlatform, ConnectionSetupError, KEYCHAIN_LOCKED, KEYCHAIN_UNLOCK_FIX } from "./keychain-login.ts";
import {
  connectionSourceNames,
  forbidCredentialInteraction,
  unattendedReadVerdict,
  unattendedRefusalLines,
} from "./credential-interaction.ts";
import { credentialSelected, heldCredentialSelection, holdCredentialSelection, selectedTokens } from "./credential-selection.ts";
import {
  ChildSignaledError,
  CredentialCancellationError,
  type CredentialLifetime,
  type CredentialStopCause,
  createCredentialLifetime,
  hasControllingTerminal,
  settleHostSignals,
  spawnParentAlive,
  watchProviderGroup,
} from "./credential-cancellation.ts";
import { type CredentialReadInput } from "./credential-source-reader.ts";
import { runtimeBackend } from "../runtime/backend.ts";
import {
  TOKEN_SYNC_DEFERRED_STATUS,
  TOKEN_SYNC_REPREPARE_STATUS,
  WARM_TOKEN_SYNC_CALL_TIMEOUT_MS,
  WARM_TOKEN_SYNC_TOTAL_TIMEOUT_MS,
} from "../runtime/constants.ts";

function assertKnownCredential(name: string): void {
  const policy = loadPolicy();
  if (!policy.tokens[name]) {
    const names = Object.keys(policy.tokens).join(", ") || "<none>";
    if (name === "claude") {
      die(`unknown credential: ${name} (known: ${names})
Claude Code login uses Runfree-managed Claude state; run runfree and complete browser login if prompted.
For a non-login proxy credential, create a credential policy first:
  runfree credential add ${name} --host <host>`);
    }
    die(`unknown credential: ${name} (known: ${names})
create a proxy credential first, for example:
  runfree credential add ${name} --host <host>`);
  }
}

// Typed front-end builder for the yargs command modules: turn the parsed
// `--from-*` values (undefined when absent; non-empty when present, since the
// grammar uses requiresArg) into a selection, enforcing "choose only one".
export function credentialSourceSelectionFromArgs(fields: {
  env?: string;
  onePassword?: string;
  source?: string;
  stdin?: boolean;
  via?: string;
}): TokenSourceSelection {
  const present =
    [fields.env, fields.onePassword, fields.source].filter((value) => value !== undefined).length +
    (fields.stdin ? 1 : 0);
  if (present > 1) die("choose only one credential source");
  // `--via` names the 1password connection a reference (or a source's
  // 1Password key) is read through; refused before any read or write when
  // the chosen source has nothing to read through it.
  const { via } = fields;
  if (via !== undefined) {
    if (fields.env !== undefined) die("--via reads op:// references through a connection; --from-env never asks and takes no --via");
    if (fields.onePassword === undefined && fields.source === undefined) die("--via needs --from-1password or --from-source");
    assertKnownSourceName(via);
  }
  const viaField = via === undefined ? {} : { via };
  if (fields.stdin) return { kind: "stdin" };
  if (fields.env !== undefined) return { kind: "env", env: fields.env };
  if (fields.source !== undefined) return { kind: "named", name: fields.source, ...viaField };
  if (fields.onePassword !== undefined) return { kind: "1password", ref: fields.onePassword, ...viaField };
  return { kind: "none" };
}

// Apply a typed `--refresh-every` duration (re-validated) to a token source.
function applyRefreshSeconds(source: TokenSource, refreshEvery: string | undefined): TokenSource {
  if (!refreshEvery) return source;
  return {
    ...source,
    refreshEverySeconds: parseDurationSeconds(refreshEvery, "--refresh-every"),
  };
}

/**
 * Refuses a `--cache-for` that would do nothing, before any read or write: the
 * cache time covers a 1Password reference and the key of a Google
 * service-account source, nothing else.
 */
export function assertCacheForApplies(selection: TokenSourceSelection, cacheForSeconds: number | undefined): void {
  if (cacheForSeconds === undefined) return;
  assertCacheForSeconds(cacheForSeconds, "--cache-for");
  if (selection.kind === "1password") return;
  if (selection.kind === "named") {
    const source = loadSourceRegistry()[selection.name];
    // An unknown source is refused by the binding itself, with its own message.
    if (source === undefined || source.type === "google-service-account") return;
  }
  die("--cache-for applies only to --from-1password and to a google-service-account --from-source");
}

/** The cache line of `credential status` and `set-source`; undefined when no cache time applies. */
function describeCacheTime(source: TokenSource, registry: SourceRegistry | undefined, hostDefault: number | undefined): string | undefined {
  const googleKey = source.source === "named" && registry?.[source.name]?.type === "google-service-account";
  if (source.source !== "1password" && !googleKey) return undefined;
  const { seconds, origin } = tokenCacheTime(source, hostDefault);
  return `${googleKey ? "signing key cache" : "1Password cache"}: ${seconds === 0 ? "off" : formatDurationSeconds(seconds)} (${origin})`;
}

/** Prints the host-wide 1Password cache time, or saves a new one. */
export function credentialDefaultsIntent(input: { cacheForSeconds?: number }): void {
  if (input.cacheForSeconds !== undefined) saveHostCacheDefault(input.cacheForSeconds);
  const { seconds, origin } = effectiveCacheTime(undefined, loadHostCacheDefault());
  console.log(`1Password cache: ${seconds === 0 ? "off" : formatDurationSeconds(seconds)} (${origin})`);
}

function assertTokenSourceRefreshValid(source: TokenSource): void {
  assertRefreshBeforeJwtExpiry(effectiveTokenRefresh(source));
}

function describeEffectiveRefresh(refresh: EffectiveTokenRefresh): string {
  if (refresh.mode === "manual") return "manual";
  if (refresh.mode === "derived") {
    return `every ${formatDurationSeconds(refresh.seconds)} (derived from source ttl ${formatDurationSeconds(refresh.ttlSeconds)})`;
  }
  const suffix = refresh.ttlSeconds !== undefined ? " (override)" : "";
  return `every ${formatDurationSeconds(refresh.seconds)}${suffix}`;
}

// Validate an inherited-descriptor env value: numeric, and never one of the
// standard streams.
function inheritedFdFromEnv(rawFd: string | undefined): number | undefined {
  if (!rawFd || !/^[0-9]{1,5}$/.test(rawFd)) return undefined;
  const fd = Number(rawFd);
  if (!Number.isInteger(fd) || fd < 3) return undefined;
  return fd;
}

function readStartupTokenResolutionReceipts(): TokenResolutionReceipt[] {
  const fd = inheritedFdFromEnv(childEnv().RUNFREE_TOKEN_SYNC_RECEIPT_FD);
  if (fd === undefined) return [];
  let raw = "";
  try {
    raw = fs.readFileSync(fd, "utf8");
  } catch {
    return [];
  }
  if (raw.trim() === "") return [];
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? parsed.filter(isTokenResolutionReceipt) : [];
  } catch {
    return [];
  }
}

// Advisory runtime view for scheduling: the sync that just ran already
// derived the live runtime, so its result snapshot avoids a second full
// docker-inspection pass per watcher iteration. Only pre-sync callers
// (delay-first-sync) fall back to a fresh proxyRuntime() read.
type TokenSyncRuntimeSnapshot = { runtimeState: ProxyRuntimeState; storeGeneration?: string };

function nextTokenSyncDelayMs(ledger: TokenResolutionLedger, snapshot?: TokenSyncRuntimeSnapshot): number | undefined {
  const config = loadTokenConfig();
  const hostCacheDefault = loadHostCacheDefault();
  const policy = loadPolicy();
  const sourceRegistry = Object.values(config).some((source) => tokenSourceReadsRegistry(source))
    ? loadSourceRegistry()
    : undefined;
  const runtime = snapshot ?? ((): TokenSyncRuntimeSnapshot => {
    const live = proxyRuntime();
    return { runtimeState: live.state, storeGeneration: live.storeGeneration };
  })();
  // A transient docker-exec failure must not read as "nothing to watch": the
  // spec keeps the watcher alive (stale retries, 24h bound) even for
  // manual-source tokens, so schedule a bounded re-probe instead of letting
  // the fall-through below return undefined and end the watch.
  if (runtime.runtimeState === "proxy-unreachable") return TOKEN_SYNC_WATCH_ERROR_RETRY_MS;
  if (runtime.storeGeneration) {
    // Recover persisted receipts too (fd-3 receipts are empty after a
    // convergence-only startup), so the first delay reflects the real
    // schedule instead of forcing an immediate redundant sync.
    seedTokenResolutionLedger({
      config,
      ledger,
      policy,
      proxyStoreGeneration: runtime.storeGeneration,
      sourceRegistry,
    });
  }

  const nowMs = tokenSyncWatchNowMs();
  const deadlines: number[] = [];
  let hasRefreshInterval = false;
  let hasOutstandingPopulation = false;
  for (const tokenName of Object.keys(selectedTokens(policy.tokens))) {
    const source = config[tokenName];
    if (!source) continue;
    const refresh = effectiveTokenRefresh(source, sourceRegistry);
    assertRefreshBeforeJwtExpiry(refresh);
    if (refresh.mode !== "manual") hasRefreshInterval = true;

    if (!runtime.storeGeneration) {
      if (refresh.mode !== "manual") deadlines.push(nowMs + refresh.seconds * 1000);
      else if (nextSourceReadAt({ source, refresh, hostCacheDefault, resolvedAt: nowMs, nowMs }) !== undefined) deadlines.push(nowMs + TOKEN_SYNC_WATCH_RECHECK_MS);
      continue;
    }

    const sourceFingerprint = tokenSourceFingerprint(source, sourceRegistry);
    const key = tokenResolutionLedgerKey(tokenName, sourceFingerprint, runtime.storeGeneration);
    const retryAt = ledger.retryAfterFailureAt.get(key);
    if (retryAt !== undefined) {
      // A source not asked for again by itself: wake now and then to pick up a
      // receipt that another session or a manual sync wrote. Reads nothing.
      deadlines.push(Number.isFinite(retryAt) ? retryAt : nowMs + TOKEN_SYNC_WATCH_RECHECK_MS);
      continue;
    }

    const lastResolvedAt = ledger.lastResolvedAt.get(key);
    if (lastResolvedAt === undefined) {
      hasOutstandingPopulation = true;
      deadlines.push(nowMs);
      continue;
    }

    const dueAt = nextSourceReadAt({ source, refresh, hostCacheDefault, resolvedAt: lastResolvedAt, nowMs });
    if (dueAt !== undefined) deadlines.push(dueAt);
  }

  if (deadlines.length > 0) return Math.max(0, Math.min(...deadlines) - nowMs);
  if (!hasRefreshInterval && !hasOutstandingPopulation) return undefined;
  return 0;
}

// Retry cadence after a failed watch iteration (thrown sync or unreachable
// proxy): bounded, matching the ledger's failure-retry convention.
const TOKEN_SYNC_WATCH_ERROR_RETRY_MS = 60_000;
const TOKEN_SYNC_WATCH_RECHECK_MS = 60 * 60_000;

function tokenSyncWatchIterationsForTests(): number | undefined {
  const value = childEnv().RUNFREE_TEST_TOKEN_SYNC_WATCH_ITERATIONS;
  if (childEnv().RUNFREE_TEST_FAKE_DOCKER === "1" && value && /^[1-9][0-9]{0,3}$/.test(value)) return Number(value);
  return undefined;
}

function tokenSyncWatchSleepMs(intervalMs: number): number {
  const value = childEnv().RUNFREE_TEST_TOKEN_SYNC_WATCH_SLEEP_MS;
  if (childEnv().RUNFREE_TEST_FAKE_DOCKER === "1" && value && /^[0-9]{1,5}$/.test(value)) return Number(value);
  return intervalMs;
}

// Parent liveness: the synchronous proof is `getppid`. Every read and every
// effect of a pass checks that this process's parent is still the session PID
// the spawn passed; a `spawnSync` blocks the event loop, so this check needs
// no event-loop turn. `process.kill(pid, 0)` is not used: a process that later
// gets the session's PID would keep a watcher (and its 1Password access)
// alive. The asynchronous wake-up, for a watch that awaits, is a 1 s poll of
// the same check plus SIGINT/SIGTERM/SIGHUP. Under Node the inherited
// lifetime pipe's end of file also stops it at once (the parent holds the
// write end and never writes); under Bun that socket sees no end of file
// (credential-cancellation.ts).
function parentLifetimePipeFd(): number | undefined {
  return inheritedFdFromEnv(childEnv().RUNFREE_TOKEN_SYNC_LIFETIME_FD);
}

function tokenSyncWatchParentPidAlive(): boolean {
  return spawnParentAlive(childEnv().RUNFREE_TOKEN_SYNC_WATCH_PARENT_PID);
}

function lifetimeActive(lifetime: CredentialLifetime): boolean {
  try {
    lifetime.assertActive();
    return true;
  } catch (error) {
    if (error instanceof CredentialCancellationError) return false;
    throw error;
  }
}

// Deliberately NOT unref'd: during a manual `runfree credential sync --watch` (no
// lifetime pipe, no other pending handles) this timer is the only thing
// keeping the event loop — and therefore the watch — alive through the sleep.
// A stop wakes it at once.
function sleepWatchTick(ms: number, lifetime: CredentialLifetime): Promise<void> {
  return new Promise((resolve) => {
    if (lifetime.signal.aborted) {
      resolve();
      return;
    }
    const wake = (): void => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      lifetime.signal.removeEventListener("abort", wake);
      resolve();
    }, ms);
    lifetime.signal.addEventListener("abort", wake, { once: true });
  });
}

async function sleepTokenSyncWatch(intervalMs: number, lifetime: CredentialLifetime): Promise<boolean> {
  const sleepMs = tokenSyncWatchSleepMs(intervalMs);
  const deadline = Date.now() + sleepMs;
  while (Date.now() < deadline) {
    if (!lifetimeActive(lifetime)) return false;
    const remaining = deadline - Date.now();
    // Chunks bound how late the PID probe can notice a vanished parent.
    await sleepWatchTick(Math.min(remaining, 5_000), lifetime);
  }
  const alive = lifetimeActive(lifetime);
  if (alive && childEnv().RUNFREE_TEST_FAKE_DOCKER === "1" && childEnv().RUNFREE_TEST_TOKEN_SYNC_WATCH_SLEEP_MS !== undefined) {
    childEnv().RUNFREE_TEST_TOKEN_SYNC_WATCH_NOW_MS = String(tokenSyncWatchNowMs() + intervalMs);
  }
  return alive;
}

async function sleepUntilNextTokenSync(options: { quiet?: boolean; resolutionLedger: TokenResolutionLedger }, lifetime: CredentialLifetime, snapshot?: TokenSyncRuntimeSnapshot): Promise<boolean> {
  const delayMs = nextTokenSyncDelayMs(options.resolutionLedger, snapshot);
  if (delayMs === undefined) {
    if (!options.quiet) console.log("credential sync watch stopped: no credential sources have refresh intervals");
    return false;
  }
  if (!options.quiet && delayMs > 0) console.log(`next credential sync in ${formatDelayMs(delayMs)}`);
  return sleepTokenSyncWatch(delayMs, lifetime);
}

type WatchPassOptions = Readonly<{
  mode?: "source-truth";
  keepLastGoodOnAnyResolutionFailure?: boolean;
  quiet?: boolean;
  verbose?: boolean;
  resolutionLedger: TokenResolutionLedger;
  sourceSecretCache?: { jwtPrivateKeys: Map<string, JwtPrivateKeyCacheEntry> };
}>;

// Reads the planned sources before the lock, one at a time. A cancelled read
// ends the pass with nothing stored for it: cancellation is never a source
// failure. A fresh scope shares a successful exact 1Password read across
// every destination this pass that uses it; it is released with the pass,
// never reused by a later one.
async function prepareWatchReads(reads: readonly CredentialReadInput[], lifetime: CredentialLifetime): Promise<WatchTokenPreparation> {
  const preparation: WatchTokenPreparation = { preparedAt: Date.now(), entries: new Map() };
  const scope = createCredentialPreparationScope();
  try {
    try {
      for (const read of reads) {
        const result = await scope.read(read, lifetime);
        if (result.kind === "cancelled") throw new CredentialCancellationError(lifetime.stopCause() ?? "lifetime-closed");
        preparation.entries.set(read.tokenName, result.kind === "success"
          ? { kind: "resolved", fingerprint: read.fingerprint, value: result.value, resolvedAt: result.resolvedAt }
          : { kind: "source-failure", fingerprint: read.fingerprint, error: result.error });
      }
      return preparation;
    } catch (error) {
      preparation.entries.clear();
      throw error;
    }
  } finally {
    // The pass is done with every value it shared, success, failure or
    // cancellation alike.
    scope.dispose();
  }
}

async function lockedWatchPass(
  options: WatchPassOptions,
  lifetime: CredentialLifetime,
  reads: readonly CredentialReadInput[],
  observedRuntime: ProxyRuntime | undefined,
): Promise<TokenSyncResult> {
  const preparation = await prepareWatchReads(reads, lifetime);
  try {
    return await withLaunchControlLockWait(() => {
      lifetime.assertActive();
      return syncTokens({
        exitOnFailure: false,
        quiet: options.quiet,
        verbose: options.verbose,
        resolutionLedger: options.resolutionLedger,
        sourceSecretCache: options.sourceSecretCache,
        ...(options.mode ? { mode: options.mode } : {}),
        ...(options.keepLastGoodOnAnyResolutionFailure ? { keepLastGoodOnAnyResolutionFailure: true } : {}),
        lifetime,
        watchPreparation: preparation,
        ...(observedRuntime ? { observedRuntime } : {}),
      });
    });
  } catch (error) {
    // A Docker client ended by a signal: if that was the watch's own stop,
    // the pass is cancelled; otherwise its outcome stays unknown and the
    // pass fails without a verdict.
    if (error instanceof ChildSignaledError) {
      await settleHostSignals();
      lifetime.assertActive();
      // Not the watch's own stop: an unknown write outcome, so the token's
      // receipt and resolutions no longer prove the held value.
      if (error.tokenName) {
        retractPersistedTokenReceipts(error.tokenName);
        forgetLedgerResolutions(options.resolutionLedger, error.tokenName);
      }
    }
    throw error;
  } finally {
    preparation.entries.clear();
  }
}

/**
 * A watcher pass a credential precheck refused (`CredentialSyncNotConvergedError`:
 * runtime validation, policy convergence, or consumer acknowledgement): due
 * tokens were recorded stale with this cause.
 */
class WatchPassRefusedError extends Error {
  constructor(readonly refusal: string) {
    super(refusal);
    this.name = "WatchPassRefusedError";
  }
}

/**
 * One watcher pass: plan its reads, read them before the lock, publish under
 * it. A due token the plan did not foresee (the proxy lost a value it held)
 * is read and published by one immediate follow-up pass.
 */
async function runWatchPass(options: WatchPassOptions, lifetime: CredentialLifetime, snapshot?: TokenSyncRuntimeSnapshot): Promise<TokenSyncResult> {
  try {
    return await runUnrefusedWatchPass(options, lifetime, snapshot);
  } catch (error) {
    // A precheck refusal, from the plan or the locked pass. Its messages are
    // fixed text plus the runtime validation message, never credential
    // config text. The due tokens' status says so, under the token-store lock.
    if (!(error instanceof CredentialSyncNotConvergedError)) throw error;
    lifetime.assertActive();
    recordWatchCredentialRefusal(error.message);
    throw new WatchPassRefusedError(error.message);
  }
}

async function runUnrefusedWatchPass(options: WatchPassOptions, lifetime: CredentialLifetime, snapshot?: TokenSyncRuntimeSnapshot): Promise<TokenSyncResult> {
  lifetime.assertActive();
  const planInput = {
    ledger: options.resolutionLedger,
    quiet: options.quiet,
    verbose: options.verbose,
    sourceSecretCache: options.sourceSecretCache,
  };
  const planned = await planWatchCredentialReads({ ...planInput, ...(options.mode ? { mode: options.mode } : {}), ...(snapshot ? { snapshot } : {}), lifetime });
  const sync = await lockedWatchPass(options, lifetime, planned.reads, planned.observedRuntime);
  if (sync.unprepared.length === 0) return sync;
  const followUp = await planWatchCredentialReads({
    ...planInput,
    only: new Set(sync.unprepared),
    snapshot: { runtimeState: sync.runtimeState, storeGeneration: sync.storeGeneration },
    lifetime,
  });
  const second = await lockedWatchPass(options, lifetime, followUp.reads, undefined);
  return {
    ...second,
    failedMessages: { ...sync.failedMessages, ...second.failedMessages },
    failed: [...new Set([...sync.failed, ...second.failed])],
    stale: [...new Set([...sync.stale, ...second.stale])],
  };
}

async function syncTokensWatch(options: { cacheSourceSecrets?: boolean; delayFirstSync?: boolean; initialSourceTruth?: boolean; quiet?: boolean; verbose?: boolean } = {}): Promise<void> {
  if (
    childEnv().RUNFREE_TEST_FAKE_DOCKER === "1"
    && childEnv().RUNFREE_TEST_TOKEN_SYNC_WATCH_SLEEP_MS !== undefined
    && childEnv().RUNFREE_TEST_TOKEN_SYNC_WATCH_NOW_MS === undefined
  ) {
    childEnv().RUNFREE_TEST_TOKEN_SYNC_WATCH_NOW_MS = String(Date.now());
  }
  // Peer sessions' watchers share persisted receipts, so they fall due
  // together and meet on the control lock, as they do any launch or policy
  // change that holds it. Each pass waits for the lock as a launch's
  // source-truth sync does (bounded, its lifetime checked before every try)
  // instead of failing and retrying a minute later.
  currentAdminState().controlLockWait = true;
  const lifetimeFd = parentLifetimePipeFd();
  const lifetime = createCredentialLifetime({
    lifetimeFd,
    parentAlive: tokenSyncWatchParentPidAlive,
    providerGroup: watchProviderGroup({ hasTerminal: hasControllingTerminal(), sessionWatcher: lifetimeFd !== undefined }),
  });
  // A session's watcher logs only problems, so a watcher that never ran a
  // pass would leave its log empty. One line at each end shows it ran.
  if (options.quiet) watchLog(`credential sync watch started (pid ${process.pid}, parent ${process.ppid})`);
  let failed = false;
  // Before `close()`, which stops an active lifetime with a cause of its own.
  let cause: CredentialStopCause | undefined;
  try {
    await watchCredentialSources(options, lifetime);
  } catch (error) {
    if (!(error instanceof CredentialCancellationError)) {
      failed = true;
      throw error;
    }
  } finally {
    cause = lifetime.stopCause();
    // Joins every provider the watch started before the process may exit.
    await lifetime.close();
    if (options.quiet) watchLog(`credential sync watch stopped: ${cause ?? (failed ? "failed" : "finished")}`);
  }
  if (cause === "SIGINT" || cause === "SIGTERM" || cause === "SIGHUP") process.exitCode = WATCH_SIGNAL_EXIT_CODES[cause];
}

const WATCH_SIGNAL_EXIT_CODES = Object.freeze({ SIGHUP: 129, SIGINT: 130, SIGTERM: 143 });

async function watchCredentialSources(
  options: { cacheSourceSecrets?: boolean; delayFirstSync?: boolean; initialSourceTruth?: boolean; quiet?: boolean; verbose?: boolean },
  lifetime: CredentialLifetime,
): Promise<void> {
  // A lifetime that ended before the watch began reads and observes nothing.
  lifetime.assertActive();
  let iterations = 0;
  const maxIterations = tokenSyncWatchIterationsForTests();
  const sourceSecretCache = options.cacheSourceSecrets === false
    ? undefined
    : { jwtPrivateKeys: new Map<string, JwtPrivateKeyCacheEntry>() };
  const resolutionLedger = newTokenResolutionLedger(readStartupTokenResolutionReceipts());
  const passOptions = { quiet: options.quiet, verbose: options.verbose, resolutionLedger, sourceSecretCache };
  if (!options.quiet) console.log(`source secret cache: ${sourceSecretCache ? "memory-only" : "disabled"}`);
  const refusals = watchRefusalReporter();
  if (options.initialSourceTruth) {
    // The launch reused saved credentials without re-reading their sources
    // (launch plan D4), so the watcher owes one source-truth pass now — before
    // the "no refresh intervals" exit below, which would otherwise skip it for
    // manual sources forever. Nobody may be at the terminal to answer, so every
    // resolution failure keeps the held value (bounded), and only config-level
    // changes delete.
    let firstPass: TokenSyncRuntimeSnapshot | undefined;
    try {
      const sync = await runWatchPass({ ...passOptions, mode: "source-truth", keepLastGoodOnAnyResolutionFailure: true }, lifetime);
      refusals.passed();
      firstPass = { runtimeState: sync.runtimeState, storeGeneration: sync.storeGeneration };
      if (options.quiet) logWatchPassProblems(sync);
    } catch (error) {
      if (error instanceof CredentialCancellationError) throw error;
      if (error instanceof WatchPassRefusedError) refusals.refused(error.refusal);
      else watchLog(`credential sync watch first source-truth pass failed: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (!(await sleepUntilNextTokenSync({ ...options, resolutionLedger }, lifetime, firstPass))) return;
  } else if (options.delayFirstSync && !(await sleepUntilNextTokenSync({ ...options, resolutionLedger }, lifetime))) return;
  let snapshot: TokenSyncRuntimeSnapshot | undefined;
  while (true) {
    if (!lifetimeActive(lifetime)) return;
    // The lock is acquired inside each pass, never for the lifetime of the
    // watch process.
    let syncThrew = false;
    try {
      const sync = await runWatchPass(passOptions, lifetime, snapshot);
      refusals.passed();
      snapshot = { runtimeState: sync.runtimeState, storeGeneration: sync.storeGeneration };
      if (options.quiet) logWatchPassProblems(sync);
    } catch (error) {
      if (error instanceof CredentialCancellationError) throw error;
      // The watcher is the session's only token reconciler: a thrown sync —
      // e.g. the token-store lock timing out behind another command's
      // 1Password prompt — must cost one iteration, never the whole watch.
      syncThrew = true;
      snapshot = undefined;
      // A refusal repeats every retry until its cause is fixed: it is logged
      // once per reason, not once per retry. The retry cadence is unchanged.
      if (error instanceof WatchPassRefusedError) refusals.refused(error.refusal);
      else watchLog(`credential sync watch iteration failed: ${error instanceof Error ? error.message : String(error)}`);
    }
    iterations += 1;
    if (maxIterations !== undefined && iterations >= maxIterations) return;
    if (syncThrew) {
      if (!(await sleepTokenSyncWatch(TOKEN_SYNC_WATCH_ERROR_RETRY_MS, lifetime))) return;
      continue;
    }
    if (!(await sleepUntilNextTokenSync({ ...options, resolutionLedger }, lifetime, snapshot))) return;
  }
}

/**
 * One watcher log line. A session's watcher writes to a log file, so its
 * lines carry the time under the shared timestamp policy (on when stderr is
 * not a terminal).
 */
function watchLog(line: string): void {
  console.error(timestampsEnabled({ env: childEnv() }) ? `${new Date().toISOString()} ${line}` : line);
}

/**
 * One line per failed or stale credential, with the reason `credential status`
 * also shows, so the log tells which failure repeats and how often.
 */
function logWatchPassProblems(sync: Pick<TokenSyncResult, "failed" | "stale" | "failedMessages">): void {
  for (const tokenName of [...new Set([...sync.failed, ...sync.stale])]) {
    const message = sync.failedMessages[tokenName]?.replace(/\s*\n\s*/g, " ");
    watchLog(`credential sync watch failed for ${tokenName}${message ? `: ${message}` : ""}`);
  }
}

/** Logs a refusal once per change of reason, and once when a pass works again. */
function watchRefusalReporter(): Readonly<{ refused: (refusal: string) => void; passed: () => void }> {
  let current: string | undefined;
  return {
    refused: (refusal) => {
      if (refusal !== current) watchLog(`credential sync watch refused: ${refusal}`);
      current = refusal;
    },
    passed: () => {
      if (current !== undefined) watchLog("credential sync watch resumed: the runtime validates again");
      current = undefined;
    },
  };
}

function structuralOwner(name: string): ReturnType<typeof credentialOwner> {
  const owner = credentialOwner(name);
  if (owner) {
    die(`${name} is owned by ${describeCredentialOwner(owner)}\nchange or remove it with:\n  ${credentialOwnerRemediation(owner)}`);
  }
  return owner;
}

function prepareCredentialSource(input: CredentialSetSourceInput): TokenSource {
  assertCacheForApplies(input.tokenSource, input.cacheForSeconds);
  // An invalid defaults file refuses here, before the source is read or saved.
  loadHostCacheDefault();
  const parsedSource = tokenSourceFromSelection(input.tokenSource, true);
  if (!parsedSource) throw new Error("internal error: required credential source was not parsed");
  const source: TokenSource = {
    ...applyRefreshSeconds(parsedSource, input.refreshEvery),
    ...(input.cacheForSeconds === undefined ? {} : { cacheForSeconds: input.cacheForSeconds }),
  };
  try {
    assertTokenSourceRefreshValid(source);
  } catch (error) {
    die(error instanceof Error ? error.message : String(error));
  }
  assertTokenSourceCanBeSaved(input.name, source, { replaceSource: input.replaceSource });
  return source;
}

async function savePreparedCredentialSource(input: CredentialSetSourceInput, source: TokenSource): Promise<void> {
  const sourceResult = withTokenStoreLock(() => saveTokenSource(input.name, source, { replaceSource: input.replaceSource }));
  // The sync takes the token-store lock itself, after the save released it,
  // so a provider ended by a signal can be settled before any verdict.
  let syncFailed = false;
  let syncStale: string[] = [];
  let runtimeState: ProxyRuntimeState | "skipped" = "skipped";
  // The binding is saved. A proxy that does not run the selected policy reads
  // nothing now (the precheck refuses before any read or write), so the sync
  // is pending, not failed: the next launch or sync reads the new source.
  let notConverged = false;
  if (input.sync) {
    try {
      const result = await syncTokensSettlingSignals({ quiet: true, exitOnFailure: false, mode: "convergence" });
      syncFailed = result.failed.length > 0;
      syncStale = result.stale;
      runtimeState = result.runtimeState;
      printTokenSyncFailures(result);
    } catch (error) {
      if (!(error instanceof CredentialSyncNotConvergedError)) throw error;
      notConverged = true;
    }
  }

  const loadedPolicy = loadPolicy();
  const hosts = loadedPolicy.tokens[input.name]?.credentials.map((credential) => credential.host).join(", ") ?? "";
  const refresh = effectiveTokenRefresh(source);
  console.log(`${input.name} credential ${sourceResult.changed ? "configured" : "source unchanged"}`);
  console.log(`source: ${describeSource(source)}`);
  console.log(`refresh: ${describeEffectiveRefresh(refresh)}`);
  const cacheLine = describeCacheTime(source, tokenSourceReadsRegistry(source) ? loadSourceRegistry() : undefined, loadHostCacheDefault());
  if (cacheLine) console.log(cacheLine);
  console.log(`used for: ${hosts || "none"}`);
  console.log("agent exposure: no");
  // A kept last-good value is not "done": the new source was not read into
  // the proxy, and the watcher retries it.
  const syncReport = !input.sync
    ? "skipped"
    : notConverged
      ? "pending (the proxy does not run the project's current policy; the next session start or credential sync reads it)"
      : syncFailed
      ? "failed"
      : syncStale.length > 0
        ? `stale (${syncStale.join(", ")} kept the last-good proxy value; the watcher retries)`
        : runtimeState === "ready" ? "done" : `pending (${runtimeState})`;
  console.log(`proxy sync: ${syncReport}`);
  if (notConverged) console.log(`  check: ${remedy.status()}`);
  if (syncFailed) process.exitCode = 1;
}

/** Bind a source for a newly approved desired credential without reading mutable project policy. */
export function bindDesiredCredentialSource(input: CredentialAddInput): boolean {
  if (!input.tokenSource || input.tokenSource.kind === "none") return false;
  assertValidTokenName(input.name);
  assertNotReservedUserTokenName(input.name, "credential add");
  structuralOwner(input.name);
  const sourceInput: CredentialSetSourceInput = {
    name: input.name,
    tokenSource: input.tokenSource,
    refreshEvery: input.refreshEvery,
    cacheForSeconds: input.cacheForSeconds,
    replaceSource: input.replaceSource ?? false,
    sync: false,
  };
  const source = prepareCredentialSource(sourceInput);
  return withTokenStoreLock(() => saveTokenSource(input.name, source, {
    replaceSource: sourceInput.replaceSource,
  }).changed);
}

/** Revoke host/proxy credential state before removing its desired destinations. */
export function revokeDesiredCredentialState(name: string): "removed" | "not-present" {
  assertValidTokenName(name);
  assertNotReservedUserTokenName(name, "credential remove");
  structuralOwner(name);
  const runtime = proxyRuntime();
  if (runtime.state === "docker-unavailable" || runtime.state === "proxy-unreachable") {
    die([
      `${name} was not removed: cannot verify credential revocation while proxy state is ${runtime.state}`,
      "the credential is still bound and still injected",
      "restore Docker access and retry",
    ].join("\n"));
  }
  let present = false;
  withTokenStoreLock(() => {
    if (runtime.id) {
      runtimeBackend().removeToken(credentialRuntimeTarget(runtime.id, runtime), name);
      present = true;
    }
    const config = loadTokenConfig();
    if (config[name]) {
      delete config[name];
      saveTokenConfig(config);
      present = true;
    }
    retractPersistedTokenReceipts(name);
    const status = loadTokenStatus();
    if (status[name]) {
      delete status[name];
      saveTokenStatus(status);
      present = true;
    }
  });
  return present ? "removed" : "not-present";
}

export async function credentialSetSourceIntent(input: CredentialSetSourceInput): Promise<void> {
  // Source binding changes remain an intentional post-enable workflow for curated
  // service/MCP credentials; only structural edits are owner-guarded. Reserved
  // user-service credentials remain inaccessible to generic commands.
  assertNotReservedUserTokenName(input.name, "credential set-source");
  assertKnownCredential(input.name);
  const source = prepareCredentialSource(input);
  await savePreparedCredentialSource(input, source);
}

export async function credentialClearSourceIntent(input: CredentialClearSourceInput): Promise<void> {
  assertValidTokenName(input.name);
  assertNotReservedUserTokenName(input.name, "credential clear-source");

  withTokenStoreLock(() => {
    const config = loadTokenConfig();
    const policy = loadPolicy();
    if (!policy.tokens[input.name] && !config[input.name]) {
      const names = Array.from(new Set([...Object.keys(policy.tokens), ...Object.keys(config)])).sort().join(", ") || "<none>";
      die(`unknown credential: ${input.name} (known: ${names})`);
    }

    const runtime = proxyRuntime();
    if (runtime.state === "docker-unavailable" || runtime.state === "proxy-unreachable") {
      die([
        `${input.name} source was not cleared: cannot verify credential revocation while proxy state is ${runtime.state}`,
        "the credential is still bound and still injected",
        "restore Docker access and retry",
      ].join("\n"));
    }
    // The proxy line below reports what actually happened to the proxy-held
    // value, never a liveness guess from the runtime state alone.
    let proxyValue: "removed" | "none held" = "none held";
    if (runtime.id) {
      try {
        runtimeBackend().removeToken(credentialRuntimeTarget(runtime.id, runtime), input.name);
        proxyValue = "removed";
      } catch (error) {
        die([
          `${input.name} source was not cleared: ${error instanceof Error ? error.message : String(error)}`,
          "the credential is still bound and still injected",
        ].join("\n"));
      }
    }
    // Revoke the live value before removing its recovery metadata. If a later
    // host-state write fails, the safe residual is a configured source with no
    // proxy value, never an unrecoverable stale value still being injected.
    delete config[input.name];
    saveTokenConfig(config);
    retractPersistedTokenReceipts(input.name);
    const status = loadTokenStatus();
    delete status[input.name];
    saveTokenStatus(status);
    console.log(`${input.name} credential source cleared`);
    console.log("agent exposure: no");
    console.log(`proxy-held value: ${proxyValue === "removed" ? "removed from the running proxy" : `none held (proxy ${runtime.state})`}`);
  });
}

/** What a `runfree run` does with one binding: static, from configuration only. */
function describeUnattendedRead(source: TokenSource, registry: SourceRegistry | undefined): string {
  const verdict = unattendedReadVerdict(source, registry);
  if (verdict.kind === "never-asks") return "reads without asking";
  switch (verdict.reason) {
    case "1password-app":
      return "refused (uses the 1Password app, which may ask)";
    case "command":
      return "refused (runs a command source)";
    case "signing-key-1password-app":
      return "refused (reads its signing key with the 1Password app)";
  }
}

/** `runfree run` refuses with this code when a credential source may ask. */
const RUN_REFUSED_EXIT = 65;

/**
 * The run preflight of the never-ask rule: every binding the selected policy
 * references that may ask is listed with its fix, and the run refuses (65)
 * before the prompt copy, Docker, and any credential read. Only the
 * credentials the run selected are checked; a selected name that the
 * policy the launch selected does not have refuses the run. When the
 * policy cannot be read, every selected configured binding is checked.
 * When no binding may
 * ask, it then checks each connection those bindings use, once per
 * connection: `security` reads the login and one service-account `op whoami`
 * checks it with 1Password. A login a run cannot read, that 1Password refuses
 * (revoked or invalid), or that 1Password cannot check now (no answer, a
 * network failure) refuses the run too, even when the proxy still holds a
 * value from an earlier sync. It never runs the 1Password app and writes
 * nothing; a login read stays in this frame and never reaches output.
 */
export function unattendedCredentialCheckIntent(input: Readonly<{ policySelected: boolean }>): void {
  const config = loadTokenConfig();
  let names: string[];
  let policyRead = false;
  try {
    names = Object.keys(loadPolicy().tokens);
    policyRead = true;
  } catch {
    names = Object.keys(config);
  }
  const unknown = policyRead && input.policySelected ? (heldCredentialSelection() ?? []).filter((name) => !names.includes(name)) : [];
  if (unknown.length > 0) {
    runfreeError([
      `run refused (65): --credential ${unknown.join(",")}: the project's approved policy has no such credential`,
      `  credentials: ${[...names].sort().join(", ") || "none"}`,
    ].join("\n"));
    runfreeError("the headless run did not start");
    process.exitCode = RUN_REFUSED_EXIT;
    return;
  }
  names = names.filter(credentialSelected);
  let registry: ReturnType<typeof loadSourceRegistry> | undefined;
  try {
    registry = loadSourceRegistry();
  } catch {
    // A named binding then fails on its own at read time, before any spawn.
    registry = undefined;
  }
  const connections = connectionSourceNames(registry);
  let refused = false;
  for (const name of [...new Set(names)].sort()) {
    const source = config[name];
    if (!source) continue;
    const verdict = unattendedReadVerdict(source, registry);
    if (verdict.kind === "never-asks") continue;
    let owner: ReturnType<typeof credentialOwner>;
    try {
      owner = credentialOwner(name);
    } catch {
      owner = undefined;
    }
    runfreeError(unattendedRefusalLines({ tokenName: name, source, reason: verdict.reason, owner, connections }).join("\n"));
    refused = true;
  }
  if (!refused) refused = refuseUnreadableConnectionLogins(names, config, registry);
  if (!refused) return;
  runfreeError("the headless run did not start");
  process.exitCode = RUN_REFUSED_EXIT;
}

// The connections the run's bindings read through, sorted. A `via` that names
// no connection fails on its own at read time, before any spawn.
function runConnectionNames(names: readonly string[], config: ReturnType<typeof loadTokenConfig>, registry: SourceRegistry | undefined): string[] {
  const connections = new Set<string>();
  for (const name of names) {
    const source = config[name];
    if (!source || (source.source !== "1password" && source.source !== "named") || source.via === undefined) continue;
    if (isConnectionSource(registry?.[source.via])) connections.add(source.via);
  }
  return [...connections].sort();
}

// A locked Keychain needs an unlock, not a new login; a check that could not
// finish gets no fix, since a new login would not help.
function connectionRefusalFix(connection: string, error: TokenResolutionError): string[] {
  if (error.sourceKind === "keychain" && error.code === KEYCHAIN_LOCKED) return [`  fix: ${KEYCHAIN_UNLOCK_FIX}`];
  if (error.sourceKind === "keychain" || error.code === CONNECTION_LOGIN_REJECTED) return [`  fix: ${remedy.credentialSourceLogin(connection)}`];
  return [];
}

function refuseUnreadableConnectionLogins(names: readonly string[], config: ReturnType<typeof loadTokenConfig>, registry: SourceRegistry | undefined): boolean {
  let refused = false;
  for (const connection of runConnectionNames(names, config, registry)) {
    const entry = registry?.[connection];
    if (!isConnectionSource(entry)) continue;
    try {
      assertKeychainPlatform(childEnv());
      const login = readConnectionLoginSync(connection, entry.keychain);
      checkConnectionLoginForRun(connection, login);
    } catch (error) {
      if (error instanceof ConnectionSetupError) {
        runfreeError(`run refused (65): source "${connection}": ${error.message}`);
      } else if (error instanceof TokenResolutionError) {
        runfreeError([`run refused (65): ${error.safeMessage}`, ...connectionRefusalFix(connection, error)].join("\n"));
      } else {
        throw error;
      }
      refused = true;
    }
  }
  return refused;
}

export function credentialStatus(input: CredentialStatusInput = {}): void {
  const policy = loadPolicy();
  const config = loadTokenConfig();
  const status = loadTokenStatus();
  const registry = Object.values(config).some((source) => tokenSourceReadsRegistry(source)) ? loadSourceRegistry() : undefined;
  const hostCacheDefault = loadHostCacheDefault();
  const allNames = Array.from(new Set([...Object.keys(policy.tokens), ...Object.keys(config)])).sort();
  const names = input.name ? allNames.filter((name) => name === input.name) : allNames;

  if (input.name && names.length === 0) die(`unknown credential: ${input.name}`);
  if (names.length === 0) {
    console.log("no proxy credentials configured");
    return;
  }

  for (const name of names) {
    const credentialPolicy = policy.tokens[name];
    const source = config[name];
    const sync = status[name];
    const refresh = effectiveTokenRefresh(source, registry);
    console.log(`${name}: ${source ? "configured" : "unconfigured"}${credentialPolicy ? "" : " (unused local source)"}`);
    console.log(`  source: ${describeSource(source, { showRefs: input.showRefs })}`);
    console.log("  destinations:");
    if (!credentialPolicy || credentialPolicy.credentials.length === 0) console.log("    none");
    else for (const credential of credentialPolicy.credentials) console.log(`    ${describeCredential(credential)}`);
    const owner = credentialOwner(name);
    console.log(`  owner: ${owner ? describeCredentialOwner(owner) : "manual"}`);
    console.log(`  refresh: ${describeEffectiveRefresh(refresh)}`);
    const cacheLine = source && describeCacheTime(source, registry, hostCacheDefault);
    if (cacheLine) console.log(`  ${cacheLine}`);
    if (source) console.log(`  runfree run: ${describeUnattendedRead(source, registry)}`);
    console.log("  agent exposure: no");
    if (!credentialPolicy && source) {
      console.log(name.startsWith("user-")
        ? `  cleanup: remove or rename the reserved ${name} entry in the host credential config`
        : `  cleanup: runfree credential clear-source ${name}`);
    }
    if (sync?.state === "stale" && sync.cause !== undefined) {
      // A watcher pass a precheck refused: nothing is read until the cause is
      // fixed, whatever the refresh interval says. The receipt may name a
      // proxy that has restarted since, so no claim that it holds the value.
      console.log(`  last sync: stale (refresh refused: ${sync.cause}) — last value resolved at ${sync.heldValueResolvedAt ?? "an earlier sync"}; the proxy may no longer hold it; read again once the refusal clears (last attempt ${sync.syncedAt})`);
    } else if (sync?.state === "stale") {
      // A value kept by a detached pass is not retried by that watcher (it
      // would read the source just as non-interactively); the next launch or
      // the token's own refresh interval reads it again.
      // Inside its cache time a 1Password value is not read at a launch either.
      const cacheEnd = source?.source === "1password" && sync.heldValueResolvedAt !== undefined
        ? Date.parse(sync.heldValueResolvedAt) + tokenCacheTime(source, hostCacheDefault).seconds * 1000
        : 0;
      const readAgain = cacheEnd > Date.now()
        ? `read again after its cache time ends at ${new Date(cacheEnd).toISOString()}, or now with \`runfree credential sync\``
        : source?.source === "1password"
          ? "read again at the next launch, or now with `runfree credential sync`"
          : "read again at the next launch or when its refresh interval falls due";
      console.log(`  last sync: stale (${sync.message}) — proxy holds the value resolved at ${sync.heldValueResolvedAt ?? "an earlier sync"}; ${readAgain} (last attempt ${sync.syncedAt})`);
    } else if (sync) {
      console.log(`  last sync: ${sync.ok ? "ok" : "failed"} (${sync.message}) at ${sync.syncedAt}`);
    } else {
      console.log("  last sync: never");
    }
    if (sync?.expiresAt !== undefined && Date.parse(sync.expiresAt) <= Date.now()) {
      console.log(`  held value: expired at ${sync.expiresAt}`);
    }
  }
}

/**
 * A cold launch's source-truth sync while startup still holds the lifecycle
 * lock it will hand to admission. It reads no source: every value comes from
 * the complete preparation made before the lock (`preparedSourceTruth`). It
 * is bounded by the startup hold allowance, counted from the lock's original
 * acquisition: no child process starts past it. Anything it cannot finish
 * that way is a deferral: startup releases the lock and runs the ordinary
 * source-truth sync, first reading every source again when the preparation
 * itself was the reason (`TOKEN_SYNC_REPREPARE_STATUS`, otherwise
 * `TOKEN_SYNC_DEFERRED_STATUS`). That sync
 * re-observes the proxy before it writes. A deferral after some writes landed
 * records no receipt for them.
 */
async function preparedSourceTruthSync(verbose: boolean, holdDeadlineMonotonicMs: number | undefined): Promise<void> {
  const defer = (message: string, reprepare = false): void => {
    if (verbose) {
      console.log(`credential sync deferred to a source-truth sync${reprepare ? " that reads every source again" : ""}: ${message}`);
    }
    process.exitCode = reprepare ? TOKEN_SYNC_REPREPARE_STATUS : TOKEN_SYNC_DEFERRED_STATUS;
  };
  const remainingMs = holdDeadlineMonotonicMs === undefined || !Number.isFinite(holdDeadlineMonotonicMs)
    ? 0
    : holdDeadlineMonotonicMs - performance.now();
  if (!(remainingMs > 0)) {
    defer("the startup lock-hold allowance is spent");
    return;
  }
  try {
    const result = withAdminCallTimeout(Math.min(WARM_TOKEN_SYNC_CALL_TIMEOUT_MS, remainingMs), () => (
      syncTokens({ exitOnFailure: true, verbose, mode: "source-truth", preparedSourceTruth: true })
    ), Math.min(WARM_TOKEN_SYNC_TOTAL_TIMEOUT_MS, remainingMs));
    currentAdminState().tokenResolutionReceipts = result.receipts;
  } catch (error) {
    // A signal-ended Docker client left its write's outcome unknown: the
    // host's own signal ends the launch during the settle; otherwise the
    // unlocked source-truth order re-observes and writes again.
    if (error instanceof ChildSignaledError) await settleHostSignals();
    else if (!(error instanceof TokenSyncDeferredError)) throw error;
    defer(error.message, error instanceof TokenSyncDeferredError && error.deferredFor === "preparation");
  }
}

export async function credentialSyncIntent(input: CredentialSyncInput): Promise<void> {
  if (!input.watch && input.quiet) die("--quiet only applies with --watch");
  if (!input.watch && !input.cacheSourceSecrets) die("--no-cache-source-secrets only applies with --watch");
  if (!input.watch && input.delayFirstSync) die("--delay-first-sync only applies with --watch");
  if (!input.watch && input.initialSourceTruth) die("--initial-source-truth only applies with --watch");
  if (!input.watch && input.unattended) die("--unattended only applies with --watch");
  if (!input.watch && input.onlyCredentials) die("--only-credentials only applies with --watch");
  if (input.watch && input.mode) die(`a ${input.mode} sync is one-shot`);
  if (input.mode === "prepared-source-truth") {
    await preparedSourceTruthSync(input.verbose, input.holdDeadlineMonotonicMs);
    return;
  }
  if (input.mode === "startup-convergence") {
    // Nothing to write, delete, or prune: the sync would only observe the proxy.
    if (warmConvergenceSyncIsEmpty()) {
      currentAdminState().tokenResolutionReceipts = [];
      return;
    }
    // Launch plan D4: receipt-gated, resolving nothing. A deferral is not a
    // failure: it hands startup back the unlocked source-truth order, before
    // this sync wrote or removed anything.
    try {
      // It may run while the lifecycle lock is held: every child process is
      // bounded, so a stuck Docker call cannot hold the project's lock.
      const result = withAdminCallTimeout(WARM_TOKEN_SYNC_CALL_TIMEOUT_MS, () => (
        syncTokens({ exitOnFailure: true, verbose: input.verbose, mode: "convergence", preparedOnly: true })
      ), WARM_TOKEN_SYNC_TOTAL_TIMEOUT_MS);
      currentAdminState().tokenResolutionReceipts = result.receipts;
    } catch (error) {
      // A Docker client ended by a signal left its operation's outcome
      // unknown: the host's own signal ends the launch during the settle;
      // any other hands startup back the unlocked order, like a deferral.
      if (error instanceof ChildSignaledError) await settleHostSignals();
      else if (!(error instanceof TokenSyncDeferredError)) throw error;
      if (input.verbose) console.log(`credential sync deferred to a source-truth sync: ${error.message}`);
      process.exitCode = TOKEN_SYNC_DEFERRED_STATUS;
    }
    return;
  }
  if (input.watch) {
    // A run's watcher reads only sources that never ask, on every pass.
    const releaseRule = input.unattended ? forbidCredentialInteraction() : () => {};
    const releaseSelection = input.onlyCredentials ? holdCredentialSelection(input.onlyCredentials) : () => {};
    try {
      await syncTokensWatch({
        cacheSourceSecrets: input.cacheSourceSecrets,
        delayFirstSync: input.delayFirstSync,
        initialSourceTruth: input.initialSourceTruth === true,
        quiet: input.quiet,
        verbose: input.verbose,
      });
    } finally {
      releaseSelection();
      releaseRule();
    }
    return;
  }
  const result = await withLaunchControlLockWait(() => (
    syncTokensSettlingSignals({ exitOnFailure: true, verbose: input.verbose, mode: "source-truth" })
  ));
  currentAdminState().tokenResolutionReceipts = result.receipts;
  if (result.failed.length === 0 && result.stale.length === 0) {
    console.log(result.runtimeState === "ready"
      ? "credential sync complete"
      : `credential sources verified; proxy sync pending (${result.runtimeState})`);
  }
}
