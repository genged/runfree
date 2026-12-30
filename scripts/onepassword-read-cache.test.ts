// The 1Password read cache time (CRED-4, CRED-6): a value read from 1Password
// is not read again until its cache time ends. Every case counts real `op`
// calls against a fake `op`.
import fs from "node:fs";
import path from "node:path";
import { describe, expect, test } from "vitest";

import { validateNetworkPolicy } from "@runfree/runtime-contracts/network-policy";
import {
  loadHostCacheDefault,
  nextSourceReadAt,
  parseCacheFor,
  parseTokenSourceConfig,
  prepareRuntimeTokenSources,
  readsOnePasswordApp,
  retryReadAt,
  saveHostCacheDefault,
  tokenSourceFingerprint,
  tokenSourcesEqual,
} from "../packages/cli/src/admin/admin-core.ts";
import { createAdminState } from "../packages/cli/src/admin/context.ts";
import { effectiveCacheTime, isWithinAge, parseCredentialDefaults } from "../packages/cli/src/admin/credential-cache.ts";
import { credentialSetSourceIntent, credentialStatus, credentialSyncIntent } from "../packages/cli/src/admin/options.ts";
import { projectHash } from "../packages/cli/src/project-identity.ts";
import {
  adminStateDir,
  dockerExecCalls,
  exampleTokenPolicy,
  home,
  installAdminTestFixture,
  installFakeCommandSource,
  installFakeOp,
  installTokenSyncDockerFake,
  readJsonLines,
  readPolicy,
  readTokenConfig,
  readTokenStatus,
  runAdmin,
  runAdminCli,
  selectEffectiveControlsFromProjectPolicy,
  tmp,
  tmpBase,
  tokenReceiptsFilePath,
  writeFixtureRepo,
  writeTokenConfig,
} from "./admin-token-policy.test-harness.ts";

installAdminTestFixture();

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;
const REF = "op://Private/GitHub/token";
const syncInput = { verbose: false, watch: false, quiet: false, delayFirstSync: false, cacheSourceSecrets: true } as const;
const watchInput = { ...syncInput, watch: true } as const;

type Receipt = { tokenName: string; sourceFingerprint: string; proxyStoreGeneration: string; resolvedAt: number };

function receipts(): Receipt[] {
  return (JSON.parse(fs.readFileSync(tokenReceiptsFilePath(), "utf8")) as { receipts: Receipt[] }).receipts;
}

function rewriteReceipt(change: Partial<Receipt>): void {
  const [receipt] = receipts();
  fs.writeFileSync(tokenReceiptsFilePath(), `${JSON.stringify({ schemaVersion: 1, receipts: [{ ...receipt, ...change }] })}\n`);
}

function defaultsPath(): string {
  return path.join(home, ".config/runfree/credential-defaults.json");
}

function writeDefaults(text: string): void {
  fs.mkdirSync(path.dirname(defaultsPath()), { recursive: true });
  fs.writeFileSync(defaultsPath(), text);
}

/** One populated 1Password credential, and the `op` calls made for it. */
async function populated(binding: Record<string, unknown> = {}) {
  writeFixtureRepo(exampleTokenPolicy(["github"]));
  writeTokenConfig({ github: { source: "1password", ref: REF, ...binding } });
  const docker = installTokenSyncDockerFake();
  const opBin = path.join(tmpBase, "op-bin");
  const opLog = path.join(tmpBase, "op.jsonl");
  fs.mkdirSync(opBin);
  const op = (options: { output?: string; exitCode?: number; stderr?: string }) => installFakeOp(opBin, { logPath: opLog, ...options });
  op({ output: "first\n" });
  const env: NodeJS.ProcessEnv = {
    FAKE_DOCKER_LOG: docker.dockerLog,
    OP_SERVICE_ACCOUNT_TOKEN: "op-session",
    PATH: [docker.fakeBin, opBin, process.env.PATH ?? ""].join(path.delimiter),
  };
  selectEffectiveControlsFromProjectPolicy();
  const first = await runAdmin(() => credentialSyncIntent(syncInput), env);
  expect(first.status, first.stderr).toBe(0);
  op({ output: "second\n" });
  const reads = () => readJsonLines(opLog).length;
  expect(reads()).toBe(1);
  return {
    docker, env, op, reads,
    writes: () => dockerExecCalls(docker.dockerLog).map((entry) => entry.stdin).filter((value) => value === "first" || value === "second"),
    removals: () => dockerExecCalls(docker.dockerLog).filter((entry) => String((entry.args as string[]).at(-1)).includes("rm -f '/run/runfree-proxy-secrets/github'")).length,
    warmLaunch: () => runAdmin(async () => {
      prepareRuntimeTokenSources({ mode: "convergence" });
      await credentialSyncIntent({ ...syncInput, mode: "startup-convergence" });
    }, env),
    firstWatchPass: (iterations = "1") => runAdmin(() => credentialSyncIntent({ ...watchInput, quiet: true, initialSourceTruth: true }), {
      ...env,
      RUNFREE_TEST_TOKEN_SYNC_WATCH_ITERATIONS: iterations,
      RUNFREE_TEST_TOKEN_SYNC_WATCH_SLEEP_MS: "1",
    }),
  };
}

/**
 * The watcher runs its first pass, then its fake clock jumps to the next due
 * time for one more pass. After any successful first pass that is the end of a
 * cache time, so the total has exactly one timed read more.
 */
const timedReads = { warmLaunch: 0, firstWatchPass: 1 } as const;

describe("cache time values", () => {
  test("a credential's own time beats the host default, which beats 24 h; 0 is a value", () => {
    expect(effectiveCacheTime(60, 120)).toEqual({ seconds: 60, origin: "credential" });
    expect(effectiveCacheTime(0, 120)).toEqual({ seconds: 0, origin: "credential" });
    expect(effectiveCacheTime(undefined, 0)).toEqual({ seconds: 0, origin: "host default" });
    expect(effectiveCacheTime(undefined, undefined)).toEqual({ seconds: 86_400, origin: "built-in default" });
  });

  test("an age that cannot be compared is never within the cache time", () => {
    expect(isWithinAge(0, 10)).toBe(true);
    expect(isWithinAge(9, 10)).toBe(true);
    for (const [age, limit] of [[10, 10], [-1, 10], [Number.NaN, 10], [0, Number.NaN], [0, 0], [0, undefined]] as const) {
      expect(isWithinAge(age, limit)).toBe(false);
    }
  });

  test("--cache-for takes durations up to 30d and 0", () => {
    expect(["0", "0h", "90", "8h", "30d"].map(parseCacheFor)).toEqual([0, 0, 90, 28_800, 2_592_000]);
    for (const value of ["31d", "2592001", "-1", "1.5h", "soon", ""]) expect(() => parseCacheFor(value), value).toThrow("--cache-for");
  });

  const invalid = [Number.NaN, Number.POSITIVE_INFINITY, -1, 1.5, 2_592_001, "60", null];

  test("both files refuse an invalid cacheForSeconds instead of falling back", () => {
    for (const cacheForSeconds of invalid) {
      expect(() => parseTokenSourceConfig({ github: { source: "1password", ref: REF, cacheForSeconds } }, "tokens.json"), String(cacheForSeconds)).toThrow("cacheForSeconds");
      expect(() => parseCredentialDefaults({ cacheForSeconds }), String(cacheForSeconds)).toThrow("cacheForSeconds");
    }
    for (const raw of [{}, { cacheForSecond: 60 }]) expect(() => parseCredentialDefaults(raw)).toThrow("cacheForSeconds");
    expect(() => parseCredentialDefaults([])).toThrow("JSON object");
  });

  test("the cache time changes a binding but not its fingerprint", () => {
    const base = { source: "1password" as const, ref: REF };
    expect(tokenSourcesEqual(base, { ...base, cacheForSeconds: 0 })).toBe(false);
    expect(tokenSourcesEqual({ ...base, cacheForSeconds: 60 }, { ...base, cacheForSeconds: 60 })).toBe(true);
    expect(tokenSourceFingerprint({ ...base, cacheForSeconds: 60 }, undefined)).toBe(tokenSourceFingerprint(base, undefined));
  });

  test("a 1Password value falls due at the later of refresh and cache time; other sources keep their refresh", () => {
    const at = (source: Parameters<typeof nextSourceReadAt>[0]["source"], seconds: number | undefined, nowMs = 1000, hostCacheDefault?: number) => nextSourceReadAt({
      source, hostCacheDefault, nowMs, resolvedAt: 1000,
      refresh: seconds === undefined ? { mode: "manual" } : { mode: "explicit", seconds },
    });
    const op = { source: "1password" as const, ref: REF };
    expect(at(op, 900)).toBe(1000 + DAY);
    expect(at(op, 2 * 86_400)).toBe(1000 + 2 * DAY);
    expect(at(op, 900, 1000, 3600)).toBe(1000 + HOUR);
    expect(at({ ...op, cacheForSeconds: 0 }, 900)).toBe(1000 + 15 * MINUTE);
    expect(at({ source: "env", env: "X" }, 900)).toBe(1000 + 15 * MINUTE);
    expect(at({ source: "named", name: "signed" }, 900)).toBe(1000 + 15 * MINUTE);
    // The end of the cache time is a due time without a refresh interval too.
    expect(at(op, undefined)).toBe(1000 + DAY);
    expect(at({ ...op, cacheForSeconds: 0 }, undefined)).toBeUndefined();
    // A read time in the future is due now.
    expect(at(op, undefined, 500)).toBe(500);
  });

  test("project policy cannot set a cache time", () => {
    const policy = exampleTokenPolicy(["github"]);
    expect(() => validateNetworkPolicy(policy)).not.toThrow();
    const github = policy.tokens.github as Record<string, unknown>;
    expect(() => validateNetworkPolicy({ ...policy, tokens: { github: { ...github, cacheForSeconds: 60 } } })).toThrow();
    expect(() => validateNetworkPolicy({ ...policy, cacheForSeconds: 60 })).toThrow();
  });
});

describe("warm launch and the watcher's first pass", () => {
  test.each(["warmLaunch", "firstWatchPass"] as const)("%s does not read 1Password inside the cache time, long past the old 15 minutes and the refresh interval", async (step) => {
    const run = await populated({ refreshEverySeconds: 600 });
    rewriteReceipt({ resolvedAt: Date.now() - 23 * HOUR });
    const before = receipts();
    const result = await run[step]();
    expect(result.status, result.stderr).toBe(0);
    expect(run.reads()).toBe(1 + timedReads[step]);
    if (step === "warmLaunch") {
      expect(run.writes()).toEqual(["first"]);
      expect(receipts()).toEqual(before);
    }
  });

  test.each(["warmLaunch", "firstWatchPass"] as const)("%s reads again once the cache time ended", async (step) => {
    const run = await populated();
    rewriteReceipt({ resolvedAt: Date.now() - DAY });
    const result = await run[step]();
    expect(result.status, result.stderr).toBe(0);
    expect(run.reads()).toBe(2 + timedReads[step]);
    expect(run.writes().slice(0, 2)).toEqual(["first", "second"]);
  });

  test("the credential's own time beats the host default at a launch", async () => {
    const run = await populated({ cacheForSeconds: 7200 });
    writeDefaults('{"cacheForSeconds":60}\n');
    rewriteReceipt({ resolvedAt: Date.now() - HOUR });
    expect((await run.warmLaunch()).status).toBe(0);
    expect(run.reads()).toBe(1);
    writeTokenConfig({ github: { source: "1password", ref: REF } });
    expect((await run.warmLaunch()).status).toBe(0);
    expect(run.reads()).toBe(2);
  });

  test("0 keeps the old rules: 15 minutes at a launch, every first pass", async () => {
    const run = await populated({ cacheForSeconds: 0 });
    rewriteReceipt({ resolvedAt: Date.now() - 14 * MINUTE });
    expect((await run.warmLaunch()).status).toBe(0);
    expect(run.reads()).toBe(1);
    rewriteReceipt({ resolvedAt: Date.now() - 16 * MINUTE });
    expect((await run.warmLaunch()).status).toBe(0);
    expect(run.reads()).toBe(2);
    expect((await run.firstWatchPass()).status).toBe(0);
    expect(run.reads()).toBe(3);
  });

  test.each((["warmLaunch", "firstWatchPass"] as const).flatMap((step) => [
    [step, "another store generation", { proxyStoreGeneration: "other" }],
    [step, "another source fingerprint", { sourceFingerprint: "other" }],
    [step, "a read time in the future", { resolvedAt: Date.now() + DAY }],
  ] as const))("%s reads inside the cache time when the receipt has %s", async (step, _name, change) => {
    const run = await populated();
    rewriteReceipt(change);
    const result = await run[step]();
    expect(result.status, result.stderr).toBe(0);
    expect(run.reads()).toBe(2 + timedReads[step]);
  });

  test.each(["warmLaunch", "firstWatchPass"] as const)("%s reads a value the proxy no longer holds", async (step) => {
    const run = await populated();
    run.docker.heldTokens.delete("github");
    const result = await run[step]();
    expect(result.status, result.stderr).toBe(0);
    expect(run.reads()).toBe(2 + timedReads[step]);
    expect(run.writes().slice(0, 2)).toEqual(["first", "second"]);
  });

  test("a command source gets no cache time, even with one in its binding", async () => {
    writeFixtureRepo(exampleTokenPolicy(["github"]));
    const source = installFakeCommandSource();
    fs.mkdirSync(path.join(home, ".config/runfree"), { recursive: true });
    fs.writeFileSync(path.join(home, ".config/runfree/sources.json"), JSON.stringify({
      gh: { type: "command", argv: [fs.realpathSync(source.commandPath)], displayArgv: ["gh"], createdAt: "2026-12-22T00:00:00.000Z" },
    }));
    writeTokenConfig({ github: { source: "named", name: "gh", cacheForSeconds: 86_400 } });
    const docker = installTokenSyncDockerFake();
    const env = { FAKE_DOCKER_LOG: docker.dockerLog, PATH: `${docker.fakeBin}${path.delimiter}${process.env.PATH ?? ""}` };
    selectEffectiveControlsFromProjectPolicy();
    const first = await runAdmin(() => credentialSyncIntent(syncInput), env);
    expect(first.status, first.stderr).toBe(0);
    const reads = readJsonLines(source.logPath).length;
    rewriteReceipt({ resolvedAt: Date.now() - 16 * MINUTE });
    const warm = await runAdmin(() => prepareRuntimeTokenSources({ mode: "convergence" }), env);
    expect(warm.status, warm.stderr).toBe(0);
    expect(readJsonLines(source.logPath).length).toBe(reads + 1);
  });
});

describe("later watcher passes and manual sync", () => {
  test("a refresh inside the cache time runs no op read; the next one is at its end", async () => {
    const run = await populated({ refreshEverySeconds: 600, cacheForSeconds: 7200 });
    const watch = await runAdmin(() => credentialSyncIntent({ ...watchInput, verbose: true }), {
      ...run.env,
      RUNFREE_TEST_TOKEN_SYNC_WATCH_ITERATIONS: "2",
      RUNFREE_TEST_TOKEN_SYNC_WATCH_SLEEP_MS: "1",
    });
    expect(watch.status, watch.stderr).toBe(0);
    expect(watch.stdout).toMatch(/next credential sync in (2h|7\d\d\ds|1\d\dm)/);
    expect(run.reads()).toBe(2);
  });

  test("a manual sync reads inside the cache time and stamps a new receipt", async () => {
    const run = await populated();
    rewriteReceipt({ resolvedAt: Date.now() - HOUR });
    const sync = await runAdmin(() => credentialSyncIntent(syncInput), run.env);
    expect(sync.status, sync.stderr).toBe(0);
    expect(run.reads()).toBe(2);
    expect(run.writes()).toEqual(["first", "second"]);
    expect(receipts()[0].resolvedAt).toBeGreaterThan(Date.now() - MINUTE);
  });

  test.each([
    ["the default cache time", {}],
    ["the default cache time and a refresh interval", { refreshEverySeconds: 600 }],
    ["no cache time and a refresh interval", { cacheForSeconds: 0, refreshEverySeconds: 600 }],
  ])("a locked 1Password is asked twice in total, never each minute, with %s; then the value is dropped", async (_name, binding) => {
    const run = await populated(binding);
    run.op({ exitCode: 1, stderr: "1Password is locked\n" });
    const watch = (iterations: string) => runAdmin(() => credentialSyncIntent({ ...watchInput, delayFirstSync: true }), {
      ...run.env, RUNFREE_TEST_TOKEN_SYNC_WATCH_ITERATIONS: iterations, RUNFREE_TEST_TOKEN_SYNC_WATCH_SLEEP_MS: "1",
    });
    // The value falls due: asked once, and the old value is kept.
    expect((await watch("1")).status).toBe(0);
    expect(run.reads()).toBe(2);
    expect(run.removals()).toBe(0);
    expect(readTokenStatus().github).toMatchObject({ state: "stale" });

    // A second watcher from the start: asked when due, once more when the
    // value may no longer be kept, and not again over eight further wake-ups.
    const before = run.reads();
    const long = await watch("10");
    expect(long.status, long.stderr).toBe(0);
    expect(run.reads() - before).toBe(2);
    expect(run.removals()).toBe(1);
    expect(readTokenStatus().github).toMatchObject({ state: "failed" });
    expect(long.stdout.match(/next credential sync in 1h/g)?.length).toBeGreaterThanOrEqual(7);

    // Reclaim: a manual sync asks at once and restores the value.
    run.op({ output: "second\n" });
    expect((await runAdmin(() => credentialSyncIntent(syncInput), run.env)).status).toBe(0);
    expect(run.writes()).toEqual(["first", "second"]);
  });

  test("the first pass after a launch does not ask again right after a failed read either", async () => {
    const run = await populated();
    run.op({ exitCode: 1, stderr: "1Password is locked\n" });
    rewriteReceipt({ resolvedAt: Date.now() - 25 * HOUR });
    // First pass, the last attempt past the keep bound, then only wake-ups.
    expect((await run.firstWatchPass("8")).status).toBe(0);
    expect(run.reads()).toBe(3);
    expect(run.removals()).toBe(1);
  });

  test("only a read through the 1Password app stops retrying; a connection never asks and retries each minute", () => {
    const op = { source: "1password" as const, ref: REF };
    expect(readsOnePasswordApp(op, undefined)).toBe(true);
    expect(readsOnePasswordApp({ ...op, via: "automation" }, undefined)).toBe(false);
    expect(readsOnePasswordApp({ source: "env", env: "X" }, undefined)).toBe(false);
    const at = { nowMs: 1000, retryDelayMs: MINUTE };
    expect(retryReadAt({ ...at, app: false, keptUntil: DAY })).toBe(1000 + MINUTE);
    expect(retryReadAt({ ...at, app: true, keptUntil: DAY })).toBe(DAY + 1);
    expect(retryReadAt({ ...at, app: true, keptUntil: undefined })).toBe(Number.POSITIVE_INFINITY);
  });

  test("a removed item is dropped by a manual sync inside the cache time", async () => {
    const run = await populated();
    run.op({ exitCode: 1, stderr: "item not found in vault\n" });
    expect((await runAdmin(() => credentialSyncIntent(syncInput), run.env)).status).toBe(1);
    expect(run.removals()).toBe(1);
  });
});

describe("the host default", () => {
  test("an invalid file refuses a launch and a sync before any op read or token write, and the command repairs it", async () => {
    const run = await populated();
    writeDefaults('{"cacheForSeconds":-1}\n');
    const launch = await run.warmLaunch();
    expect(launch.status).not.toBe(0);
    expect(launch.stderr).toContain("cacheForSeconds must be a whole number");
    expect(launch.stderr).toContain("runfree credential defaults --cache-for 24h");
    expect((await runAdmin(() => credentialSyncIntent(syncInput), run.env)).status).toBe(1);
    expect(run.reads()).toBe(1);
    expect(run.writes()).toEqual(["first"]);

    const repair = await runAdminCli(["credential", "defaults", "--cache-for", "24h"]);
    expect(repair.status, repair.stderr).toBe(0);
    expect((await runAdmin(() => credentialSyncIntent(syncInput), run.env)).status).toBe(0);
    expect(run.reads()).toBe(2);
  });

  test("the command prints, saves and turns off the default", async () => {
    writeFixtureRepo(exampleTokenPolicy([]));
    const cli = async (...args: string[]) => {
      const result = await runAdminCli(["credential", "defaults", ...args]);
      expect(result.status, result.stderr).toBe(0);
      return result.stdout.trim();
    };
    expect(await cli()).toBe("1Password cache: 1d (built-in default)");
    expect(fs.existsSync(defaultsPath())).toBe(false);
    expect(await cli("--cache-for", "8h")).toBe("1Password cache: 8h (host default)");
    expect(JSON.parse(fs.readFileSync(defaultsPath(), "utf8"))).toEqual({ cacheForSeconds: 28_800 });
    expect(fs.statSync(defaultsPath()).mode & 0o777).toBe(0o600);
    expect(await cli("--cache-for", "0")).toBe("1Password cache: off (host default)");
    const refused = await runAdminCli(["credential", "defaults", "--cache-for", "31d"]);
    expect(refused.status).not.toBe(0);
    expect(refused.stderr).toContain("at most 30d");
    expect(await cli()).toBe("1Password cache: off (host default)");
  });

  test.each(["symlink", "hard link", "folder"])("a %s at the path is refused at save and its target is unchanged", async (kind) => {
    writeFixtureRepo(exampleTokenPolicy([]));
    const target = path.join(home, "target.json");
    fs.mkdirSync(path.dirname(defaultsPath()), { recursive: true });
    fs.writeFileSync(target, '{"cacheForSeconds":60}\n');
    if (kind === "symlink") fs.symlinkSync(target, defaultsPath());
    else if (kind === "hard link") fs.linkSync(target, defaultsPath());
    else fs.mkdirSync(defaultsPath());
    const result = await runAdmin(() => saveHostCacheDefault(120));
    expect(result.status).not.toBe(0);
    expect(fs.readFileSync(target, "utf8")).toBe('{"cacheForSeconds":60}\n');
    if (kind !== "folder") {
      let loaded: number | undefined;
      await runAdmin(() => { loaded = loadHostCacheDefault(); });
      expect(loaded).toBe(60);
    }
  });

  test("a path inside the project is refused", () => {
    expect(() => createAdminState({
      projectRoot: tmp, packageRoot: tmp, credentialDefaultsPath: path.join(tmp, "credential-defaults.json"),
      env: { HOME: home, XDG_CONFIG_HOME: path.join(home, ".config") },
    })).toThrow("credential defaults path must be outside the project");
  });
});

describe("binding commands and status", () => {
  test("set-source saves and prints the credential's cache time; status shows each origin", async () => {
    const run = await populated();
    const input = { name: "github", tokenSource: { kind: "1password" as const, ref: REF }, replaceSource: true, sync: false };
    const saved = await runAdmin(() => credentialSetSourceIntent({ ...input, cacheForSeconds: 28_800 }), run.env);
    expect(saved.status, saved.stderr).toBe(0);
    expect(saved.stdout).toContain("1Password cache: 8h (credential)");
    expect(readTokenConfig()).toEqual({ github: { source: "1password", ref: REF, cacheForSeconds: 28_800 } });
    expect((await runAdmin(() => credentialStatus(), run.env)).stdout).toContain("  1Password cache: 8h (credential)");
    writeTokenConfig({ github: { source: "1password", ref: REF } });
    writeDefaults('{"cacheForSeconds":3600}\n');
    expect((await runAdmin(() => credentialStatus(), run.env)).stdout).toContain("  1Password cache: 1h (host default)");
    writeTokenConfig({ github: { source: "env", env: "X" } });
    expect((await runAdmin(() => credentialStatus(), run.env)).stdout).not.toContain("cache:");
  });

  test("a stale value inside its cache time says when it is read again", async () => {
    const run = await populated();
    run.op({ exitCode: 1, stderr: "1Password is locked\n" });
    await runAdmin(() => credentialSyncIntent(syncInput), run.env);
    const status = await runAdmin(() => credentialStatus(), run.env);
    expect(status.stdout).toContain("read again after its cache time ends at ");
    expect(status.stdout).toContain("`runfree credential sync`");
  });

  test.each([
    ["an invalid duration", ["--from-1password", REF, "--cache-for", "31d"], "at most 30d"],
    ["an env source", ["--from-env", "X", "--cache-for", "8h"], "--cache-for applies only to"],
    ["no source", ["--cache-for", "8h"], "--cache-for applies only to"],
  ])("credential add refuses %s before it changes the policy", async (_name, args, message) => {
    writeFixtureRepo({ hosts: ["api.github.com"], tokens: {} });
    const before = readPolicy();
    const result = await runAdminCli(["credential", "add", "github", "--host", "api.github.com", ...args, "--no-reload"]);
    expect(result.status).not.toBe(0);
    expect(result.stderr).toContain(message);
    expect(readPolicy()).toEqual(before);
    expect(fs.existsSync(path.join(home, ".config/runfree/projects", projectHash(tmp), "tokens.json"))).toBe(false);
  });
});

test("the receipt of a cached value holds no secret and no cache time", async () => {
  await populated({ cacheForSeconds: 60 });
  expect(Object.keys(receipts()[0]).sort()).toEqual(["proxyStoreGeneration", "resolvedAt", "sourceFingerprint", "tokenName"]);
  for (const name of fs.readdirSync(adminStateDir())) {
    const file = path.join(adminStateDir(), name);
    if (fs.statSync(file).isFile()) expect(fs.readFileSync(file, "utf8")).not.toContain("first");
  }
});
