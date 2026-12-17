import type { SpawnSyncReturns } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import { CliError } from "../errors.ts";

import { observeVmProxy, pushVmToken, removeVmToken, type VmCredentialDeps, vmCredentialDeps } from "./credential-runtime.ts";

const BOOT = "0b0b0b0b-0000-4000-8000-000000000001";
const GEN = `sha256:${"c".repeat(64)}`;
const TOKEN = "ghp_placeholder_not_a_real_token";

function fake(reply: Record<string, unknown> | ((request: Record<string, unknown>) => Record<string, unknown>), present = true): VmCredentialDeps & { calls: Record<string, unknown>[] } {
  const calls: Record<string, unknown>[] = [];
  return {
    calls,
    daemonPresent: () => present,
    call: (request) => {
      calls.push(request);
      return (typeof reply === "function" ? reply(request) : reply) as never;
    },
  };
}

const readyStatus = { ok: true, proxy: { state: "ready", bootId: BOOT, controlGeneration: GEN }, tokens: ["github", "npm"] };

describe("observeVmProxy (plan WP6.3 decisions)", () => {
  it("no daemon socket: not running, and nothing is spawned", () => {
    const d = fake(readyStatus, false);
    expect(observeVmProxy(d)).toEqual({ kind: "not-running" });
    expect(d.calls).toEqual([]);
  });

  it("a ready proxy VM: its boot id, confirmed generation and the names projectd pushed into this boot", () => {
    const observed = observeVmProxy(fake(readyStatus));
    expect(observed).toMatchObject({ kind: "ready", bootId: BOOT, controlGeneration: GEN });
    expect(observed.kind === "ready" && [...observed.tokens]).toEqual(["github", "npm"]);
  });

  it("a proxy VM that is not ready is not running", () => {
    expect(observeVmProxy(fake({ ok: true, proxy: { state: "booting", bootId: null, controlGeneration: null }, tokens: [] }))).toEqual({ kind: "not-running" });
  });

  it.each([
    ["a malformed boot id", { ...readyStatus, proxy: { ...readyStatus.proxy, bootId: "x" } }],
    ["no confirmed generation", { ...readyStatus, proxy: { ...readyStatus.proxy, controlGeneration: null } }],
    ["a bad token name", { ...readyStatus, tokens: ["../etc"] }],
    ["no token list", { ok: true, proxy: readyStatus.proxy }],
    ["a refusal", { ok: false, code: "proxy-down", message: "down" }],
  ])("%s is unreachable, never evidence", (_label, reply) => {
    expect(observeVmProxy(fake(reply))).toMatchObject({ kind: "unreachable" });
  });

  it("a failed call is unreachable", () => {
    const d: VmCredentialDeps = { daemonPresent: () => true, call: () => { throw new CliError("exit 1"); } };
    expect(observeVmProxy(d)).toMatchObject({ kind: "unreachable", reason: "exit 1" });
  });

  it("a non-transport error (a spent sync budget's deferral) passes through, never read as unreachable", () => {
    class Deferred extends Error {}
    const d: VmCredentialDeps = { daemonPresent: () => true, call: () => { throw new Deferred("the locked credential sync used its time budget"); } };
    expect(() => observeVmProxy(d)).toThrow(Deferred);
  });
});

describe("token push and removal (CRED-3, CRED-4)", () => {
  it("a push carries the observed boot id and generation", () => {
    const d = fake({ ok: true, pushed: true });
    pushVmToken(d, { id: BOOT, controlGeneration: GEN }, "github", TOKEN);
    expect(d.calls).toEqual([{ op: "setToken", name: "github", data: TOKEN, bootId: BOOT, controlGeneration: GEN }]);
  });

  it.each([
    ["no generation", { id: BOOT }],
    ["a malformed boot id", { id: "container-id", controlGeneration: GEN }],
  ])("a push with %s is refused before any call", (_label, target) => {
    const d = fake({ ok: true });
    expect(() => pushVmToken(d, target, "github", TOKEN)).toThrow(/CRED-3/);
    expect(d.calls).toEqual([]);
  });

  it("a stale binding refused by projectd fails the write without echoing the value", () => {
    const d = fake({ ok: false, code: "binding-stale", message: "the proxy VM restarted" });
    let message = "";
    try {
      pushVmToken(d, { id: BOOT, controlGeneration: GEN }, "github", TOKEN);
    } catch (error) {
      message = (error as Error).message;
    }
    expect(message).toMatch(/refused the github token write \(binding-stale\)/);
    expect(message).not.toContain(TOKEN);
  });

  it("a removal takes no binding", () => {
    const d = fake({ ok: true, removed: true });
    removeVmToken(d, "github");
    expect(d.calls).toEqual([{ op: "setToken", name: "github", data: null }]);
  });
});

describe("the one-shot transport (S11)", () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
  });

  it("the token travels on the child's stdin only, never in its argv or env; a cut call is timedOut", () => {
    const state = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-vm-cred-"));
    dirs.push(state);
    const seen: { args: readonly string[]; input: unknown; env: NodeJS.ProcessEnv | undefined }[] = [];
    let cut = false;
    const spawnSync = (_command: string, args: readonly string[], options: { input?: unknown; env?: NodeJS.ProcessEnv }): SpawnSyncReturns<string> => {
      seen.push({ args, input: options.input, env: options.env });
      if (cut) return { pid: 0, output: [], stdout: "", stderr: "", status: null, signal: "SIGTERM", error: Object.assign(new Error("spawnSync ETIMEDOUT"), { code: "ETIMEDOUT" }) };
      return { pid: 1, output: [], stdout: `${JSON.stringify({ ok: true, pushed: true })}\n`, stderr: "", status: 0, signal: null };
    };
    const env = { XDG_STATE_HOME: state, HOME: state };
    const deps = vmCredentialDeps({ projectRoot: state, env, spawnSync: spawnSync as never });
    pushVmToken(deps, { id: BOOT, controlGeneration: GEN }, "github", TOKEN);
    expect(seen[0]?.args).toContain("projectd-call");
    expect(JSON.stringify(seen[0]?.args)).not.toContain(TOKEN);
    expect(JSON.stringify(seen[0]?.env)).not.toContain(TOKEN);
    expect(String(seen[0]?.input)).toContain(TOKEN);
    expect(seen[0]?.env).toBe(env);

    cut = true;
    const daemonPresent = { ...deps, daemonPresent: () => true };
    expect(observeVmProxy(daemonPresent)).toMatchObject({ kind: "unreachable", timedOut: true });
  });
});
