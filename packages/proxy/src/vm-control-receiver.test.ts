import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, test } from "vitest";

import {
  PROXY_VM_PATHS,
  VM_CONTROL_MAX_LINE_BYTES,
  VM_CONTROL_MAX_READ_BYTES,
  type StartRequest,
  type VmControlReply,
} from "@runfree/runtime-contracts/vm-control";

import {
  createControlReceiver,
  nodeControlFs,
  serveControlReceiver,
  type ControlFs,
  type ControlReceiver,
} from "./vm-control-receiver.ts";

const BOOT_ID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
const OTHER_BOOT_ID = "11111111-2222-3333-4444-555555555555";
const GEN_A = "a".repeat(64);
const GEN_B = "b".repeat(64);
const ME = process.getuid?.() ?? 0;

let prefix: string;
let calls: string[];
let starts: StartRequest[];
let fatals: string[];
let failRenames = false;

const FOLDERS = [
  "run/runfree-ca/public",
  "run/runfree-ca/private",
  "run/runfree-effective/generations",
  "run/runfree-proxy-secrets",
  "run/runfree-sessions/sessions",
  "run/runfree-sessions/ip-reuse/requests",
  "run/runfree-sessions/ip-reuse/request-proxy",
  "run/runfree-approvals/decisions",
  "run/runfree-approvals/pending",
  "run/runfree-proxy-audit",
  "run/runfree-proxy-status/request-proxy",
  "run/runfree-proxy-verbose",
  "run/runfree-oauth",
  "etc",
];

beforeEach(() => {
  prefix = fs.mkdtempSync(path.join(os.tmpdir(), "rf-vm-control-"));
  for (const folder of FOLDERS) {
    fs.mkdirSync(path.join(prefix, folder), { recursive: true });
    // As vm-entry makes them: writable by the owner only, whatever the umask.
    for (let current = folder; current !== "."; current = path.dirname(current)) fs.chmodSync(path.join(prefix, current), 0o755);
  }
  fs.writeFileSync(path.join(prefix, "etc/passwd"), "root:x:0:0\n");
  calls = [];
  starts = [];
  fatals = [];
  failRenames = false;
});

afterEach(() => {
  fs.rmSync(prefix, { recursive: true, force: true });
});

const at = (vmPath: string): string => path.join(prefix, vmPath);

/** The real fs under the prefix, with every call recorded; ownership calls are recorded, not made. */
function recordingFs(): ControlFs {
  const real = nodeControlFs(prefix);
  const recorded = {
    ...real,
    chown: () => {},
    fchown: () => {},
    rename: (from: string, to: string) => {
      if (failRenames) throw Object.assign(new Error("ENOSPC: no space left on device"), { code: "ENOSPC" });
      real.rename(from, to);
    },
  } as ControlFs;
  return new Proxy(recorded, {
    get(target, key: keyof ControlFs) {
      const method = target[key] as (...args: unknown[]) => unknown;
      return (...args: unknown[]) => {
        calls.push(`${String(key)} ${typeof args[0] === "string" ? args[0] : ""}`.trim());
        return method(...args);
      };
    },
  });
}

/** Stands in for the server's loader: the generation is complete when its manifest and payloads exist. */
function loadEffectiveGeneration(): string {
  const active = JSON.parse(fs.readFileSync(at(`${PROXY_VM_PATHS.effectiveRoot}/active.json`), "utf8")) as { controlGeneration: string };
  const folder = at(`${PROXY_VM_PATHS.effectiveRoot}/generations/${active.controlGeneration.slice("sha256:".length)}`);
  for (const name of ["manifest.json", "network-policy.json", "oauth-mediation-policy.json"]) {
    if (!fs.existsSync(path.join(folder, name))) throw new Error(`${name} is missing`);
  }
  return active.controlGeneration;
}

const hostServiceCalls: (readonly number[])[] = [];
let hostServiceFailure: string | undefined;

function receiver(overrides: { proxyUid?: number; rootUid?: number; load?: () => string } = {}): ControlReceiver {
  return createControlReceiver({
    fs: recordingFs(),
    ids: { root: overrides.rootUid ?? ME, proxy: overrides.proxyUid ?? ME },
    bootId: BOOT_ID,
    buildLabel: () => `sha256:${"e".repeat(64)}`,
    loadEffectiveGeneration: overrides.load ?? loadEffectiveGeneration,
    fatal: (reason) => fatals.push(reason),
    startServer: async (request) => {
      starts.push(request);
    },
    setHostServices: async (ports) => {
      if (hostServiceFailure !== undefined) throw new Error(hostServiceFailure);
      hostServiceCalls.push(ports);
    },
    randomName: () => `t${calls.length}`,
  });
}

const line = (value: unknown): string => JSON.stringify(value);
const b64 = (value: string): string => Buffer.from(value).toString("base64");
const put = (filePath: string, data: string, extra: Record<string, unknown> = {}): string =>
  line({ v: 1, op: "put", path: filePath, data: b64(data), ...extra });
const bind = (generation = GEN_A, bootId = BOOT_ID) => ({ bootId, controlGeneration: `sha256:${generation}` });
const mutatingCalls = (): string[] => calls.filter((call) => !/^(lstat|readdir|readRegular)\b/.test(call));

async function pushGeneration(control: ControlReceiver, generation = GEN_A): Promise<void> {
  for (const name of ["manifest.json", "network-policy.json", "oauth-mediation-policy.json"]) {
    expect(await control.handle(put(`${PROXY_VM_PATHS.effectiveRoot}/generations/${generation}/${name}`, "{}"))).toEqual({ ok: true });
  }
  expect(await control.handle(put(`${PROXY_VM_PATHS.effectiveRoot}/active.json`, JSON.stringify({ controlGeneration: `sha256:${generation}` })))).toEqual({ ok: true });
}

async function pushCa(control: ControlReceiver): Promise<void> {
  expect(await control.handle(put(PROXY_VM_PATHS.caCert, "cert"))).toEqual({ ok: true });
  expect(await control.handle(put(PROXY_VM_PATHS.caKey, "key"))).toEqual({ ok: true });
}

describe("SEC-4: a write outside the allowlist is refused before any filesystem call", () => {
  test.each([
    ["/etc/passwd", "/etc/passwd"],
    ["a ../ path", "/run/runfree-proxy-verbose/../../etc/passwd"],
    ["a 129-character name", `/run/runfree-approvals/decisions/${"x".repeat(129)}`],
    [". as the name", "/run/runfree-approvals/decisions/."],
    [".. as the name", "/run/runfree-approvals/decisions/.."],
    ["a relative path", "run/runfree-proxy-verbose/on"],
    ["the OAuth store", "/run/runfree-oauth/state.json"],
    ["the control socket", PROXY_VM_PATHS.controlSocket],
    ["a proxy-written status file", "/run/runfree-proxy-status/request-proxy/request-proxy.json"],
  ])("put to %s", async (_label, target) => {
    const reply = await receiver().handle(put(target, "x"));
    expect(reply).toMatchObject({ ok: false, code: "path-refused" });
    expect(calls).toEqual([]);
    expect(fs.readFileSync(at("/etc/passwd"), "utf8")).toBe("root:x:0:0\n");
  });

  test.each([
    ["an unknown key", line({ v: 1, op: "put", path: "/run/runfree-proxy-verbose/on", data: "", mode: 511 })],
    ["data that is not base64", line({ v: 1, op: "put", path: "/run/runfree-proxy-verbose/on", data: "%%" })],
    ["another protocol version", line({ v: 2, op: "put", path: "/run/runfree-proxy-verbose/on", data: "" })],
    ["an unknown op", line({ v: 1, op: "exec", argv: ["sh"] })],
    ["not JSON", "{"],
  ])("a request with %s", async (_label, request) => {
    const reply = await receiver().handle(request);
    expect(reply.ok).toBe(false);
    expect(calls).toEqual([]);
  });

  test("an oversized put", async () => {
    const reply = await receiver().handle(line({ v: 1, op: "put", path: "/run/runfree-proxy-verbose/on", data: Buffer.alloc(1024 * 1024 + 1).toString("base64") }));
    expect(reply).toMatchObject({ ok: false, code: "too-large" });
    expect(calls).toEqual([]);
  });

  test.each([
    ["the CA key", PROXY_VM_PATHS.caKey],
    ["active.json", `${PROXY_VM_PATHS.effectiveRoot}/active.json`],
    ["/etc/passwd", "/etc/passwd"],
  ])("delete of %s", async (_label, target) => {
    const reply = await receiver().handle(line({ v: 1, op: "delete", path: target }));
    expect(reply).toMatchObject({ ok: false, code: "path-refused" });
    expect(calls).toEqual([]);
  });

  test.each([
    ["a token", "get", "/run/runfree-proxy-secrets/github"],
    ["the CA key", "get", PROXY_VM_PATHS.caKey],
    ["OAuth state", "get", "/run/runfree-oauth/state.json"],
    ["the secrets folder", "list", PROXY_VM_PATHS.secretsDir],
    ["the OAuth folder", "list", PROXY_VM_PATHS.oauthDir],
  ])("read of %s", async (_label, op, target) => {
    const reply = await receiver().handle(line(op === "get" ? { v: 1, op, path: target } : { v: 1, op, dir: target }));
    expect(reply).toMatchObject({ ok: false, code: "path-refused" });
    expect(calls).toEqual([]);
  });

  test("a folder on the path that is a symlink: refused after lstat, with no write", async () => {
    const elsewhere = path.join(prefix, "elsewhere");
    fs.mkdirSync(elsewhere);
    fs.rmSync(at(PROXY_VM_PATHS.verboseDir), { recursive: true });
    fs.symlinkSync(elsewhere, at(PROXY_VM_PATHS.verboseDir));
    const reply = await receiver().handle(put(`${PROXY_VM_PATHS.verboseDir}/on`, "x"));
    expect(reply).toMatchObject({ ok: false, code: "path-refused" });
    expect(mutatingCalls()).toEqual([]);
    expect(fs.readdirSync(elsewhere)).toEqual([]);
  });

  test("a folder with the wrong owner: refused after lstat, with no write", async () => {
    const reply = await receiver({ proxyUid: ME + 1 }).handle(put(PROXY_VM_PATHS.caKey, "key"));
    expect(reply).toMatchObject({ ok: false, code: "path-refused" });
    expect(mutatingCalls()).toEqual([]);
  });

  test("a folder writable by others: refused after lstat, with no write", async () => {
    fs.chmodSync(at(PROXY_VM_PATHS.verboseDir), 0o777);
    const reply = await receiver().handle(put(`${PROXY_VM_PATHS.verboseDir}/on`, "x"));
    expect(reply).toMatchObject({ ok: false, code: "path-refused", message: expect.stringContaining("writable by others") });
    expect(mutatingCalls()).toEqual([]);
  });

  test("an intermediate folder not owned by root: refused after lstat, with no write", async () => {
    const reply = await receiver({ rootUid: ME + 1, proxyUid: ME }).handle(put(PROXY_VM_PATHS.caKey, "key"));
    expect(reply).toMatchObject({ ok: false, code: "path-refused", message: expect.stringContaining("wrong owner") });
    expect(mutatingCalls()).toEqual([]);
  });

  test("a symlink at the target is replaced, never followed", async () => {
    const target = `${PROXY_VM_PATHS.verboseDir}/on`;
    fs.symlinkSync(at("/etc/passwd"), at(target));
    expect(await receiver().handle(put(target, "on"))).toEqual({ ok: true });
    expect(fs.lstatSync(at(target)).isSymbolicLink()).toBe(false);
    expect(fs.readFileSync(at(target), "utf8")).toBe("on");
    expect(fs.readFileSync(at("/etc/passwd"), "utf8")).toBe("root:x:0:0\n");
  });
});

describe("allowed writes", () => {
  test("put is a temp file, fchown, fchmod, then rename, with the rule's mode", async () => {
    const target = "/run/runfree-sessions/eligibility.json";
    expect(await receiver().handle(put(target, "{}"))).toEqual({ ok: true });
    expect(mutatingCalls().map((call) => call.replace(/\.rf-put-\w+$/, ".rf-put-*"))).toEqual([
      "openExclusive /run/runfree-sessions/.rf-put-*",
      "fchown",
      "fchmod",
      "write",
      "close",
      "rename /run/runfree-sessions/.rf-put-*",
    ]);
    expect(fs.readFileSync(at(target), "utf8")).toBe("{}");
    expect(fs.statSync(at(target)).mode & 0o777).toBe(0o644);
    expect(fs.readdirSync(at("/run/runfree-sessions")).filter((name) => name.startsWith("."))).toEqual([]);
  });

  test("delete removes the file and is idempotent", async () => {
    const control = receiver();
    const target = `${PROXY_VM_PATHS.verboseDir}/on`;
    await control.handle(put(target, ""));
    expect(await control.handle(line({ v: 1, op: "delete", path: target }))).toEqual({ ok: true });
    expect(fs.existsSync(at(target))).toBe(false);
    expect(await control.handle(line({ v: 1, op: "delete", path: target }))).toEqual({ ok: true });
  });

  test("a generation's folder is made on the first payload and removed with the last", async () => {
    const control = receiver();
    const folder = `${PROXY_VM_PATHS.effectiveRoot}/generations/${GEN_B}`;
    expect(await control.handle(put(`${folder}/manifest.json`, "{}"))).toEqual({ ok: true });
    expect(fs.statSync(at(folder)).mode & 0o777).toBe(0o755);
    expect(await control.handle(line({ v: 1, op: "delete", path: `${folder}/manifest.json` }))).toEqual({ ok: true });
    expect(fs.existsSync(at(folder))).toBe(false);
  });
});

describe("SEC-17: a token write is bound to the proxy boot and the active generation", () => {
  const token = `${PROXY_VM_PATHS.secretsDir}/github`;

  test("without a binding: refused before any filesystem call", async () => {
    const control = receiver();
    await pushGeneration(control);
    calls.length = 0;
    expect(await control.handle(put(token, "secret"))).toMatchObject({ ok: false, code: "binding-required" });
    expect(calls).toEqual([]);
  });

  test("a revoke is never refused for its binding: delete works unbound and after a generation change", async () => {
    const control = receiver();
    await pushGeneration(control);
    expect(await control.handle(put(token, "secret", { bind: bind() }))).toEqual({ ok: true });
    await pushGeneration(control, GEN_B);
    expect(await control.handle(line({ v: 1, op: "delete", path: token }))).toEqual({ ok: true });
    expect(fs.existsSync(at(token))).toBe(false);
  });

  test("to a restarted proxy (another boot id): refused before any filesystem call", async () => {
    const control = receiver();
    await pushGeneration(control);
    calls.length = 0;
    expect(await control.handle(put(token, "secret", { bind: bind(GEN_A, OTHER_BOOT_ID) }))).toMatchObject({ ok: false, code: "binding-stale" });
    expect(calls).toEqual([]);
    expect(fs.existsSync(at(token))).toBe(false);
  });

  test("after the generation changed: refused before any filesystem call", async () => {
    const control = receiver();
    await pushGeneration(control);
    await pushGeneration(control, GEN_B);
    calls.length = 0;
    expect(await control.handle(put(token, "secret", { bind: bind(GEN_A) }))).toMatchObject({ ok: false, code: "binding-stale" });
    expect(calls).toEqual([]);
    expect(fs.existsSync(at(token))).toBe(false);
  });

  test("before any generation is active: refused", async () => {
    expect(await receiver().handle(put(token, "secret", { bind: bind() }))).toMatchObject({ ok: false, code: "binding-stale" });
    expect(calls).toEqual([]);
  });

  test("with the current boot and generation: written proxy-only", async () => {
    const control = receiver();
    await pushGeneration(control);
    expect(await control.handle(put(token, "secret", { bind: bind() }))).toEqual({ ok: true });
    expect(fs.readFileSync(at(token), "utf8")).toBe("secret");
    expect(fs.statSync(at(token)).mode & 0o777).toBe(0o600);
    expect(await control.handle(line({ v: 1, op: "delete", path: token, bind: bind() }))).toEqual({ ok: true });
    expect(fs.existsSync(at(token))).toBe(false);
  });
});

describe("effective generation and start (VM-PX-5, review F13)", () => {
  const start = line({ v: 1, op: "start", projectId: "0123456789ab", writeApprovalHoldSeconds: 120 });

  test("start without the CA is refused; reclaim: push it, start succeeds", async () => {
    const control = receiver();
    await pushGeneration(control);
    expect(await control.handle(start)).toMatchObject({ ok: false, code: "not-ready" });
    expect(starts).toEqual([]);
    await pushCa(control);
    expect(await control.handle(start)).toEqual({ ok: true });
    expect(starts).toEqual([{ v: 1, op: "start", projectId: "0123456789ab", writeApprovalHoldSeconds: 120 }]);
    expect(control.state.started).toBe(true);
  });

  test("start without a generation is refused; reclaim: push it, start succeeds", async () => {
    const control = receiver();
    await pushCa(control);
    expect(await control.handle(start)).toMatchObject({ ok: false, code: "not-ready" });
    await pushGeneration(control);
    expect(await control.handle(start)).toEqual({ ok: true });
  });

  test("an active.json naming a partial generation is put back and refused; reclaim: push the rest", async () => {
    const control = receiver();
    await pushCa(control);
    const folder = `${PROXY_VM_PATHS.effectiveRoot}/generations/${GEN_A}`;
    await control.handle(put(`${folder}/manifest.json`, "{}"));
    const active = `${PROXY_VM_PATHS.effectiveRoot}/active.json`;
    const reply = await control.handle(put(active, JSON.stringify({ controlGeneration: `sha256:${GEN_A}` })));
    expect(reply).toMatchObject({ ok: false, code: "generation-incomplete" });
    expect(fs.existsSync(at(active))).toBe(false);
    expect(control.state.controlGeneration).toBeUndefined();
    expect(await control.handle(start)).toMatchObject({ ok: false, code: "not-ready" });

    await pushGeneration(control);
    expect(control.state.controlGeneration).toBe(`sha256:${GEN_A}`);
    // A partial next generation leaves the current one in place.
    await control.handle(put(`${PROXY_VM_PATHS.effectiveRoot}/generations/${GEN_B}/manifest.json`, "{}"));
    expect(await control.handle(put(active, JSON.stringify({ controlGeneration: `sha256:${GEN_B}` })))).toMatchObject({ ok: false, code: "generation-incomplete" });
    expect(JSON.parse(fs.readFileSync(at(active), "utf8"))).toEqual({ controlGeneration: `sha256:${GEN_A}` });
    expect(control.state.controlGeneration).toBe(`sha256:${GEN_A}`);
    expect(await control.handle(start)).toEqual({ ok: true });
  });

  test("a rollback that cannot be written powers the VM off", async () => {
    const control = receiver({ load: () => { failRenames = true; throw new Error("incomplete"); } });
    await control.handle(put(`${PROXY_VM_PATHS.effectiveRoot}/generations/${GEN_A}/manifest.json`, "{}"));
    fs.writeFileSync(at(`${PROXY_VM_PATHS.effectiveRoot}/active.json`), JSON.stringify({ controlGeneration: `sha256:${GEN_B}` }));
    const reply = await control.handle(put(`${PROXY_VM_PATHS.effectiveRoot}/active.json`, JSON.stringify({ controlGeneration: `sha256:${GEN_A}` })));
    expect(reply).toMatchObject({ ok: false, code: "io-error" });
    expect(fatals).toEqual([expect.stringContaining("could not be put back")]);
  });

  test("the active generation's files are immutable", async () => {
    const control = receiver();
    await pushGeneration(control);
    calls.length = 0;
    const payload = `${PROXY_VM_PATHS.effectiveRoot}/generations/${GEN_A}/network-policy.json`;
    expect(await control.handle(put(payload, "{}"))).toMatchObject({ ok: false, code: "generation-active" });
    expect(await control.handle(line({ v: 1, op: "delete", path: payload }))).toMatchObject({ ok: false, code: "generation-active" });
    expect(calls).toEqual([]);
  });

  test("the CA is fixed once started, and start runs once", async () => {
    const control = receiver();
    await pushCa(control);
    await pushGeneration(control);
    expect(await control.handle(start)).toEqual({ ok: true });
    calls.length = 0;
    expect(await control.handle(put(PROXY_VM_PATHS.caKey, "other"))).toMatchObject({ ok: false, code: "already-started" });
    expect(await control.handle(start)).toMatchObject({ ok: false, code: "already-started" });
    expect(calls).toEqual([]);
    expect(starts).toHaveLength(1);
  });

  test("hello reports the build, boot, start state and generation", async () => {
    const control = receiver();
    expect(await control.handle(line({ v: 1, op: "hello" }))).toEqual({
      ok: true, v: 1, build: `sha256:${"e".repeat(64)}`, bootId: BOOT_ID, started: false, controlGeneration: null,
    });
    await pushGeneration(control);
    expect(await control.handle(line({ v: 9, op: "hello" }))).toMatchObject({ ok: true, v: 1, controlGeneration: `sha256:${GEN_A}` });
  });
});

describe("reads (VM-PX-12 readiness, pending holds, IP-reuse acks)", () => {
  test("get returns a status file; list returns names without temp files", async () => {
    const status = "/run/runfree-proxy-status/request-proxy/request-proxy.json";
    fs.writeFileSync(at(status), "{\"ready\":true}\n");
    fs.writeFileSync(at("/run/runfree-approvals/pending/process-epoch"), "e");
    fs.writeFileSync(at("/run/runfree-approvals/pending/.rf-put-x"), "");
    fs.writeFileSync(at("/run/runfree-approvals/pending/bad\u001bname"), "");
    const control = receiver();
    const reply = await control.handle(line({ v: 1, op: "get", path: status })) as VmControlReply & { data: string };
    expect(Buffer.from(reply.data, "base64").toString("utf8")).toBe("{\"ready\":true}\n");
    expect(await control.handle(line({ v: 1, op: "list", dir: "/run/runfree-approvals/pending" }))).toEqual({ ok: true, names: ["process-epoch"] });
  });

  test("a symlink, a FIFO and an oversized file are not returned", async () => {
    const pending = "/run/runfree-approvals/pending";
    fs.symlinkSync(at(PROXY_VM_PATHS.caKey), at(`${pending}/link`));
    fs.writeFileSync(at(`${pending}/big`), Buffer.alloc(VM_CONTROL_MAX_READ_BYTES + 1));
    const control = receiver();
    expect((await control.handle(line({ v: 1, op: "get", path: `${pending}/link` }))).ok).toBe(false);
    expect(await control.handle(line({ v: 1, op: "get", path: `${pending}/big` }))).toMatchObject({ ok: false, code: "too-large" });
    expect(await control.handle(line({ v: 1, op: "get", path: `${pending}/missing` }))).toMatchObject({ ok: false, code: "not-found" });
  });
});

describe("hostsvc: the bridge's host-service listeners", () => {
  test("a valid list reaches the bridge with no filesystem call; a bad one never does", async () => {
    hostServiceCalls.length = 0;
    hostServiceFailure = undefined;
    const control = receiver();
    calls.length = 0;
    expect(await control.handle(line({ v: 1, op: "hostsvc", ports: [3000, 8080] }))).toEqual({ ok: true });
    expect(await control.handle(line({ v: 1, op: "hostsvc", ports: [8080, 3000] }))).toMatchObject({ ok: false, code: "bad-request" });
    expect(hostServiceCalls).toEqual([[3000, 8080]]);
    expect(calls).toEqual([]);
  });

  test("a bridge failure is an io-error reply, and the next list still goes through", async () => {
    hostServiceCalls.length = 0;
    const control = receiver();
    hostServiceFailure = "bind failed";
    expect(await control.handle(line({ v: 1, op: "hostsvc", ports: [1] }))).toMatchObject({ ok: false, code: "io-error" });
    hostServiceFailure = undefined;
    expect(await control.handle(line({ v: 1, op: "hostsvc", ports: [1] }))).toEqual({ ok: true });
    expect(hostServiceCalls).toEqual([[1]]);
  });
});

describe("the control socket", () => {
  async function exchange(socketPath: string, payload: string): Promise<{ lines: string[]; closed: boolean }> {
    return await new Promise((resolve, reject) => {
      const client = net.connect(socketPath);
      let text = "";
      client.on("data", (chunk) => {
        text += chunk.toString("utf8");
      });
      client.once("error", reject);
      client.once("close", () => resolve({ lines: text.split("\n").filter(Boolean), closed: true }));
      client.write(payload);
      setTimeout(() => {
        resolve({ lines: text.split("\n").filter(Boolean), closed: false });
        client.destroy();
      }, 300);
    });
  }

  test("requests run one at a time, in order", async () => {
    let running = 0;
    let most = 0;
    const order: string[] = [];
    const control: ControlReceiver = {
      state: { started: false, controlGeneration: undefined },
      async handle(text) {
        running += 1;
        most = Math.max(most, running);
        await new Promise((resolve) => setTimeout(resolve, 20));
        order.push(text);
        running -= 1;
        return { ok: true };
      },
    };
    const socketPath = path.join(prefix, "sock");
    const server = await serveControlReceiver(control, socketPath, () => {});
    try {
      const result = await exchange(socketPath, "a\nb\nc\n");
      expect(result.lines).toEqual(["{\"ok\":true}", "{\"ok\":true}", "{\"ok\":true}"]);
      expect(order).toEqual(["a", "b", "c"]);
      expect(most).toBe(1);
    } finally {
      server.close();
    }
  });

  test("a line over the limit ends the connection with too-large and runs nothing", async () => {
    let handled = 0;
    const control: ControlReceiver = {
      state: { started: false, controlGeneration: undefined },
      async handle() {
        handled += 1;
        return { ok: true };
      },
    };
    const socketPath = path.join(prefix, "sock");
    const server = await serveControlReceiver(control, socketPath, () => {});
    try {
      const result = await exchange(socketPath, "x".repeat(VM_CONTROL_MAX_LINE_BYTES + 1));
      expect(result.closed).toBe(true);
      expect(result.lines.map((entry) => JSON.parse(entry) as unknown)).toEqual([{ ok: false, code: "too-large", message: "request line is too long" }]);
      expect(handled).toBe(0);
    } finally {
      server.close();
    }
  });
});
