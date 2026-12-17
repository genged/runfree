// `runfree forward` / `vnc` and `proxyStatusFile` on the VM backend (D36;
// plan WP6.5). A fake daemon records every request.

import { describe, expect, test } from "vitest";

import type { RuntimeContext } from "../runtime/types.ts";
import type { ForwardOptions } from "../runtime/forward.ts";
import type { VncOptions } from "../runtime/vnc.ts";
import type { ProjectdReply } from "./projectd/client.ts";
import type { VmDaemon } from "./vm-backend.ts";
import { type VmIngressDeps, vmForward, vmProxyStatusFile, vmVnc } from "./vm-ingress-backend.ts";

const KEY = "c".repeat(64);
const SESSION = { key: KEY, sessionId: "rf-20261125-abc123", agent: "claude", name: "claude 10:00" };
const context = { projectRoot: "/tmp/p", project: {}, runtimeRoot: "/x", env: {} } as unknown as RuntimeContext;

function fake(o: { sessions?: unknown[]; forwardReply?: ProjectdReply; forwards?: unknown[]; running?: boolean } = {}) {
  const requests: Array<Record<string, unknown>> = [];
  const printed: string[] = [];
  const daemon: VmDaemon = {
    hello: { ok: true, protocol: 1, build: "b", proxyBuild: "p", pid: 1, sessions: 1, clients: 1 },
    request: async (body) => {
      requests.push(body);
      if (body.op === "status") return { ok: true, liveSessions: o.sessions ?? [SESSION] };
      if (body.op === "forward") return o.forwardReply ?? { ok: true, forward: { hostPort: body.hostPort, guestPort: body.guestPort, key: body.key, sessionId: SESSION.sessionId, purpose: body.purpose } };
      if (body.op === "unforward") return { ok: true, closed: [3000] };
      if (body.op === "listForwards") return { ok: true, forwards: o.forwards ?? [] };
      return { ok: false, code: "unknown-op", message: "?" };
    },
    close: () => undefined,
  };
  const deps: VmIngressDeps = {
    connect: async () => (o.running === false ? undefined : daemon),
    connectRaw: async () => ({
      openStream: async () => ({}) as never,
    }) as never,
    delay: async () => undefined,
    print: (line) => printed.push(line),
    hostPortRefusal: (_c, port) => (port === 5432 ? "port 5432 is already approved as a host service for the project at /other" : undefined),
  };
  return { requests, printed, deps };
}

const start = (hostPort: string, agentPort = hostPort): ForwardOptions => ({ action: "start", hostPort, agentPort });

describe("vmForward", () => {
  test("start: one live session, a port forward of that session's key; no 0.0.0.0 hint", async () => {
    const f = fake();
    expect(await vmForward(start("3000", "8080"), context, f.deps)).toBe(0);
    expect(f.requests.find((r) => r.op === "forward")).toEqual({ op: "forward", key: KEY, hostPort: 3000, guestPort: 8080, purpose: "port" });
    expect(f.printed[0]).toBe("forward open: 127.0.0.1:3000 -> agent:8080 (session rf-20261125-abc123)");
    expect(f.printed.join("\n")).not.toContain("0.0.0.0");
  });

  test("start with two live sessions: today's refusal, before any forward", async () => {
    const f = fake({ sessions: [SESSION, { ...SESSION, key: "d".repeat(64), sessionId: "rf-20261125-def456" }] });
    await expect(vmForward(start("3000"), context, f.deps)).rejects.toThrow(/2 sessions are live .* this operation needs exactly one/);
    expect(f.requests.some((r) => r.op === "forward")).toBe(false);
  });

  test("review L1: --agent-port 61080 refuses before any daemon request", async () => {
    const f = fake();
    await expect(vmForward(start("3000", "61080"), context, f.deps)).rejects.toThrow(/Runfree's own proxy port/);
    await expect(vmVnc({ ...VNC, agentPort: "61080", startServer: true }, context, f.deps)).rejects.toThrow(/Runfree's own proxy port/);
    expect(f.requests).toEqual([]);
  });

  test("start with no daemon: no live session, nothing started", async () => {
    const f = fake({ running: false });
    await expect(vmForward(start("3000"), context, f.deps)).rejects.toThrow(/no live session for this project - start one with `runfree` first/);
  });

  test("a registered host-service port: the daemon's refusal reaches the user", async () => {
    const f = fake({ forwardReply: { ok: false, code: "port-refused", message: "port 5432 is already approved as a host service for the project at /other" } });
    await expect(vmForward(start("5432"), context, f.deps)).rejects.toThrow(/approved as a host service/);
  });

  test("stop and status touch only port forwards", async () => {
    const f = fake({ forwards: [{ hostPort: 3000, guestPort: 3000, key: KEY, sessionId: SESSION.sessionId, purpose: "port" }] });
    await vmForward({ action: "stop" }, context, f.deps);
    await vmForward({ action: "status" }, context, f.deps);
    expect(f.requests.filter((r) => r.op !== "status")).toEqual([{ op: "unforward", purpose: "port" }, { op: "listForwards", purpose: "port" }]);
    expect(f.printed).toEqual(["forward closed: 127.0.0.1:3000", "forward open: 127.0.0.1:3000 -> agent:3000 (session rf-20261125-abc123)"]);
  });
});

const VNC: VncOptions = { action: "start", hostPort: "5901", hostPortExplicit: false, agentPort: "5901", display: ":0", password: "pw", clipboard: false, startServer: false };

describe("vmVnc", () => {
  test("stop closes only the vnc forward (x11vnc lives with the VM)", async () => {
    const f = fake();
    await vmVnc({ ...VNC, action: "stop" }, context, f.deps);
    expect(f.requests).toEqual([{ op: "unforward", purpose: "vnc" }]);
  });

  test("a registered host-service port refuses before any daemon request or guest exec (x11vnc never starts)", async () => {
    const f = fake();
    let execs = 0;
    const deps = { ...f.deps, connectRaw: async () => {
      execs += 1;
      throw new Error("test: no exec");
    } };
    await expect(vmVnc({ ...VNC, hostPort: "5432", startServer: true }, context, deps)).rejects.toThrow(/approved as a host service/);
    expect(f.requests).toEqual([]);
    expect(execs).toBe(0);
  });

  test("start without the server: a vnc forward of the one live session", async () => {
    const f = fake();
    expect(await vmVnc(VNC, context, f.deps)).toBe(0);
    expect(f.requests.find((r) => r.op === "forward")).toEqual({ op: "forward", key: KEY, hostPort: 5901, guestPort: 5901, purpose: "vnc" });
    expect(f.printed).toContain("ready: vnc://127.0.0.1:5901");
  });
});

describe("vmProxyStatusFile", () => {
  const transport = (reply: ProjectdReply, present = true) => ({ daemonPresent: () => present, call: () => reply });
  test("parses the request proxy's own status line", () => {
    const line = JSON.stringify({ generation: "sha256:1", controlGeneration: "sha256:2", policyGeneration: "sha256:1", oauthStateEpochs: true });
    expect(vmProxyStatusFile(context, transport({ ok: true, status: line }))).toMatchObject({ controlGeneration: "sha256:2", generation: "sha256:1" });
  });
  test("no daemon or no proxy VM: undefined; a malformed reply throws", () => {
    expect(vmProxyStatusFile(context, transport({ ok: true, status: null }, false))).toBeUndefined();
    expect(vmProxyStatusFile(context, transport({ ok: false, code: "proxy-down", message: "x" }))).toBeUndefined();
    expect(vmProxyStatusFile(context, transport({ ok: true, status: null }))).toBeUndefined();
    expect(() => vmProxyStatusFile(context, transport({ ok: true, status: 7 }))).toThrow(/malformed/);
  });
});

