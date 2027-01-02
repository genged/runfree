// Session ops through the daemon's socket (VM-PD-3, VM-PD-4, VM-PD-4a, D29,
// D30; plan WP2.6). The proxy VM and agent VM are fakes behind the session
// table's hooks; everything else is the real daemon on a real unix socket.

import fs from "node:fs";
import net from "node:net";
import { Duplex } from "node:stream";

import { parseLiveSessions, PROJECTD_PROTOCOL_VERSION } from "@runfree/runtime-contracts/projectd-api";
import { SESSION_ELIGIBILITY_PATH, sessionFilePath } from "@runfree/runtime-contracts/session-file";
import { MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";
import { afterEach, beforeEach, describe, expect, test } from "vitest";

import { mkShortTmp } from "../../../../../tests/support/short-tmp.ts";

import { Projectd, type ProjectdDeps } from "./daemon.ts";
import { type AgentVmHandle, defaultSessionTableDeps, type SessionHooks, SessionTable } from "./sessions.ts";
import { ensureVmFolder, type ProjectdPaths, projectdPaths } from "./state.ts";

let root: string;
let paths: ProjectdPaths;
const daemons: Projectd[] = [];
const uid = process.getuid?.() ?? 0;

type FakeVm = AgentVmHandle & { slot: number; killed: boolean; ctl: number[] };

function fakes() {
  const files = new Map<string, string>();
  const events: string[] = [];
  const vms: FakeVm[] = [];
  const hooks: SessionHooks = {
    proxy: {
      put: async (p, data) => {
        events.push(`put ${p}`);
        files.set(p, data);
      },
      remove: async (p) => {
        events.push(`remove ${p}`);
        files.delete(p);
      },
      open: () => new Duplex({ read() {}, write(_c, _e, cb) { cb(); } }),
      restart: async () => undefined,
    },
    launchAgentVm: async (launch) => {
      let end!: (why: string) => void;
      const exited = new Promise<string>((resolve) => (end = resolve));
      const vm: FakeVm = {
        slot: launch.slot,
        killed: false,
        ctl: [],
        exited,
        // An echo stream: what the host writes comes back upper-cased.
        openCtl: (service) => {
          vm.ctl.push(service);
          const d: Duplex = new Duplex({
            read() {},
            write(c: Buffer, _e, cb) {
              d.push(c.toString().toUpperCase());
              cb();
            },
            final(cb) {
              d.push(null);
              cb();
            },
          });
          return d;
        },
        kill: async () => {
          events.push(`kill ${launch.slot}`);
          vm.killed = true;
          end("killed");
        },
      };
      vms.push(vm);
      return vm;
    },
  };
  return { files, events, vms, hooks };
}

let f: ReturnType<typeof fakes>;

async function start(over: Partial<ProjectdDeps> = {}): Promise<Projectd> {
  const deps: ProjectdDeps = {
    ...over,
    pid: process.pid,
    owner: { uid },
    holdsLock: () => true,
    startTime: () => "4242",
    randomHex: () => "abc123",
    sessions: (log) => new SessionTable(defaultSessionTableDeps(f.hooks, log, "0123456789ab")),
  };
  const d = await Projectd.start({ paths, build: "test-build", idleMs: 60_000, platform: "linux" }, deps);
  daemons.push(d);
  return d;
}

async function connect() {
  const socket = net.createConnection({ path: paths.socket });
  await new Promise<void>((resolve, reject) => {
    socket.once("connect", resolve);
    socket.once("error", reject);
  });
  socket.on("error", () => {});
  let buf = "";
  const waiters: ((line: string) => void)[] = [];
  const lines: string[] = [];
  socket.on("data", (c: Buffer) => {
    buf += c.toString();
    for (let nl = buf.indexOf("\n"); nl >= 0; nl = buf.indexOf("\n")) {
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 1);
      const w = waiters.shift();
      if (w) w(line);
      else lines.push(line);
    }
  });
  const closed = new Promise<void>((resolve) => socket.once("close", () => resolve()));
  const next = (): Promise<Record<string, unknown>> => {
    const l = lines.shift();
    return (l !== undefined ? Promise.resolve(l) : new Promise<string>((resolve) => waiters.push(resolve))).then((x) => JSON.parse(x) as Record<string, unknown>);
  };
  const call = async (req: Record<string, unknown>) => {
    socket.write(`${JSON.stringify({ v: PROJECTD_PROTOCOL_VERSION, ...req })}\n`);
    return next();
  };
  await call({ op: "hello", build: "cli" });
  return { socket, call, next, closed, rest: () => buf };
}

const DIGEST = `sha256:${"b".repeat(64)}`;
const ADD = {
  op: "addSession",
  agent: "codex",
  projectId: "0123456789ab",
  sessionId: "rf-20261123-abcdef",
  selectedAgentImageId: DIGEST,
  sessionAgentGenerationDigest: DIGEST,
  controlPlaneGenerationDigest: DIGEST,
  admissionContractEpoch: 1,
  launchMode: "headless",
  credentials: [],
  mcpServers: [],
  name: "run",
  command: "codex",
  startedAt: "2026-11-23T10:00:00.000Z",
  vm: { disk: "/nonexistent/agent.img", shares: [] },
};

async function until(check: () => boolean, what: string): Promise<void> {
  const t0 = Date.now();
  while (!check()) {
    if (Date.now() - t0 > 2_000) throw new Error(`timed out: ${what}`);
    await new Promise((r) => setTimeout(r, 5));
  }
}

beforeEach(() => {
  root = mkShortTmp("rfpds-");
  paths = projectdPaths("0123456789ab", { XDG_STATE_HOME: root });
  ensureVmFolder(paths, "linux");
  f = fakes();
});

afterEach(async () => {
  for (const d of daemons.splice(0)) await d.stop("test end");
  fs.rmSync(root, { recursive: true, force: true });
});

describe("forward ops on projectd.sock (D36)", () => {
  test("a forward binds only after the host-service check, is listed in status, and ends with its session", async () => {
    const binds: number[] = [];
    const closes: number[] = [];
    const d = await start({
      forwardHostPortRefusal: (port) => (port === 5432 ? "port 5432 is already approved as a host service for the project at /other" : undefined),
      listenForward: async (o) => {
        binds.push(o.hostPort);
        return { host: "127.0.0.1", port: o.hostPort, agentPort: o.agentPort, connections: () => 0, close: async () => {
          closes.push(o.hostPort);
          f.events.push(`unforward ${o.hostPort}`);
        } };
      },
    });
    const c = await connect();
    const observer = await connect();
    const { key } = await c.call(ADD);
    expect(await observer.call({ op: "forward", key, hostPort: 5432, guestPort: 5432, purpose: "port" })).toMatchObject({ ok: false, code: "port-refused" });
    expect(binds).toEqual([]);
    expect(await observer.call({ op: "forward", key, hostPort: 3000, guestPort: 8080, purpose: "port" })).toMatchObject({ ok: true, forward: { hostPort: 3000, guestPort: 8080, key } });
    expect(await observer.call({ op: "status" })).toMatchObject({ forwards: [{ hostPort: 3000, purpose: "port" }] });
    expect(await observer.call({ op: "listForwards", purpose: "vnc" })).toEqual({ ok: true, forwards: [] });
    c.socket.destroy();
    await until(() => d.sessions === 0, "the session to end");
    expect(closes).toEqual([3000]);
    // The forward went before the VM was killed (closed first in teardown).
    expect(f.events.indexOf("unforward 3000")).toBeLessThan(f.events.indexOf("kill 1"));
    expect(await observer.call({ op: "listForwards" })).toEqual({ ok: true, forwards: [] });
    // Reclaim: a new session forwards the freed port.
    const c2 = await connect();
    const second = await c2.call(ADD);
    expect(await observer.call({ op: "forward", key: second.key, hostPort: 3000, guestPort: 8080, purpose: "port" })).toMatchObject({ ok: true });
  });

  test("an unknown session key is refused before any bind", async () => {
    const binds: number[] = [];
    await start({ listenForward: async (o) => {
      binds.push(o.hostPort);
      throw new Error("must not bind");
    } });
    const c = await connect();
    expect(await c.call({ op: "forward", key: "e".repeat(64), hostPort: 3000, guestPort: 3000, purpose: "port" })).toMatchObject({ ok: false, code: "unknown-session" });
    expect(binds).toEqual([]);
  });
});

describe("session ops on projectd.sock", () => {
  test("addSession → status counts it; the connection closing kills the VM and deletes the file (VM-PD-4a)", async () => {
    const d = await start();
    const c = await connect();
    const reply = await c.call(ADD);
    expect(reply).toMatchObject({ ok: true, slot: 1, ip: "127.1.0.1" });
    const key = reply.key as string;
    expect(f.files.has(sessionFilePath(key))).toBe(true);
    expect(await c.call({ op: "status" })).toMatchObject({ sessions: 1 });
    c.socket.destroy();
    await until(() => d.sessions === 0, "the session to end");
    expect(f.vms[0]?.killed).toBe(true);
    expect(f.files.has(sessionFilePath(key))).toBe(false);
    expect(f.events.slice(-3)).toEqual(["kill 1", `remove ${sessionFilePath(key)}`, `remove ${SESSION_ELIGIBILITY_PATH}`]);
  });

  test("status lists live sessions only (key, session id, agent, name), in a shape parseLiveSessions accepts; starting and ended ones are not listed (plan WP5.1)", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const launch = f.hooks.launchAgentVm;
    f.hooks = { ...f.hooks, launchAgentVm: async (l) => {
        await gate;
        return launch(l);
      } };
    const d = await start();
    const c = await connect();
    const observer = await connect();
    const adding = c.call(ADD);
    await until(() => d.sessions === 1, "the session to start");
    const starting = await observer.call({ op: "status" });
    expect(starting.liveSessions).toEqual([]);
    release();
    const { key } = await adding;
    const live = await observer.call({ op: "status" });
    expect(live.liveSessions).toEqual([{ key, sessionId: ADD.sessionId, agent: "codex", name: "run" }]);
    expect(parseLiveSessions(live as { ok: boolean })).toEqual(live.liveSessions);
    c.socket.destroy();
    await until(() => d.sessions === 0, "the session to end");
    expect((await observer.call({ op: "status" })).liveSessions).toEqual([]);
    observer.socket.destroy();
  });

  test("removeSession only from the owning connection; stop without force refuses while it lives", async () => {
    const d = await start();
    const owner = await connect();
    const other = await connect();
    const { key } = await owner.call(ADD);
    expect(await other.call({ op: "removeSession", key })).toMatchObject({ ok: false, code: "unknown-session" });
    expect(await other.call({ op: "stop" })).toMatchObject({ ok: false, code: "sessions-live" });
    expect(f.vms[0]?.killed).toBe(false);
    expect(await owner.call({ op: "removeSession", key })).toEqual({ ok: true, removed: true });
    expect(d.sessions).toBe(0);
    owner.socket.destroy();
    other.socket.destroy();
  });

  test("stop --force ends every session before the daemon exits", async () => {
    const d = await start();
    const c = await connect();
    const { key } = await c.call(ADD);
    const admin = await connect();
    expect(await admin.call({ op: "stop", force: true })).toEqual({ ok: true, stopping: true });
    expect(await d.exited).toBe(0);
    expect(f.vms[0]?.killed).toBe(true);
    expect(f.files.has(sessionFilePath(key as string))).toBe(false);
  });

  test("openStream: one ok line, then the connection is the exec stream; bytes sent with the request reach it", async () => {
    await start();
    const owner = await connect();
    const { key } = await owner.call(ADD);
    const s = await connect();
    s.socket.write(`${JSON.stringify({ v: PROJECTD_PROTOCOL_VERSION, op: "openStream", key, service: "exec" })}\nhello`);
    expect(await s.next()).toEqual({ ok: true });
    await until(() => s.rest() === "HELLO", "the echo of bytes sent with the request");
    s.socket.write(` {"v":1,"op":"status"}`);
    await until(() => s.rest() === `HELLO {"V":1,"OP":"STATUS"}`, "later bytes go to the stream, never parsed as requests");
    expect(f.vms[0]?.ctl).toEqual([MUX_SERVICES.exec]);
    s.socket.destroy();
    owner.socket.destroy();
  });

  test("openStream refusal: one error line, nothing opened, and the connection carries requests again", async () => {
    await start();
    const owner = await connect();
    await owner.call(ADD);
    const s = await connect();
    s.socket.write(`${JSON.stringify({ v: PROJECTD_PROTOCOL_VERSION, op: "openStream", key: "f".repeat(64), service: "exec" })}\n{"v":1,"op":"status"}\n`);
    expect(await s.next()).toMatchObject({ ok: false, code: "unknown-session" });
    expect(await s.next()).toMatchObject({ ok: true, sessions: 1 });
    expect(f.vms[0]?.ctl).toEqual([]);
    s.socket.destroy();
    owner.socket.destroy();
  });
});
