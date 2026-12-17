import type { SpawnSyncReturns } from "node:child_process";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import net from "node:net";

import { PROJECTD_PROTOCOL_VERSION } from "@runfree/runtime-contracts/projectd-api";
import { afterEach, beforeEach, describe, expect, test } from "vitest";

import { mkShortTmp } from "../../../../../tests/support/short-tmp.ts";

import {
  ensureProjectd,
  type EnsureOptions,
  connectProjectd,
  connectSocket,
  PROJECTD_HELLO_TIMEOUT_MS,
  ProjectdHungError,
  PROJECTD_ENV_ALLOWLIST,
  projectdDaemonArgv,
  projectdDaemonEnvironment,
  projectdRequestSync,
  type StartDeps,
  stopProjectd,
} from "./client.ts";
import { Projectd } from "./daemon.ts";
import { ensureVmFolder, type ProjectdPaths, projectdPaths } from "./state.ts";

let root: string;
let paths: ProjectdPaths;
const servers: net.Server[] = [];
const daemons: Projectd[] = [];
const sockets: net.Socket[] = [];
const uid = process.getuid?.() ?? 0;
const HASH = "0123456789ab";

beforeEach(() => {
  root = mkShortTmp("rfpc-");
  paths = projectdPaths(HASH, { XDG_STATE_HOME: root });
});

afterEach(async () => {
  for (const s of sockets.splice(0)) s.destroy();
  for (const d of daemons.splice(0)) await d.stop("test end");
  for (const s of servers.splice(0)) await new Promise<void>((resolve) => s.close(() => resolve()));
  fs.rmSync(root, { recursive: true, force: true });
});

async function inProcessDaemon(): Promise<Projectd> {
  ensureVmFolder(paths, "linux");
  const d = await Projectd.start(
    { paths, build: "daemon-build", platform: "linux" },
    { pid: process.pid, owner: { uid }, holdsLock: () => true, startTime: () => "1", randomHex: () => "ab" },
  );
  daemons.push(d);
  return d;
}

/** A fake daemon socket: accepts, records lines, answers with `answer` (or never). */
async function fakeDaemon(answer?: (line: Record<string, unknown>) => Record<string, unknown> | undefined): Promise<{ lines: Record<string, unknown>[] }> {
  ensureVmFolder(paths, "linux");
  const lines: Record<string, unknown>[] = [];
  const server = net.createServer((socket) => {
    sockets.push(socket);
    let buf = "";
    socket.on("data", (c: Buffer) => {
      buf += c.toString();
      for (let nl = buf.indexOf("\n"); nl >= 0; nl = buf.indexOf("\n")) {
        const line = JSON.parse(buf.slice(0, nl)) as Record<string, unknown>;
        buf = buf.slice(nl + 1);
        lines.push(line);
        const reply = answer?.(line);
        if (reply !== undefined) socket.write(`${JSON.stringify(reply)}\n`);
        if (line.op === "stop" && reply?.ok === true) {
          socket.destroy();
          server.close();
        }
      }
    });
    socket.on("error", () => {});
  });
  await new Promise<void>((resolve, reject) => server.once("error", reject).listen(paths.socket, resolve));
  servers.push(server);
  return { lines };
}

function noSpawn(): StartDeps & { spawned: number } {
  const deps = {
    spawned: 0,
    spawn: () => {
      deps.spawned += 1;
      throw new Error("spawn must not be called");
    },
    sleep: (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
  };
  return deps;
}

function options(over: Partial<EnsureOptions> = {}): EnsureOptions {
  return { paths, hash: HASH, build: "cli-build", rfconfine: "/p/rfconfine", self: { command: "/usr/bin/node", args: ["/r/cli.mjs"] }, platform: "linux", ...over };
}

describe("connect and hello", () => {
  test("no daemon: undefined, nothing created", async () => {
    expect(await connectProjectd(paths, "b")).toBeUndefined();
    expect(fs.existsSync(root) && fs.readdirSync(root)).toEqual([]);
  });

  test("a running daemon answers hello; ensureProjectd reuses it and spawns nothing", async () => {
    await inProcessDaemon();
    const deps = noSpawn();
    const c = await ensureProjectd(options(), deps);
    expect(c.hello).toMatchObject({ protocol: PROJECTD_PROTOCOL_VERSION, build: "daemon-build", proxyBuild: null });
    expect(await c.request({ op: "status" })).toMatchObject({ ok: true, clients: 1 });
    c.close();
    expect(deps.spawned).toBe(0);
  });

  test("S9: a daemon that never answers hello → refusal naming `runfree stop --force`, no spawn, no other side effect", async () => {
    await fakeDaemon(() => undefined);
    const before = fs.readdirSync(paths.vmDir).sort();
    const deps = noSpawn();
    const error = await ensureProjectd(options({ helloTimeoutMs: 100 }), deps).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ProjectdHungError);
    expect(String((error as Error).message)).toMatch(/runfree stop --force/);
    expect(String((error as Error).message)).toContain(`${PROJECTD_HELLO_TIMEOUT_MS / 1000} s`);
    expect(deps.spawned).toBe(0);
    expect(fs.readdirSync(paths.vmDir).sort()).toEqual(before);
  });

  test("a listener that closes the connection before any reply (a daemon still dying after SIGKILL) is no daemon", async () => {
    ensureVmFolder(paths, "linux");
    let accepted = 0;
    // Reads the hello, then goes away without a reply: the client sees EOF or a reset.
    const server = net.createServer((socket) => {
      accepted += 1;
      socket.once("data", () => socket.destroy());
      socket.on("error", () => {});
    });
    await new Promise<void>((resolve, reject) => server.once("error", reject).listen(paths.socket, resolve));
    servers.push(server);
    expect(await connectProjectd(paths, "b")).toBeUndefined();
    expect(accepted).toBe(1);
  });

  test("a reply that is not a hello is still a refusal, not 'no daemon'", async () => {
    await fakeDaemon(() => ({ ok: false, code: "bad-request", message: "nope" }));
    await expect(connectProjectd(paths, "b")).rejects.toThrow(/answered hello with a refusal: nope/);
  });
});

describe("openStream (D29)", () => {
  /** Answers hello; for openStream, `ok` then raw bytes in the same write, and records what the stream carries after. */
  async function streamDaemon(refuse: boolean): Promise<{ raw: string[] }> {
    ensureVmFolder(paths, "linux");
    const raw: string[] = [];
    const server = net.createServer((socket) => {
      sockets.push(socket);
      let streaming = false;
      let buf = "";
      socket.on("data", (c: Buffer) => {
        if (streaming) {
          raw.push(c.toString());
          return;
        }
        buf += c.toString();
        for (let nl = buf.indexOf("\n"); nl >= 0 && !streaming; nl = buf.indexOf("\n")) {
          const line = JSON.parse(buf.slice(0, nl)) as Record<string, unknown>;
          buf = buf.slice(nl + 1);
          if (line.op === "hello") socket.write(`${JSON.stringify({ ok: true, protocol: PROJECTD_PROTOCOL_VERSION, build: "b", proxyBuild: null, pid: 1, sessions: 0, clients: 1 })}\n`);
          else if (line.op === "openStream" && refuse) socket.write(`${JSON.stringify({ ok: false, code: "unknown-session", message: "no such live session" })}\n`);
          else if (line.op === "openStream") {
            streaming = true;
            // The reply and the first stream bytes arrive in one chunk; a newline in them is data, not a reply.
            socket.write(`{"ok":true}\nfirst\n{"ok":true}\n`);
          } else socket.write(`${JSON.stringify({ ok: true, op: line.op })}\n`);
        }
      });
      socket.on("error", () => {});
    });
    await new Promise<void>((resolve, reject) => server.once("error", reject).listen(paths.socket, resolve));
    servers.push(server);
    return { raw };
  }

  test("one ok line, then the connection is the stream: bytes that came with the reply are the stream's, both ways raw", async () => {
    const d = await streamDaemon(false);
    const c = await connectProjectd(paths, "cli-build");
    if (c === undefined) throw new Error("no daemon");
    const stream = await c.openStream({ key: "k".repeat(64), service: "exec" });
    let got = "";
    stream.on("data", (b: Buffer) => (got += b.toString()));
    stream.resume();
    for (let i = 0; i < 100 && got.length < 18; i++) await new Promise((r) => setTimeout(r, 2));
    expect(got).toBe('first\n{"ok":true}\n');
    stream.write("raw\nbytes");
    for (let i = 0; i < 100 && d.raw.join("") !== "raw\nbytes"; i++) await new Promise((r) => setTimeout(r, 2));
    expect(d.raw.join("")).toBe("raw\nbytes");
    stream.destroy();
    await c.closed;
  });

  test("a refusal throws and leaves the connection for requests", async () => {
    await streamDaemon(true);
    const c = await connectProjectd(paths, "cli-build");
    if (c === undefined) throw new Error("no daemon");
    await expect(c.openStream({ key: "k".repeat(64), service: "exec" })).rejects.toThrow(/refused the exec stream: no such live session/);
    expect(await c.request({ op: "status" })).toMatchObject({ ok: true, op: "status" });
    c.close();
  });
});

describe("stop", () => {
  test("no daemon → not-running", async () => {
    expect(await stopProjectd(paths, { build: "b", force: false })).toEqual({ kind: "not-running" });
  });

  test("a live daemon is asked to stop and goes away", async () => {
    const d = await inProcessDaemon();
    expect(await stopProjectd(paths, { build: "b", force: false })).toEqual({ kind: "stopped" });
    expect(await d.exited).toBe(0);
    expect(fs.existsSync(paths.socket)).toBe(false);
  });

  test("a connect reset while the daemon closes its socket is a stop in progress, not a failure (it retries until the socket is gone)", async () => {
    const d = await inProcessDaemon();
    let resets = 0;
    const result = await stopProjectd(paths, { build: "b", force: false }, {
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
      // A connect that lands while the listener closes is reset (seen in the live suite).
      connectSocket: async (socketPath) => {
        if (resets < 2) {
          resets += 1;
          throw Object.assign(new Error(`connect ECONNRESET ${socketPath}`), { code: "ECONNRESET" });
        }
        return connectSocket(socketPath);
      },
    });
    expect(result).toEqual({ kind: "stopped" });
    expect(resets).toBe(2);
    expect(await d.exited).toBe(0);
  });

  test("hung daemon without --force: the hung refusal, nothing killed", async () => {
    await fakeDaemon(() => undefined);
    let forced = 0;
    const error = await stopProjectd(paths, { build: "b", force: false, helloTimeoutMs: 50 }, { sleep: async () => {}, forceStop: async () => {
      forced += 1;
      return { killed: true, pid: 1 };
    } }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ProjectdHungError);
    expect(forced).toBe(0);
  });

  test("hung daemon with --force: the verified-holder kill path runs; an unverified holder is reported, not killed", async () => {
    await fakeDaemon(() => undefined);
    const killed = await stopProjectd(paths, { build: "b", force: true, helloTimeoutMs: 50 }, { sleep: async () => {}, forceStop: async () => ({ killed: true, pid: 77 }) });
    expect(killed).toEqual({ kind: "killed", pid: 77 });
    const refused = stopProjectd(paths, { build: "b", force: true, helloTimeoutMs: 50 }, { sleep: async () => {}, forceStop: async () => ({ killed: false, reason: "process 77 started at a different time" }) });
    await expect(refused).rejects.toThrow(/nothing was killed: process 77 started at a different time/);
  });
});

describe("protocol upgrade (VM-PD-7)", () => {
  const oldHello = (sessions: number) => (line: Record<string, unknown>) =>
    line.op === "hello"
      ? { ok: true, protocol: PROJECTD_PROTOCOL_VERSION + 7, build: "old", proxyBuild: null, pid: 1, sessions, clients: 1 }
      : line.op === "stop"
        ? { ok: true, stopping: true }
        : undefined;

  test("unsupported protocol with live sessions → refusal naming `runfree stop`, the daemon is not stopped", async () => {
    const fake = await fakeDaemon(oldHello(2));
    const deps = noSpawn();
    await expect(ensureProjectd(options(), deps)).rejects.toThrow(/2 session\(s\).*runfree stop/);
    expect(fake.lines.map((l) => l.op)).toEqual(["hello"]);
    expect(deps.spawned).toBe(0);
  });

  test("unsupported protocol with no sessions → stop the old daemon, then start this build's", async () => {
    const fake = await fakeDaemon(oldHello(0));
    const spawned: string[][] = [];
    const envs: (NodeJS.ProcessEnv | undefined)[] = [];
    const deps: StartDeps = {
      spawn: (command, args, spawnOptions) => {
        spawned.push([command, ...args]);
        envs.push(spawnOptions.env);
        const child = Object.assign(new EventEmitter(), { unref: () => {} });
        // The "daemon" this spawn starts: the in-process one.
        void inProcessDaemon();
        return child as never;
      },
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    };
    const savedToken = process.env.GH_TOKEN;
    process.env.GH_TOKEN = "rf-sentinel-token";
    let c: Awaited<ReturnType<typeof ensureProjectd>>;
    try {
      c = await ensureProjectd(options(), deps);
    } finally {
      if (savedToken === undefined) delete process.env.GH_TOKEN;
      else process.env.GH_TOKEN = savedToken;
    }
    // Review R3: the long-lived daemon gets the allowlist only, never a shell token.
    expect(Object.keys(envs[0] ?? {}).every((k) => PROJECTD_ENV_ALLOWLIST.includes(k))).toBe(true);
    expect(JSON.stringify(envs[0])).not.toContain("rf-sentinel-token");
    expect(fake.lines.map((l) => [l.op, l.v])).toEqual([["hello", PROJECTD_PROTOCOL_VERSION], ["stop", PROJECTD_PROTOCOL_VERSION]]);
    expect(fake.lines[1]).toMatchObject({ force: false });
    expect(spawned[0]?.slice(0, 4)).toEqual(["/p/rfconfine", "lock", paths.lock, "--"]);
    expect(c.hello?.build).toBe("daemon-build");
    c.close();
  });
});

describe("start", () => {
  test("exit 75 (lock busy) is not a failure: the CLI connects to the daemon that holds the lock", async () => {
    let spawns = 0;
    const deps: StartDeps = {
      spawn: () => {
        spawns += 1;
        const child = Object.assign(new EventEmitter(), { unref: () => {} });
        setImmediate(() => {
          child.emit("exit", 75, null);
          setTimeout(() => void inProcessDaemon(), 50);
        });
        return child as never;
      },
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    };
    const c = await ensureProjectd(options(), deps);
    expect(c.hello?.build).toBe("daemon-build");
    expect(spawns).toBe(1);
    c.close();
  });

  test("exit 75 from a dying holder and nobody answering: the CLI spawns again once the lock frees", async () => {
    let spawns = 0;
    const deps: StartDeps = {
      spawn: () => {
        spawns += 1;
        const child = Object.assign(new EventEmitter(), { unref: () => {} });
        if (spawns === 1) setImmediate(() => child.emit("exit", 75, null));
        else void inProcessDaemon();
        return child as never;
      },
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    };
    const c = await ensureProjectd(options(), deps);
    expect(spawns).toBe(2);
    c.close();
  });

  test("any other early exit is a refusal that quotes the log's last line", async () => {
    const deps: StartDeps = {
      spawn: () => {
        fs.appendFileSync(paths.log, "rfconfine: refusing: bad lock file\n");
        const child = Object.assign(new EventEmitter(), { unref: () => {} });
        setImmediate(() => child.emit("exit", 1, null));
        return child as never;
      },
      sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
    };
    await expect(ensureProjectd(options(), deps)).rejects.toThrow(/did not start \(exit 1\).*bad lock file/);
  });

  test("an unsafe vm/ folder is refused before any spawn", async () => {
    fs.mkdirSync(paths.vmDir, { recursive: true, mode: 0o777 });
    fs.chmodSync(paths.vmDir, 0o777);
    const deps = noSpawn();
    await expect(ensureProjectd(options(), deps)).rejects.toThrow(/not 0700/);
    expect(deps.spawned).toBe(0);
    expect(fs.readdirSync(paths.vmDir)).toEqual([]);
  });

  test("the daemon argv: rfconfine lock, the CLI, the hidden subcommand, the hash; nothing else", () => {
    expect(projectdDaemonArgv(options({ idleSeconds: 5 }))).toEqual([
      "/p/rfconfine", "lock", paths.lock, "--", "/usr/bin/node", "/r/cli.mjs", "runtime", "projectd", "--project", HASH, "--idle-seconds", "5",
    ]);
  });
});

describe("sync wrapper (D-3, S11)", () => {
  test("the request, token data included, goes over stdin; argv and env never hold it", () => {
    const secret = "tok-SECRET-1234567890";
    const calls: { command: string; args: readonly string[]; env: unknown; input: unknown }[] = [];
    const reply = projectdRequestSync(
      { hash: HASH, self: { command: "/usr/bin/node", args: ["/r/cli.mjs"] }, request: { op: "setToken", name: "github", data: secret } },
      (command, args, opts) => {
        calls.push({ command, args, env: opts.env, input: opts.input });
        return { status: 0, stdout: '{"ok":true}\n', stderr: "", pid: 1, output: [], signal: null } as SpawnSyncReturns<string>;
      },
    );
    expect(reply).toEqual({ ok: true });
    expect(calls).toHaveLength(1);
    const call = calls[0] as (typeof calls)[number];
    expect(call.args).toEqual(["/r/cli.mjs", "runtime", "projectd-call", "--project", HASH]);
    expect(JSON.stringify([call.command, call.args, call.env])).not.toContain(secret);
    expect(String(call.input)).toContain(secret);
  });

  test("a failed one-shot is a refusal", () => {
    expect(() =>
      projectdRequestSync({ hash: HASH, self: { command: "/n", args: [] }, request: { op: "status" } }, () => ({ status: 1, stdout: "", stderr: "no project daemon runs", pid: 1, output: [], signal: null }) as SpawnSyncReturns<string>),
    ).toThrow(/no project daemon runs/);
  });
});

describe("projectd environment: the macOS spike switch (plan phase M, M1)", () => {
  const base = { HOME: "/h", PATH: "/usr/bin", GH_TOKEN: "rf-sentinel-token" };

  test("a developer build passes RUNFREE_VZ_SPIKE=1 on, and nothing else beyond the allowlist", () => {
    expect(projectdDaemonEnvironment({ ...base, RUNFREE_VZ_SPIKE: "1" }, true)).toEqual({ HOME: "/h", PATH: "/usr/bin", RUNFREE_VZ_SPIKE: "1" });
  });

  test.each([
    ["a release build", { ...base, RUNFREE_VZ_SPIKE: "1" }, false],
    ["another value", { ...base, RUNFREE_VZ_SPIKE: "true" }, true],
    ["no switch", base, true],
  ])("%s: the switch is not passed on", (_what, env, dev) => {
    expect(projectdDaemonEnvironment(env, dev)).toEqual({ HOME: "/h", PATH: "/usr/bin" });
  });
});
