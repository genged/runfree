import { EventEmitter } from "node:events";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

import { PROJECTD_MAX_REQUEST_BYTES, PROJECTD_PROTOCOL_VERSION } from "@runfree/runtime-contracts/projectd-api";
import { afterEach, beforeEach, describe, expect, test } from "vitest";

import { mkShortTmp } from "../../../../../tests/support/short-tmp.ts";

import { ProjectdChildren } from "./children.ts";
import { Projectd, type ProjectdDeps } from "./daemon.ts";
import { RotatingLog } from "./log.ts";
import { ProxyNet } from "./proxy-net.ts";
import { ensureVmFolder, type ProjectdPaths, projectdPaths, readPidFile } from "./state.ts";

let root: string;
let paths: ProjectdPaths;
const daemons: Projectd[] = [];
const uid = process.getuid?.() ?? 0;

function deps(over: Partial<ProjectdDeps> = {}): ProjectdDeps {
  return { pid: process.pid, owner: { uid }, holdsLock: () => true, startTime: () => "4242", randomHex: () => "abc123", ...over };
}

async function start(over: Partial<ProjectdDeps> = {}, idleMs = 60_000): Promise<Projectd> {
  const d = await Projectd.start({ paths, build: "test-build", idleMs, platform: "linux" }, deps(over));
  daemons.push(d);
  return d;
}

/** A raw line client. */
async function connect(): Promise<{ socket: net.Socket; send(line: string): void; next(): Promise<Record<string, unknown>>; closed: Promise<void> }> {
  const socket = net.createConnection({ path: paths.socket });
  await new Promise<void>((resolve, reject) => {
    socket.once("connect", resolve);
    socket.once("error", reject);
  });
  const replies: Record<string, unknown>[] = [];
  const waiters: ((r: Record<string, unknown>) => void)[] = [];
  let buf = "";
  socket.on("data", (c: Buffer) => {
    buf += c.toString();
    for (let nl = buf.indexOf("\n"); nl >= 0; nl = buf.indexOf("\n")) {
      const r = JSON.parse(buf.slice(0, nl)) as Record<string, unknown>;
      buf = buf.slice(nl + 1);
      const w = waiters.shift();
      if (w) w(r);
      else replies.push(r);
    }
  });
  socket.on("error", () => {});
  const closed = new Promise<void>((resolve) => socket.once("close", () => resolve()));
  return {
    socket,
    send: (line) => socket.write(`${line}\n`),
    next: () => {
      const r = replies.shift();
      return r ? Promise.resolve(r) : new Promise((resolve) => waiters.push(resolve));
    },
    closed,
  };
}

const hello = JSON.stringify({ v: PROJECTD_PROTOCOL_VERSION, op: "hello", build: "cli-build" });

beforeEach(() => {
  root = mkShortTmp("rfpd-");
  paths = projectdPaths("0123456789ab", { XDG_STATE_HOME: root });
  ensureVmFolder(paths, "linux");
});

afterEach(async () => {
  for (const d of daemons.splice(0)) await d.stop("test end");
  fs.rmSync(root, { recursive: true, force: true });
});

function vmEntries(): string[] {
  return fs.readdirSync(paths.vmDir).sort();
}

describe("start refusals come before any side effect", () => {
  test("socket budget over the platform limit (VM-PD-1a)", async () => {
    const deep = projectdPaths("0123456789ab", { XDG_STATE_HOME: path.join(root, "d".repeat(70)) });
    await expect(Projectd.start({ paths: deep, build: "b", platform: "linux" }, deps())).rejects.toThrow(/XDG_STATE_HOME/);
    expect(fs.existsSync(deep.stateDir)).toBe(false);
  });

  test("vm/ folder not 0700 (SEC-12); reclaim: fix the mode, start again", async () => {
    fs.chmodSync(paths.vmDir, 0o750);
    await expect(start()).rejects.toThrow(/not 0700/);
    expect(vmEntries()).toEqual([]);
    fs.chmodSync(paths.vmDir, 0o700);
    await start();
  });

  test("not holding projectd.lock (a second instance run by hand)", async () => {
    await expect(start({ holdsLock: () => false })).rejects.toThrow(/does not hold .*projectd.lock/);
    expect(vmEntries()).toEqual([]);
  });

  test("anything but a socket at projectd.sock is refused and kept (VM-PD-2)", async () => {
    fs.writeFileSync(paths.socket, "keep me");
    fs.mkdirSync(path.join(paths.vmDir, "s-1-aaaaaa"));
    await expect(start()).rejects.toThrow(/not a socket/);
    expect(fs.readFileSync(paths.socket, "utf8")).toBe("keep me");
    expect(vmEntries()).toEqual(["projectd.sock", "s-1-aaaaaa"]);
  });
});

describe("start side effects", () => {
  test("a leftover socket inode is unlinked and a fresh private socket bound; pid file and log written", async () => {
    // A socket inode nobody serves (libuv unlinks on close, so move it aside first).
    const stale = net.createServer();
    await new Promise<void>((resolve, reject) => stale.once("error", reject).listen(paths.socket, resolve));
    fs.renameSync(paths.socket, `${paths.socket}.keep`);
    await new Promise<void>((resolve) => stale.close(() => resolve()));
    fs.renameSync(`${paths.socket}.keep`, paths.socket);
    expect(fs.lstatSync(paths.socket).isSocket()).toBe(true);

    await start();
    const st = fs.lstatSync(paths.socket);
    expect(st.isSocket()).toBe(true);
    expect(st.mode & 0o077).toBe(0);
    expect(readPidFile(paths.pidFile)).toEqual({ pid: process.pid, startTime: "4242" });
    expect(fs.readFileSync(paths.log, "utf8")).toMatch(/removed a leftover projectd.sock/);
    const c = await connect();
    c.send(hello);
    expect(await c.next()).toMatchObject({ ok: true });
    c.socket.destroy();
  });

  test("leftover s-* folders are swept (VM-PD-6); a link named s-* is removed without following it", async () => {
    const outside = path.join(root, "outside");
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, "keep"), "x");
    fs.mkdirSync(path.join(paths.vmDir, "s-1-aaaaaa", "fs"), { recursive: true });
    fs.symlinkSync(outside, path.join(paths.vmDir, "s-1-aaaaaa", "fs", "out"));
    fs.symlinkSync(outside, path.join(paths.vmDir, "s-2-bbbbbb"));
    fs.mkdirSync(path.join(paths.vmDir, ".trash-1f"));
    fs.mkdirSync(path.join(paths.vmDir, "proxy"));
    fs.mkdirSync(path.join(paths.vmDir, "s-x-notours"));
    await start();
    expect(vmEntries()).toEqual(["projectd.log", "projectd.pid", "projectd.sock", "proxy", "s-x-notours"]);
    expect(fs.readFileSync(path.join(outside, "keep"), "utf8")).toBe("x");
  });
});

describe("API (VM-PD-3)", () => {
  test("hello returns protocol, build, proxy build placeholder and counts (S4)", async () => {
    await start();
    const c = await connect();
    c.send(hello);
    expect(await c.next()).toEqual({ ok: true, protocol: PROJECTD_PROTOCOL_VERSION, build: "test-build", proxyBuild: null, partsProxyBuild: null, pid: process.pid, sessions: 0, clients: 1 });
    c.socket.destroy();
  });

  test("hello reports the proxy label of the parts this daemon boots, with no proxy running (F4)", async () => {
    const parts = `sha256:${"5".repeat(64)}`;
    daemons.push(await Projectd.start({ paths, build: "test-build", idleMs: 60_000, platform: "linux", partsProxyBuild: parts }, deps()));
    const c = await connect();
    c.send(hello);
    expect(await c.next()).toMatchObject({ ok: true, proxyBuild: null, partsProxyBuild: parts });
    c.socket.destroy();
  });

  test("hello first, then unknown ops, garbage, version mismatch and unbuilt ops are refused; the connection stays usable", async () => {
    await start();
    const c = await connect();
    c.send(JSON.stringify({ v: 1, op: "status" }));
    expect(await c.next()).toMatchObject({ ok: false, code: "hello-first" });
    c.send(JSON.stringify({ v: 2, op: "hello", build: "newer-cli" }));
    expect(await c.next()).toMatchObject({ ok: true, protocol: PROJECTD_PROTOCOL_VERSION });
    c.send("not json");
    expect(await c.next()).toMatchObject({ ok: false, code: "bad-request" });
    c.send(JSON.stringify({ v: 1, op: "format-disk" }));
    expect(await c.next()).toMatchObject({ ok: false, code: "unknown-op" });
    c.send(JSON.stringify({ v: PROJECTD_PROTOCOL_VERSION + 1, op: "status" }));
    expect(await c.next()).toMatchObject({ ok: false, code: "protocol-mismatch" });
    for (const op of ["addSession", "openStream", "setToken", "removeSession"]) {
      c.send(JSON.stringify({ v: 1, op }));
      expect(await c.next()).toMatchObject({ ok: false, code: "not-built" });
    }
    c.send(JSON.stringify({ v: 1, op: "status" }));
    expect(await c.next()).toMatchObject({ ok: true, sessions: 0, clients: 1 });
    c.socket.destroy();
  });

  test("a daemon of another protocol (test-only option, VM-PD-7 live stand-in): hello and stop stay frozen, other ops speak only its version", async () => {
    const other = PROJECTD_PROTOCOL_VERSION + 1;
    const d = await Projectd.start({ paths, build: "other-build", idleMs: 60_000, platform: "linux", protocol: other }, deps());
    daemons.push(d);
    const c = await connect();
    c.send(hello);
    expect(await c.next()).toMatchObject({ ok: true, protocol: other });
    c.send(JSON.stringify({ v: PROJECTD_PROTOCOL_VERSION, op: "status" }));
    expect(await c.next()).toMatchObject({ ok: false, code: "protocol-mismatch", message: `this daemon speaks protocol ${other}, not ${PROJECTD_PROTOCOL_VERSION}` });
    c.send(JSON.stringify({ v: other, op: "status" }));
    expect(await c.next()).toMatchObject({ ok: true, protocol: other });
    c.send(JSON.stringify({ v: PROJECTD_PROTOCOL_VERSION, op: "stop" }));
    expect(await c.next()).toMatchObject({ ok: true, stopping: true });
    expect(await d.exited).toBe(0);
  });

  test("an oversized request is refused with too-large and the connection closed; the daemon keeps serving", async () => {
    const d = await start();
    const c = await connect();
    c.send(hello);
    await c.next();
    c.socket.write(Buffer.alloc(PROJECTD_MAX_REQUEST_BYTES + 10, 0x61));
    expect(await c.next()).toMatchObject({ ok: false, code: "too-large" });
    await c.closed;
    const c2 = await connect();
    c2.send(hello);
    expect(await c2.next()).toMatchObject({ ok: true });
    c2.socket.destroy();
    expect(d.clients).toBeLessThanOrEqual(1);
  });

  test("requests on one connection get replies in order", async () => {
    await start();
    const c = await connect();
    c.socket.write(`${hello}\n{"v":1,"op":"bogus"}\n{"v":1,"op":"status"}\n`);
    expect(await c.next()).toMatchObject({ ok: true, build: "test-build" });
    expect(await c.next()).toMatchObject({ code: "unknown-op" });
    expect(await c.next()).toMatchObject({ ok: true, clients: 1 });
    c.socket.destroy();
  });
});

describe("lifecycle", () => {
  test("stop replies, closes clients, removes its socket and pid file, exits 0", async () => {
    const d = await start();
    const other = await connect();
    other.send(hello);
    await other.next();
    const c = await connect();
    c.send(hello);
    await c.next();
    c.send(JSON.stringify({ v: 1, op: "stop" }));
    expect(await c.next()).toEqual({ ok: true, stopping: true });
    expect(await d.exited).toBe(0);
    await other.closed;
    expect(fs.existsSync(paths.socket)).toBe(false);
    expect(fs.existsSync(paths.pidFile)).toBe(false);
    expect(fs.readFileSync(paths.log, "utf8")).toMatch(/stopped: stop/);
  });

  test("idle exit (VM-PD-5): exits with no clients; a connected client keeps it alive", async () => {
    const d = await start({}, 150);
    const c = await connect();
    await new Promise((r) => setTimeout(r, 400));
    expect(fs.existsSync(paths.socket)).toBe(true);
    c.socket.destroy();
    expect(await d.exited).toBe(0);
    expect(fs.readFileSync(paths.log, "utf8")).toMatch(/stopping: idle/);
    expect(fs.existsSync(paths.socket)).toBe(false);
  });

  test("stop removes only its own pid file, never a newer record", async () => {
    const d = await start();
    fs.writeFileSync(paths.pidFile, "999999 1\n");
    await d.stop("test");
    expect(fs.existsSync(paths.socket)).toBe(false);
    expect(readPidFile(paths.pidFile)).toEqual({ pid: 999999, startTime: "1" });
  });

  test("an orderly stop kills every helper; helpers are spawned under rfconfine run <daemon pid> with an empty env (VM-PD-6)", async () => {
    const spawned: { command: string; args: readonly string[]; env: unknown; child: EventEmitter & { kill(): boolean; exitCode: number | null; signalCode: null } }[] = [];
    const children = new ProjectdChildren({
      pid: 31337,
      spawn: (command, args, options) => {
        const child = Object.assign(new EventEmitter(), {
          exitCode: null as number | null,
          signalCode: null,
          kill: () => {
            setImmediate(() => child.emit("exit", null, "SIGKILL"));
            return true;
          },
        });
        spawned.push({ command, args, env: options.env, child });
        return child as never;
      },
    });
    const d = await start({ children });
    d.children.spawnConfined({ rfconfine: "/p/rfconfine", profile: { ro: ["/opt/q"], rw: [], dev: [], shares: [] }, command: ["/opt/q/qemu"] });
    expect(spawned[0]?.command).toBe("/p/rfconfine");
    expect(spawned[0]?.args.slice(0, 2)).toEqual(["run", "31337"]);
    expect(spawned[0]?.env).toEqual({});
    expect(children.size).toBe(1);
    await d.stop("test");
    expect(children.size).toBe(0);
  });
});

describe("projectd.log (VM-PD-9)", () => {
  test("capped and rotated into two files; long lines are cut", () => {
    const file = path.join(root, "log");
    const log = new RotatingLog(file, { cap: 300, clock: { now: () => new Date(0) } });
    for (let i = 0; i < 20; i += 1) log.write(`line ${i} ${"x".repeat(40)}`);
    log.write("y".repeat(10_000));
    log.close();
    expect(fs.statSync(file).size).toBeLessThanOrEqual(4096 + 100);
    expect(fs.statSync(`${file}.1`).size).toBeLessThanOrEqual(300);
    expect(fs.readdirSync(root).filter((n) => n.startsWith("log")).sort()).toEqual(["log", "log.1"]);
    expect(fs.readFileSync(file, "utf8")).toMatch(/…\[cut\]\n$/);
  });

  test("a link in place of the log is not followed", () => {
    const target = path.join(root, "target");
    fs.writeFileSync(target, "");
    fs.symlinkSync(target, path.join(root, "log"));
    expect(() => new RotatingLog(path.join(root, "log"))).toThrow();
    expect(fs.readFileSync(target, "utf8")).toBe("");
  });
});

describe("proxy VM network side (WP2.5)", () => {
  test("started after the socket binds, handed to the session table, closed on stop", async () => {
    const events: string[] = [];
    let handed: ProxyNet | undefined;
    class Recording extends ProxyNet {
      override start(): void {
        events.push(`start socket=${fs.existsSync(paths.socket)}`);
      }
      override close(): void {
        events.push("close");
        super.close();
      }
    }
    const d = await start({
      proxyNet: (log) => new Recording({ log }),
      sessions: (_log, proxyNet) => {
        handed = proxyNet;
        return undefined as never;
      },
    });
    expect(events).toEqual(["start socket=true"]);
    expect(handed).toBe(d.proxyNet);
    expect(d.proxyNet).toBeInstanceOf(Recording);
    await d.stop("test");
    expect(events).toEqual(["start socket=true", "close"]);
  });
});
