// The CLI side of an agent VM session (plan WP3.3): a fake projectd whose
// exec streams are played by a fake guest speaking the real frame codec.
// Refusals come before any later exec; every path out closes the owning
// connection (projectd then kills the VM, VM-PD-4a).

import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { type Duplex, duplexPair, PassThrough } from "node:stream";

import { encodeExecFrame, type ExecFrame, ExecFrameDecoder, type ExecStart } from "@runfree/runtime-contracts/vm-exec-frames";
import { afterAll, describe, expect, test } from "vitest";

import { createSessionLaunchTarget, SESSION_ENTRY_PATH } from "../runtime/session-launch.ts";
import type { AgentVmShare } from "./agent-vm-spec.ts";
import { EXEC_LOST_EXIT_CODE, type ExecSink } from "./exec-client.ts";
import type { ProjectdReply } from "./projectd/client.ts";
import { mintTestProjectCa } from "./projectd/proxy-authority.test-harness.ts";
import { projectCaPaths } from "./projectd/proxy-authority.ts";
import { parseImageConfig } from "./session-env.ts";
import {
  GUEST_MOUNT_SHARES_SCRIPT,
  GUEST_SHARE_ROOT,
  guestShareMount,
  inspectActiveSessions,
  inspectActiveSessionsRequest,
  runVmSession,
  VM_SESSION_SIGNALS,
  type VmSessionDaemon,
  type VmSessionIo,
  type VmSessionRunInput,
  VmSessionRefused,
  vmSessionEntry,
} from "./session-run.ts";

const caDir = fs.mkdtempSync(path.join(os.tmpdir(), "rf-session-run-"));
mintTestProjectCa(caDir);
const CA = fs.readFileSync(projectCaPaths(caDir).cert, "utf8");
afterAll(() => fs.rmSync(caDir, { recursive: true, force: true }));

const KEY = "f".repeat(64);
const SHARES: AgentVmShare[] = [
  { name: "m0", kind: "dir", source: "/p", target: "/workspace", readOnly: false },
  { name: "m1", kind: "volume", source: "deps", target: "/workspace/node_modules", readOnly: false },
  { name: "m2", kind: "file", source: "/s/gitconfig", target: "/home/agent/.gitconfig", readOnly: true },
  { name: "m3", kind: "file", source: "/s/claude-json/claude.json", target: "/home/agent/.claude.json", readOnly: false },
  { name: "m4", kind: "dir", source: "/s/inbox", target: "/runfree/inbox", readOnly: true },
];
const IMAGE = parseImageConfig(`sha256:${"a".repeat(64)}`, { Env: ["PATH=/usr/bin:/bin"] });
const TEMPLATE = { environment: { RUNFREE_SESSION_ID: "rf-1" }, workingDirectory: "/workspace" };

// ---------------------------------------------------------------- fakes

/** One exec stream as the guest sees it. */
class Guest {
  readonly frames: ExecFrame[] = [];
  start: ExecStart | undefined;
  readonly #decoder = new ExecFrameDecoder({ direction: "host-to-guest" });
  constructor(
    readonly end: Duplex,
    onStart: (g: Guest) => void,
  ) {
    end.on("data", (chunk: Buffer) => {
      for (const f of this.#decoder.push(chunk)) {
        this.frames.push(f);
        if (f.type === "S") {
          this.start = f.start;
          onStart(this);
        }
      }
    });
    end.on("error", () => {});
  }
  send(...frames: ExecFrame[]): void {
    for (const f of frames) if (!this.end.destroyed) this.end.write(encodeExecFrame(f));
  }
  exit(status: number): void {
    this.send({ type: "X", status });
  }
  signals(): number[] {
    return this.frames.flatMap((f) => (f.type === "K" ? [f.signal] : []));
  }
  stdin(): string {
    return Buffer.concat(this.frames.flatMap((f) => (f.type === "I" ? [f.data] : []))).toString();
  }
}

type Behaviour = (g: Guest) => void;
const exits = (status: number, stderr = ""): Behaviour => (g) => {
  if (stderr) g.send({ type: "R", data: Buffer.from(stderr) });
  g.exit(status);
};

class FakeDaemon implements VmSessionDaemon {
  readonly events: string[] = [];
  readonly guests: Guest[] = [];
  readonly closed: Promise<void>;
  closedBy: "cli" | "daemon" | undefined;
  reply: ProjectdReply | Promise<ProjectdReply> = { ok: true, key: KEY, slot: 1 };
  /** One behaviour per exec, in order: mount, CA, entry. */
  behaviours: Behaviour[] = [exits(0), exits(0), () => {}];
  #resolveClosed: () => void = () => {};
  #pending: ((e: Error) => void)[] = [];
  readonly #ends: Duplex[] = [];

  constructor() {
    this.closed = new Promise((resolve) => (this.#resolveClosed = resolve));
  }

  addSession(body: Readonly<Record<string, unknown>>): Promise<ProjectdReply> {
    this.events.push(`addSession:${(body.vm as { shares: unknown[] }).shares.length}`);
    if (this.closedBy !== undefined) return Promise.reject(new Error("closed"));
    return new Promise((resolve, reject) => {
      this.#pending.push(reject);
      void Promise.resolve(this.reply).then(resolve, reject);
    });
  }

  close(): void {
    this.#end("cli");
  }

  /** The daemon (or its connection) went away by itself. */
  die(): void {
    this.#end("daemon");
  }

  #end(by: "cli" | "daemon"): void {
    if (this.closedBy !== undefined) return;
    this.closedBy = by;
    this.events.push(`closed:${by}`);
    // As the socket close does: settled first, then pending requests rejected; the VM's streams end.
    this.#resolveClosed();
    for (const reject of this.#pending.splice(0)) reject(new Error("the project daemon closed the connection"));
    for (const end of this.#ends) end.destroy();
  }

  async openExec(key: string): Promise<Duplex> {
    this.events.push(`openExec:${key.slice(0, 4)}`);
    if (this.closedBy !== undefined) throw new Error("connection refused");
    const [host, guestEnd] = duplexPair();
    // A lost stream closes both ends, as a socket does. Node 22's duplexPair leaves the other end open when one is destroyed.
    guestEnd.once("close", () => host.destroy());
    this.#ends.push(guestEnd);
    const behaviour = this.behaviours[this.guests.length] ?? (() => {});
    this.guests.push(new Guest(guestEnd, behaviour));
    return host;
  }

  /** Every ingress open: the key and port it named, and the guest's end. */
  readonly ingress: { key: string; port: number; end: Duplex }[] = [];
  async openIngress(key: string, port: number): Promise<Duplex> {
    this.events.push(`openIngress:${key.slice(0, 4)}:${port}`);
    if (this.closedBy !== undefined) throw new Error("connection refused");
    const [host, guestEnd] = duplexPair();
    this.#ends.push(guestEnd);
    this.ingress.push({ key, port, end: guestEnd });
    return host;
  }
}

class Sink implements ExecSink {
  readonly chunks: Buffer[] = [];
  write(chunk: Buffer): boolean {
    this.chunks.push(chunk);
    return true;
  }
  text(): string {
    return Buffer.concat(this.chunks).toString();
  }
}

function entry(o: { tty?: boolean; headless?: boolean } = {}) {
  const args = o.headless ? ["--stdin-file", "/runfree/inbox/run-20261124T100000Z-0123abcd.prompt", "/usr/local/bin/claude", "-p"] : ["/usr/local/bin/claude"];
  const target = createSessionLaunchTarget({ path: SESSION_ENTRY_PATH, args, interactive: !o.headless, tty: o.tty ?? false });
  return vmSessionEntry(target, TEMPLATE, IMAGE);
}

function setup(o: { tty?: boolean; headless?: boolean; graceMs?: number; cancellation?: VmSessionRunInput["cancellation"]; stdin?: PassThrough | null; callback?: VmSessionRunInput["callback"]; admitted?: boolean } = {}) {
  const daemon = new FakeDaemon();
  const signals = new EventEmitter();
  const stdout = new Sink();
  const stderr = new Sink();
  const reports: string[] = [];
  const terminal = {
    input: Object.assign(new PassThrough(), { isTTY: true, setRawMode: () => undefined }),
    output: Object.assign(new Sink(), { isTTY: true, rows: 30, columns: 100, on: () => undefined, off: () => undefined }),
  };
  const io: VmSessionIo = o.tty ? { kind: "terminal", terminal } : { kind: "pipes", stdin: o.stdin === undefined ? (o.headless ? null : new PassThrough()) : o.stdin, stdout, stderr };
  const run = () =>
    runVmSession({
      daemon,
      body: { agent: "claude", vm: { disk: "/d", shares: SHARES } },
      caPem: CA,
      entry: entry(o),
      io,
      signals: signals as never,
      report: (l) => reports.push(l),
      graceMs: o.graceMs ?? 10_000,
      ...(o.cancellation === undefined ? {} : { cancellation: o.cancellation }),
      ...(o.callback === undefined ? {} : { callback: o.callback }),
      ...(o.admitted ? { onAdmitted: () => daemon.events.push("admitted") } : {}),
    });
  return { daemon, signals, stdout, stderr, reports, terminal, run };
}

const tick = () => new Promise((r) => setImmediate(r));
async function until(check: () => boolean): Promise<void> {
  for (let i = 0; i < 500 && !check(); i++) await new Promise((r) => setTimeout(r, 1));
  expect(check()).toBe(true);
}
/** The entry's exec started (S seen by the guest). */
const entryRunning = (s: ReturnType<typeof setup>) => s.daemon.guests[2]?.start !== undefined;

// ---------------------------------------------------------------- guest setup

describe("share mount (VM-AG-5, VM-AG-5a, VM-AG-7)", () => {
  test("one root exec of Runfree's busybox; values as argv, parents first, file shares by their file name", () => {
    const r = guestShareMount(SHARES);
    expect([r.uid, r.gid, r.cwd, r.env]).toEqual([0, 0, "/", { PATH: "/run/rf" }]);
    expect(r.argv.slice(0, 6)).toEqual(["/run/rf/busybox", "sh", "-c", GUEST_MOUNT_SHARES_SCRIPT, "mount-shares", GUEST_SHARE_ROOT]);
    expect(r.argv.slice(6)).toEqual([
      "m0", "dir", "rw", "/workspace", "-",
      "m1", "dir", "rw", "/workspace/node_modules", "-",
      "m4", "dir", "ro", "/runfree/inbox", "-",
      "m2", "file", "ro", "/home/agent/.gitconfig", ".gitconfig",
      // The read-write claude.json is bound from its own folder by its own name, so writes persist on the host.
      "m3", "file", "rw", "/home/agent/.claude.json", "claude.json",
    ]);
    // A child listed before its parent is still mounted after it.
    const reversed = guestShareMount([SHARES[1] as AgentVmShare, SHARES[0] as AgentVmShare]);
    expect(reversed.argv.filter((a) => a.startsWith("/workspace"))).toEqual(["/workspace", "/workspace/node_modules"]);
  });

  test("the script names no share value: a target with spaces or quotes stays one argument", () => {
    const r = guestShareMount([{ name: "m0", kind: "dir", source: "/p", target: "/work 'x' $(y)", readOnly: false }]);
    expect(r.argv.at(-2)).toBe("/work 'x' $(y)");
    expect(GUEST_MOUNT_SHARES_SCRIPT).not.toContain("/work");
    expect(GUEST_MOUNT_SHARES_SCRIPT).toContain('mount --bind "$src" "$target"');
    expect(GUEST_MOUNT_SHARES_SCRIPT).toContain('mount -o remount,bind,ro "$target"');
    expect(GUEST_MOUNT_SHARES_SCRIPT).toContain('umount "$R"');
  });
});

describe("session entry and inspection", () => {
  test("the entry is today's typed launch target as uid 1000 in the project root; headless has no tty", () => {
    const e = entry({ headless: true });
    expect(e.request.argv).toEqual([SESSION_ENTRY_PATH, "--stdin-file", "/runfree/inbox/run-20261124T100000Z-0123abcd.prompt", "/usr/local/bin/claude", "-p"]);
    expect([e.request.uid, e.request.gid, e.request.cwd, e.tty, e.interactive]).toEqual([1000, 1000, "/workspace", false, false]);
    expect(e.request.env.RUNFREE_SESSION_ID).toBe("rf-1");
    expect(entry({ tty: true }).tty).toBe(true);
  });

  test("a target not minted by the launch builder is refused", () => {
    const forged = Object.freeze({ version: 1, path: SESSION_ENTRY_PATH, args: ["/bin/sh"], interactive: true, tty: true });
    expect(() => vmSessionEntry(forged as never, TEMPLATE, IMAGE)).toThrow(/not minted by the canonical launch builder/);
  });

  test("inspect-active-sessions.sh: `sh -s` as 1000:1000 with the script on stdin; stdout returned; a failure throws", async () => {
    expect(inspectActiveSessionsRequest()).toMatchObject({ argv: ["sh", "-s"], uid: 1000, gid: 1000 });
    const [host, end] = duplexPair();
    const g = new Guest(end, (guest) => {
      setImmediate(() => {
        guest.send({ type: "O", data: Buffer.from("7\t/dev/pts/0\trf-1\tclaude\n") });
        guest.exit(0);
      });
    });
    expect(await inspectActiveSessions(host, "echo probe\n")).toBe("7\t/dev/pts/0\trf-1\tclaude\n");
    expect(g.start?.argv).toEqual(["sh", "-s"]);
    expect(g.stdin()).toBe("echo probe\n");
    const [host2, end2] = duplexPair();
    new Guest(end2, exits(2, "no proc"));
    await expect(inspectActiveSessions(host2, "x")).rejects.toThrow(/inspector exited 2: no proc/);
  });
});

// ---------------------------------------------------------------- run

describe("onAdmitted: the launch's lifecycle lock spans addSession only (plan WP6.5)", () => {
  test("called once, after the addSession reply and before any exec stream", async () => {
    const s = setup({ admitted: true });
    const running = s.run();
    await until(() => entryRunning(s));
    expect(s.daemon.events).toEqual(["addSession:5", "admitted", "openExec:ffff", "openExec:ffff", "openExec:ffff"]);
    s.daemon.guests[2]?.exit(0);
    await running;
    expect(s.daemon.events.filter((e) => e === "admitted")).toHaveLength(1);
  });

  test("a refused addSession: called once, before the connection closes", async () => {
    const s = setup({ admitted: true });
    s.daemon.reply = { ok: false, code: "session-failed", message: "the session did not start: x" };
    await expect(s.run()).rejects.toThrow(VmSessionRefused);
    expect(s.daemon.events).toEqual(["addSession:5", "admitted", "closed:cli"]);
  });

  test("a signal while addSession is pending: the connection closes first (projectd kills the VM), then the lock goes", async () => {
    const s = setup({ admitted: true });
    s.daemon.reply = new Promise(() => {});
    const running = s.run();
    await tick();
    s.signals.emit("SIGINT");
    expect((await running).exitCode).toBe(130);
    expect(s.daemon.events).toEqual(["addSession:5", "closed:cli", "admitted"]);
  });
});

describe("run order (VM-AG-7, review S3)", () => {
  test("addSession, then share mount and CA as root, then the entry as 1000; its status is the exit; the connection closes after", async () => {
    const s = setup();
    const running = s.run();
    await until(() => entryRunning(s));
    expect(s.daemon.events).toEqual(["addSession:5", "openExec:ffff", "openExec:ffff", "openExec:ffff"]);
    const [mount, ca, ent] = s.daemon.guests as [Guest, Guest, Guest];
    expect(mount.start?.argv.slice(0, 5)).toEqual(["/run/rf/busybox", "sh", "-c", GUEST_MOUNT_SHARES_SCRIPT, "mount-shares"]);
    expect(mount.start?.uid).toBe(0);
    expect(ca.start?.argv).toEqual(["/run/rf/busybox", "sh", "/run/rf/agent-init.sh", "install-ca"]);
    expect(ca.stdin()).toContain("BEGIN CERTIFICATE");
    expect(ca.stdin()).not.toContain("PRIVATE KEY");
    expect([ent.start?.uid, ent.start?.argv[0], ent.start?.tty]).toEqual([1000, SESSION_ENTRY_PATH, false]);
    expect(s.daemon.closedBy).toBeUndefined();
    ent.send({ type: "O", data: Buffer.from("out") }, { type: "R", data: Buffer.from("err") });
    ent.exit(3);
    const r = await running;
    expect(r).toMatchObject({ outcome: { kind: "exited", status: 3 }, exitCode: 3, key: KEY });
    expect([s.stdout.text(), s.stderr.text()]).toEqual(["out", "err"]);
    expect(s.daemon.closedBy).toBe("cli");
  });

  test("a tty entry runs on a pty of the terminal's size", async () => {
    const s = setup({ tty: true });
    const running = s.run();
    await until(() => entryRunning(s));
    expect(s.daemon.guests[2]?.start).toMatchObject({ tty: true, rows: 30, cols: 100 });
    s.daemon.guests[2]?.exit(0);
    expect((await running).exitCode).toBe(0);
  });

  test("headless (--stdin-file): no host stdin crosses, E at once", async () => {
    const s = setup({ headless: true });
    const running = s.run();
    await until(() => entryRunning(s));
    await until(() => s.daemon.guests[2]?.frames.some((f) => f.type === "E") === true);
    expect(s.daemon.guests[2]?.stdin()).toBe("");
    s.daemon.guests[2]?.exit(0);
    expect((await running).exitCode).toBe(0);
  });

  test("S3, CLI half: addSession refused (failed boot or netns proof) → no exec stream at all, so no share mount; connection closed", async () => {
    const s = setup();
    s.daemon.reply = { ok: false, code: "session-failed", message: "the session did not start: refusing to continue: the network namespace of helper process 9 is not empty (interface \"eth0\")" };
    await expect(s.run()).rejects.toThrow(VmSessionRefused);
    expect(s.daemon.events).toEqual(["addSession:5", "closed:cli"]);
  });

  test("a failed share mount refuses the session before the CA and the entry; reclaim is the next run (a fresh VM)", async () => {
    const s = setup();
    s.daemon.behaviours = [exits(1, "share m0: cannot bind /workspace"), exits(0), () => {}];
    await expect(s.run()).rejects.toThrow(/the share mount exited 1: share m0: cannot bind \/workspace/);
    expect(s.daemon.guests).toHaveLength(1);
    expect(s.daemon.closedBy).toBe("cli");
    // Reclaim: a new run against a fresh daemon connection (projectd boots a fresh VM) goes through.
    const again = setup();
    const running = again.run();
    await until(() => entryRunning(again));
    again.daemon.guests[2]?.exit(0);
    expect((await running).exitCode).toBe(0);
  });
});

describe("signals (VM-AG-11, VM-PD-4a)", () => {
  for (const [signal, code] of [["SIGHUP", 129], ["SIGINT", 130], ["SIGTERM", 143]] as const) {
    test(`${signal}: K SIGTERM to the entry, the grace, then the connection closes; exit ${code}`, async () => {
      const s = setup({ graceMs: 40 });
      const running = s.run();
      await until(() => entryRunning(s));
      s.signals.emit(signal);
      await until(() => s.daemon.guests[2]?.signals().length === 1);
      expect(s.daemon.guests[2]?.signals()).toEqual([15]);
      // Inside the grace the connection is still open.
      expect(s.daemon.closedBy).toBeUndefined();
      const r = await running;
      expect(r).toMatchObject({ outcome: { kind: "signal", signal }, exitCode: code });
      expect(s.daemon.closedBy).toBe("cli");
    });
  }

  test("an entry that exits within the grace ends it early; the code is still the signal's", async () => {
    const s = setup({ graceMs: 60_000 });
    const running = s.run();
    await until(() => entryRunning(s));
    s.signals.emit("SIGINT");
    await until(() => s.daemon.guests[2]?.signals().length === 1);
    s.daemon.guests[2]?.exit(143);
    expect((await running).exitCode).toBe(130);
  });

  test("a second signal skips the grace: closed at once", async () => {
    const s = setup({ graceMs: 60_000 });
    const running = s.run();
    await until(() => entryRunning(s));
    s.signals.emit("SIGTERM");
    await until(() => s.daemon.guests[2]?.signals().length === 1);
    await tick();
    expect(s.daemon.closedBy).toBeUndefined();
    s.signals.emit("SIGINT");
    expect(s.daemon.closedBy).toBe("cli");
    expect((await running).exitCode).toBe(143);
  });

  test("a signal while the VM boots (addSession pending): closed at once, so projectd aborts the launch; no exec ever opens", async () => {
    const s = setup();
    s.daemon.reply = new Promise(() => {});
    const running = s.run();
    await tick();
    s.signals.emit("SIGINT");
    expect(s.daemon.closedBy).toBe("cli");
    expect((await running).exitCode).toBe(130);
    expect(s.daemon.events).toEqual(["addSession:5", "closed:cli"]);
  });

  test("a signal during the share mount: closed at once (no agent process to signal), no entry", async () => {
    const s = setup();
    s.daemon.behaviours = [() => {}, exits(0), () => {}];
    const running = s.run();
    await until(() => s.daemon.guests[0]?.start !== undefined);
    s.signals.emit("SIGHUP");
    expect((await running).exitCode).toBe(129);
    expect(s.daemon.guests).toHaveLength(1);
    expect(s.daemon.closedBy).toBe("cli");
  });

  test("handlers are removed and the signal exit deferral released after the run", async () => {
    const s = setup();
    const running = s.run();
    await until(() => entryRunning(s));
    for (const sig of VM_SESSION_SIGNALS) expect(s.signals.listenerCount(sig)).toBe(1);
    s.daemon.guests[2]?.exit(0);
    await running;
    for (const sig of VM_SESSION_SIGNALS) expect(s.signals.listenerCount(sig)).toBe(0);
  });
});

describe("--timeout (cancellation)", () => {
  test("cancel: K, the grace, then close; escalate closes at once; outcome cancelled", async () => {
    const cancel = new AbortController();
    const escalate = new AbortController();
    const s = setup({ headless: true, graceMs: 60_000, cancellation: { signal: cancel.signal, escalate: escalate.signal } });
    const running = s.run();
    await until(() => entryRunning(s));
    cancel.abort("timeout");
    await until(() => s.daemon.guests[2]?.signals().length === 1);
    expect(s.daemon.closedBy).toBeUndefined();
    escalate.abort("signal");
    expect(s.daemon.closedBy).toBe("cli");
    expect((await running).outcome).toEqual({ kind: "cancelled" });
  });
});

describe("ends the CLI does not choose", () => {
  test("the daemon closes the connection (daemon killed): the CLI reports and exits 129; the streams end", async () => {
    const s = setup();
    const running = s.run();
    await until(() => entryRunning(s));
    s.daemon.die();
    const r = await running;
    expect(r).toMatchObject({ outcome: { kind: "daemon-closed" }, exitCode: 129 });
    expect(s.reports.join("\n")).toMatch(/project daemon closed this session's connection .* the agent VM is gone/);
  });

  test("the daemon closes during addSession: reported the same way", async () => {
    const s = setup();
    s.daemon.reply = new Promise(() => {});
    const running = s.run();
    await tick();
    s.daemon.die();
    expect((await running).exitCode).toBe(129);
    expect(s.reports).toHaveLength(1);
  });

  test("the exec stream is lost while the daemon stays (the VM was stopped: mux violation, helper died): reported, exit 1 as Docker maps a lost status", async () => {
    const s = setup();
    const running = s.run();
    await until(() => entryRunning(s));
    s.daemon.guests[2]?.end.destroy();
    const r = await running;
    expect(r).toMatchObject({ outcome: { kind: "lost" }, exitCode: 1 });
    // 255 stays the exec client's own sentinel; the CLI never exits with it.
    expect(r.exitCode).not.toBe(EXEC_LOST_EXIT_CODE);
    expect(s.reports.join("\n")).toMatch(/lost the agent VM .* the next `runfree` starts a fresh VM/);
    expect(s.daemon.closedBy).toBe("cli");
  });
});

// ---------------------------------------------------------------- MCP OAuth callback (WP5.1, MCP-6)

describe("the session's MCP OAuth callback (plan WP5.1, MCP-6)", () => {
  const net = () => import("node:net");
  /** A free 127.0.0.1 port, found by binding 0. */
  async function freePort(): Promise<number> {
    const { default: n } = await net();
    return new Promise((resolve) => {
      const s = n.createServer().listen(0, "127.0.0.1", () => {
        const port = (s.address() as { port: number }).port;
        s.close(() => resolve(port));
      });
    });
  }
  async function connects(port: number): Promise<boolean> {
    const { default: n } = await net();
    return new Promise((resolve) => {
      const c = n.connect(port, "127.0.0.1");
      c.once("connect", () => {
        c.destroy();
        resolve(true);
      });
      c.once("error", () => resolve(false));
    });
  }

  test("set up after the CA and before the entry: the port file exec names the bound port, runs as uid 1000, and the callback opens ingress on this session's key only", async () => {
    const port = await freePort();
    let ready: number | undefined;
    const s = setup({ callback: { candidates: [port], ipv6Free: async () => true, onReady: (p) => (ready = p) } });
    s.daemon.behaviours = [exits(0), exits(0), exits(0), () => {}];
    const running = s.run();
    await until(() => s.daemon.guests[3]?.start !== undefined);
    // Order: mount, CA, port file, entry.
    const portFile = s.daemon.guests[2]?.start;
    expect(portFile?.argv.slice(-2)).toEqual([String(port), "/tmp/runfree-mcp-oauth-callback-port"]);
    expect([portFile?.uid, portFile?.gid]).toEqual([1000, 1000]);
    expect(ready).toBe(port);
    // A browser's callback request reaches this session's ingress stream, port P → guest P.
    const { default: n } = await net();
    const c = n.connect(port, "127.0.0.1");
    await until(() => s.daemon.ingress.length === 1);
    expect(s.daemon.ingress.map((i) => [i.key, i.port])).toEqual([[KEY, port]]);
    c.write("GET /callback?code=x&state=y HTTP/1.1\r\n\r\n");
    const got: Buffer[] = [];
    s.daemon.ingress[0]?.end.on("data", (d: Buffer) => got.push(d));
    await until(() => Buffer.concat(got).toString().includes("state=y"));
    c.destroy();
    s.daemon.guests[3]?.exit(0);
    expect((await running).exitCode).toBe(0);
    // Reclaim: the route is gone with the session; the host port is free again.
    expect(await connects(port)).toBe(false);
  });

  test("no candidate is free (busy, a registered host service, or [::1] taken): refused before the entry, the VM stopped, nothing left listening", async () => {
    const { default: n } = await net();
    const busy = await freePort();
    const holder = n.createServer().listen(busy, "127.0.0.1");
    await new Promise((r) => holder.once("listening", r));
    const registered = await freePort();
    const v6 = await freePort();
    const s = setup({ callback: { candidates: [busy, registered, v6], registeredHostPorts: new Set([registered]), ipv6Free: async (p) => p !== v6 } });
    s.daemon.behaviours = [exits(0), exits(0), exits(0), () => {}];
    await expect(s.run()).rejects.toThrow(VmSessionRefused);
    holder.close();
    expect(s.daemon.guests).toHaveLength(2);
    expect(s.daemon.ingress).toEqual([]);
    expect(s.daemon.closedBy).toBe("cli");
    expect(await connects(registered)).toBe(false);
    expect(await connects(v6)).toBe(false);
  });

  test("the port file exec fails: refused, the listener closed (its port free again), the entry never runs", async () => {
    const port = await freePort();
    const s = setup({ callback: { candidates: [port], ipv6Free: async () => true } });
    s.daemon.behaviours = [exits(0), exits(0), exits(1, "no /tmp"), () => {}];
    await expect(s.run()).rejects.toThrow(/MCP OAuth callback for this session could not be set up: .*port file exited 1/);
    expect(s.daemon.guests).toHaveLength(3);
    expect(s.daemon.closedBy).toBe("cli");
    expect(await connects(port)).toBe(false);
  });

  test("no callback asked: no port file exec and no ingress", async () => {
    const s = setup();
    const running = s.run();
    await until(() => entryRunning(s));
    s.daemon.guests[2]?.exit(0);
    await running;
    expect(s.daemon.events.filter((e) => e.startsWith("openIngress"))).toEqual([]);
    expect(s.daemon.guests[2]?.start?.argv).not.toContain("/tmp/runfree-mcp-oauth-callback-port");
  });
});
