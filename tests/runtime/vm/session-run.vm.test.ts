// One agent session through projectd and real agent VMs, live (VM runtime
// spec VM-AG-5, VM-AG-5a, VM-AG-7, VM-AG-11, VM-PD-4a, VM-PD-6, VM-MX-2,
// VM-MX-11, VM-EX-6, D30; plan WP3.3, review S3).
//
//   CLI (runVmSession, in this process or session-cli.harness.ts)
//     ─ addSession ─▶ projectd (session-run-live.ts) ─▶ agent VM: LOCKED ─▶ netns proofs ─▶ muxes
//     ─ openStream exec ×3 ─▶ share mount (root) ─▶ CA (root) ─▶ stand-in entry (uid 1000)
//   end ─▶ connection closed ─▶ helpers gone ─▶ session folder gone
//
// The session entry and agent are the fixture image's stand-ins; the proxy VM
// is a recording stand-in (see session-run-live.ts).

import childProcess, { type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import path from "node:path";
import { PassThrough } from "node:stream";

import { PROJECTD_PROTOCOL_VERSION } from "@runfree/runtime-contracts/projectd-api";
import { MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";
import { afterAll, afterEach, describe, expect, test } from "vitest";

import { readClaudeJson } from "../../../packages/cli/src/claude-json.ts";
import { createSessionLaunchTarget, SESSION_ENTRY_PATH } from "../../../packages/cli/src/runtime/session-launch.ts";
import { captureExec, type ExecSink } from "../../../packages/cli/src/vm/exec-client.ts";
import type { HostMux } from "../../../packages/cli/src/vm/mux.ts";
import { connectProjectd, type ProjectdConnection } from "../../../packages/cli/src/vm/projectd/client.ts";
import type { Projectd } from "../../../packages/cli/src/vm/projectd/daemon.ts";
import type { ProjectdPaths } from "../../../packages/cli/src/vm/projectd/state.ts";
import { parseImageConfig } from "../../../packages/cli/src/vm/session-env.ts";
import {
  inspectActiveSessions,
  projectdSessionDaemon,
  runVmSession,
  type VmSessionDaemon,
  type VmSessionIo,
  type VmSessionResult,
  VmSessionRefused,
  vmSessionEntry,
} from "../../../packages/cli/src/vm/session-run.ts";
import type { ConfineShare } from "../../../packages/cli/src/vm/confine.ts";
import { leftoverFixtureState, SHARE_TAG, STAND_IN_SESSION_ENTRY, processesMentioning, REPO_ROOT, VmFixture, waitFor } from "./fixture.ts";
import type { SessionCliConfig } from "./session-cli.harness.ts";
import {
  daemonLog,
  PROMPT_NAME,
  PROMPT_TEXT,
  prepareSessionProject,
  SESSION_BUILD,
  sessionBody,
  sessionFolders,
  type SessionProjectLayout,
  startSessionDaemon,
  TSX_LOADER,
} from "./session-run-live.ts";

const fixture = VmFixture.create();
const layout: SessionProjectLayout = { root: fixture.root, xdg: path.join(fixture.root, "s"), execPath: fixture.execPath, image: fixture.imagePath };
const project = prepareSessionProject(layout);
const { paths } = project;
const IMAGE = parseImageConfig(`sha256:${"a".repeat(64)}`, { Env: [] });
const ROOT = { uid: 0, gid: 0 } as const;
const CLI_HARNESS = path.join(REPO_ROOT, "tests/runtime/vm/session-cli.harness.ts");
const DAEMON_HARNESS = path.join(REPO_ROOT, "tests/runtime/vm/session-daemon.harness.ts");
const INSPECTOR = fs.readFileSync(path.join(REPO_ROOT, "packages/agent-runtime/agent/inspect-active-sessions.sh"), "utf8");

let daemon: Projectd | undefined;
const children = new Set<ChildProcess>();
let sessions = 0;

afterEach(async () => {
  for (const c of children) c.kill("SIGKILL");
  children.clear();
  await daemon?.stop("test end");
  daemon = undefined;
});
afterAll(async () => {
  await fixture.dispose();
  expect(leftoverFixtureState()).toEqual([]);
});

async function startDaemon(o: Parameters<typeof startSessionDaemon>[1] = {}): Promise<Projectd> {
  await daemon?.stop("restart");
  daemon = await startSessionDaemon(layout, o);
  return daemon;
}

async function connect(): Promise<ProjectdConnection> {
  const c = await connectProjectd(paths, SESSION_BUILD);
  if (c === undefined) throw new Error("no project daemon");
  return c;
}

class Sink implements ExecSink {
  readonly chunks: Buffer[] = [];
  write(chunk: Buffer): boolean {
    this.chunks.push(chunk);
    return true;
  }
  text(): string {
    return Buffer.concat(this.chunks).toString("utf8");
  }
}

type RunOptions = { args: string[]; tty?: boolean; headless?: boolean; graceMs?: number; signals?: EventEmitter; daemon?: (d: VmSessionDaemon) => VmSessionDaemon };

/** One session through the real CLI code, in this process. */
async function runInProcess(o: RunOptions) {
  sessions += 1;
  const n = sessions;
  const stdout = new Sink();
  const stderr = new Sink();
  const reports: string[] = [];
  const terminalOut = Object.assign(new Sink(), { isTTY: true, rows: 24, columns: 80, on: () => undefined, off: () => undefined });
  const io: VmSessionIo = o.tty
    ? { kind: "terminal", terminal: { input: Object.assign(new PassThrough(), { isTTY: true, setRawMode: () => undefined }), output: terminalOut } }
    : { kind: "pipes", stdin: null, stdout, stderr };
  const target = createSessionLaunchTarget({ path: SESSION_ENTRY_PATH, args: o.args, interactive: o.tty === true, tty: o.tty === true });
  const entry = vmSessionEntry(target, { environment: { RUNFREE_SESSION_ID: `rf-live-${n}` }, workingDirectory: "/workspace" }, IMAGE);
  const owner = await connect();
  const plain = projectdSessionDaemon(owner, connect);
  let key: string | undefined;
  // The test reads the session key from the reply, as the CLI does.
  const base: VmSessionDaemon = {
    ...plain,
    closed: plain.closed,
    addSession: async (body) => {
      const reply = await plain.addSession(body);
      if (typeof reply.key === "string") key = reply.key;
      return reply;
    },
  };
  const signals = o.signals ?? new EventEmitter();
  const result = runVmSession({
    daemon: o.daemon ? o.daemon(base) : base,
    body: sessionBody(n, project.shares, layout.image, o.headless ? "headless" : "interactive"),
    caPem: project.caPem,
    entry,
    io,
    signals: signals as never,
    report: (l) => reports.push(l),
    graceMs: o.graceMs ?? 10_000,
  });
  return { result, stdout, stderr, reports, terminalOut, n, key: () => key as string, output: () => (o.tty ? terminalOut.text() : stdout.text()) };
}

/** One session through the CLI harness, as its own process. */
function runChild(args: string[], graceMs: number) {
  sessions += 1;
  const n = sessions;
  const config: SessionCliConfig = {
    paths,
    build: SESSION_BUILD,
    body: sessionBody(n, project.shares, layout.image) as SessionCliConfig["body"],
    caPem: project.caPem,
    args,
    sessionId: `rf-live-${n}`,
    graceMs,
  };
  const file = path.join(fixture.root, `cli-${n}.json`);
  fs.writeFileSync(file, JSON.stringify(config));
  const child = childProcess.spawn(process.execPath, ["--import", TSX_LOADER, CLI_HARNESS, file], { stdio: ["ignore", "pipe", "pipe"], cwd: REPO_ROOT });
  children.add(child);
  let stdout = "";
  let stderr = "";
  child.stdout?.on("data", (d: Buffer) => (stdout += d.toString()));
  child.stderr?.on("data", (d: Buffer) => (stderr += d.toString()));
  const exited = new Promise<number | null>((resolve) => child.once("close", (code) => resolve(code)));
  return { child, exited, stdout: () => stdout, stderr: () => stderr };
}

/** The live session folder (one at a time in these tests). */
function liveFolder(p: ProjectdPaths = paths): string | undefined {
  return sessionFolders(p).find((n) => n.startsWith("s-"));
}

async function expectVmGone(folder: string): Promise<void> {
  const dir = path.join(paths.vmDir, folder);
  await waitFor(`the helpers of ${folder} to be gone`, () => processesMentioning(dir).length === 0, 20_000);
  await waitFor(`${folder} to be removed`, () => !fs.existsSync(dir), 20_000);
}

describe("a session end to end (VM-AG-5, VM-AG-7)", () => {
  test("pty: the shares in place, the entry's argv as 1000:1000 on a pty in the project root; its status is the exit; the VM goes after", async () => {
    const d = await startDaemon();
    const s = await runInProcess({ args: ["/rftest/agent", "info"], tty: true });
    const r = await s.result;
    expect(r).toMatchObject({ outcome: { kind: "exited", status: 7 }, exitCode: 7 });
    expect(s.output()).toMatch(/started\r?\nid=1000:1000 tty=\/dev\/pts\/\d+ cwd=\/workspace sid=rf-live-\d+/);
    await waitFor("the session to end", () => d.sessions === 0);
    expect(sessionFolders(paths)).toEqual([]);
  });

  test("headless --stdin-file: the prompt from the read-only inbox share is the agent's stdin; stdout and stderr apart", async () => {
    await startDaemon();
    const s = await runInProcess({ args: ["--stdin-file", `/runfree/inbox/${PROMPT_NAME}`, "/rftest/agent", "cat"], headless: true });
    const r = await s.result;
    expect(r.exitCode).toBe(5);
    expect(s.stdout.text()).toBe(`started\n${PROMPT_TEXT}`);
    expect(s.stderr.text()).toBe("err\n");
  });

  test("claude.json (user decision 2026-11-24): a guest write reaches the host file and persists into the next session; the gitconfig copy stays read-only", async () => {
    await startDaemon();
    const before = fs.readFileSync(project.claudeJson, "utf8");
    const first = await runInProcess({ args: ["/rftest/agent", "write", "/home/agent/.claude.json"] });
    expect((await first.result).exitCode).toBe(0);
    expect(first.stdout.text()).toBe("started\nwrote\ngitconfig-readonly\n");
    // The host's own file, not a copy: the write is there, through the host's link-safe reader.
    expect(fs.readFileSync(project.claudeJson, "utf8")).toBe(`${before}agent-write\n`);
    expect(readClaudeJson(project.claudeJson)).toBe(`${before}agent-write\n`);
    expect(fs.readFileSync(path.join(paths.stateDir, "gitconfig"), "utf8")).toBe("[user]\n\tname = agent\n");
    // The next session (a fresh VM) sees it.
    const second = await runInProcess({ args: ["/rftest/agent", "show", "/home/agent/.claude.json"] });
    expect((await second.result).exitCode).toBe(0);
    expect(second.stdout.text()).toBe(`started\n${before}agent-write\n`);
  });

  test("inspect-active-sessions.sh over exec finds the running entry on its pty with its session id", async () => {
    await startDaemon();
    const signals = new EventEmitter();
    const s = await runInProcess({ args: ["/rftest/agent", "wait"], tty: true, signals, graceMs: 5_000 });
    await waitFor("the agent to start", () => s.output().includes("started"), 60_000);
    const out = await inspectActiveSessions(await (await connect()).openStream({ key: s.key(), service: "exec" }), INSPECTOR);
    const lines = out.split("\n").filter((l) => l.includes("/rftest/agent wait"));
    expect(lines.length).toBeGreaterThan(0);
    expect(lines[0]).toMatch(new RegExp(`^\\d+\\t/dev/pts/\\d+\\trf-live-${s.n}\\t`));
    signals.emit("SIGINT");
    expect((await s.result).exitCode).toBe(130);
  });
});

describe("signals (VM-AG-11, VM-PD-4a)", () => {
  for (const [signal, code] of [["SIGHUP", 129], ["SIGINT", 130], ["SIGTERM", 143]] as const) {
    test(`${signal} to the CLI: K reaches the entry's process group, the CLI exits ${code}, the VM goes`, async () => {
      await startDaemon();
      fs.rmSync(path.join(project.workspace, "got-term"), { force: true });
      const c = runChild(["/rftest/agent", "term", "/workspace"], 10_000);
      await waitFor("the agent to start", () => c.stdout().includes("started"), 60_000);
      const folder = liveFolder() as string;
      c.child.kill(signal);
      expect(await c.exited).toBe(code);
      // The agent's TERM trap ran in the guest and wrote through the workspace share.
      expect(fs.readFileSync(path.join(project.workspace, "got-term"), "utf8")).toBe("got-term\n");
      await expectVmGone(folder);
    });
  }

  test("a second signal skips the grace: an entry that ignores SIGTERM does not hold the CLI", async () => {
    await startDaemon();
    const c = runChild(["/rftest/agent", "ignore"], 120_000);
    await waitFor("the agent to start", () => c.stdout().includes("started"), 60_000);
    const folder = liveFolder() as string;
    c.child.kill("SIGTERM");
    // Still inside the 120 s grace: the session lives.
    await new Promise((r) => setTimeout(r, 500));
    expect(fs.existsSync(path.join(paths.vmDir, folder))).toBe(true);
    const at = Date.now();
    c.child.kill("SIGINT");
    expect(await c.exited).toBe(143);
    expect(Date.now() - at).toBeLessThan(20_000);
    await expectVmGone(folder);
  });

  test("CLI SIGKILL: its connection closes and projectd kills the VM", async () => {
    const d = await startDaemon();
    const c = runChild(["/rftest/agent", "wait"], 10_000);
    await waitFor("the agent to start", () => c.stdout().includes("started"), 60_000);
    const folder = liveFolder() as string;
    c.child.kill("SIGKILL");
    await c.exited;
    await expectVmGone(folder);
    await waitFor("the session to end", () => d.sessions === 0);
  });

  test("daemon killed: its VMs die with it (VM-PD-6) and the CLI exits 129 with a message; reclaim: the next daemon sweeps the folder", async () => {
    const config = path.join(fixture.root, "daemon.json");
    fs.writeFileSync(config, JSON.stringify(layout));
    const d = childProcess.spawn(process.execPath, ["--import", TSX_LOADER, DAEMON_HARNESS, config], { stdio: ["ignore", "pipe", "pipe"], cwd: REPO_ROOT });
    children.add(d);
    let ready = "";
    d.stdout?.on("data", (b: Buffer) => (ready += b.toString()));
    d.stderr?.resume();
    await waitFor("the daemon process to serve", () => ready.includes("ready"), 60_000);
    const c = runChild(["/rftest/agent", "wait"], 10_000);
    await waitFor("the agent to start", () => c.stdout().includes("started"), 60_000);
    const folder = liveFolder() as string;
    d.kill("SIGKILL");
    expect(await c.exited).toBe(129);
    expect(c.stderr()).toMatch(/the project daemon closed this session's connection .* the agent VM is gone/);
    await waitFor("the helpers to die with the daemon", () => processesMentioning(path.join(paths.vmDir, folder)).length === 0, 20_000);
    // Reclaim: a fresh daemon sweeps the dead session's folder at start.
    await startDaemon();
    expect(sessionFolders(paths)).toEqual([]);
  });
});

describe("VM-T-3: the fixture image can never pass as the real one", () => {
  test("its session entry is the stand-in, whose hash differs from the repo's session-entry.sh", async () => {
    const vm = await fixture.boot();
    try {
      const r = await vm.sh("sha256sum /usr/local/libexec/runfree/session-entry", ROOT);
      const inGuest = r.stdout.toString().split(" ")[0];
      expect(inGuest).toBe(crypto.createHash("sha256").update(STAND_IN_SESSION_ENTRY).digest("hex"));
      expect(inGuest).not.toBe(crypto.createHash("sha256").update(fs.readFileSync(path.join(REPO_ROOT, "packages/agent-runtime/agent/session-entry.sh"))).digest("hex"));
    } finally {
      await vm.stop();
    }
  });
});

describe("share ownership: guest 1000:1000 is the host user in virtiofsd's namespace (rfconfine --inner-id)", () => {
  test("creates by 1000 and by root belong to the host user; a chown to 0 or 1001 fails; a host file shows as 1000:1000; a read-only create is EROFS", async () => {
    const [rw, ro] = fixture.makeShares([
      { name: "own-rw", readOnly: false },
      { name: "own-ro", readOnly: true },
    ]) as [ConfineShare, ConfineShare];
    fs.writeFileSync(path.join(rw.hostPath, "host-made"), "h");
    const vm = await fixture.boot({ shares: [rw, ro] });
    try {
      const sh = async (script: string, ids: { uid: number; gid: number }) => {
        const r = await vm.sh(script, ids);
        return { status: r.status, out: r.stdout.toString().trim(), err: r.stderr.toString().trim() };
      };
      expect((await sh(`mkdir -p /mnt && mount -t virtiofs ${SHARE_TAG} /mnt`, ROOT)).status).toBe(0);
      const agent = { uid: 1000, gid: 1000 };
      // Before rfconfine --inner-id this failed with EINVAL whenever the host gid (or uid) was not 1000.
      // So this test tells the fix apart only when the host uid or primary gid is not 1000: run it under
      // `sg kvm` (or as such a user). The crate tests (rfconfine tests/share.rs) prove the map on any host.
      if (process.getuid?.() === 1000 && process.getgid?.() === 1000) {
        console.warn("share ownership: host user is 1000:1000, so this run cannot tell --inner-id apart from the base map");
      }
      expect(await sh("touch /mnt/own-rw/by-agent && echo ok", agent)).toMatchObject({ status: 0, out: "ok" });
      expect(await sh("mkdir /mnt/own-rw/dir-by-agent && echo ok", agent)).toMatchObject({ status: 0, out: "ok" });
      expect(await sh("touch /mnt/own-rw/by-root && echo ok", ROOT)).toMatchObject({ status: 0, out: "ok" });
      const hostIds = [process.getuid?.(), process.getgid?.()];
      for (const name of ["by-agent", "dir-by-agent", "by-root"]) {
        const st = fs.statSync(path.join(rw.hostPath, name));
        expect([st.uid, st.gid], name).toEqual(hostIds);
      }
      for (const ids of ["0:0", "1001:1001"]) {
        const r = await sh(`chown ${ids} /mnt/own-rw/by-agent; echo rc=$?`, ROOT);
        expect(r.out, ids).toMatch(/^rc=[1-9]/);
      }
      const st = fs.statSync(path.join(rw.hostPath, "by-agent"));
      expect([st.uid, st.gid]).toEqual(hostIds);
      expect((await sh("stat -c %u:%g /mnt/own-rw/host-made", agent)).out).toBe("1000:1000");
      for (const ids of [agent, ROOT]) {
        const r = await sh("touch /mnt/own-ro/new 2>&1; echo rc=$?", ids);
        expect(r.out).toMatch(/Read-only file system/);
        expect(r.out).toMatch(/rc=1$/);
      }
      expect(fs.readdirSync(ro.hostPath)).toEqual([]);
    } finally {
      await vm.stop();
    }
  });
});

describe("S3: a failed netns proof", () => {
  test("extra interface → addSession fails before any exec stream (no share mount, no entry); the VM is killed; reclaim: the next run boots a fresh VM", async () => {
    const muxes: HostMux[] = [];
    await startDaemon({ netnsFault: true, muxes });
    let opened = 0;
    const s = await runInProcess({
      args: ["/rftest/agent", "info"],
      daemon: (base) => ({
        ...base,
        closed: base.closed,
        openExec: (key) => {
          opened += 1;
          return base.openExec(key);
        },
      }),
    });
    await expect(s.result).rejects.toThrow(VmSessionRefused);
    await expect(s.result).rejects.toThrow(/network namespace of helper process \d+ is not empty \(interface "eth0"\)/);
    expect(opened).toBe(0);
    // Refused before the attach: no mux ever made, so nothing reached the guest.
    expect(muxes).toEqual([]);
    await waitFor("the VM's folder to go", () => sessionFolders(paths).length === 0, 20_000);
    expect(processesMentioning(paths.vmDir)).toEqual([]);
    // Reclaim.
    await startDaemon();
    const again = await runInProcess({ args: ["/rftest/agent", "info"] });
    expect((await again.result).exitCode).toBe(7);
  });
});

describe("VM-MX-2 / VM-MX-11: a mux violation from guest root", () => {
  test("a duplicate stream id on rf.net stops the VM at once, with no re-sync or reconnect; the CLI reports the lost VM", async () => {
    const muxes: HostMux[] = [];
    const d = await startDaemon({ muxes });
    const signals = new EventEmitter();
    const s = await runInProcess({ args: ["/rftest/agent", "wait"], signals });
    await waitFor("the agent to start", () => s.stdout.text().includes("started"), 60_000);
    const folder = liveFolder() as string;
    expect(muxes).toHaveLength(2);
    const key = s.key();
    // Guest root, through the bridge's own port fd: the same egress id opened twice (VM-MX-3).
    const open = async () => {
      const t = await (await connect()).openStream({ key, service: "exec" });
      return captureExec(t, { argv: ["/rftest/guest_mux_open", "rf.net", "1000001", String(MUX_SERVICES.egress)], ...ROOT, cwd: "/", env: { PATH: "/run/rf" } }, { label: "guest_mux_open", timeoutMs: 20_000 });
    };
    expect((await open()).status).toBe(0);
    await open().catch(() => undefined);
    const r: VmSessionResult = await s.result;
    expect(r).toMatchObject({ outcome: { kind: "lost" }, exitCode: 1 });
    expect(s.reports.join("\n")).toMatch(/lost the agent VM/);
    await expectVmGone(folder);
    await waitFor("the session to end", () => d.sessions === 0);
    expect(daemonLog(paths)).toMatch(/mux violation, stopping the VM/);
    // No reconnect, and no new mux for that VM.
    await new Promise((r2) => setTimeout(r2, 1_500));
    expect(muxes).toHaveLength(2);
    expect(muxes.map((m) => m.state)).toEqual(["closed", "violated"]);
    expect(muxes.map((m) => m.stats.reconnects)).toEqual([0, 0]);
    signals.removeAllListeners();
  });
});

describe("abort (user decision 2026-11-24)", () => {
  test("the CLI disconnects while its VM boots: helpers gone and the folder released, the attach never reached", async () => {
    const muxes: HostMux[] = [];
    const d = await startDaemon({ muxes });
    const socket = (await connect()).socket;
    socket.write(`${JSON.stringify({ v: PROJECTD_PROTOCOL_VERSION, op: "addSession", ...sessionBody(900, project.shares, layout.image) })}\n`);
    const folder = await waitFor("the session folder", () => liveFolder(), 20_000);
    socket.destroy();
    await expectVmGone(folder);
    await waitFor("the session to end", () => d.sessions === 0);
    expect(muxes).toEqual([]);
    expect(daemonLog(paths)).not.toMatch(new RegExp(`agent VM ${folder} started`));
  });
});
