// A live project daemon with real agent VMs, for the WP3.3 session-run
// tests: the real `Projectd`, `SessionTable`, `AgentVmLauncher` and attach
// (boot proof, netns proof, muxes, QMP), booting the fixture's agent image;
// the CLI side is the real `runVmSession` over `projectd.sock`.
//
// Test-only glue (each marked where it is made):
//   - the proxy VM is a recording stand-in (`SessionProxy`): session files go
//     nowhere and an egress stream is held open, never forwarded (phase 2
//     tests cover the proxy path; WP3.4 joins them);
//   - the daemon runs in the test process or in a child process
//     (`session-daemon.harness.ts`), never under `rfconfine lock`
//     (projectd.vm.test.ts covers the lock);
//   - `netnsFault` wraps the real netns proof so it reads one extra line from
//     the real `/proc/<pid>/net` files (S3 negative); `muxes` records each
//     production `HostMux` the attach makes.

import { EventEmitter } from "node:events";
import fs from "node:fs";
import path from "node:path";
import { Duplex } from "node:stream";

import { ensureClaudeJson, claudeJsonPath } from "../../../packages/cli/src/claude-json.ts";
import { createAgentVmAttach, defaultAgentVmAttachDeps, AgentVmLauncher, defaultAgentVmDeps } from "../../../packages/cli/src/vm/agent-vm.ts";
import { createSessionLaunchTarget, SESSION_ENTRY_PATH } from "../../../packages/cli/src/runtime/session-launch.ts";
import type { AgentVmShare } from "../../../packages/cli/src/vm/agent-vm-spec.ts";
import { captureExec, type ExecRequest } from "../../../packages/cli/src/vm/exec-client.ts";
import { connectProjectd, type ProjectdConnection } from "../../../packages/cli/src/vm/projectd/client.ts";
import { parseImageConfig, type VmImageConfig } from "../../../packages/cli/src/vm/session-env.ts";
import { projectdSessionDaemon, runVmSession, type VmSessionDaemon, type VmSessionRunInput, vmSessionEntry } from "../../../packages/cli/src/vm/session-run.ts";
import { HostMux } from "../../../packages/cli/src/vm/mux.ts";
import { proveEmptyNetns } from "../../../packages/cli/src/vm/netns-proof.ts";
import { ProjectdChildren } from "../../../packages/cli/src/vm/projectd/children.ts";
import { Projectd } from "../../../packages/cli/src/vm/projectd/daemon.ts";
import { mintTestProjectCa } from "../../../packages/cli/src/vm/projectd/proxy-authority.test-harness.ts";
import { projectCaPaths } from "../../../packages/cli/src/vm/projectd/proxy-authority.ts";
import { defaultSessionTableDeps, SessionTable } from "../../../packages/cli/src/vm/projectd/sessions.ts";
import { ensureVmFolder, procStartTime, type ProjectdPaths, projectdPaths } from "../../../packages/cli/src/vm/projectd/state.ts";
import { devPartsManifest, REPO_ROOT } from "./fixture.ts";

export const SESSION_BUILD = "live-session-run";
export const PROJECT_HASH = "0a1b2c3d4e5f";
export const TSX_LOADER = path.join(REPO_ROOT, "node_modules/tsx/dist/loader.mjs");
export const PROMPT_NAME = "run-20261124T100000Z-0123abcd.prompt";
export const PROMPT_TEXT = "hello prompt\n";
const DIGEST = `sha256:${"b".repeat(64)}`;

/** Where one project's daemon, state and share sources live, under a fixture root. */
export type SessionProjectLayout = Readonly<{ root: string; xdg: string; execPath: string; image: string }>;

export function sessionProjectPaths(layout: SessionProjectLayout): ProjectdPaths {
  return projectdPaths(PROJECT_HASH, { XDG_STATE_HOME: layout.xdg });
}

/** Share sources as the planner would name them: workspace (rw), inbox (ro), gitconfig (ro file), claude.json (rw file, its own folder). */
export function prepareSessionProject(layout: SessionProjectLayout): Readonly<{ paths: ProjectdPaths; shares: AgentVmShare[]; workspace: string; claudeJson: string; caPem: string }> {
  const paths = sessionProjectPaths(layout);
  ensureVmFolder(paths);
  if (!fs.existsSync(projectCaPaths(paths.stateDir).cert)) mintTestProjectCa(paths.stateDir);
  const workspace = path.join(layout.root, "work");
  const inbox = path.join(layout.root, "inbox");
  fs.mkdirSync(workspace, { recursive: true, mode: 0o755 });
  fs.mkdirSync(inbox, { recursive: true, mode: 0o755 });
  fs.writeFileSync(path.join(inbox, PROMPT_NAME), PROMPT_TEXT, { mode: 0o644 });
  const gitconfig = path.join(paths.stateDir, "gitconfig");
  if (!fs.existsSync(gitconfig)) fs.writeFileSync(gitconfig, "[user]\n\tname = agent\n", { mode: 0o644 });
  ensureClaudeJson(paths.stateDir, () => undefined);
  const claudeJson = claudeJsonPath(paths.stateDir);
  const shares: AgentVmShare[] = [
    { name: "m0", kind: "dir", source: workspace, target: "/workspace", readOnly: false },
    { name: "m1", kind: "dir", source: inbox, target: "/runfree/inbox", readOnly: true },
    { name: "m2", kind: "file", source: gitconfig, target: "/home/agent/.gitconfig", readOnly: true },
    { name: "m3", kind: "file", source: claudeJson, target: "/home/agent/.claude.json", readOnly: false },
  ];
  return { paths, shares, workspace, claudeJson, caPem: fs.readFileSync(projectCaPaths(paths.stateDir).cert, "utf8") };
}

/** The addSession body the CLI sends (stand-in identity digests). */
export function sessionBody(n: number, shares: readonly AgentVmShare[], image: string, launchMode: "interactive" | "headless" = "interactive"): Record<string, unknown> & { vm: { disk: string; shares: readonly AgentVmShare[] } } {
  return {
    agent: "claude",
    projectId: PROJECT_HASH,
    sessionId: `rf-20261124-${n.toString(16).padStart(6, "0")}`,
    selectedAgentImageId: DIGEST,
    sessionAgentGenerationDigest: DIGEST,
    controlPlaneGenerationDigest: DIGEST,
    admissionContractEpoch: 1,
    launchMode,
    name: `live-${n}`,
    command: "claude",
    startedAt: "2026-11-24T10:00:00.000Z",
    vm: { disk: image, shares },
  };
}

export type SessionDaemonOptions = Readonly<{
  /** S3 negative: the netns proof reads the real files plus one extra interface line. */
  netnsFault?: boolean;
  /** Every HostMux the attach makes, in order. */
  muxes?: HostMux[];
  /** Every guest open a production mux refused with RST, and every one it handed on (`onOpen`). */
  guestOpens?: { port: string; service: number; verdict: string }[];
  /** Every session-stream open the relay asked of the proxy stand-in. */
  proxyOpens?: number[];
}>;

const FAKE_INTERFACE = "  eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n";

/** The daemon with real agent VMs and a stand-in proxy VM (see the header). */
export async function startSessionDaemon(layout: SessionProjectLayout, o: SessionDaemonOptions = {}): Promise<Projectd> {
  const paths = sessionProjectPaths(layout);
  const uid = process.getuid?.() ?? 0;
  const manifest = devPartsManifest();
  return Projectd.start(
    { paths, build: SESSION_BUILD, idleMs: 60 * 60_000, platform: "linux" },
    {
      pid: process.pid,
      owner: { uid },
      // Test-only: not under `rfconfine lock`.
      holdsLock: () => true,
      startTime: (pid) => procStartTime(pid),
      randomHex: () => Math.floor(Math.random() * 0xffffff).toString(16),
      children: new ProjectdChildren(),
      sessions: (log, _net, _proxy, children) => {
        const attachDeps = defaultAgentVmAttachDeps(log);
        const attach = createAgentVmAttach({
          ...attachDeps,
          ...(o.netnsFault
            ? {
                // Test-only: the real proof over the real files, plus one interface line in net/dev.
                proveNetns: (pid: number) =>
                  proveEmptyNetns(pid, { readFile: (file) => fs.readFileSync(file, "utf8") + (file.endsWith("/net/dev") ? FAKE_INTERFACE : "") }),
              }
            : {}),
          ...(o.muxes === undefined && o.guestOpens === undefined
            ? {}
            : {
                mux: (options) => {
                  const record = o.guestOpens;
                  const mux = new HostMux(
                    record === undefined
                      ? options
                      : {
                          ...options,
                          onRefused: (verdict, service) => record.push({ port: options.port, service, verdict: verdict.reason }),
                          onOpen: (stream) => {
                            record.push({ port: options.port, service: stream.service, verdict: "handed-on" });
                            options.onOpen(stream);
                          },
                        },
                  );
                  o.muxes?.push(mux);
                  return mux;
                },
              }),
        });
        const launcher = new AgentVmLauncher(defaultAgentVmDeps({ paths, uid, children, log, execPath: layout.execPath, manifest, attach }));
        return new SessionTable(
          defaultSessionTableDeps(
            {
              // Test-only stand-in for the proxy VM: writes go nowhere; a relayed egress stream is held open.
              proxy: {
                put: async () => undefined,
                remove: async () => undefined,
                open: (service) => {
                  o.proxyOpens?.push(service);
                  return new Duplex({ read() {}, write(_c, _e, cb) { cb(); } });
                },
                restart: async () => undefined,
              },
              launchAgentVm: (launch) => launcher.launch(launch),
            },
            log,
            PROJECT_HASH,
          ),
        );
      },
    },
  );
}

/** Session folders (`s-*`) and trash in the project's vm/ folder. */
export function sessionFolders(paths: ProjectdPaths): string[] {
  try {
    return fs.readdirSync(paths.vmDir).filter((n) => n.startsWith("s-") || n.startsWith(".trash-"));
  } catch {
    return [];
  }
}

export function daemonLog(paths: ProjectdPaths): string {
  try {
    return fs.readFileSync(paths.log, "utf8");
  } catch {
    return "";
  }
}

// ------------------------------------------------------------ a session through the real CLI code

/** Collects one output stream. */
export class TextSink {
  readonly chunks: Buffer[] = [];
  write(chunk: Buffer): boolean {
    this.chunks.push(chunk);
    return true;
  }
  text(): string {
    return Buffer.concat(this.chunks).toString("utf8");
  }
}

export type LiveSessionOptions = Readonly<{
  paths: ProjectdPaths;
  build?: string;
  body: Record<string, unknown> & { vm: { disk: string; shares: readonly AgentVmShare[] } };
  caPem: string;
  /** The session entry's argv after its path (non-interactive, no tty). */
  args: string[];
  env?: Readonly<Record<string, string>>;
  image?: VmImageConfig;
  graceMs?: number;
  /** runVmSession's MCP OAuth callback (WP5.1). */
  callback?: VmSessionRunInput["callback"];
}>;

/**
 * One session through `runVmSession` in this process, with pipes: addSession,
 * share mount, CA, entry. `key()` is the addSession reply's key; `rootExec`
 * opens a further exec stream on the same session, as the CLI does.
 */
export async function startLiveSession(o: LiveSessionOptions) {
  const build = o.build ?? SESSION_BUILD;
  const connect = async (): Promise<ProjectdConnection> => {
    const c = await connectProjectd(o.paths, build);
    if (c === undefined) throw new Error("no project daemon");
    return c;
  };
  const plain = projectdSessionDaemon(await connect(), connect);
  let key: string | undefined;
  const daemon: VmSessionDaemon = {
    ...plain,
    closed: plain.closed,
    addSession: async (body) => {
      const reply = await plain.addSession(body);
      if (typeof reply.key === "string") key = reply.key;
      return reply;
    },
  };
  const stdout = new TextSink();
  const stderr = new TextSink();
  const reports: string[] = [];
  const signals = new EventEmitter();
  const target = createSessionLaunchTarget({ path: SESSION_ENTRY_PATH, args: o.args, interactive: false, tty: false });
  const image = o.image ?? parseImageConfig(`sha256:${"a".repeat(64)}`, { Env: [] });
  const entry = vmSessionEntry(target, { environment: { RUNFREE_SESSION_ID: String(o.body.sessionId ?? "rf-live"), ...o.env }, workingDirectory: "/workspace" }, image);
  const result = runVmSession({
    daemon,
    body: o.body,
    caPem: o.caPem,
    entry,
    io: { kind: "pipes", stdin: null, stdout, stderr },
    signals: signals as never,
    report: (l) => reports.push(l),
    graceMs: o.graceMs ?? 5_000,
    ...(o.callback === undefined ? {} : { callback: o.callback }),
  });
  result.catch(() => undefined);
  return {
    result,
    stdout,
    stderr,
    reports,
    signals,
    key: () => key as string,
    /** Waits for `marker` on stdout; fails at once with the session's own outcome or refusal if it ends first. */
    started: async (marker = "started", ms = 60_000): Promise<void> => {
      let ended: unknown;
      result.then(
        (r) => (ended = new Error(`the session ended before ${JSON.stringify(marker)}: ${JSON.stringify(r)}; ${reports.join(" ")} ${stderr.text()}`)),
        (e: unknown) => (ended = e),
      );
      const end = Date.now() + ms;
      while (!stdout.text().includes(marker)) {
        if (ended !== undefined) throw ended;
        if (Date.now() > end) throw new Error(`timed out after ${ms} ms waiting for ${JSON.stringify(marker)}`);
        await new Promise((r) => setTimeout(r, 50));
      }
    },
    /** A further exec on the session's VM (guest root by default), captured. */
    exec: async (argv: readonly string[], x: Partial<ExecRequest> & { stdin?: string; timeoutMs?: number } = {}) => {
      if (key === undefined) throw new Error("the session has no key yet");
      const t = await (await connect()).openStream({ key, service: "exec" });
      const request: ExecRequest = { argv, uid: x.uid ?? 0, gid: x.gid ?? 0, cwd: x.cwd ?? "/", env: x.env ?? { PATH: "/run/rf" } };
      return captureExec(t, request, { label: argv.join(" "), timeoutMs: x.timeoutMs ?? 30_000, ...(x.stdin === undefined ? {} : { stdin: Buffer.from(x.stdin) }) });
    },
    /** Ends the session (SIGTERM path) and waits for its result. */
    end: async () => {
      signals.emit("SIGTERM");
      return result.catch((e: unknown) => e);
    },
  };
}

/**
 * A session added on a held connection, with no CLI setup step: the VM as
 * projectd launched it (shares served, nothing mounted in the guest yet).
 * `exec` opens an exec stream as runVmSession does. Closing ends the VM.
 */
export async function addRawSession(paths: ProjectdPaths, body: Record<string, unknown>, build = SESSION_BUILD) {
  const connect = async (): Promise<ProjectdConnection> => {
    const c = await connectProjectd(paths, build);
    if (c === undefined) throw new Error("no project daemon");
    return c;
  };
  const owner = await connect();
  const reply = await owner.request({ ...body, op: "addSession" });
  if (reply.ok !== true || typeof reply.key !== "string") {
    owner.close();
    throw new Error(`addSession refused: ${String(reply.message ?? reply.code)}`);
  }
  const key = reply.key;
  return {
    key,
    exec: async (argv: readonly string[], x: Partial<ExecRequest> & { stdin?: string; timeoutMs?: number } = {}) => {
      const t = await (await connect()).openStream({ key, service: "exec" });
      const request: ExecRequest = { argv, uid: x.uid ?? 0, gid: x.gid ?? 0, cwd: x.cwd ?? "/", env: x.env ?? { PATH: "/run/rf" } };
      return captureExec(t, request, { label: argv.join(" "), timeoutMs: x.timeoutMs ?? 30_000, ...(x.stdin === undefined ? {} : { stdin: Buffer.from(x.stdin) }) });
    },
    close: () => owner.close(),
  };
}
