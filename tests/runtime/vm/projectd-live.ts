// A live project daemon for the phase-2 path tests (VM runtime plan WP2.7):
// the real `Projectd` in this process, with its real proxy VM, relay, slot
// allocator, host services and a real dialer process under `rfconfine run
// --net host` (`dialerProfile`), driven by a host test client that acts as
// the agent (phase 2 "Done": no agent VM needed).
//
//   test "agent" ─ unix socket pair, tagged as a guest egress stream (8080)
//     ─▶ SessionTable relay (slot's own session stream only)
//     ─▶ proxy VM rf.net ─▶ shipped proxy (uid 1001) ─▶ dialer stream 9200
//     ─▶ projectd ─▶ dialer process ─▶ local TLS upstream (test DNS + route)
//                └─ host-service stream 200000+P ─▶ host 127.0.0.1:P
//
// Test-only glue (each marked where it is made):
//   - the agent VM launch is a stand-in that keeps the session's relay
//     handler (phase 3 boots the real agent VM);
//   - the dialer is `dialer-upstream.harness.ts`: the real dialer process body
//     with a fixed DNS table and a route from the fake public address to a
//     local upstream on port 443, so no internet is needed;
//   - the project CA and the saved generation are written where the CLI
//     writes them (`proxy-authority.test-harness.ts`);
//   - `/run/runfree-sessions/eligibility.json` is projectd's own push (F1,
//     WP3.1): on every session change and after every proxy VM boot.

import childProcess from "node:child_process";
import dns from "node:dns";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";

import { PROJECTD_PROTOCOL_VERSION } from "@runfree/runtime-contracts/projectd-api";
import { SESSION_ADMISSION_PROVISIONING_REQUEST } from "@runfree/runtime-contracts/session-admission";
import { MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";

import { locateVmParts, VM_PART_RFCONFINE, verifyVmParts } from "../../../packages/cli/src/vm/assets.ts";
import { dialerProfile } from "../../../packages/cli/src/vm/confine.ts";
import type { MuxStream } from "../../../packages/cli/src/vm/mux.ts";
import { Projectd, type ProjectdDeps } from "../../../packages/cli/src/vm/projectd/daemon.ts";
import { DialerClient, dialerArgs, dialerDnsServers } from "../../../packages/cli/src/vm/projectd/dialer-process.ts";
import { AgentVmLauncher, defaultAgentVmDeps } from "../../../packages/cli/src/vm/agent-vm.ts";
import { mintTestProjectCa, publishTestGeneration, type TestPolicy } from "../../../packages/cli/src/vm/projectd/proxy-authority.test-harness.ts";
import { projectCaPaths } from "../../../packages/cli/src/vm/projectd/proxy-authority.ts";
import { type DialerLauncher, DialerSupervisor, ProxyNet } from "../../../packages/cli/src/vm/projectd/proxy-net.ts";
import { defaultProxyVmDeps } from "../../../packages/cli/src/vm/projectd/proxy-vm.ts";
import { type AgentVmLaunch, defaultSessionTableDeps, SessionTable } from "../../../packages/cli/src/vm/projectd/sessions.ts";
import { ensureDialerFolder, ensureVmFolder, procStartTime, type ProjectdPaths, projectdPaths, projectdVmFolders } from "../../../packages/cli/src/vm/projectd/state.ts";
import { connectThrough, parseHeaders, readHead } from "./connect-through.ts";
import { devPartsManifest, installParts, REPO_ROOT, VM_FIXTURE_PREFIX, waitFor, waitForAsync } from "./fixture.ts";

export { connectThrough };

export const LIVE_BUILD = "live-proxy-path";
const HARNESS = path.join(REPO_ROOT, "tests/runtime/vm/dialer-upstream.harness.ts");
const REAL_DIALER = path.join(REPO_ROOT, "tests/runtime/vm/dialer.harness.ts");
const TSX_LOADER = path.join(REPO_ROOT, "node_modules/tsx/dist/loader.mjs");
const NODE_HOME = path.dirname(path.dirname(process.execPath));
const DIGEST = `sha256:${"b".repeat(64)}`;
/** The session table's agent network id (fixed, so tests can name it). */
const NETWORK_ID = "c".repeat(64);

// ------------------------------------------------------------ local TLS upstream

/** A TLS server on a loopback address, port 443 (the dialer's only port): records SNI and holds connections. */
export class TlsUpstream {
  readonly address: string;
  readonly sni: string[] = [];
  readonly sockets = new Set<net.Socket>();
  accepted = 0;
  readonly #server: tls.Server;

  private constructor(address: string, server: tls.Server) {
    this.address = address;
    this.#server = server;
  }

  static async start(work: string): Promise<TlsUpstream> {
    const key = path.join(work, "upstream.key");
    const cert = path.join(work, "upstream.crt");
    childProcess.execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-subj", "/CN=rfvm-upstream.test", "-days", "2"], { stdio: "ignore" });
    const context = tls.createSecureContext({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) });
    let upstream: TlsUpstream | undefined;
    const server = tls.createServer({
      SNICallback: (name, cb) => {
        upstream?.sni.push(name);
        cb(null, context);
      },
    });
    server.on("connection", (socket: net.Socket) => {
      const u = upstream as TlsUpstream;
      u.accepted += 1;
      u.sockets.add(socket);
      socket.on("error", () => {});
      socket.once("close", () => u.sockets.delete(socket));
    });
    server.on("tlsClientError", () => {});
    // A loopback address of its own (any 127/8 address is local on Linux), so no other listener collides.
    const address = `127.77.${1 + Math.floor(Math.random() * 250)}.${1 + Math.floor(Math.random() * 250)}`;
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(443, address, () => resolve());
    });
    upstream = new TlsUpstream(address, server);
    return upstream;
  }

  close(): void {
    for (const s of this.sockets) s.destroy();
    this.#server.close();
  }
}

// ------------------------------------------------------------ the daemon

export type LiveOptions = Readonly<{
  policy: TestPolicy;
  /** Test DNS: name → (fake public or refused) IPv4. */
  dns?: Readonly<Record<string, string>>;
  /** Fake public IPv4 → the local upstream's address (port 443 kept). */
  routes?: Readonly<Record<string, string>>;
  maxSlots?: number;
  /** ProjectdDeps.proxyEventLogCap (test-only small cap). */
  eventLogCap?: number;
  /**
   * `real`: the production dialer entry (dialer.harness.ts) with the host's own
   * DNS servers, so egress reaches the internet (WP3.4 `real`). Default: the
   * upstream harness with the test DNS table and routes.
   */
  dialer?: "test" | "real";
  /** Real agent VMs (AgentVmLauncher, production attach) instead of the stand-in. */
  realAgents?: boolean;
  /** ProjectdDeps.forwardHostPortRefusal: a stand-in for the host-global registry (this host's real one is not the test's). */
  forwardHostPortRefusal?: (port: number) => string | undefined;
}>;

export type StandInAgent = { launch: AgentVmLaunch; killed: boolean };

/** One project: state folder, parts prefix, CA, saved generation, daemon. */
export class LiveProject {
  readonly root: string;
  readonly hash = "0a1b2c3d4e5f";
  readonly paths: ProjectdPaths;
  readonly dialerLog: string[] = [];
  /** Live stand-in agent VMs by slot. */
  readonly agents = new Map<number, StandInAgent>();
  daemon: Projectd | undefined;
  #execPath = "";
  #egressServer: net.Server | undefined;
  #egressPath = "";
  #nextOpen: ((socket: net.Socket) => void)[] = [];

  constructor() {
    this.root = fs.mkdtempSync(path.join(os.tmpdir(), VM_FIXTURE_PREFIX));
    this.paths = projectdPaths(this.hash, { XDG_STATE_HOME: path.join(this.root, "s") });
  }

  /** The install prefix's `bin/runfree` (its parts beside it). */
  get execPath(): string {
    return this.#execPath;
  }

  get caPem(): Buffer {
    return fs.readFileSync(projectCaPaths(this.paths.stateDir).cert);
  }

  /** `mintCa: false`: no test CA; the test creates the project CA with the production code (spec D37). */
  prepare(policy: TestPolicy, o: Readonly<{ mintCa?: boolean }> = {}): void {
    this.#execPath = installParts(path.join(this.root, "prefix"));
    ensureVmFolder(this.paths);
    if (o.mintCa !== false) mintTestProjectCa(this.paths.stateDir);
    publishTestGeneration(this.paths.stateDir, policy);
  }

  /** The dialer launcher: the real `DialerClient` under rfconfine and `dialerProfile`, running the upstream harness. */
  #dialerLauncher(o: LiveOptions): DialerLauncher {
    const [rfconfine] = verifyVmParts(locateVmParts(devPartsManifest(), this.#execPath), [VM_PART_RFCONFINE]);
    const paths = this.paths;
    const testArgs = [
      ...Object.entries(o.dns ?? {}).flatMap(([n, ip]) => ["--test-dns", `${n}=${ip}`]),
      ...Object.entries(o.routes ?? {}).flatMap(([ip, to]) => ["--test-route", `${ip}=${to}`]),
    ];
    const log = this.dialerLog;
    return {
      socketPath: paths.dialerSocket,
      start: (events) => {
        ensureDialerFolder(paths);
        const command =
          o.dialer === "real"
            ? [process.execPath, "--import", TSX_LOADER, REAL_DIALER, ...dialerArgs(paths.dialerSocket, dialerDnsServers(dns.getServers()))]
            : [process.execPath, "--import", TSX_LOADER, HARNESS, ...testArgs, ...dialerArgs(paths.dialerSocket, ["127.0.0.53"])];
        return DialerClient.start({
          command,
          socketPath: paths.dialerSocket,
          confine: { rfconfine, profile: dialerProfile({ folders: projectdVmFolders(paths), socketDir: paths.dialerDir, runtimePaths: [NODE_HOME, REPO_ROOT] }) },
          readyTimeoutMs: 30_000,
          onExit: events.onExit,
          onLog: (line) => {
            log.push(line);
            events.onLog(line);
          },
        });
      },
    };
  }

  async start(o: LiveOptions): Promise<Projectd> {
    if (this.#execPath === "") this.prepare(o.policy);
    const uid = process.getuid?.() ?? 0;
    const paths = this.paths;
    const agents = this.agents;
    const deps: ProjectdDeps = {
      pid: process.pid,
      owner: { uid },
      // Test-only: the daemon runs in this process, not under `rfconfine lock` (projectd.vm.test.ts covers the lock).
      holdsLock: () => true,
      startTime: (pid) => procStartTime(pid),
      randomHex: () => Math.floor(Math.random() * 0xffffff).toString(16),
      proxyNet: (log) => new ProxyNet({ dialer: new DialerSupervisor(this.#dialerLauncher(o), log), log }),
      proxyVm: (log, children) => defaultProxyVmDeps({ paths, uid, children, log, execPath: this.#execPath, manifest: devPartsManifest() }),
      ...(o.eventLogCap === undefined ? {} : { proxyEventLogCap: o.eventLogCap }),
      forwardHostPortRefusal: o.forwardHostPortRefusal ?? (() => undefined),
      sessions: (log, _net, proxy, children) => {
        if (proxy === undefined) throw new Error("no session proxy");
        if (o.realAgents) {
          const launcher = new AgentVmLauncher(defaultAgentVmDeps({ paths, uid, children, log, execPath: this.#execPath, manifest: devPartsManifest() }));
          return new SessionTable({
            ...defaultSessionTableDeps({ proxy, launchAgentVm: (launch) => launcher.launch(launch) }, log, this.hash),
            networkId: NETWORK_ID,
          });
        }
        return new SessionTable({
          ...defaultSessionTableDeps(
            {
              proxy,
              // Stand-in agent VM (phase 3 boots the real one): keeps the slot's relay handler.
              launchAgentVm: async (launch) => {
                let end: (why: string) => void = () => {};
                const exited = new Promise<string>((resolve) => (end = resolve));
                const agent: StandInAgent = { launch, killed: false };
                agents.set(launch.slot, agent);
                return {
                  openCtl: () => {
                    throw new Error("no agent VM in the phase-2 path tests");
                  },
                  kill: async () => {
                    agent.killed = true;
                    if (agents.get(launch.slot) === agent) agents.delete(launch.slot);
                    end("killed");
                  },
                  exited,
                };
              },
            },
            log,
            this.hash,
          ),
          networkId: NETWORK_ID,
          ...(o.maxSlots === undefined ? {} : { maxSlots: o.maxSlots }),
        });
      },
    };
    this.daemon = await Projectd.start({ paths, build: LIVE_BUILD, idleMs: 60 * 60_000, platform: "linux", partsProxyBuild: devPartsManifest().proxyBuild ?? null }, deps);
    return this.daemon;
  }

  /** Waits for the projectd-launched dialer to serve. */
  async dialerReady(): Promise<void> {
    await waitFor("the dialer to be ready", () => this.daemon?.proxyNet?.dialer?.ready === true, 60_000);
  }

  /** A guest-opened egress stream on `slot`'s agent rf.net, as the agent VM's mux hands it to the relay. */
  async egress(slot: number): Promise<net.Socket> {
    const agent = this.agents.get(slot);
    if (agent === undefined) throw new Error(`no live session on slot ${slot}`);
    if (this.#egressServer === undefined) {
      this.#egressPath = path.join(this.root, "egress.sock");
      this.#egressServer = net.createServer({ allowHalfOpen: true }, (socket) => this.#nextOpen.shift()?.(socket));
      const server = this.#egressServer;
      await new Promise<void>((resolve) => server.listen(this.#egressPath, resolve));
    }
    const guestSide = new Promise<net.Socket>((resolve) => this.#nextOpen.push(resolve));
    const client = net.connect({ path: this.#egressPath, allowHalfOpen: true });
    client.on("error", () => {});
    const stream = await guestSide;
    stream.on("error", () => {});
    Object.assign(stream, { service: MUX_SERVICES.egress, opener: "guest" });
    agent.launch.onNetOpen(stream as unknown as MuxStream);
    return client;
  }

  async stop(): Promise<void> {
    await this.daemon?.stop("test end");
    this.#egressServer?.close();
  }
}

// ------------------------------------------------------------ projectd.sock client

export type Reply = Record<string, unknown>;
export type LiveClient = { call(op: string, body?: Record<string, unknown>): Promise<Reply>; close(): void; socket: net.Socket };

export async function liveClient(paths: ProjectdPaths, build = LIVE_BUILD, v = PROJECTD_PROTOCOL_VERSION): Promise<LiveClient> {
  const socket = net.createConnection({ path: paths.socket });
  await new Promise<void>((resolve, reject) => {
    socket.once("connect", resolve);
    socket.once("error", reject);
  });
  socket.on("error", () => {});
  let buf = "";
  const waiters: ((v: Reply) => void)[] = [];
  socket.on("data", (c: Buffer) => {
    buf += c.toString();
    for (let nl = buf.indexOf("\n"); nl >= 0; nl = buf.indexOf("\n")) {
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 1);
      waiters.shift()?.(JSON.parse(line) as Reply);
    }
  });
  const call = (op: string, body: Record<string, unknown> = {}) =>
    new Promise<Reply>((resolve) => {
      waiters.push(resolve);
      socket.write(`${JSON.stringify({ v, op, ...body })}\n`);
    });
  await call("hello", { build });
  return { call, close: () => socket.destroy(), socket };
}

/** The addSession body the CLI sends (stand-in identity digests). */
export function sessionBody(projectId: string, n: number, launchMode: "interactive" | "headless" = "interactive"): Record<string, unknown> {
  return {
    agent: "claude",
    projectId,
    sessionId: `rf-20261124-${n.toString(16).padStart(6, "0")}`,
    selectedAgentImageId: DIGEST,
    sessionAgentGenerationDigest: DIGEST,
    controlPlaneGenerationDigest: DIGEST,
    admissionContractEpoch: 1,
    launchMode,
    name: `live-${n}`,
    command: "claude",
    startedAt: "2026-11-24T10:00:00.000Z",
    vm: { disk: "/nonexistent/agent.img", shares: [] },
  };
}

/** The session entry's readiness probe (answered by the proxy itself): true once the proxy serves the slot's session. */
export async function sessionServed(project: LiveProject, slot: number): Promise<boolean> {
  const socket = await project.egress(slot);
  try {
    socket.write(SESSION_ADMISSION_PROVISIONING_REQUEST);
    let got = "";
    await new Promise<void>((resolve) => {
      socket.on("data", (d: Buffer) => (got += d.toString("latin1")));
      socket.once("close", () => resolve());
      socket.once("end", () => resolve());
    });
    return got.startsWith("HTTP/1.1 200") && got.endsWith("active");
  } finally {
    socket.destroy();
  }
}

/** addSession as the CLI sends it, then the session entry's readiness wait (the proxy registers the file asynchronously). */
export async function addSession(c: LiveClient, project: LiveProject, n: number): Promise<{ slot: number; key: string; ip: string }> {
  const r = await c.call("addSession", sessionBody(project.hash, n));
  if (r.ok !== true) throw new Error(`addSession refused: ${JSON.stringify(r)}`);
  const s = r as unknown as { slot: number; key: string; ip: string };
  await waitForAsync(`the proxy to serve session slot ${s.slot}`, () => sessionServed(project, s.slot));
  return s;
}

// ------------------------------------------------------------ the agent's HTTP

/**
 * `trusted`: the proxy's leaf for the name verified against the project CA.
 * The proxy refuses a denied host inside TLS (a `blocked.invalid` leaf), and
 * answers 403 with `x-runfree-blocked` to a client that goes on anyway (curl -k).
 */
export type Answer = { connect: string; trusted?: boolean; status?: number; headers: Record<string, string>; body: string; closed: boolean };

/** One HTTPS request as the agent makes it: CONNECT, TLS with the project CA, then the request. */
export async function agentRequest(
  project: LiveProject,
  slot: number,
  host: string,
  o: Readonly<{ method?: string; path?: string; headers?: Record<string, string>; body?: string }> = {},
): Promise<Answer> {
  const socket = await project.egress(slot);
  try {
    const connect = await connectThrough(socket, `${host}:443`);
    if (connect.status !== 200) return { connect: connect.head.split("\r\n")[0] ?? "", headers: connect.headers, body: "", closed: socket.destroyed, ...(connect.status === undefined ? {} : { status: connect.status }) };
    socket.resume();
    const secure = tls.connect({ socket, ...(net.isIP(host) === 0 ? { servername: host } : {}), ca: project.caPem, rejectUnauthorized: false });
    secure.on("error", () => {});
    await new Promise<void>((resolve, reject) => {
      secure.once("secureConnect", resolve);
      secure.once("error", reject);
    });
    const trusted = secure.authorized && tls.checkServerIdentity(host, secure.getPeerCertificate()) === undefined;
    const body = o.body ?? "";
    const extra = Object.entries(o.headers ?? {}).map(([k, v]) => `${k}: ${v}\r\n`).join("");
    secure.write(`${o.method ?? "GET"} ${o.path ?? "/"} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\nContent-Length: ${Buffer.byteLength(body)}\r\n${extra}\r\n${body}`);
    const { head, rest } = await readHead(secure);
    const parsed = parseHeaders(head);
    let text = rest.toString("utf8");
    secure.resume();
    await new Promise<void>((resolve) => {
      secure.on("data", (d: Buffer) => (text += d.toString("utf8")));
      secure.once("close", () => resolve());
      secure.once("end", () => resolve());
    });
    secure.destroy();
    return { connect: "HTTP/1.1 200", trusted, headers: parsed.headers, body: text, closed: true, ...(parsed.status === undefined ? {} : { status: parsed.status }) };
  } finally {
    socket.destroy();
  }
}
