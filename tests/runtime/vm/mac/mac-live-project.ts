// A live project daemon on macOS (plan phase M, M1): the macOS counterpart
// of ../projectd-live.ts's LiveProject. The real `Projectd` in this process,
// with its real proxy VM through rf-vz (defaultProxyVmDeps on darwin), relay,
// slot allocator, host services, real agent VMs through rf-vz when asked
// (AgentVmLauncher on darwin), and a real dialer process under the
// production Seatbelt profile (`sandbox-exec -p <dialerSeatbeltProfile>`,
// D41) instead of rfconfine:
//
//   test "agent" ─ unix socket pair, tagged as a guest egress stream (8080)
//     ─▶ SessionTable relay ─▶ proxy VM rf.net (rf-vz) ─▶ shipped proxy
//     ─▶ dialer stream 9200 ─▶ projectd ─▶ dialer under sandbox-exec
//     ─▶ local TLS upstream (port 443, loopback peers only; test DNS + route)
//
// What differs from the Linux LiveProject, and why:
//   - parts: a MacVmFixture (the darwin-arm64 parts folder the bundle
//     carries, an APFS clone of it under one short /private/tmp root), not
//     `installParts` of dist/vm-parts;
//   - the test TLS upstream listens on port 443 of the wildcard address and
//     drops every peer but 127.0.0.1: macOS configures no other 127/8
//     address (Linux uses a random 127.77.x.y), the dialer dials port 443
//     only, and macOS lets a non-root process bind a port under 1024 only on
//     the wildcard; a port already taken fails the file with that error;
//   - the dialer: `dialer: "real"` runs the real runfree binary
//     (`runfree runtime dialer`, RUNFREE_VM_MAC_RUNFREE) as projectd does;
//     the test-routing upstream harness (test DNS and routes, flags the
//     release binary does not have) runs as one bundled JavaScript file
//     under node (sandbox-bundle.ts), since the profile allows no fork and
//     tsx forks esbuild.
// Everything else (CA, saved generation, stand-in agent VMs, the egress
// stream) is the Linux helper's, line for line.

import childProcess from "node:child_process";
import dns from "node:dns";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import tls from "node:tls";

import { SESSION_ADMISSION_PROVISIONING_REQUEST } from "@runfree/runtime-contracts/session-admission";
import { MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";

import { AgentVmLauncher, defaultAgentVmDeps } from "../../../../packages/cli/src/vm/agent-vm.ts";
import { dialerProfile } from "../../../../packages/cli/src/vm/confine.ts";
import type { MuxStream } from "../../../../packages/cli/src/vm/mux.ts";
import { Projectd, type ProjectdDeps } from "../../../../packages/cli/src/vm/projectd/daemon.ts";
import { DialerClient, dialerArgs, dialerDnsServers } from "../../../../packages/cli/src/vm/projectd/dialer-process.ts";
import { mintTestProjectCa, publishTestGeneration, type TestPolicy } from "../../../../packages/cli/src/vm/projectd/proxy-authority.test-harness.ts";
import { projectCaPaths } from "../../../../packages/cli/src/vm/projectd/proxy-authority.ts";
import { type DialerLauncher, DialerSupervisor, ProxyNet } from "../../../../packages/cli/src/vm/projectd/proxy-net.ts";
import { defaultProxyVmDeps } from "../../../../packages/cli/src/vm/projectd/proxy-vm.ts";
import { type AgentVmLaunch, defaultSessionTableDeps, SessionTable } from "../../../../packages/cli/src/vm/projectd/sessions.ts";
import { ensureDialerFolder, ensureVmFolder, procStartTime, type ProjectdPaths, projectdPaths, projectdVmFolders } from "../../../../packages/cli/src/vm/projectd/state.ts";
import { assertSandboxExec, SANDBOX_EXEC } from "../../../../packages/cli/src/vm/seatbelt.ts";
import { connectThrough, parseHeaders, readHead } from "../connect-through.ts";
import { waitFor, waitForAsync } from "../fixture.ts";
import { LIVE_BUILD, type LiveClient, type LiveOptions, sessionBody, type StandInAgent } from "../projectd-live.ts";
import { MacVmFixture } from "./mac-fixture.ts";
import { bundleForSandbox, macRunfreeBinary } from "./sandbox-bundle.ts";

export { connectThrough, LIVE_BUILD, liveClient, type LiveClient, sessionBody } from "../projectd-live.ts";

const REPO_ROOT = path.resolve(import.meta.dirname, "../../../..");
const HARNESS = path.join(REPO_ROOT, "tests/runtime/vm/dialer-upstream.harness.ts");
const NODE = fs.realpathSync.native(process.execPath);
/**
 * node reads OpenSSL's system config (/System/Library/OpenSSL/openssl.cnf) at
 * start; the dialer's profile allows no such read, so node under it exits 1.
 * Only this dev stand-in runs node: the release dialer is the Bun-built
 * runfree binary. The test gives node an empty config instead of widening
 * the profile.
 */
const NODE_ARGS = ["--openssl-config=/dev/null"] as const;
/** Dev build: node's install folder and the repo stand in for the runfree binary's runtime (as in dialer-seatbelt). */
const NODE_HOME = path.dirname(path.dirname(NODE));
/** The session table's agent network id (fixed, so tests can name it). */
const NETWORK_ID = "c".repeat(64);

// ------------------------------------------------------------ local TLS upstream

/** A TLS server on 127.0.0.1:443 (the dialer's only port): records SNI and holds connections. */
export class MacTlsUpstream {
  readonly address = "127.0.0.1";
  readonly sni: string[] = [];
  readonly sockets = new Set<net.Socket>();
  accepted = 0;
  readonly #server: tls.Server;

  private constructor(server: tls.Server) {
    this.#server = server;
  }

  static async start(work: string): Promise<MacTlsUpstream> {
    const key = path.join(work, "upstream.key");
    const cert = path.join(work, "upstream.crt");
    childProcess.execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-subj", "/CN=rfvm-upstream.test", "-days", "2"], { stdio: "ignore" });
    const context = tls.createSecureContext({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) });
    let upstream: MacTlsUpstream | undefined;
    const server = tls.createServer({
      SNICallback: (name, cb) => {
        upstream?.sni.push(name);
        cb(null, context);
      },
    });
    server.on("connection", (socket: net.Socket) => {
      if (socket.remoteAddress !== "127.0.0.1" && socket.remoteAddress !== "::ffff:127.0.0.1") {
        socket.destroy();
        return;
      }
      const u = upstream as MacTlsUpstream;
      u.accepted += 1;
      u.sockets.add(socket);
      socket.on("error", () => {});
      socket.once("close", () => u.sockets.delete(socket));
    });
    server.on("tlsClientError", () => {});
    await new Promise<void>((resolve, reject) => {
      server.once("error", (error: NodeJS.ErrnoException) =>
        reject(new Error(`the test TLS upstream cannot listen on port 443 (${error.code ?? error.message}): the dialer only dials port 443; free that port for this run`)),
      );
      // macOS lets a non-root user bind a port below 1024 only on the wildcard
      // address. Peers other than this Mac's loopback are dropped on accept.
      server.listen(443, "0.0.0.0", () => resolve());
    });
    upstream = new MacTlsUpstream(server);
    return upstream;
  }

  close(): void {
    for (const s of this.sockets) s.destroy();
    this.#server.close();
  }
}

// ------------------------------------------------------------ the daemon

/** One project on macOS: a MacVmFixture (parts, image, short root), state folder, CA, saved generation, daemon. */
export class MacLiveProject {
  readonly fixture: MacVmFixture;
  readonly root: string;
  readonly hash = "0a1b2c3d4e5f";
  readonly paths: ProjectdPaths;
  readonly dialerLog: string[] = [];
  /** Live stand-in agent VMs by slot. */
  readonly agents = new Map<number, StandInAgent>();
  daemon: Projectd | undefined;
  #prepared = false;
  #egressServer: net.Server | undefined;
  #egressPath = "";
  #nextOpen: ((socket: net.Socket) => void)[] = [];

  constructor() {
    this.fixture = MacVmFixture.create();
    this.root = this.fixture.root;
    this.paths = projectdPaths(this.hash, { XDG_STATE_HOME: path.join(this.root, "s") });
  }

  /** The install prefix's `bin/runfree` (its parts beside it). */
  get execPath(): string {
    return this.fixture.execPath;
  }

  /** The fixture's agent test image (a clone on the state folder's volume). */
  get imagePath(): string {
    return this.fixture.imagePath;
  }

  get caPem(): Buffer {
    return fs.readFileSync(projectCaPaths(this.paths.stateDir).cert);
  }

  /** `mintCa: false`: no test CA; the test creates the project CA with the production code (spec D37). */
  prepare(policy: TestPolicy, o: Readonly<{ mintCa?: boolean }> = {}): void {
    ensureVmFolder(this.paths);
    if (o.mintCa !== false) mintTestProjectCa(this.paths.stateDir);
    publishTestGeneration(this.paths.stateDir, policy);
    this.#prepared = true;
  }

  /** The dialer launcher: the real `DialerClient` under sandbox-exec and `dialerProfile`, running the upstream harness (or the real entry). */
  #dialerLauncher(o: LiveOptions): DialerLauncher {
    assertSandboxExec();
    const paths = this.paths;
    const testArgs = [
      ...Object.entries(o.dns ?? {}).flatMap(([n, ip]) => ["--test-dns", `${n}=${ip}`]),
      ...Object.entries(o.routes ?? {}).flatMap(([ip, to]) => ["--test-route", `${ip}=${to}`]),
    ];
    const log = this.dialerLog;
    // The stand-in as plain JavaScript (sandbox-bundle.ts); its folder is the profile's runtime path.
    const bundleDir = path.join(this.root, "dialer-js");
    return {
      socketPath: paths.dialerSocket,
      start: (events) => {
        ensureDialerFolder(paths);
        const command =
          o.dialer === "real"
            ? [macRunfreeBinary(), "runtime", "dialer", ...dialerArgs(paths.dialerSocket, dialerDnsServers(dns.getServers()))]
            : [NODE, ...NODE_ARGS, bundleForSandbox(HARNESS, bundleDir), ...testArgs, ...dialerArgs(paths.dialerSocket, ["127.0.0.53"])];
        return DialerClient.start({
          command,
          socketPath: paths.dialerSocket,
          confine: { sandboxExec: SANDBOX_EXEC, profile: dialerProfile({ folders: projectdVmFolders(paths), socketDir: paths.dialerDir, runtimePaths: o.dialer === "real" ? [macRunfreeBinary()] : [NODE_HOME, bundleDir] }) },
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
    if (!this.#prepared) this.prepare(o.policy);
    const uid = process.getuid?.() ?? 0;
    const paths = this.paths;
    const agents = this.agents;
    const manifest = this.fixture.manifestWithProxyBuild;
    const execPath = this.execPath;
    const deps: ProjectdDeps = {
      pid: process.pid,
      owner: { uid },
      // Test-only: the daemon runs in this process, not under `rf-vz lock` (lock.test.ts and daemon.vm-mac.test.ts cover the lock).
      holdsLock: () => true,
      startTime: (pid) => procStartTime(pid),
      randomHex: () => Math.floor(Math.random() * 0xffffff).toString(16),
      proxyNet: (log) => new ProxyNet({ dialer: new DialerSupervisor(this.#dialerLauncher(o), log), log }),
      proxyVm: (log, children) => defaultProxyVmDeps({ paths, uid, children, log, execPath, manifest }),
      ...(o.eventLogCap === undefined ? {} : { proxyEventLogCap: o.eventLogCap }),
      forwardHostPortRefusal: o.forwardHostPortRefusal ?? (() => undefined),
      sessions: (log, _net, proxy, children) => {
        if (proxy === undefined) throw new Error("no session proxy");
        if (o.realAgents) {
          const launcher = new AgentVmLauncher(defaultAgentVmDeps({ paths, uid, children, log, execPath, manifest }));
          return new SessionTable({
            ...defaultSessionTableDeps({ proxy, launchAgentVm: (launch) => launcher.launch(launch) }, log, this.hash),
            networkId: NETWORK_ID,
          });
        }
        return new SessionTable({
          ...defaultSessionTableDeps(
            {
              proxy,
              // Stand-in agent VM: keeps the slot's relay handler.
              launchAgentVm: async (launch: AgentVmLaunch) => {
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
    this.daemon = await Projectd.start({ paths, build: LIVE_BUILD, idleMs: 60 * 60_000, platform: "darwin", partsProxyBuild: manifest.proxyBuild ?? null }, deps);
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

  /** Kills what still names the root and removes it (MacVmFixture.dispose). */
  dispose(): void {
    this.fixture.dispose();
  }
}

// ------------------------------------------------------------ the agent's side (projectd-live.ts, for MacLiveProject)

/** The session entry's readiness probe (answered by the proxy itself): true once the proxy serves the slot's session. */
export async function sessionServed(project: MacLiveProject, slot: number): Promise<boolean> {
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

/** addSession as the CLI sends it, then the session entry's readiness wait. */
export async function addSession(c: LiveClient, project: MacLiveProject, n: number): Promise<{ slot: number; key: string; ip: string }> {
  const r = await c.call("addSession", sessionBody(project.hash, n));
  if (r.ok !== true) throw new Error(`addSession refused: ${JSON.stringify(r)}`);
  const s = r as unknown as { slot: number; key: string; ip: string };
  await waitForAsync(`the proxy to serve session slot ${s.slot}`, () => sessionServed(project, s.slot));
  return s;
}

export type Answer = { connect: string; trusted?: boolean; status?: number; headers: Record<string, string>; body: string; closed: boolean };

/** One HTTPS request as the agent makes it: CONNECT, TLS with the project CA, then the request. */
export async function agentRequest(
  project: MacLiveProject,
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
    const peer = secure.getPeerCertificate();
    const trusted = secure.authorized && tls.checkServerIdentity(host, peer) === undefined;
    // Say why, so a failed `trusted: true` names its cause (a clock, a wrong CA, a wrong name).
    if (!trusted) console.error(`agentRequest ${host}: untrusted: ${String(secure.authorizationError ?? tls.checkServerIdentity(host, peer)?.message)}; subject ${JSON.stringify(peer.subject)} issuer ${JSON.stringify(peer.issuer)} valid ${peer.valid_from} to ${peer.valid_to}; host clock ${new Date().toUTCString()}`);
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
