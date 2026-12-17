// The proxy VM's network side in projectd (VM runtime spec D28, VM-DL-1..4,
// VM-HS-1, VM-HS-2, VM-MX-5; plan WP2.5).
//
//   proxy VM rf.net ─ guest open 9200 ──────▶ dialer up?  ─ yes ▶ connect(vm/dialer/dialer.sock)
//                   │                                      └ no ─▶ reset, no connect
//                   └ guest open 200000+P ─▶ HostServices (approved P only) ▶ host 127.0.0.1:P
//
// projectd owns one dialer process (DialerClient under `rfconfine run --net
// host`, `dialerProfile`; on macOS under sandbox-exec, seatbelt.ts). When it
// exits, dialer streams fail closed (reset before any connect) until a new one is ready; the supervisor restarts it
// with a backoff and, before it serves, replays the allowlist and the audit
// window the old one had (a fresh dialer starts with an empty allowlist). The
// proxy VM's rf.net mux (WP2.4) takes `muxOptions()`: the approved
// host-service ports read at each OPEN, and the guest-open router below.

import dns from "node:dns";
import fs from "node:fs";
import type { Duplex } from "node:stream";

import { MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";

import { locateVmParts, VM_PART_RFCONFINE, verifyVmParts } from "../assets.ts";
import { dialerProfile } from "../confine.ts";
import type { HostMuxOptions, MuxStream } from "../mux.ts";
import { assertSandboxExec } from "../seatbelt.ts";
import { VM_PARTS_MANIFEST } from "../parts-manifest.generated.ts";
import { attachDialerStream, DialerClient, type DialerStreamConnect, dialerArgs, dialerDnsServers } from "./dialer-process.ts";
import { HostServices } from "./host-services.ts";
import { ensureDialerFolder, type ProjectdPaths, projectdVmFolders } from "./state.ts";

/** First restart delay after a dialer exit; doubles up to the cap. */
export const DIALER_RESTART_MIN_MS = 250;
export const DIALER_RESTART_MAX_MS = 30_000;

export type DialerHandle = Pick<DialerClient, "setAllowed" | "setAudit" | "stop" | "kill" | "exited">;

/** Starts one dialer process; `onExit` fires once when that process ends. */
export type DialerLauncher = Readonly<{
  socketPath: string;
  start(events: Readonly<{ onExit(code: number | null, signal: NodeJS.Signals | null): void; onLog(line: string): void }>): Promise<DialerHandle>;
}>;

export type SupervisorClock = Readonly<{
  now(): number;
  setTimeout(fn: () => void, ms: number): { cancel(): void };
}>;

const DEFAULT_CLOCK: SupervisorClock = Object.freeze({
  now: () => performance.now(),
  setTimeout: (fn: () => void, ms: number) => {
    const t = setTimeout(fn, ms);
    t.unref();
    return { cancel: () => clearTimeout(t) };
  },
});

/** projectd's one dialer: started, restarted after an exit, stopped with the daemon. */
export class DialerSupervisor {
  readonly socketPath: string;
  readonly #launcher: DialerLauncher;
  readonly #log: (line: string) => void;
  readonly #clock: SupervisorClock;
  /** Set only once a started dialer has its allowlist and audit window: dialer streams attach only then. */
  #ready: DialerHandle | undefined;
  #hosts: readonly string[] = [];
  /** Audit end on the monotonic clock; undefined when no window is open. */
  #auditEnd: number | undefined;
  #delay = DIALER_RESTART_MIN_MS;
  #timer: { cancel(): void } | undefined;
  #launching = false;
  #closed = false;
  #starts = 0;

  constructor(launcher: DialerLauncher, log: (line: string) => void, clock: SupervisorClock = DEFAULT_CLOCK) {
    this.#launcher = launcher;
    this.socketPath = launcher.socketPath;
    this.#log = log;
    this.#clock = clock;
  }

  /** True while a dialer serves with the current allowlist. */
  get ready(): boolean {
    return this.#ready !== undefined;
  }

  /** Dialer processes started so far (restarts included). */
  get starts(): number {
    return this.#starts;
  }

  start(): void {
    if (this.#closed || this.#launching || this.#ready !== undefined) return;
    this.#timer?.cancel();
    this.#timer = undefined;
    this.#launching = true;
    void this.#launch();
  }

  async #launch(): Promise<void> {
    this.#starts += 1;
    let handle: DialerHandle | undefined;
    try {
      handle = await this.#launcher.start({
        onExit: (code, signal) => this.#onExit(handle, code, signal),
        onLog: (line) => this.#log(`dialer: ${line}`),
      });
      if (this.#closed) {
        handle.kill();
        return;
      }
      // Replay before it serves: a fresh dialer allows nothing (VM-DL-2).
      if (this.#hosts.length > 0) await handle.setAllowed(this.#hosts);
      if (this.#auditEnd !== undefined) await handle.setAudit(Math.max(0, this.#auditEnd - this.#clock.now()));
      if (this.#closed) {
        handle.kill();
        return;
      }
      if (handle.exited) throw new Error("the dialer exited before it was ready");
      this.#ready = handle;
      this.#delay = DIALER_RESTART_MIN_MS;
      this.#log(`dialer ready: ${this.socketPath}`);
    } catch (error) {
      handle?.kill();
      this.#log(`dialer start failed: ${error instanceof Error ? error.message : String(error)}`);
      this.#scheduleRestart();
    } finally {
      this.#launching = false;
    }
  }

  #onExit(handle: DialerHandle | undefined, code: number | null, signal: NodeJS.Signals | null): void {
    // A dialer that never got ready is retried by #launch's own failure path.
    if (handle === undefined || this.#ready !== handle) return;
    this.#ready = undefined;
    if (this.#closed) return;
    this.#log(`dialer exited (${code ?? signal}); dialer streams are refused until it restarts`);
    this.#scheduleRestart();
  }

  #scheduleRestart(): void {
    if (this.#closed || this.#timer !== undefined) return;
    const delay = this.#delay;
    this.#delay = Math.min(this.#delay * 2, DIALER_RESTART_MAX_MS);
    this.#timer = this.#clock.setTimeout(() => {
      this.#timer = undefined;
      this.start();
    }, delay);
  }

  /** New allowlist (exact names); returns the connections it cut (VM-DL-2). Kept for a restarted dialer. */
  async setAllowed(hosts: readonly string[]): Promise<number> {
    this.#hosts = [...hosts];
    return (await this.#ready?.setAllowed(this.#hosts)) ?? 0;
  }

  /** Audit window: time left, 0 ends it (VM-DL-3). Kept for a restarted dialer. */
  async setAudit(remainingMs: number): Promise<number> {
    this.#auditEnd = remainingMs > 0 ? this.#clock.now() + remainingMs : undefined;
    return (await this.#ready?.setAudit(remainingMs)) ?? 0;
  }

  /** Stops the dialer (stdin closed: it cuts everything and exits) and never restarts it. */
  close(): void {
    this.#closed = true;
    this.#timer?.cancel();
    this.#timer = undefined;
    const handle = this.#ready;
    this.#ready = undefined;
    handle?.stop();
  }
}

export type ProxyNetOptions = Readonly<{
  /** Absent: no dialer could be set up; every dialer stream is refused. */
  dialer?: DialerSupervisor;
  hostServices?: HostServices;
  connectDialer?: DialerStreamConnect;
  log(line: string): void;
}>;

/** What projectd answers on the proxy VM's rf.net: dialer and host-service streams. */
export class ProxyNet {
  readonly dialer: DialerSupervisor | undefined;
  readonly hostServices: HostServices;
  readonly #connectDialer: DialerStreamConnect | undefined;
  readonly #log: (line: string) => void;

  constructor(o: ProxyNetOptions) {
    this.dialer = o.dialer;
    this.hostServices = o.hostServices ?? new HostServices({ onRefused: (port, reason) => o.log(`host-service stream refused: port ${port ?? "-"} ${reason}`) });
    this.#connectDialer = o.connectDialer;
    this.#log = o.log;
  }

  start(): void {
    this.dialer?.start();
  }

  /** For the proxy VM's rf.net `HostMux` (WP2.4). */
  muxOptions(): Pick<HostMuxOptions, "approvedHostServices" | "onOpen"> {
    return { approvedHostServices: this.hostServices.approvedPorts, onOpen: (stream) => this.onGuestOpen(stream) };
  }

  onGuestOpen(stream: Duplex & Pick<MuxStream, "service" | "opener">): void {
    if (stream.service !== MUX_SERVICES.dialer) {
      this.hostServices.onGuestOpen(stream);
      return;
    }
    const dialer = this.dialer;
    if (dialer === undefined || !dialer.ready) {
      // Fail closed: no dialer serving its current allowlist, no connect.
      stream.on("error", () => {});
      stream.destroy();
      this.#log("dialer stream refused: no dialer is ready");
      return;
    }
    attachDialerStream(stream, dialer.socketPath, this.#connectDialer);
  }

  close(): void {
    this.dialer?.close();
    this.hostServices.close();
  }
}

/**
 * The installed runfree binary as the dialer: `<runfree> runtime dialer
 * --socket vm/dialer/dialer.sock --dns-server IP…` under `rfconfine run --net
 * host` (`dialerProfile`). Each start hashes rfconfine against the compiled-in
 * manifest (VM-AST-3), checks `vm/dialer/` (0700, SEC-12) and reads the host's
 * IPv4 DNS servers. A build without VM parts (a dev run from source) cannot
 * start one: each start refuses, and dialer streams stay refused.
 *
 * On macOS the same `dialerProfile` becomes a Seatbelt profile run through
 * `/usr/bin/sandbox-exec` (seatbelt.ts, D41); each start checks that it is
 * the root-owned system binary. A refused start (no sandbox-exec, a path the
 * profile cannot carry) leaves dialer streams refused; the supervisor's next
 * start checks again.
 */
export function defaultDialerLauncher(
  paths: ProjectdPaths,
  execPath: string = process.execPath,
  host: Readonly<{ platform?: NodeJS.Platform; sandboxExec?: () => string; start?: typeof DialerClient.start }> = {},
): DialerLauncher {
  const platform = host.platform ?? process.platform;
  const start = host.start ?? ((o) => DialerClient.start(o));
  return Object.freeze({
    socketPath: paths.dialerSocket,
    async start(events: Parameters<DialerLauncher["start"]>[0]): Promise<DialerHandle> {
      const confineWith = platform === "darwin" ? { sandboxExec: (host.sandboxExec ?? assertSandboxExec)() } : { rfconfine: verifyVmParts(locateVmParts(VM_PARTS_MANIFEST, execPath), [VM_PART_RFCONFINE])[0] as string };
      ensureDialerFolder(paths);
      const servers = dialerDnsServers(dns.getServers());
      if (servers.length === 0) throw new Error("this host has no IPv4 DNS server for the dialer");
      const binary = platform === "darwin" ? fs.realpathSync.native(execPath) : fs.realpathSync(execPath);
      const profile = dialerProfile({ folders: projectdVmFolders(paths), socketDir: paths.dialerDir, runtimePaths: [binary] });
      return start({
        command: [binary, "runtime", "dialer", ...dialerArgs(paths.dialerSocket, servers)],
        socketPath: paths.dialerSocket,
        confine: { ...confineWith, profile },
        onExit: events.onExit,
        onLog: events.onLog,
      });
    },
  });
}
