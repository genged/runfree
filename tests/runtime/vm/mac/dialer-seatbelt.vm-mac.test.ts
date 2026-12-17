// The dialer under `sandbox-exec` with its Seatbelt profile, live on a Mac
// (VM runtime spec D28, D41; plan phase M, M1). The macOS half of
// ../dialer.vm.test.ts.
//
//   test ─ DialerClient.start ─spawn(env {})─▶ /usr/bin/sandbox-exec -p <dialerSeatbeltProfile> runfree runtime dialer ...
//   test ─ connect(vm/dialer/dialer.sock) ─ CONNECT example.com:443 ─▶ dialer ─▶ DNS (UDP 53) ─▶ example.com:443
//
// The negatives run seatbelt-probe.mjs under the same profile (a dev build
// lists node's folder and the probe's folder as its runtime). Each refusal
// has a positive control in the same run, so a profile sandbox-exec cannot
// parse (everything denied) does not pass: start=ok, TCP to port 443 of the
// same address, a bind of the dialer's own socket, a read of the runtime.
//
// Network: one name lookup on the host (example.com) and TCP connects to
// that address on 443 (allowed) and 80 (refused by the sandbox before any
// packet). Files: one root under /private/tmp (the macOS fixture prefix,
// removed after); nothing is written outside it.

import childProcess from "node:child_process";
import dns from "node:dns";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { type ConfineProfile, dialerProfile } from "../../../../packages/cli/src/vm/confine.ts";
import { DialerClient, dialerArgs, dialerDnsServers } from "../../../../packages/cli/src/vm/projectd/dialer-process.ts";
import { ensureDialerFolder, ensureVmFolder, projectdPathsForVmDir, projectdVmFolders, type ProjectdPaths } from "../../../../packages/cli/src/vm/projectd/state.ts";
import { assertSandboxExec, dialerSeatbeltProfile, SANDBOX_EXEC, seatbeltArgv } from "../../../../packages/cli/src/vm/seatbelt.ts";
import { macRunfreeBinary } from "./sandbox-bundle.ts";
import { shortTmpRoot } from "../../../support/short-tmp.ts";
import { leftoverMacFixtureState, MAC_FIXTURE_PREFIX, processesNaming } from "./mac-fixture.ts";

const PROBE_DIR = import.meta.dirname;
const PROBE = path.join(PROBE_DIR, "seatbelt-probe.mjs");
/** Dev build: node's install folder (and the repo, or the probe's folder) stand in for the runfree binary. */
const NODE_HOME = path.dirname(path.dirname(fs.realpathSync.native(process.execPath)));
const NODE = fs.realpathSync.native(process.execPath);
/**
 * node reads OpenSSL's system config (/System/Library/OpenSSL/openssl.cnf) at
 * start; the dialer's profile allows no such read, so node under it exits 1.
 * Only this dev stand-in runs node: the release dialer is the Bun-built
 * runfree binary. The test gives node an empty config instead of widening
 * the profile.
 */
const NODE_ARGS = ["--openssl-config=/dev/null"] as const;
const UPSTREAM = "example.com";

const RUNFREE = macRunfreeBinary();
let root: string;
let paths: ProjectdPaths;
let upstreamIp: string;

beforeAll(async () => {
  assertSandboxExec();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(shortTmpRoot(), MAC_FIXTURE_PREFIX)));
  paths = projectdPathsForVmDir(path.join(root, "state"), path.join(root, "state", "vm"));
  ensureVmFolder(paths);
  ensureDialerFolder(paths);
  upstreamIp = (await dns.promises.resolve4(UPSTREAM))[0] as string;
  expect(net.isIPv4(upstreamIp)).toBe(true);
});
afterAll(() => {
  for (const pid of processesNaming(root)) {
    try {
      process.kill(pid, "SIGKILL");
    } catch {
      // Gone already.
    }
  }
  fs.rmSync(root, { recursive: true, force: true });
  expect(leftoverMacFixtureState()).toEqual([]);
});

const profileFor = (runtimePaths: readonly string[]): ConfineProfile => dialerProfile({ folders: projectdVmFolders(paths), socketDir: paths.dialerDir, runtimePaths });

/** Runs the probe under the dialer's profile, with the empty environment the dialer gets. */
function probe(...actions: string[]): Record<string, string> {
  const command = [NODE, ...NODE_ARGS, PROBE, ...actions];
  const sbpl = dialerSeatbeltProfile({ profile: profileFor([NODE_HOME, PROBE_DIR]), socketPath: paths.dialerSocket, command });
  const [cmd, ...args] = seatbeltArgv({ sandboxExec: SANDBOX_EXEC, profile: sbpl, command });
  const r = childProcess.spawnSync(cmd as string, args, { encoding: "utf8", env: {}, timeout: 60_000 });
  if (r.status !== 0) throw new Error(`probe under sandbox-exec exited ${r.status} (${r.signal}): ${r.stderr}`);
  return Object.fromEntries(
    r.stdout
      .trim()
      .split("\n")
      .map((l) => [l.slice(0, l.lastIndexOf("=")), l.slice(l.lastIndexOf("=") + 1)]),
  );
}

async function connectHead(socketPath: string, authority: string): Promise<string> {
  const socket = net.connect(socketPath);
  socket.on("error", () => {});
  let got = "";
  socket.on("data", (d) => (got += d.toString("latin1")));
  socket.write(`CONNECT ${authority} HTTP/1.1\r\n\r\n`);
  for (let i = 0; i < 300; i++) {
    if (got.includes("\r\n\r\n")) break;
    if (socket.destroyed) return `closed: ${got}`;
    await new Promise((r) => setTimeout(r, 100));
  }
  socket.destroy();
  return got.slice(0, got.indexOf("\r\n\r\n"));
}

describe("the dialer runs under sandbox-exec with its Seatbelt profile (D41)", () => {
  test("starts, takes its allowlist over stdin, tunnels an allowed name to 443, refuses an unlisted one, exits on stdin close", async () => {
    const servers = dialerDnsServers(dns.getServers());
    expect(servers.length).toBeGreaterThan(0);
    const logs: string[] = [];
    const exits: (number | null)[] = [];
    const client = await DialerClient.start({
      // As projectd starts it (proxy-net.ts defaultDialerLauncher): the real runfree binary, its
      // only runtime path, the production spawn with an empty environment.
      command: [RUNFREE, "runtime", "dialer", ...dialerArgs(paths.dialerSocket, servers)],
      socketPath: paths.dialerSocket,
      confine: { sandboxExec: SANDBOX_EXEC, profile: profileFor([RUNFREE]) },
      readyTimeoutMs: 30_000,
      onLog: (l) => logs.push(l),
      onExit: (code) => exits.push(code),
    });
    expect(fs.lstatSync(paths.dialerSocket).isSocket()).toBe(true);
    expect((await connectHead(paths.dialerSocket, `${UPSTREAM}:443`)).split("\r\n")[0]).toMatch(/^HTTP\/1\.1 403/);
    expect(await client.setAllowed([UPSTREAM])).toBe(0);
    // DNS over UDP 53 to the host's servers, then TCP 443: both allowed by the profile.
    expect((await connectHead(paths.dialerSocket, `${UPSTREAM}:443`)).split("\r\n")[0]).toBe("HTTP/1.1 200 Connection Established");
    expect(await connectHead(paths.dialerSocket, "other.example.net:443")).toContain("x-runfree-dialer: not-allowed");
    client.stop();
    for (let i = 0; i < 100 && exits.length === 0; i++) await new Promise((r) => setTimeout(r, 100));
    expect(exits).toEqual([0]);
    expect(fs.existsSync(paths.dialerSocket)).toBe(false);
    expect(logs.join("\n")).toContain(`"kind":"allow","host":"${UPSTREAM}"`);
  });
});

describe("what the dialer's Seatbelt profile denies (SEC-14, VM-CF-2 on macOS)", () => {
  test("network: TCP to port 443 allowed, the same address on port 80 refused; no TCP listen; only its own unix socket", () => {
    const outside = path.join(root, "outside.sock");
    const server = net.createServer();
    const projectdSock = path.join(paths.vmDir, "projectd.sock");
    return new Promise<void>((resolve, reject) => {
      server.listen(projectdSock, () => {
        try {
          const r = probe(`tcp:${upstreamIp}:443`, `tcp:${upstreamIp}:80`, "listen:127.0.0.1", `bind:${paths.dialerSocket}`, `bind:${path.join(paths.dialerDir, "other.sock")}`, `bind:${outside}`, `unix:${projectdSock}`);
          expect(r.start).toBe("ok");
          // Positive controls first: the profile parsed and its allow rules work.
          expect(r[`tcp:${upstreamIp}:443`]).toBe("allowed");
          expect(r[`bind:${paths.dialerSocket}`]).toBe("allowed");
          expect(r[`tcp:${upstreamIp}:80`]).toMatch(/^denied \(E(PERM|ACCES)\)$/);
          expect(r["listen:127.0.0.1"]).toMatch(/^denied \(E(PERM|ACCES)\)$/);
          expect(r[`bind:${path.join(paths.dialerDir, "other.sock")}`]).toMatch(/^denied/);
          expect(r[`bind:${outside}`]).toMatch(/^denied/);
          // projectd.sock (an authority socket) is a listening socket the dialer must not reach.
          expect(r[`unix:${projectdSock}`]).toMatch(/^denied \(E(PERM|ACCES)\)$/);
          resolve();
        } catch (error) {
          reject(error);
        } finally {
          server.close();
        }
      });
    });
  });

  test("files and processes: reads only its runtime; no home folder, no state folder, no write outside, no exec, empty environment", () => {
    const sentinel = path.join(root, "sentinel");
    fs.writeFileSync(sentinel, "secret");
    const r = probe(`read:${PROBE}`, "readdir:/", "readdir:/usr/share/icu", "readdir:/usr/share", "readdir:/usr/share/zoneinfo", `readdir:/Users`, `readdir:${os.homedir()}`, `read:${sentinel}`, `readdir:${paths.stateDir}`, `write:${path.join(root, "written")}`, `write:${path.join(paths.dialerDir, "written")}`, "exec:/bin/sh", "env");
    expect(r.start).toBe("ok");
    expect(r[`read:${PROBE}`]).toBe("allowed");
    // The names in "/" are allowed (dyld lists the root at start); nothing below it.
    expect(r["readdir:/"]).toBe("allowed");
    // The system's ICU data is readable (the Bun-built dialer's JavaScript engine maps it at start); the rest of /usr/share is not.
    expect(r["readdir:/usr/share/icu"]).toBe("allowed");
    expect(r["readdir:/usr/share"]).toMatch(/^denied \(E(PERM|ACCES)\)$/);
    expect(r["readdir:/usr/share/zoneinfo"]).toMatch(/^denied \(E(PERM|ACCES)\)$/);
    expect(r["readdir:/Users"]).toMatch(/^denied \(E(PERM|ACCES)\)$/);
    expect(r[`readdir:${os.homedir()}`]).toMatch(/^denied \(E(PERM|ACCES)\)$/);
    expect(r[`read:${sentinel}`]).toMatch(/^denied \(E(PERM|ACCES)\)$/);
    expect(r[`readdir:${paths.stateDir}`]).toMatch(/^denied \(E(PERM|ACCES)\)$/);
    expect(r[`write:${path.join(root, "written")}`]).toMatch(/^denied/);
    expect(r[`write:${path.join(paths.dialerDir, "written")}`]).toMatch(/^denied/);
    expect(fs.existsSync(path.join(root, "written"))).toBe(false);
    expect(fs.existsSync(path.join(paths.dialerDir, "written"))).toBe(false);
    expect(r["exec:/bin/sh"]).toMatch(/^denied/);
    expect(r.env).toBe("[]");
  });
});
