// The dialer under `rfconfine run --net host`, live (VM runtime spec D28,
// VM-CF-1 dialer note, VM-DL-1, SEC-5, SEC-14; plan WP2.5).
//
//   test ─ DialerClient.start ─spawn─▶ rfconfine run <test pid> --net host --connect-tcp 443 --connect-tcp 53
//                                         └─▶ node --import tsx dialer.harness.ts --socket vm/dialer/dialer.sock --dns-server IP
//   test ─ connect(vm/dialer/dialer.sock) ─ CONNECT example.com:443 ─▶ dialer ─▶ DNS (UDP) ─▶ example.com:443
//
// The negatives run the static probe under the same `dialerProfile`, plus
// only the probe's folder (the dev build lists node and the repo instead of
// the runfree binary; the probe needs neither).

import dns from "node:dns";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { verifyVmParts, VM_PART_RFCONFINE } from "../../../packages/cli/src/vm/assets.ts";
import { type ConfineProfile, dialerProfile } from "../../../packages/cli/src/vm/confine.ts";
import { DialerClient, dialerArgs, dialerDnsServers } from "../../../packages/cli/src/vm/projectd/dialer-process.ts";
import { leftoverFixtureState, PROJECTD_SOCKET, processAlive, REPO_ROOT, runProbeUnder, VmFixture, waitFor } from "./fixture.ts";

const ENOENT = "errno 2";
const EACCES = "errno 13";
const HARNESS = path.join(REPO_ROOT, "tests/runtime/vm/dialer.harness.ts");
const TSX_LOADER = path.join(REPO_ROOT, "node_modules/tsx/dist/loader.mjs");
/** Dev build: node's install folder and the repo stand in for the runfree binary. */
const NODE_HOME = path.dirname(path.dirname(process.execPath));
/** A public name with an A record; the one upstream this file reaches. */
const UPSTREAM = "example.com";

const fixture = VmFixture.create();
let socketDir: string;
let rfconfine: string;
let profile: ConfineProfile;
const standIns: Record<string, { accepted: number }> = {};

beforeAll(async () => {
  [rfconfine] = verifyVmParts(fixture.parts(), [VM_PART_RFCONFINE]) as [string];
  socketDir = path.join(fixture.folders.vmDir, "dialer");
  fs.mkdirSync(socketDir, { mode: 0o700 });
  profile = dialerProfile({ folders: fixture.folders, socketDir, runtimePaths: [NODE_HOME, REPO_ROOT] });
  for (const p of [path.join(fixture.folders.vmDir, PROJECTD_SOCKET), path.join(fixture.folders.proxyDir, "ctl"), path.join(socketDir, "probe-ok")]) {
    standIns[p] = await fixture.listen(p);
  }
});
afterAll(async () => {
  await fixture.dispose();
  expect(leftoverFixtureState()).toEqual([]);
});

const childPids = (pid: number): number[] =>
  fs
    .readdirSync(`/proc/${pid}/task`)
    .flatMap((t) => fs.readFileSync(`/proc/${pid}/task/${t}/children`, "utf8").trim().split(/\s+/))
    .filter(Boolean)
    .map(Number);
const cmdline = (pid: number): string[] => fs.readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0");

const facts = (stdout: string) => Object.fromEntries(stdout.trim().split("\n").map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));

async function connectHead(socketPath: string, authority: string): Promise<string> {
  const socket = net.connect(socketPath);
  socket.on("error", () => {});
  let got = "";
  socket.on("data", (d) => (got += d.toString("latin1")));
  socket.write(`CONNECT ${authority} HTTP/1.1\r\n\r\n`);
  const head = await waitFor(`the dialer's answer to CONNECT ${authority}`, () => (got.includes("\r\n\r\n") ? got.slice(0, got.indexOf("\r\n\r\n")) : socket.destroyed ? `closed: ${got}` : undefined));
  socket.destroy();
  return head;
}

describe("the dialer runs confined with the host network (D28)", () => {
  test("starts under rfconfine, takes its allowlist over stdin, tunnels an allowed name to 443, refuses an unlisted one, exits on stdin close", async () => {
    const socketPath = path.join(socketDir, "dialer.sock");
    const servers = dialerDnsServers(dns.getServers());
    expect(servers.length).toBeGreaterThan(0);
    const logs: string[] = [];
    const exits: (number | null)[] = [];
    const client = await DialerClient.start({
      command: [process.execPath, "--import", TSX_LOADER, HARNESS, ...dialerArgs(socketPath, servers)],
      socketPath,
      confine: { rfconfine, profile },
      readyTimeoutMs: 20_000,
      onLog: (l) => logs.push(l),
      onExit: (code) => exits.push(code),
    });
    // The real default spawn: this process's child is the rfconfine waiter; its one child is the dialer.
    const waiter = childPids(process.pid).find((pid) => cmdline(pid)[0] === rfconfine) ?? 0;
    expect(cmdline(waiter).slice(0, 4)).toEqual([rfconfine, "run", String(process.pid), "--net"]);
    const helper = childPids(waiter)[0] ?? 0;
    expect(helper).toBeGreaterThan(0);
    expect(fs.readlinkSync(`/proc/${helper}/ns/net`)).toBe(fs.readlinkSync("/proc/self/ns/net"));
    expect(fs.readlinkSync(`/proc/${helper}/ns/pid`)).not.toBe(fs.readlinkSync("/proc/self/ns/pid"));
    expect(fs.readlinkSync(`/proc/${helper}/ns/user`)).not.toBe(fs.readlinkSync("/proc/self/ns/user"));
    expect(fs.readFileSync(`/proc/${helper}/environ`, "utf8").split("\0").filter(Boolean).sort()).toEqual(["PATH=/usr/bin:/bin", "TMPDIR=/scratch"]);

    expect((await connectHead(socketPath, `${UPSTREAM}:443`)).split("\r\n")[0]).toMatch(/^HTTP\/1\.1 403/);
    expect(await client.setAllowed([UPSTREAM])).toBe(0);
    expect((await connectHead(socketPath, `${UPSTREAM}:443`)).split("\r\n")[0]).toBe("HTTP/1.1 200 Connection Established");
    expect(await connectHead(socketPath, "other.example.net:443")).toContain("x-runfree-dialer: not-allowed");

    client.stop();
    await waitFor("the dialer to exit on stdin close", () => exits.length > 0);
    expect(exits).toEqual([0]);
    expect(processAlive(helper)).toBe(false);
    expect(fs.existsSync(socketPath)).toBe(false);
    expect(logs.join("\n")).toContain(`"kind":"allow","host":"${UPSTREAM}"`);
  });
});

describe("the CLI's hidden `runtime dialer` subcommand (WP2.5 wiring)", () => {
  // The full CLI entry loads under the profile's empty env (no HOME, no
  // passwd): nothing may read the home folder at import time.
  test("runs the same dialer entry under the dialer profile: ready, takes its allowlist, exits on stdin close", async () => {
    const socketPath = path.join(socketDir, "cli-dialer.sock");
    const exits: (number | null)[] = [];
    const client = await DialerClient.start({
      command: [process.execPath, "--import", TSX_LOADER, path.join(REPO_ROOT, "src/cli.ts"), "runtime", "dialer", ...dialerArgs(socketPath, dialerDnsServers(dns.getServers()))],
      socketPath,
      confine: { rfconfine, profile },
      readyTimeoutMs: 30_000,
      onExit: (code) => exits.push(code),
    });
    expect(fs.lstatSync(socketPath).isSocket()).toBe(true);
    expect(await client.setAllowed([UPSTREAM])).toBe(0);
    expect(await connectHead(socketPath, "other.example.net:443")).toContain("x-runfree-dialer: not-allowed");
    client.stop();
    await waitFor("the CLI dialer to exit on stdin close", () => exits.length > 0);
    expect(exits).toEqual([0]);
    expect(fs.existsSync(socketPath)).toBe(false);
  });
});

describe("what the dialer profile denies (SEC-14, VM-CF-2)", () => {
  // The probe is static: it needs neither node nor the repo.
  const probeProfile = (): ConfineProfile => dialerProfile({ folders: fixture.folders, socketDir, runtimePaths: [] });

  test("TCP connect only to 443 and 53; no TCP bind; no raw, packet, netlink or IPv6 sockets", async () => {
    const server = net.createServer((s) => s.destroy());
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    try {
      const port = (server.address() as net.AddressInfo).port;
      const tcp = facts(runProbeUnder(fixture, probeProfile(), ["tcp", "127.0.0.1", String(port)]).stdout);
      expect(tcp).toEqual({ tcp_socket: "ok", tcp_connect: EACCES });
      expect(facts(runProbeUnder(fixture, probeProfile(), ["tcp-bind", "0"]).stdout).bind).toBe(EACCES);
      const sockets = facts(runProbeUnder(fixture, probeProfile(), ["sockets"]).stdout);
      expect(sockets.inet_stream).toBe("ok");
      for (const k of ["inet_raw", "inet_ping", "inet6", "netlink", "packet", "vsock"]) expect(sockets[k], k).toBe(`errno ${os.constants.errno.EAFNOSUPPORT}`);
    } finally {
      server.close();
    }
  });

  test("cannot reach projectd.sock, the proxy VM's serial sockets or a home secret; its own folder works", () => {
    const home = path.join(fixture.root, "home");
    fs.mkdirSync(path.join(home, ".ssh"), { recursive: true });
    fs.writeFileSync(path.join(home, ".ssh", "id_ed25519"), "key");
    expect(facts(runProbeUnder(fixture, probeProfile(), ["read", path.join(home, ".ssh", "id_ed25519")]).stdout).read).toBe(ENOENT);
    for (const p of [path.join(fixture.folders.vmDir, PROJECTD_SOCKET), path.join(fixture.folders.proxyDir, "ctl")]) {
      expect(facts(runProbeUnder(fixture, probeProfile(), ["connect", p]).stdout).connect, p).toBe(ENOENT);
      expect(standIns[p]?.accepted, p).toBe(0);
    }
    const own = path.join(socketDir, "probe-ok");
    expect(facts(runProbeUnder(fixture, probeProfile(), ["connect", own]).stdout).connect).toBe("ok");
  });

  test("no ptrace, own PID namespace", () => {
    const pt = facts(runProbeUnder(fixture, probeProfile(), ["ptrace"]).stdout);
    expect(pt).toEqual({ ptrace: "errno 1", process_vm_readv: "errno 1" });
    expect(runProbeUnder(fixture, probeProfile(), ["pids"]).stdout.trim()).toBe("pids=[1] self=1");
  });
});
