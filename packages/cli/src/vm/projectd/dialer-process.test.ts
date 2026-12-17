import type { ChildProcess } from "node:child_process";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { Duplex, PassThrough } from "node:stream";

import { afterEach, describe, expect, test } from "vitest";

import { MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";

import { type ConfineProfile, dialerProfile, type VmFolders } from "../confine.ts";
import { dialerSeatbeltProfile } from "../seatbelt.ts";
import type { DialerDeps } from "./dialer.ts";
import {
  attachDialerStream,
  DialerClient,
  checkedOwnAddresses,
  dialerArgs,
  dialerDnsServers,
  parseDialerArgs,
  parseDialerRequest,
  parseFibTrieLocal,
  realDialerDeps,
  runDialerProcess,
} from "./dialer-process.ts";

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const c of cleanups.splice(0).reverse()) c();
});

function tempFolder(mode = 0o700): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rf-dialer-"));
  fs.chmodSync(dir, mode);
  cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** A project's folders with a 0700 dialer folder at `vm/dialer`, and the dialer's checked profile. */
function dialerFolders(): { folders: VmFolders; socketDir: string; profile: ConfineProfile } {
  const root = tempFolder();
  const folders: VmFolders = { stateDir: path.join(root, "state"), vmDir: path.join(root, "state", "vm"), proxyDir: path.join(root, "state", "vm", "proxy") };
  const socketDir = path.join(folders.vmDir, "dialer");
  fs.mkdirSync(socketDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(socketDir, 0o700);
  return { folders, socketDir, profile: dialerProfile({ folders, socketDir, runtimePaths: ["/opt/runfree/runfree"] }) };
}

const RFCONFINE = "/opt/runfree/rfconfine";

/** Real sockets; the name resolves to a public-looking address that the fake connect maps to a local server. */
function smokeDeps(localPort: number, lookups: string[]): DialerDeps {
  return {
    resolve4: async (host) => {
      lookups.push(host);
      return [{ address: "93.184.216.34", ttl: 30 }];
    },
    connect: (ip, port) => {
      expect([ip, port]).toEqual(["93.184.216.34", 443]);
      return net.connect({ host: "127.0.0.1", port: localPort });
    },
    ownAddresses: () => new Set(),
    clock: {
      now: () => performance.now(),
      wallNow: () => Date.now(),
      setTimeout: (fn, ms) => {
        const t = setTimeout(fn, ms);
        return { cancel: () => clearTimeout(t) };
      },
    },
  };
}

/** A ChildProcess stand-in running `runDialerProcess` in this process. */
function inProcessChild(socketPath: string, deps: DialerDeps): ChildProcess {
  const stdin = new PassThrough();
  const stdout = new PassThrough();
  const stderr = new PassThrough();
  const child = Object.assign(new EventEmitter(), { stdin, stdout, stderr, kill: () => stdin.end() });
  void runDialerProcess(socketPath, { stdin, stdout, stderr }, deps).then(
    (code) => child.emit("exit", code, null),
    (error: Error) => {
      stdout.write(`${JSON.stringify({ ok: false, message: error.message })}\n`);
      child.emit("exit", 1, null);
    },
  );
  return child as unknown as ChildProcess;
}

async function connectThroughDialer(socketPath: string, authority: string): Promise<{ socket: net.Socket; head: string; next: () => Promise<string> }> {
  const socket = net.connect(socketPath);
  socket.on("error", () => {});
  const chunks: string[] = [];
  socket.on("data", (d) => chunks.push(d.toString("latin1")));
  socket.write(`CONNECT ${authority} HTTP/1.1\r\n\r\n`);
  const wait = async (pred: () => boolean) => {
    const start = Date.now();
    while (!pred() && Date.now() - start < 2_000) await new Promise((r) => setTimeout(r, 5));
  };
  await wait(() => chunks.join("").includes("\r\n\r\n") || socket.destroyed);
  const all = chunks.join("");
  const head = all.slice(0, all.indexOf("\r\n\r\n"));
  chunks.splice(0, chunks.length, all.slice(head.length + 4));
  return {
    socket,
    head,
    next: async () => {
      await wait(() => chunks.join("") !== "" || socket.destroyed);
      return chunks.splice(0).join("");
    },
  };
}

describe("dialer process: live smoke over a real unix socket", () => {
  test("control over stdin; allowed host tunnels to a local server; removal cuts it; unlisted refused before DNS", async () => {
    const server = net.createServer((s) => s.on("data", (d) => s.write(`echo:${d.toString()}`)).on("error", () => {}));
    cleanups.push(() => server.close());
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const lookups: string[] = [];
    const { socketDir, profile } = dialerFolders();
    const socketPath = path.join(socketDir, "dialer.sock");
    const exits: Array<number | null> = [];
    const spawned: string[][] = [];
    const cwds: Array<string | undefined> = [];
    const client = await DialerClient.start({
      command: ["/opt/runfree/runfree", "runtime", "dialer", ...dialerArgs(socketPath, ["192.0.2.53"])],
      socketPath,
      confine: { rfconfine: RFCONFINE, profile, parentPid: 4242 },
      spawn: (cmd, args, cwd) => {
        spawned.push([cmd, ...args]);
        cwds.push(cwd);
        return inProcessChild(socketPath, smokeDeps((server.address() as net.AddressInfo).port, lookups));
      },
      onExit: (code) => exits.push(code),
    });
    // Spawned under rfconfine with the host network (D28), never bare.
    const argv = spawned[0] as string[];
    // No working folder is set on Linux: only the macOS profile needs one.
    expect(cwds).toEqual([undefined]);
    expect(argv.slice(0, 9)).toEqual([RFCONFINE, "run", "4242", "--net", "host", "--connect-tcp", "443", "--connect-tcp", "53"]);
    expect(argv.slice(argv.indexOf("--"))).toEqual(["--", "/opt/runfree/runfree", "runtime", "dialer", "--socket", socketPath, "--dns-server", "192.0.2.53"]);

    // Empty allowlist until projectd sends one.
    const early = await connectThroughDialer(socketPath, "api.example.com:443");
    expect(early.head).toMatch(/^HTTP\/1\.1 403/);
    expect(lookups).toEqual([]);

    expect(await client.setAllowed(["api.example.com"])).toBe(0);
    const tunnel = await connectThroughDialer(socketPath, "api.example.com:443");
    expect(tunnel.head).toBe("HTTP/1.1 200 Connection Established");
    tunnel.socket.write("hi");
    expect(await tunnel.next()).toBe("echo:hi");

    expect(await client.setAllowed([])).toBe(1);
    await tunnel.next();
    expect(tunnel.socket.destroyed || tunnel.socket.readableEnded).toBe(true);

    const denied = await connectThroughDialer(socketPath, "other.example.com:443");
    expect(denied.head).toContain("x-runfree-dialer: not-allowed");
    expect(lookups).toEqual(["api.example.com"]);

    await expect(client.setAllowed(["1.2.3.4"])).rejects.toThrow(/refused/);
    expect(await client.setAudit(0)).toBe(0);

    client.stop();
    const start = Date.now();
    while (exits.length === 0 && Date.now() - start < 2_000) await new Promise((r) => setTimeout(r, 5));
    expect(exits).toEqual([0]);
    expect(fs.existsSync(socketPath)).toBe(false);
    await expect(client.setAllowed([])).rejects.toThrow(/not running/);
  });
});

describe("dialer process: start refusals", () => {
  test("refuses a socket folder that is not 0700", async () => {
    const socketPath = path.join(tempFolder(0o755), "dialer.sock");
    await expect(runDialerProcess(socketPath, { stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough() }, smokeDeps(1, []))).rejects.toThrow(/0700/);
    expect(fs.existsSync(socketPath)).toBe(false);
  });

  test("refuses to replace a non-socket at the socket path", async () => {
    const socketPath = path.join(tempFolder(), "dialer.sock");
    fs.writeFileSync(socketPath, "keep");
    await expect(runDialerProcess(socketPath, { stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough() }, smokeDeps(1, []))).rejects.toThrow(/non-socket/);
    expect(fs.readFileSync(socketPath, "utf8")).toBe("keep");
  });

  test("replaces a leftover socket inode from a crashed dialer", async () => {
    const socketPath = path.join(tempFolder(), "dialer.sock");
    // A socket inode nobody listens on: link a live one, then close the original.
    const stale = net.createServer();
    const original = `${socketPath}.orig`;
    await new Promise<void>((r) => stale.listen(original, r));
    fs.linkSync(original, socketPath);
    await new Promise<void>((r) => stale.close(() => r()));
    expect(fs.lstatSync(socketPath).isSocket()).toBe(true);
    const stdin = new PassThrough();
    const stdout = new PassThrough();
    const done = runDialerProcess(socketPath, { stdin, stdout, stderr: new PassThrough() }, smokeDeps(1, []));
    const first = await new Promise<string>((r) => stdout.once("data", (d) => r(d.toString())));
    expect(JSON.parse(first)).toEqual({ ok: true });
    stdin.end();
    expect(await done).toBe(0);
  });

  test("the client refuses a relative command and a dialer that never reports ready", async () => {
    const { profile } = dialerFolders();
    const confine = { rfconfine: RFCONFINE, profile };
    await expect(DialerClient.start({ command: ["runfree"], socketPath: "/x", confine })).rejects.toThrow(/absolute/);
    let killed = false;
    const silent = Object.assign(new EventEmitter(), { stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough(), kill: () => (killed = true) });
    await expect(DialerClient.start({ command: ["/runfree"], socketPath: "/x", confine, readyTimeoutMs: 20, spawn: () => silent as unknown as ChildProcess })).rejects.toThrow(/not ready/);
    expect(killed).toBe(true);
  });

  test("the client refuses any profile but the dialer's before spawning", async () => {
    const { profile } = dialerFolders();
    let spawns = 0;
    const spawn = () => {
      spawns += 1;
      return new EventEmitter() as unknown as ChildProcess;
    };
    for (const bad of [
      { ...profile, net: "none" as const },
      { ro: profile.ro, rw: profile.rw, dev: profile.dev, shares: [] },
      { ...profile, helper: "qemu" as const },
    ] as ConfineProfile[]) {
      await expect(DialerClient.start({ command: ["/runfree"], socketPath: "/x", confine: { rfconfine: RFCONFINE, profile: bad }, spawn })).rejects.toThrow(/dialer profile|only the dialer/);
    }
    expect(spawns).toBe(0);
  });
});

describe("dialer process arguments and host facts (confined: no resolv.conf, no netlink)", () => {
  test("dialerArgs round-trips through parseDialerArgs", () => {
    expect(parseDialerArgs(dialerArgs("/s/dialer.sock", ["10.0.0.2", "1.1.1.1"]))).toEqual({ socketPath: "/s/dialer.sock", dnsServers: ["10.0.0.2", "1.1.1.1"] });
  });

  test.each([
    [[]],
    [["--socket"]],
    [["--socket", "/a", "--socket", "/b"]],
    [["--socket", "/a", "--dns-server", "::1"]],
    [["--socket", "/a", "--dns-server", "1.1.1.1:5353"]],
    [["--socket", "/a", "--dns", "1.1.1.1"]],
  ])("parseDialerArgs refuses %j", (args) => {
    expect(() => parseDialerArgs(args)).toThrow();
  });

  test("the dialer starts only with IPv4 DNS servers", () => {
    expect(() => realDialerDeps({ dnsServers: [] })).toThrow(/IPv4 DNS servers/);
    expect(() => realDialerDeps({ dnsServers: ["::1"] })).toThrow(/IPv4 DNS servers/);
    expect(() => realDialerDeps({ dnsServers: ["127.0.0.53"] })).not.toThrow();
    expect(dialerDnsServers(["127.0.0.53", "::1", "[fe80::1%eth0]:53", "10.0.0.2:5353", "1.1.1.1"])).toEqual(["127.0.0.53", "1.1.1.1"]);
  });

  test("own addresses come from /proc/net/fib_trie LOCAL /32 leaves only", () => {
    const trie = [
      "Main:",
      "  +-- 0.0.0.0/0 3 0 5",
      "     |-- 0.0.0.0",
      "        /0 universe UNICAST",
      "     +-- 10.42.0.0/26 2 0 2",
      "        |-- 10.42.0.0",
      "           /16 link UNICAST",
      "        |-- 10.42.0.42",
      "           /32 host LOCAL",
      "     |-- 10.42.255.255",
      "        /32 link BROADCAST",
      "     |-- 192.0.2.7",
      "        /24 link UNICAST",
      "        /32 host LOCAL",
      "     +-- 127.0.0.0/8 2 0 2",
      "        /32 host LOCAL",
      "Local:",
      "     |-- 10.42.0.42",
      "        /32 host LOCAL",
      "",
    ].join("\n");
    expect([...parseFibTrieLocal(trie)].sort()).toEqual(["10.42.0.42", "192.0.2.7"]);
    // Fails closed: no loopback found means the format was not understood.
    expect(() => checkedOwnAddresses(parseFibTrieLocal(trie))).toThrow(/own addresses/);
    expect(() => checkedOwnAddresses(parseFibTrieLocal("garbage"))).toThrow(/own addresses/);
  });

  test.runIf(process.platform === "linux")("on this host, the fib_trie view holds the interface addresses", () => {
    const fromTrie = checkedOwnAddresses(parseFibTrieLocal(fs.readFileSync("/proc/net/fib_trie", "utf8")));
    for (const list of Object.values(os.networkInterfaces())) for (const i of list ?? []) if (i.family === "IPv4") expect(fromTrie.has(i.address), i.address).toBe(true);
  });
});

describe("dialer control requests", () => {
  test.each([
    ['{"op":"setAllowed","hosts":"a.example.com"}'],
    ['{"op":"setAllowed","hosts":[1]}'],
    ['{"op":"setAudit","remainingMs":"5"}'],
    ['{"op":"connect"}'],
    ["[]"],
  ])("refuses %s", (line) => {
    expect(() => parseDialerRequest(line)).toThrow();
  });
});

describe("attachDialerStream", () => {
  test("only a guest-opened dialer stream is joined to the dialer socket", () => {
    const connects: string[] = [];
    const connect = (p: string) => {
      connects.push(p);
      return new PassThrough() as unknown as Duplex;
    };
    for (const [service, opener] of [
      [MUX_SERVICES.egress, "guest"],
      [MUX_SERVICES.dialer, "host"],
      [MUX_SERVICES.control, "guest"],
    ] as const) {
      const stream = Object.assign(new PassThrough(), { service, opener });
      expect(attachDialerStream(stream, "/vm/proxy/dialer.sock", connect)).toBe(false);
      expect(stream.destroyed).toBe(true);
    }
    expect(connects).toEqual([]);
    const ok = Object.assign(new PassThrough(), { service: MUX_SERVICES.dialer, opener: "guest" as const });
    expect(attachDialerStream(ok, "/vm/proxy/dialer.sock", connect)).toBe(true);
    expect(connects).toEqual(["/vm/proxy/dialer.sock"]);
  });
});

describe("the dialer on macOS: sandbox-exec with the Seatbelt profile (D41)", () => {
  test("spawns sandbox-exec -p <profile built from dialerProfile> <dialer argv> in the working folder \"/\", never bare and never rfconfine", async () => {
    const { socketDir, profile } = dialerFolders();
    const socketPath = path.join(socketDir, "dialer.sock");
    const spawned: string[][] = [];
    const cwds: Array<string | undefined> = [];
    const command = ["/opt/runfree/runfree", "runtime", "dialer", ...dialerArgs(socketPath, ["192.0.2.53"])];
    const client = await DialerClient.start({
      command,
      socketPath,
      confine: { sandboxExec: "/usr/bin/sandbox-exec", profile },
      spawn: (cmd, args, cwd) => {
        spawned.push([cmd, ...args]);
        cwds.push(cwd);
        return inProcessChild(socketPath, smokeDeps(1, []));
      },
    });
    const argv = spawned[0] as string[];
    // The Bun runtime opens its working folder at start; "/" is the one folder the profile lets it list, not projectd's own.
    expect(cwds).toEqual(["/"]);
    expect(argv.slice(0, 2)).toEqual(["/usr/bin/sandbox-exec", "-p"]);
    expect(argv[2]).toBe(dialerSeatbeltProfile({ profile, socketPath, command }));
    expect(argv[2]).toContain(`(local unix-socket (path-literal "${socketPath}"))`);
    expect(argv.slice(3)).toEqual(command);
    expect(argv.join(" ")).not.toContain("rfconfine");
    client.stop();
  });

  test("a profile the builder refuses (socket outside its folder, a command outside the runtime, not the dialer profile) refuses before any spawn", async () => {
    const { socketDir, profile } = dialerFolders();
    let spawns = 0;
    const spawn = () => {
      spawns += 1;
      return new EventEmitter() as unknown as ChildProcess;
    };
    const confine = { sandboxExec: "/usr/bin/sandbox-exec", profile };
    await expect(DialerClient.start({ command: ["/opt/runfree/runfree"], socketPath: path.join(socketDir, "other.sock"), confine, spawn })).rejects.toThrow(/dialer socket must be/);
    await expect(DialerClient.start({ command: ["/opt/other/runfree"], socketPath: path.join(socketDir, "dialer.sock"), confine, spawn })).rejects.toThrow(/runtime paths/);
    await expect(
      DialerClient.start({ command: ["/opt/runfree/runfree"], socketPath: path.join(socketDir, "dialer.sock"), confine: { ...confine, profile: { ...profile, net: "none" } }, spawn }),
    ).rejects.toThrow(/dialer profile/);
    expect(spawns).toBe(0);
  });
});
