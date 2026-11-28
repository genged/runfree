import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import type net from "node:net";
import os from "node:os";
import path from "node:path";
import { Duplex, PassThrough } from "node:stream";

import { EFFECTIVE_CONTROL_COMPILER_VERSION } from "@runfree/runtime-contracts/effective-control";
import { validateNetworkPolicy } from "@runfree/runtime-contracts/network-policy";
import { afterEach, describe, expect, test } from "vitest";

import {
  createHostRelay,
  createHostRelayReloader,
  effectiveHostServicePorts,
  HOST_RELAY_MAX_CONNECTIONS_PER_PORT,
  resolveHostRelayConfig,
  type HostRelayDeps,
} from "./host-relay.ts";

const GATEWAY = "172.17.0.1";
const SOURCE = "172.30.1.10";
const RELOAD_FAILED = "host-relay: effective policy reload failed, keeping the previous ports: ";

const roots: string[] = [];
const cleanups: Array<() => Promise<void> | void> = [];

afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
  for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
});

function tmpRoot(): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-host-relay-reload-"));
  roots.push(root);
  return root;
}

let replacements = 0;
/** Replaces `active.json` by rename, as the control plane does: a new inode, so a new revision. */
function replaceActive(root: string, body = `{"n":${replacements}}\n`): void {
  replacements += 1;
  const tmp = path.join(root, `.active.json.${replacements}.tmp`);
  fs.writeFileSync(tmp, body);
  fs.renameSync(tmp, path.join(root, "active.json"));
}

function deferred(): { promise: Promise<void>; resolve(): void; reject(error: Error): void } {
  let resolve!: () => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<void>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

/** A `loadPorts` stub: returns `next` (or throws it when it is an Error) and counts calls. */
function loader(initial: number[] | Error) {
  const stub = {
    next: initial as number[] | Error,
    calls: 0,
    load: (_root: string): number[] => {
      stub.calls += 1;
      if (stub.next instanceof Error) throw stub.next;
      return [...stub.next];
    },
  };
  return stub;
}

function reloaderHarness(initial: number[] | Error, root = tmpRoot()) {
  const reconciled: number[][] = [];
  const logs: string[] = [];
  const stub = loader(initial);
  let reconcileImpl: (ports: readonly number[]) => Promise<void> = async () => {};
  const relay = {
    reconcile: (ports: readonly number[]) => {
      reconciled.push([...ports]);
      return reconcileImpl(ports);
    },
  };
  const reloader = createHostRelayReloader(root, relay, (line) => logs.push(line), stub.load);
  return {
    root,
    reconciled,
    logs,
    stub,
    reloader,
    setReconcile(impl: (ports: readonly number[]) => Promise<void>) {
      reconcileImpl = impl;
    },
  };
}

describe("host relay reload loop (L1-L3)", () => {
  test("L1 the first tick loads once and reconciles the loaded ports", async () => {
    const h = reloaderHarness([3001, 9002]);
    replaceActive(h.root);
    await h.reloader.tick();
    expect(h.stub.calls).toBe(1);
    expect(h.reconciled).toEqual([[3001, 9002]]);
    expect(h.logs).toEqual([]);
  });

  test("L2 an unchanged active.json is not reloaded, but the ports are reconciled again (bind retry)", async () => {
    const h = reloaderHarness([3001]);
    replaceActive(h.root);
    await h.reloader.tick();
    await h.reloader.tick();
    await h.reloader.tick();
    expect(h.stub.calls).toBe(1);
    expect(h.reconciled).toEqual([[3001], [3001], [3001]]);
  });

  test("L3 an active.json replaced by rename is reloaded and a removed port is gone", async () => {
    const h = reloaderHarness([3001, 9002]);
    replaceActive(h.root);
    await h.reloader.tick();
    h.stub.next = [9002, 9100];
    replaceActive(h.root);
    await h.reloader.tick();
    expect(h.stub.calls).toBe(2);
    expect(h.reconciled).toEqual([[3001, 9002], [9002, 9100]]);
  });
});

describe("host relay reload failures (L4-L6)", () => {
  test("L4 a failed load keeps the previous ports, logs each distinct error once, and retries every tick", async () => {
    const h = reloaderHarness([3001]);
    replaceActive(h.root);
    await h.reloader.tick();

    h.stub.next = new Error("payload digest mismatch");
    replaceActive(h.root);
    await h.reloader.tick();
    expect(h.reconciled.at(-1)).toEqual([3001]);
    expect(h.logs).toEqual([`${RELOAD_FAILED}payload digest mismatch`]);

    // active.json unchanged: still reloaded on every tick while failing, logged once.
    await h.reloader.tick();
    await h.reloader.tick();
    expect(h.stub.calls).toBe(4);
    expect(h.logs).toHaveLength(1);
    expect(h.reconciled).toEqual([[3001], [3001], [3001], [3001]]);

    h.stub.next = new Error("manifest unreadable");
    await h.reloader.tick();
    expect(h.stub.calls).toBe(5);
    expect(h.logs).toEqual([`${RELOAD_FAILED}payload digest mismatch`, `${RELOAD_FAILED}manifest unreadable`]);
    expect(h.reconciled.at(-1)).toEqual([3001]);

    // It loads again: the new ports are reconciled and the next unchanged tick does not reload.
    h.stub.next = [4000];
    await h.reloader.tick();
    expect(h.stub.calls).toBe(6);
    expect(h.reconciled.at(-1)).toEqual([4000]);
    await h.reloader.tick();
    expect(h.stub.calls).toBe(6);
    expect(h.reconciled.at(-1)).toEqual([4000]);
    expect(h.logs).toHaveLength(2);
  });

  test("L4 a non-Error throw is logged as its string", async () => {
    const root = tmpRoot();
    const logs: string[] = [];
    const reconciled: number[][] = [];
    const reloader = createHostRelayReloader(root, { reconcile: async (ports) => void reconciled.push([...ports]) },
      (line) => logs.push(line), () => {
        throw "not an error";
      });
    await reloader.tick();
    expect(logs).toEqual([`${RELOAD_FAILED}not an error`]);
    expect(reconciled).toEqual([[]]);
  });

  test("L5 a failure on the very first tick reconciles no ports", async () => {
    const h = reloaderHarness(new Error("no generation"));
    replaceActive(h.root);
    await h.reloader.tick();
    expect(h.reconciled).toEqual([[]]);
    expect(h.logs).toEqual([`${RELOAD_FAILED}no generation`]);
  });

  test("L6 a missing active.json still loads; a throwing loader then keeps the previous ports", async () => {
    const h = reloaderHarness([3001]);
    await h.reloader.tick();
    expect(h.stub.calls).toBe(1);
    expect(h.reconciled).toEqual([[3001]]);

    replaceActive(h.root);
    h.stub.next = [3002];
    await h.reloader.tick();
    expect(h.reconciled.at(-1)).toEqual([3002]);

    fs.rmSync(path.join(h.root, "active.json"));
    h.stub.next = new Error("active.json is missing");
    await h.reloader.tick();
    expect(h.stub.calls).toBe(3);
    expect(h.reconciled.at(-1)).toEqual([3002]);
    expect(h.logs).toEqual([`${RELOAD_FAILED}active.json is missing`]);
  });
});

describe("host relay reload retry on a returning revision (L4/L6)", () => {
  test("L6 a failing load is retried even when the revision is back to the last loaded one (missing)", async () => {
    // Loaded while active.json was missing, so the loaded revision is "missing".
    const h = reloaderHarness([3001]);
    await h.reloader.tick();
    h.stub.next = new Error("half-published generation");
    replaceActive(h.root);
    await h.reloader.tick();
    expect(h.stub.calls).toBe(2);

    // The revision is "missing" again, equal to the loaded one: the failure alone forces a reload.
    fs.rmSync(path.join(h.root, "active.json"));
    h.stub.next = [3002];
    await h.reloader.tick();
    expect(h.stub.calls).toBe(3);
    expect(h.reconciled).toEqual([[3001], [3001], [3002]]);
  });
});

describe("host relay reload coalescing (L7)", () => {
  test("ticks during a running reconcile coalesce into exactly one more pass, which reloads a replaced selection", async () => {
    const h = reloaderHarness([3001]);
    replaceActive(h.root);
    const blocked = deferred();
    h.setReconcile(() => blocked.promise);

    const first = h.reloader.tick();
    expect(h.reconciled).toEqual([[3001]]);
    // Each returns at once, without a reconcile of its own.
    await h.reloader.tick();
    await h.reloader.tick();
    await h.reloader.tick();
    expect(h.reconciled).toHaveLength(1);

    h.stub.next = [9002];
    replaceActive(h.root);
    h.setReconcile(async () => {});
    blocked.resolve();
    await first;
    expect(h.reconciled).toEqual([[3001], [9002]]);
    expect(h.stub.calls).toBe(2);

    // The running flag is reset: a new tick runs normally.
    await h.reloader.tick();
    expect(h.reconciled).toHaveLength(3);
    expect(h.stub.calls).toBe(2);
  });

  test("a throwing reconcile rejects the tick that ran it and the next tick still runs", async () => {
    const h = reloaderHarness([3001]);
    replaceActive(h.root);
    h.setReconcile(async () => {
      throw new Error("reconcile failed");
    });
    await expect(h.reloader.tick()).rejects.toThrow("reconcile failed");
    h.setReconcile(async () => {});
    await h.reloader.tick();
    expect(h.reconciled).toEqual([[3001], [3001]]);
  });
});

describe("host relay default loader (L8)", () => {
  function digest(source: string): string {
    return `sha256:${crypto.createHash("sha256").update(source).digest("hex")}`;
  }

  /** The `publish` pattern of effective-control.test.ts, with host services in the policy. */
  function publish(root: string, hostServices: Record<string, { target: "host-loopback"; port: number }>): void {
    const networkSource = `${JSON.stringify({ hosts: ["api.example.com"], hostServices }, null, 2)}\n`;
    const oauthSource = `${JSON.stringify({ providers: {} }, null, 2)}\n`;
    const policyGeneration = validateNetworkPolicy(JSON.parse(networkSource)).generation;
    const controlGeneration = `sha256:${"a".repeat(64)}`;
    const generationDir = path.join(root, "generations", controlGeneration.slice("sha256:".length));
    fs.mkdirSync(generationDir, { recursive: true });
    fs.writeFileSync(path.join(generationDir, "network-policy.json"), networkSource);
    fs.writeFileSync(path.join(generationDir, "oauth-mediation-policy.json"), oauthSource);
    const manifestSource = `${JSON.stringify({
      schemaVersion: 1,
      compilerVersion: EFFECTIVE_CONTROL_COMPILER_VERSION,
      controlGeneration,
      policyGeneration,
      files: {
        "network-policy.json": digest(networkSource),
        "oauth-mediation-policy.json": digest(oauthSource),
      },
    }, null, 2)}\n`;
    fs.writeFileSync(path.join(generationDir, "manifest.json"), manifestSource);
    replaceActive(root, `${JSON.stringify({
      schemaVersion: 1,
      controlGeneration,
      proxyManifestDigest: digest(manifestSource),
      hostManifestDigest: `sha256:${"b".repeat(64)}`,
    }, null, 2)}\n`);
  }

  test("a real published generation reconciles its host-service ports sorted", async () => {
    const root = tmpRoot();
    publish(root, { web: { target: "host-loopback", port: 9002 }, api: { target: "host-loopback", port: 3001 } });
    expect(effectiveHostServicePorts(root)).toEqual([3001, 9002]);
    const reconciled: number[][] = [];
    const logs: string[] = [];
    const reloader = createHostRelayReloader(root, { reconcile: async (ports) => void reconciled.push([...ports]) },
      (line) => logs.push(line));
    await reloader.tick();
    expect(reconciled).toEqual([[3001, 9002]]);
    expect(logs).toEqual([]);
  });
});

class FakeServer extends EventEmitter {
  closeCalls = 0;
  close(callback?: () => void): this {
    this.closeCalls += 1;
    if (callback) setImmediate(callback);
    return this;
  }
}

function client(remoteAddress: string | undefined): net.Socket {
  const socket = new Duplex({
    read() {},
    write(_chunk, _encoding, callback) {
      callback();
    },
  });
  Object.defineProperty(socket, "remoteAddress", { value: remoteAddress });
  return socket as unknown as net.Socket;
}

function relayHarness(overrides: Partial<HostRelayDeps> = {}) {
  const listens: Array<{ host: string; port: number }> = [];
  const servers = new Map<number, FakeServer>();
  const onConnection = new Map<number, (socket: net.Socket) => void>();
  const dials: number[] = [];
  const upstreams: PassThrough[] = [];
  const logs: string[] = [];
  const deps: HostRelayDeps = {
    listen: async (host, port, callback) => {
      listens.push({ host, port });
      onConnection.set(port, callback);
      const server = new FakeServer();
      servers.set(port, server);
      return server as unknown as net.Server;
    },
    connectUpstream: (port) => {
      dials.push(port);
      const upstream = new PassThrough();
      upstreams.push(upstream);
      return upstream as unknown as net.Socket;
    },
    wildcardListener: () => false,
    log: (line) => logs.push(line),
    ...overrides,
  };
  const relay = createHostRelay({ gateway: GATEWAY, allowedSource: SOURCE }, deps);
  cleanups.push(() => relay.close());
  return { relay, listens, servers, onConnection, dials, upstreams, logs };
}

describe("host relay connection edges (E1-E4)", () => {
  test("E1 invalid and duplicate port numbers are dropped; only 5000 is bound", async () => {
    const h = relayHarness();
    await h.relay.reconcile([5000, 0, 70000, 1.5, Number.NaN, 5000]);
    expect(h.listens).toEqual([{ host: GATEWAY, port: 5000 }]);
    expect([...h.relay.state()]).toEqual([[5000, "listening"]]);
  });

  test("E2 a client with no remote address is destroyed with no upstream dial", async () => {
    const h = relayHarness();
    await h.relay.reconcile([5000]);
    const peer = client(undefined);
    h.onConnection.get(5000)?.(peer);
    expect(peer.destroyed).toBe(true);
    expect(h.dials).toEqual([]);
    expect(h.logs).toContain(`host-relay: ${GATEWAY}:5000 refused a connection from an unknown peer`);
  });

  test("E3 the per-port cap relays 256 connections and destroys the 257th before any dial", async () => {
    const h = relayHarness();
    await h.relay.reconcile([5000]);
    const accept = h.onConnection.get(5000) as (socket: net.Socket) => void;
    const clients = Array.from({ length: HOST_RELAY_MAX_CONNECTIONS_PER_PORT }, () => client(`::ffff:${SOURCE}`));
    for (const socket of clients) accept(socket);
    expect(h.dials).toHaveLength(256);
    expect(h.relay.connections(5000)).toBe(256);
    expect(clients.some((socket) => socket.destroyed)).toBe(false);

    const extra = client(`::ffff:${SOURCE}`);
    accept(extra);
    expect(extra.destroyed).toBe(true);
    expect(h.dials).toHaveLength(256);
    expect(h.relay.connections(5000)).toBe(256);
    expect(h.relay.connections(1)).toBe(0);
  });

  test("E4 a removed port stops listening, leaves established pairs open, and refuses a late connection", async () => {
    const h = relayHarness();
    await h.relay.reconcile([5000]);
    const accept = h.onConnection.get(5000) as (socket: net.Socket) => void;
    const established = client(SOURCE);
    accept(established);
    expect(h.relay.connections(5000)).toBe(1);

    await h.relay.reconcile([]);
    expect(h.servers.get(5000)?.closeCalls).toBe(1);
    expect(h.logs).toContain(`host-relay: ${GATEWAY}:5000 closed`);
    expect(established.destroyed).toBe(false);
    expect(h.upstreams[0]?.destroyed).toBe(false);
    expect(h.relay.state().has(5000)).toBe(false);

    const late = client(SOURCE);
    accept(late);
    expect(late.destroyed).toBe(true);
    expect(h.dials).toEqual([5000]);
  });
});

describe("host relay lifecycle edges (E5-E7)", () => {
  test("E5 a bind that resolves after close() is closed and never shows as listening", async () => {
    const binds = new Map<number, { release(): void; server: FakeServer }>();
    const h = relayHarness({
      listen: (_host, port) => new Promise<net.Server>((resolve) => {
        const server = new FakeServer();
        binds.set(port, { server, release: () => resolve(server as unknown as net.Server) });
        if (port === 4000) resolve(server as unknown as net.Server);
      }),
    });
    await h.relay.reconcile([4000]);
    expect([...h.relay.state()]).toEqual([[4000, "listening"]]);

    const pending = h.relay.reconcile([4000, 5000]);
    await new Promise<void>((resolve) => setImmediate(resolve));
    expect(binds.has(5000)).toBe(true);
    expect(h.relay.state().has(5000)).toBe(false);

    // close() first closes 4000 (it yields there), then the 5000 bind resolves.
    const closing = h.relay.close();
    binds.get(5000)?.release();
    await pending;
    await closing;
    expect(binds.get(5000)?.server.closeCalls).toBe(1);
    expect(h.logs).not.toContain(`host-relay: ${GATEWAY}:5000 listening`);
    expect(h.relay.state().size).toBe(0);
  });

  test("E5 a lone pending bind is not shown and is closed when it resolves after close()", async () => {
    let release!: () => void;
    const server = new FakeServer();
    const h = relayHarness({
      listen: () => new Promise<net.Server>((resolve) => {
        release = () => resolve(server as unknown as net.Server);
      }),
    });
    const pending = h.relay.reconcile([5000]);
    expect(h.relay.state().has(5000)).toBe(false);
    await h.relay.close();
    release();
    await pending;
    expect(server.closeCalls).toBe(1);
    expect(h.relay.state().has(5000)).toBe(false);
    expect(h.logs).not.toContain(`host-relay: ${GATEWAY}:5000 listening`);
  });

  test("E6 reconcile after close() makes no listen call", async () => {
    const h = relayHarness();
    await h.relay.close();
    await h.relay.reconcile([7000]);
    expect(h.listens).toEqual([]);
    expect(h.relay.state().size).toBe(0);
  });

  test("E7 a listen error with no code is a bind failure; a later server error is logged with its code", async () => {
    let fail = true;
    const server = new FakeServer();
    const h = relayHarness({
      listen: async () => {
        if (fail) throw new Error("boom");
        return server as unknown as net.Server;
      },
    });
    await h.relay.reconcile([6000]);
    expect(h.relay.state().get(6000)).toBe("bind-failed");
    expect(h.logs).toEqual([`host-relay: ${GATEWAY}:6000 could not listen (unknown); retrying`]);

    fail = false;
    await h.relay.reconcile([6000]);
    expect(h.relay.state().get(6000)).toBe("listening");
    server.emit("error", Object.assign(new Error("aborted"), { code: "ECONNABORTED" }));
    expect(h.logs).toContain(`host-relay: ${GATEWAY}:6000 listener error ECONNABORTED`);
  });
});

describe("resolveHostRelayConfig runtime addresses (E8)", () => {
  const env = {
    RUNFREE_PROXY_EGRESS_IP: SOURCE,
    RUNFREE_PROXY_EGRESS_GATEWAY: "172.30.1.1",
    RUNFREE_PROXY_IP: "172.30.0.10",
    RUNFREE_SUBNET: "172.30.0.0/24",
    RUNFREE_PROXY_EGRESS_SUBNET: "172.30.1.0/24",
  };
  const input = (overrides: Record<string, string | undefined>) => ({
    etcHosts: `127.0.0.1\tlocalhost\n${GATEWAY}\tgateway.runfree.internal\n`,
    etcHostsStat: { uid: 0, mode: 0o100644, isFile: true },
    env: { ...env, ...overrides },
  });

  test.each([
    ["RUNFREE_PROXY_EGRESS_GATEWAY", "172.30.1", "is not a canonical IPv4 address"],
    ["RUNFREE_PROXY_EGRESS_GATEWAY", undefined, "is not a canonical IPv4 address"],
    ["RUNFREE_PROXY_EGRESS_SUBNET", "172.30.1.0", "is not an IPv4 CIDR"],
    ["RUNFREE_PROXY_EGRESS_SUBNET", "172.30.1.0/33", "is not an IPv4 CIDR"],
  ])("a bad %s (%s) is refused by name", (name, value, reason) => {
    expect(resolveHostRelayConfig(input({ [name]: value }))).toEqual({ error: `${name} ${reason}` });
  });
});
