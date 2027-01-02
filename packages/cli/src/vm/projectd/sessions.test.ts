import { Duplex } from "node:stream";

import { parseSessionAdmissionEligibility } from "@runfree/runtime-contracts/session-admission";
import { parseSessionFileV1, SESSION_ELIGIBILITY_PATH, sessionFilePath, type SessionFileV1 } from "@runfree/runtime-contracts/session-file";
import { MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";
import { describe, expect, test } from "vitest";

import type { MuxStream } from "../mux.ts";
import { type AgentVmHandle, type AgentVmLaunch, ipReusePath, SESSION_LEASE_MS, SESSION_RENEW_MS, SessionTable, type SessionTableDeps } from "./sessions.ts";

const NETWORK = "a".repeat(64);
const DIGEST = `sha256:${"b".repeat(64)}`;

function body(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    agent: "claude",
    projectId: "0123456789ab",
    sessionId: "rf-20261123-abcdef",
    selectedAgentImageId: DIGEST,
    sessionAgentGenerationDigest: DIGEST,
    controlPlaneGenerationDigest: DIGEST,
    admissionContractEpoch: 1,
    launchMode: "interactive",
    name: "fix the build",
    command: "claude",
    startedAt: "2026-11-23T10:00:00.000Z",
    vm: { disk: "/nonexistent/agent.img", shares: [] },
    ...over,
  };
}

function deferred<T = void>() {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

/** A guest-opened stream as the agent rf.net mux hands it to the relay. */
function guestOpen(service: number = MUX_SERVICES.egress): MuxStream {
  const d = new Duplex({ read() {}, write(_c, _e, cb) { cb(); } });
  return Object.assign(d, { service, opener: "guest", id: 1 }) as unknown as MuxStream;
}

type Vm = AgentVmHandle & { launch: AgentVmLaunch; killed: boolean; end(why: string): void; ctlOpens: number[]; ctlWrites: string[] };

function harness(over: Partial<SessionTableDeps> = {}) {
  const events: string[] = [];
  const store = new Map<string, string>();
  const vms: Vm[] = [];
  const timers: { fn: () => void; ms: number; cleared: boolean }[] = [];
  const logs: string[] = [];
  const signals: AbortSignal[] = [];
  let clock = Date.parse("2026-11-23T10:00:00.000Z");
  let counter = 0;
  /** Gate the next proxy write of a path prefix: the test resolves it. */
  const gates = new Map<string, ReturnType<typeof deferred<void>>>();
  const failing = new Set<string>();
  let launchGate: ReturnType<typeof deferred<void>> | undefined;
  let launchFails: string | undefined;
  let restartFails: string | undefined;
  const label = (p: string) =>
    p === SESSION_ELIGIBILITY_PATH ? "eligibility" : p.startsWith("/run/runfree-sessions/sessions/") ? `file:${p.slice(31, 37)}` : p.includes("/ip-reuse/") ? `ip-reuse:${p.split("/").pop()?.slice(0, -5)}` : p;
  const deps: SessionTableDeps = {
    proxy: {
      async put(p, data) {
        const gate = [...gates.entries()].find(([prefix]) => label(p).startsWith(prefix));
        if (gate) {
          gates.delete(gate[0]);
          events.push(`put-start:${label(p)}`);
          await gate[1].promise;
        }
        if ([...failing].some((f) => label(p).startsWith(f))) throw new Error(`put ${label(p)} failed`);
        events.push(`put:${label(p)}`);
        store.set(p, data);
      },
      async remove(p) {
        events.push(`remove:${label(p)}`);
        store.delete(p);
      },
      open(service) {
        events.push(`open:${service}`);
        return new Duplex({ read() {}, write(_c, _e, cb) { cb(); } });
      },
      async restart(reason) {
        events.push(`restart:${reason}`);
        if (restartFails) throw new Error(restartFails);
        store.clear();
      },
    },
    async launchAgentVm(launch) {
      events.push(`launch:${launch.slot}:${launch.launchMode}`);
      signals.push(launch.signal);
      if (launchGate) await launchGate.promise;
      if (launchFails) throw new Error(launchFails);
      const ended = deferred<string>();
      const vm: Vm = {
        launch,
        killed: false,
        ctlOpens: [],
        ctlWrites: [],
        exited: ended.promise,
        end: (why) => ended.resolve(why),
        openCtl(service) {
          vm.ctlOpens.push(service);
          return new Duplex({
            read() {},
            write(c: Buffer, _e, cb) {
              vm.ctlWrites.push(c.toString());
              cb();
            },
          });
        },
        async kill() {
          events.push(`kill:${launch.slot}`);
          vm.killed = true;
          ended.resolve("killed");
        },
      };
      vms.push(vm);
      return vm;
    },
    now: () => clock,
    randomBytes: (n) => {
      counter += 1;
      return Buffer.alloc(n, counter);
    },
    setInterval: (fn, ms) => {
      const t = { fn, ms, cleared: false };
      timers.push(t);
      return t;
    },
    clearInterval: (h) => {
      (h as (typeof timers)[number]).cleared = true;
    },
    log: (line) => logs.push(line),
    networkId: NETWORK,
    projectId: "0123456789ab",
    ...over,
  };
  const table = new SessionTable(deps);
  return {
    table,
    events,
    store,
    vms,
    signals,
    timers,
    logs,
    gate(prefix: string) {
      const d = deferred();
      gates.set(prefix, d);
      return d;
    },
    failing,
    setLaunchGate: (g: ReturnType<typeof deferred<void>> | undefined) => {
      launchGate = g;
    },
    setLaunchFails: (m: string | undefined) => {
      launchFails = m;
    },
    setRestartFails: (m: string | undefined) => {
      restartFails = m;
    },
    tick: (ms: number) => {
      clock += ms;
    },
    file(key: string): SessionFileV1 | undefined {
      const raw = this.store.get(sessionFilePath(key));
      return raw === undefined ? undefined : parseSessionFileV1(raw, key);
    },
  };
}

async function addOk(h: ReturnType<typeof harness>, owner: object, over: Record<string, unknown> = {}) {
  const reply = await h.table.add(owner, body(over));
  if (!reply.ok) throw new Error(`addSession refused: ${reply.code} ${reply.message}`);
  return reply;
}

const settle = () => new Promise((r) => setImmediate(r));

describe("addSession (VM-PD-3)", () => {
  test("writes eligibility, the ip-reuse request, then the session file with the real launchMode, then attaches the relay and boots the VM", async () => {
    const h = harness();
    const reply = await addOk(h, {}, { launchMode: "headless", credentials: ["github"], mcpServers: ["claude:user:docs"] });
    expect(reply).toEqual({ ok: true, key: expect.stringMatching(/^[0-9a-f]{64}$/), slot: 1, ip: "127.1.0.1", networkId: NETWORK });
    expect(h.events).toEqual(["put:eligibility", "put:ip-reuse:127.1.0.1", `put:file:${reply.key.slice(0, 6)}`, "launch:1:headless"]);
    const file = h.file(reply.key);
    expect(file).toMatchObject({ sessionKey: reply.key, sourceIp: "127.1.0.1", networkId: NETWORK, launchMode: "headless", credentials: ["github"], mcpServers: ["claude:user:docs"], name: "fix the build" });
    expect(Date.parse(file?.aliveUntil ?? "") - Date.parse(file?.inspectedAt ?? "")).toBe(SESSION_LEASE_MS);
    expect(JSON.parse(h.store.get(ipReusePath("127.1.0.1")) ?? "")).toEqual({ v: 1, sourceIp: "127.1.0.1", sessionKey: reply.key, nonce: expect.stringMatching(/^[0-9a-f]{32}$/), state: "ready" });
    expect(h.table.size).toBe(1);
  });

  test.each([
    ["an unknown field", { containerId: "c".repeat(64) }],
    ["a bad launchMode", { launchMode: "detached" }],
    ["a missing digest", { controlPlaneGenerationDigest: undefined }],
    ["a bad agent name", { agent: "../claude" }],
    ["a control character in the name", { name: "a\u0007b" }],
  ])("%s is refused before any slot, write or boot", async (_what, over) => {
    const h = harness();
    const b = body(over);
    for (const k of Object.keys(b)) if (b[k] === undefined) delete b[k];
    expect(await h.table.add({}, b)).toMatchObject({ ok: false, code: "bad-request" });
    expect(h.events).toEqual([]);
    expect((await addOk(h, {})).slot).toBe(1);
  });
});

describe("relay wiring (VM-BR-3, VM-BR-4, VM-MX-9)", () => {
  test("a session's egress goes only to its own slot's session stream; any other open is reset with no proxy open", async () => {
    const h = harness();
    await addOk(h, {});
    await addOk(h, {});
    const [a, b] = h.vms as [Vm, Vm];
    h.events.length = 0;
    a.launch.onNetOpen(guestOpen());
    b.launch.onNetOpen(guestOpen());
    expect(h.events).toEqual(["open:100001", "open:100002"]);
    for (const service of [MUX_SERVICES.exec, MUX_SERVICES.control, MUX_SERVICES.dialer, 100_002]) {
      const s = guestOpen(service);
      a.launch.onNetOpen(s);
      expect(s.destroyed).toBe(true);
    }
    expect(h.events).toEqual(["open:100001", "open:100002"]);
    expect(h.table.relayed).toBe(2);
  });

  test("per-session stream cap: the over-cap open is reset before any proxy open; another session is still served", async () => {
    const h = harness({ relay: { perSessionMax: 2 } });
    await addOk(h, {});
    await addOk(h, {});
    const [a, b] = h.vms as [Vm, Vm];
    h.events.length = 0;
    a.launch.onNetOpen(guestOpen());
    a.launch.onNetOpen(guestOpen());
    const third = guestOpen();
    a.launch.onNetOpen(third);
    b.launch.onNetOpen(guestOpen());
    expect(third.destroyed).toBe(true);
    expect(h.events).toEqual(["open:100001", "open:100001", "open:100002"]);
    expect(h.logs.some((l) => /slot 1: session-cap/.test(l))).toBe(true);
  });

  test("relay-wide cap over all sessions", async () => {
    const h = harness({ relay: { maxStreams: 1 } });
    await addOk(h, {});
    await addOk(h, {});
    const [a, b] = h.vms as [Vm, Vm];
    h.events.length = 0;
    a.launch.onNetOpen(guestOpen());
    const over = guestOpen();
    b.launch.onNetOpen(over);
    expect(over.destroyed).toBe(true);
    expect(h.events).toEqual(["open:100001"]);
  });
});

describe("removeSession (SESS-8)", () => {
  test("cuts the relay and kills the VM before the session file is deleted; later egress is refused", async () => {
    const h = harness();
    const owner = {};
    const { key } = await addOk(h, owner);
    const vm = h.vms[0] as Vm;
    const relayed = guestOpen();
    vm.launch.onNetOpen(relayed);
    let atDelete: { relayCut: boolean; killed: boolean } | undefined;
    // Observe the state at the moment the proxy delete lands.
    const origDelete = h.store.delete.bind(h.store);
    h.store.delete = (p: string) => {
      if (p === sessionFilePath(key)) atDelete = { relayCut: relayed.destroyed, killed: vm.killed };
      return origDelete(p);
    };
    expect(await h.table.remove(owner, { key })).toEqual({ ok: true, removed: true });
    expect(atDelete).toEqual({ relayCut: true, killed: true });
    expect(h.events.slice(-3)).toEqual(["kill:1", `remove:file:${key.slice(0, 6)}`, "remove:eligibility"]);
    expect(h.file(key)).toBeUndefined();
    // The ip-reuse binding stays: the slot is never handed out again.
    expect(h.store.has(ipReusePath("127.1.0.1"))).toBe(true);
    h.events.length = 0;
    const late = guestOpen();
    vm.launch.onNetOpen(late);
    expect(late.destroyed).toBe(true);
    expect(h.events).toEqual([]);
    expect(h.table.size).toBe(0);
  });

  test("an unknown key, or another connection's session, is refused with no side effect", async () => {
    const h = harness();
    const { key } = await addOk(h, {});
    h.events.length = 0;
    expect(await h.table.remove({}, { key })).toMatchObject({ ok: false, code: "unknown-session" });
    expect(await h.table.remove({}, { key: "f".repeat(64) })).toMatchObject({ ok: false, code: "unknown-session" });
    expect(await h.table.remove({}, { key: "nope" })).toMatchObject({ ok: false, code: "bad-request" });
    expect(h.events).toEqual([]);
    expect((h.vms[0] as Vm).killed).toBe(false);
  });

  test("a failed delete is logged; the session still ends and the file expires on its lease", async () => {
    const owner = {};
    const h = harness({
      proxy: {
        put: async () => undefined,
        remove: async () => {
          throw new Error("proxy down");
        },
        open: () => new Duplex({ read() {} }),
        restart: async () => undefined,
      },
    });
    const { key } = await addOk(h, owner);
    expect(await h.table.remove(owner, { key })).toEqual({ ok: true, removed: true });
    expect(h.logs.some((l) => /expires on its lease: proxy down/.test(l))).toBe(true);
    expect(h.table.size).toBe(0);
  });
});

describe("lease renewal (VM-PD-4)", () => {
  test("every 30 s the file is rewritten with a fresh lease and nonce; after removal nothing is written", async () => {
    const h = harness();
    const owner = {};
    const { key } = await addOk(h, owner);
    const timer = h.timers[0];
    expect(timer?.ms).toBe(SESSION_RENEW_MS);
    expect(SESSION_RENEW_MS).toBe(30_000);
    const first = h.file(key);
    h.tick(30_000);
    timer?.fn();
    await settle();
    const second = h.file(key);
    expect(Date.parse(second?.aliveUntil ?? "")).toBe(Date.parse(first?.aliveUntil ?? "") + 30_000);
    expect(second?.nonce).not.toBe(first?.nonce);
    expect(second?.launchMode).toBe(first?.launchMode);
    await h.table.remove(owner, { key });
    expect(timer?.cleared).toBe(true);
    h.events.length = 0;
    timer?.fn();
    await settle();
    expect(h.events).toEqual([]);
  });

  test("a renewal in flight finishes before the delete, so it can never re-create a deleted file", async () => {
    const h = harness();
    const owner = {};
    const { key } = await addOk(h, owner);
    const gate = h.gate("file:");
    h.events.length = 0;
    h.timers[0]?.fn();
    await settle();
    const removing = h.table.remove(owner, { key });
    await settle();
    expect(h.events).toEqual([`put-start:file:${key.slice(0, 6)}`, "kill:1"]);
    gate.resolve();
    await removing;
    expect(h.events).toEqual([`put-start:file:${key.slice(0, 6)}`, "kill:1", `put:file:${key.slice(0, 6)}`, `remove:file:${key.slice(0, 6)}`, "remove:eligibility"]);
    expect(h.file(key)).toBeUndefined();
  });

  test("a failed renewal is logged and the next beat tries again", async () => {
    const h = harness();
    const { key } = await addOk(h, {});
    h.failing.add("file:");
    h.timers[0]?.fn();
    await settle();
    expect(h.logs.some((l) => /lease renewal failed/.test(l))).toBe(true);
    h.failing.clear();
    h.tick(30_000);
    h.timers[0]?.fn();
    await settle();
    expect(h.file(key)?.inspectedAt).toBe("2026-11-23T10:00:30.000Z");
  });
});

describe("session lifetime (VM-PD-4a, D30)", () => {
  test("connection closed → its VMs killed and its sessions removed; another connection's session is untouched", async () => {
    const h = harness();
    const mine = {};
    const other = {};
    const a = await addOk(h, mine);
    const b = await addOk(h, other);
    await h.table.endOwner(mine, "connection closed");
    expect((h.vms[0] as Vm).killed).toBe(true);
    expect((h.vms[1] as Vm).killed).toBe(false);
    expect(h.file(a.key)).toBeUndefined();
    expect(h.file(b.key)).toBeDefined();
    expect(h.table.size).toBe(1);
  });

  test("connection closed while the VM boots → the VM is killed once it exists, the file is removed, addSession fails", async () => {
    const h = harness();
    const owner = {};
    const gate = deferred<void>();
    h.setLaunchGate(gate);
    const adding = h.table.add(owner, body());
    await settle();
    expect(h.events.at(-1)).toBe("launch:1:interactive");
    const ending = h.table.endOwner(owner, "connection closed");
    gate.resolve();
    await ending;
    expect(await adding).toMatchObject({ ok: false, code: "session-failed" });
    expect((h.vms[0] as Vm).killed).toBe(true);
    expect(h.events.slice(-3)).toEqual(["kill:1", expect.stringMatching(/^remove:file:/), "remove:eligibility"]);
    expect(h.table.size).toBe(0);
    expect(h.timers).toEqual([]);
  });

  test("connection closed while the VM boots → the launch is aborted at once, before it settles (user decision 2026-11-24)", async () => {
    const h = harness();
    const owner = {};
    const gate = deferred<void>();
    h.setLaunchGate(gate);
    const adding = h.table.add(owner, body());
    await settle();
    expect(h.signals[0]?.aborted).toBe(false);
    const ending = h.table.endOwner(owner, "connection closed");
    // The gate (the launch) has not settled, and the abort already reached it.
    await settle();
    expect(h.signals[0]?.aborted).toBe(true);
    expect(h.events.at(-1)).toBe("launch:1:interactive");
    gate.resolve();
    await ending;
    expect(await adding).toMatchObject({ ok: false, code: "session-failed" });
    expect(h.table.size).toBe(0);
  });

  test("a live session's launch signal is never aborted by its own start; removeSession aborts it with the teardown", async () => {
    const h = harness();
    const owner = {};
    const r = await addOk(h, owner);
    expect(h.signals[0]?.aborted).toBe(false);
    await h.table.remove(owner, { key: r.key });
    expect(h.signals[0]?.aborted).toBe(true);
  });

  test("a failed boot (boot or netns proof) cuts the relay and removes the file; the slot is not reused", async () => {
    const h = harness();
    h.setLaunchFails("netns proof failed: eth0");
    const reply = await h.table.add({}, body());
    expect(reply).toMatchObject({ ok: false, code: "session-failed", message: expect.stringMatching(/netns proof failed/) });
    expect(h.events.slice(-2)).toEqual([expect.stringMatching(/^remove:file:/), "remove:eligibility"]);
    expect(h.table.size).toBe(0);
    h.setLaunchFails(undefined);
    expect((await addOk(h, {})).slot).toBe(2);
  });

  test("a failed session file write ends the add before any relay or boot", async () => {
    const h = harness();
    h.failing.add("file:");
    expect(await h.table.add({}, body())).toMatchObject({ ok: false, code: "session-failed" });
    expect(h.events.some((e) => e.startsWith("launch"))).toBe(false);
  });

  test("the agent VM ending by itself ends the session", async () => {
    const h = harness();
    const { key } = await addOk(h, {});
    (h.vms[0] as Vm).end("qemu exited 1");
    await settle();
    await settle();
    expect(h.file(key)).toBeUndefined();
    expect(h.table.size).toBe(0);
    expect(h.logs.some((l) => /agent VM ended: qemu exited 1/.test(l))).toBe(true);
  });

  test("stopAll ends every session; no new one starts", async () => {
    const h = harness();
    await addOk(h, {});
    await addOk(h, {});
    await h.table.stopAll("stop --force");
    expect(h.vms.every((v) => v.killed)).toBe(true);
    expect(h.table.size).toBe(0);
    h.events.length = 0;
    expect(await h.table.add({}, body())).toMatchObject({ ok: false, code: "stopping" });
    expect(h.events).toEqual([]);
  });
});

describe("slots (VM-BR-5, SEC-16, VM-PD-8)", () => {
  test("SEC-16: a slot is never handed out again in one daemon lifetime, across proxy restarts with a live session", async () => {
    const h = harness();
    const owner = {};
    const a = await addOk(h, owner);
    const b = await addOk(h, owner);
    await h.table.remove(owner, { key: a.key });
    // Proxy VM restart with b live (WP2.4 `restart` then republish).
    await h.table.republish();
    expect(h.file(b.key)?.sourceIp).toBe("127.1.0.2");
    const c = await addOk(h, owner);
    expect([a.slot, b.slot, c.slot]).toEqual([1, 2, 3]);
    expect(c.ip).toBe("127.1.0.3");
  });

  test("slots exhausted with a live session → slots-exhausted before any restart or write", async () => {
    const h = harness({ maxSlots: 2 });
    const owner = {};
    const a = await addOk(h, owner);
    await addOk(h, owner);
    await h.table.remove(owner, { key: a.key });
    h.events.length = 0;
    expect(await h.table.add(owner, body())).toMatchObject({ ok: false, code: "slots-exhausted", message: expect.stringMatching(/1 session\(s\) are still live/) });
    expect(h.events).toEqual([]);
  });

  test("reclaim: with zero live sessions the proxy VM restarts and slots start again at 1", async () => {
    const h = harness({ maxSlots: 2 });
    const owner = {};
    for (let i = 0; i < 2; i += 1) {
      const r = await addOk(h, owner);
      await h.table.remove(owner, { key: r.key });
    }
    h.events.length = 0;
    const r = await addOk(h, owner);
    expect(r.slot).toBe(1);
    expect(h.events[0]).toBe("restart:session slots exhausted");
    expect(h.events.slice(1, 3)).toEqual(["put:eligibility", "put:ip-reuse:127.1.0.1"]);
  });

  test("a failed reclaim restart refuses; the next add restarts again and succeeds", async () => {
    const h = harness({ maxSlots: 1 });
    const owner = {};
    const r = await addOk(h, owner);
    await h.table.remove(owner, { key: r.key });
    h.setRestartFails("proxy VM did not boot");
    h.events.length = 0;
    expect(await h.table.add(owner, body())).toMatchObject({ ok: false, code: "session-failed", message: expect.stringMatching(/proxy VM did not boot/) });
    expect(h.events).toEqual(["restart:session slots exhausted"]);
    h.setRestartFails(undefined);
    expect((await addOk(h, owner)).slot).toBe(1);
  });

  test("adds racing one reclaim restart the proxy VM once and get distinct slots", async () => {
    const h = harness({ maxSlots: 2 });
    const owner = {};
    for (let i = 0; i < 2; i += 1) {
      const r = await addOk(h, owner);
      await h.table.remove(owner, { key: r.key });
    }
    h.events.length = 0;
    const [x, y] = await Promise.all([addOk(h, owner), addOk(h, owner)]);
    expect([x.slot, y.slot].sort()).toEqual([1, 2]);
    expect(h.events.filter((e) => e.startsWith("restart"))).toHaveLength(1);
  });
});

describe("openStream (D29)", () => {
  test("refusals come before any open on the agent's rf.ctl", async () => {
    const h = harness();
    const { key } = await addOk(h, {});
    const vm = h.vms[0] as Vm;
    for (const [b, code] of [
      [{ key: "f".repeat(64), service: "exec" }, "unknown-session"],
      [{ key, service: "control" }, "bad-request"],
      [{ key, service: "exec", port: 22 }, "bad-request"],
      [{ key, service: "ingress" }, "bad-request"],
      [{ key, service: "ingress", port: 70000 }, "bad-request"],
      [{ key, service: "exec", extra: 1 }, "bad-request"],
    ] as const) {
      expect(h.table.openStream(b)).toMatchObject({ ok: false, code });
    }
    expect(vm.ctlOpens).toEqual([]);
  });

  test("exec opens 7000; ingress opens 7001 and writes the port line first", async () => {
    const h = harness();
    const { key } = await addOk(h, {});
    const vm = h.vms[0] as Vm;
    expect(h.table.openStream({ key, service: "exec" })).toBeInstanceOf(Duplex);
    const ingress = h.table.openStream({ key, service: "ingress", port: 5173 }) as Duplex;
    ingress.write("GET /");
    expect(vm.ctlOpens).toEqual([MUX_SERVICES.exec, MUX_SERVICES.ingress]);
    expect(vm.ctlWrites).toEqual(["5173\n", "GET /"]);
  });

  test("a removed session has no streams", async () => {
    const h = harness();
    const owner = {};
    const { key } = await addOk(h, owner);
    await h.table.remove(owner, { key });
    expect(h.table.openStream({ key, service: "exec" })).toMatchObject({ ok: false, code: "unknown-session" });
  });
});

describe("eligibility (F1): projectd builds it from its own table and pushes it on every change", () => {
  const OTHER = `sha256:${"c".repeat(64)}`;
  const eligibility = (h: ReturnType<typeof harness>) => {
    const raw = h.store.get(SESSION_ELIGIBILITY_PATH);
    return raw === undefined ? undefined : parseSessionAdmissionEligibility(JSON.parse(raw));
  };

  test("widened before each new session's files, narrowed after a removed session's file, deleted with the last one", async () => {
    const h = harness();
    const owner = {};
    const a = await addOk(h, owner);
    expect(eligibility(h)).toEqual({
      v: 2,
      projectId: "0123456789ab",
      controlPlaneGenerationDigest: DIGEST,
      admissionContractEpoch: 1,
      agentInternalNetworkId: NETWORK,
      allowedSessionAgents: [{ sessionAgentGenerationDigest: DIGEST, selectedAgentImageId: DIGEST }],
    });
    h.events.length = 0;
    const b = await addOk(h, owner, { selectedAgentImageId: OTHER });
    expect(h.events.slice(0, 3)).toEqual(["put:eligibility", "put:ip-reuse:127.1.0.2", `put:file:${b.key.slice(0, 6)}`]);
    expect(eligibility(h)?.allowedSessionAgents).toEqual([
      { sessionAgentGenerationDigest: DIGEST, selectedAgentImageId: DIGEST },
      { sessionAgentGenerationDigest: DIGEST, selectedAgentImageId: OTHER },
    ]);
    h.events.length = 0;
    await h.table.remove(owner, { key: b.key });
    expect(h.events).toEqual(["kill:2", `remove:file:${b.key.slice(0, 6)}`, "put:eligibility"]);
    expect(eligibility(h)?.allowedSessionAgents).toEqual([{ sessionAgentGenerationDigest: DIGEST, selectedAgentImageId: DIGEST }]);
    h.events.length = 0;
    await h.table.remove(owner, { key: a.key });
    expect(h.events).toEqual(["kill:1", `remove:file:${a.key.slice(0, 6)}`, "remove:eligibility"]);
    expect(h.store.has(SESSION_ELIGIBILITY_PATH)).toBe(false);
  });

  test("after a proxy VM boot (republish): eligibility first, then each live session's binding and file", async () => {
    const h = harness();
    const { key } = await addOk(h, {});
    h.store.clear();
    h.events.length = 0;
    await h.table.republish();
    expect(h.events).toEqual(["put:eligibility", "put:ip-reuse:127.1.0.1", `put:file:${key.slice(0, 6)}`]);
    expect(eligibility(h)?.allowedSessionAgents).toHaveLength(1);
  });

  test("a proxy VM boot while a session is still starting re-pushes eligibility and that session's binding and file (review F2)", async () => {
    const h = harness();
    const gate = deferred<void>();
    h.setLaunchGate(gate);
    const adding = h.table.add({}, body());
    await settle();
    expect(h.events.at(-1)).toBe("launch:1:interactive");
    h.store.clear();
    h.events.length = 0;
    await h.table.republish();
    expect(h.events).toEqual(["put:eligibility", "put:ip-reuse:127.1.0.1", expect.stringMatching(/^put:file:/)]);
    gate.resolve();
    expect(await adding).toMatchObject({ ok: true });
  });

  test("a failed eligibility push fails the add before any session file; the next add succeeds", async () => {
    const h = harness();
    h.failing.add("eligibility");
    expect(await h.table.add({}, body())).toMatchObject({ ok: false, code: "session-failed", message: expect.stringMatching(/put eligibility failed/) });
    expect(h.events.some((e) => e.startsWith("put:ip-reuse") || e.startsWith("put:file") || e.startsWith("launch"))).toBe(false);
    h.failing.clear();
    await addOk(h, {});
    expect(eligibility(h)).toBeDefined();
  });

  test("another control-plane generation while sessions live: refused before any slot or write; admitted once they end", async () => {
    const h = harness();
    const owner = {};
    const a = await addOk(h, owner);
    h.events.length = 0;
    const conflicting = await h.table.add(owner, body({ controlPlaneGenerationDigest: OTHER }));
    expect(conflicting).toMatchObject({ ok: false, code: "eligibility-conflict" });
    expect(await h.table.add(owner, body({ admissionContractEpoch: 2 }))).toMatchObject({ ok: false, code: "eligibility-conflict" });
    expect(h.events).toEqual([]);
    expect(h.table.size).toBe(1);
    // Reclaim: the live session ends, then the new generation is admitted (slot 2: slots are never reused).
    await h.table.remove(owner, { key: a.key });
    const next = await addOk(h, owner, { controlPlaneGenerationDigest: OTHER });
    expect(next.slot).toBe(2);
    expect(eligibility(h)?.controlPlaneGenerationDigest).toBe(OTHER);
  });

  test("another project id is refused before any slot or write", async () => {
    const h = harness();
    expect(await h.table.add({}, body({ projectId: "ba9876543210" }))).toMatchObject({ ok: false, code: "bad-request", message: expect.stringMatching(/serves project 0123456789ab/) });
    expect(h.events).toEqual([]);
    expect((await addOk(h, {})).slot).toBe(1);
  });

  test.each([
    ["no vm field", { vm: undefined }],
    ["a relative disk", { vm: { disk: "agent.img", shares: [] } }],
    ["a share with an unknown kind", { vm: { disk: "/d.img", shares: [{ name: "m0", kind: "dev", source: "/x", target: "/y", readOnly: true }] } }],
    ["a share at the guest-owned CA folder", { vm: { disk: "/d.img", shares: [{ name: "m0", kind: "dir", source: "/x", target: "/etc/proxy-ca", readOnly: true }] } }],
  ])("a bad launch spec (%s) is refused before any slot, write or launch", async (_what, over) => {
    const h = harness();
    expect(await h.table.add({}, body(over))).toMatchObject({ ok: false, code: "bad-request", message: expect.stringMatching(/addSession vm:/) });
    expect(h.events).toEqual([]);
    expect((await addOk(h, {})).slot).toBe(1);
  });

  test("the launch spec reaches the VM launch unchanged", async () => {
    const h = harness();
    const vm = { disk: "/images/agent.img", shares: [{ name: "m0", kind: "dir", source: "/work/project", target: "/workspace", readOnly: false }] };
    await addOk(h, {}, { vm });
    expect((h.vms[0] as Vm).launch.vm).toEqual(vm);
  });
});
