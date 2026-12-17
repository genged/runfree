import { describe, expect, test } from "vitest";

import { PROXY_VM_PATHS } from "@runfree/runtime-contracts/vm-control";

import type { ProxyEventLog } from "./event-log.ts";
import { OAUTH_MOUNT_FAILED_EVENT } from "./oauth-disk.ts";
import { ProxyVm, ProxyVmError } from "./proxy-vm.ts";
import { BUILD, fakeProxyWorld, type FakeWorldOptions, GEN_A, GEN_B, generation, STATUS } from "./proxy-vm.test-harness.ts";

function world(o: FakeWorldOptions = {}) {
  const fake = fakeProxyWorld(o);
  const { deps, events, vms } = fake;
  const died: string[] = [];
  const logs: string[] = [];
  const proxy = new ProxyVm(
    {
      proxyDir: "/state/vm/proxy",
      consolePath: "/state/vm/proxy.console",
      projectId: "0123456789ab",
      writeApprovalHoldSeconds: () => 120,
      netMux: () => ({ approvedHostServices: () => new Set<number>(), onOpen: (s) => s.destroy() }),
      onGeneration: async (g) => {
        events.push(`host side ${g.controlGeneration.slice(7, 8)} ${g.allowedHosts.join(",")}`);
      },
      onPushed: async () => {
        events.push("onPushed");
      },
      onHelperDied: async (reason) => {
        died.push(reason);
        events.push("sessions ended");
      },
      eventLog: { push: () => {}, endBoot: () => {}, note: () => {} } as unknown as ProxyEventLog,
      log: (line) => logs.push(line),
      deadlines: { proofMs: 200, helperMs: 200, muxMs: 200, readyMs: 500, exitMs: 50 },
    },
    deps,
  );
  return { proxy, events, vms, died, logs, setGeneration: fake.setGeneration, failHostsvc: fake.failHostsvc, violate: fake.violate, qmp: fake.qmp };
}

const controlEvents = (events: string[]) => events.filter((e) => /^(hello|put|delete|get|start|hostsvc|open)\b/.test(e));

describe("S3: boot order, every step proven before the next", () => {
  test("lock ─▶ netns ─▶ muxes ─▶ hello ─▶ CA ─▶ payloads, active.json last ─▶ daemon state ─▶ host services ─▶ start ─▶ ready", async () => {
    const w = world();
    await w.proxy.ensureReady();
    const hex = "a".repeat(64);
    expect(w.events.slice(0, 17)).toEqual([
      "readCa",
      "readGeneration",
      "host side a api.example.com",
      "prepareFolder",
      "oauth ensure",
      "launch 1",
      "netns 1002",
      "mux rf.ctl",
      "mux rf.net",
      // The clock before anything that needs it: the CA, the generation, the start.
      "time",
      "hello",
      `put ${PROXY_VM_PATHS.caCert}`,
      `put ${PROXY_VM_PATHS.caKey}`,
      `put ${PROXY_VM_PATHS.effectiveRoot}/generations/${hex}/manifest.json`,
      `put ${PROXY_VM_PATHS.effectiveRoot}/generations/${hex}/network-policy.json`,
      `put ${PROXY_VM_PATHS.effectiveRoot}/active.json`,
      "onPushed",
    ]);
    expect(w.events.slice(17, 20)).toEqual(["hostsvc []", "put /run/runfree-proxy-status/host-service-gateway.json", "start"]);
    expect(w.events.slice(20).every((e) => e === `get ${STATUS}`)).toBe(true);
    expect(w.proxy.status()).toMatchObject({ state: "ready", bootId: w.vms[0]?.bootId, controlGeneration: GEN_A, boots: 1, lastFailure: null });
    expect(w.proxy.build).toBe(BUILD);
  });

  test("lock failed: no netns proof, no stream, no put; the VM is killed. Reclaim: the next boot that locks starts it", async () => {
    const w = world({ proofs: ["not-locked", "locked"] });
    await expect(w.proxy.ensureReady()).rejects.toThrow("did not lock");
    expect(w.events).toEqual(["readCa", "readGeneration", "host side a api.example.com", "prepareFolder", "oauth ensure", "launch 1", "kill 1"]);
    expect(w.proxy.status()).toMatchObject({ state: "failed", bootId: null });
    await w.proxy.ensureReady();
    expect(w.proxy.status().state).toBe("ready");
  });

  test("netns proof failed (an interface outside VM-CF-3): no CA put, no token, VM killed. Reclaim: `restart` with a passing proof", async () => {
    const w = world({ netnsFails: [1] });
    await expect(w.proxy.ensureReady()).rejects.toThrow('interface "eth0"');
    expect(controlEvents(w.events)).toEqual([]);
    expect(w.events.at(-1)).toBe("kill 1");
    await expect(w.proxy.setToken("github", Buffer.from("tok"), { bootId: w.vms[0]?.bootId as string, controlGeneration: GEN_A })).rejects.toMatchObject({ code: "proxy-down" });
    await w.proxy.restart("reclaim");
    expect(w.proxy.status()).toMatchObject({ state: "ready", boots: 2 });
  });

  test("no CA or no saved policy: refused before anything is spawned", async () => {
    const noCa = world({ noCa: true });
    await expect(noCa.proxy.ensureReady()).rejects.toThrow("CA is missing");
    expect(noCa.events).toEqual(["readCa"]);
    const noPolicy = world();
    noPolicy.setGeneration(undefined);
    await expect(noPolicy.proxy.ensureReady()).rejects.toMatchObject({ code: "no-policy" });
    expect(noPolicy.events).toEqual(["readCa", "readGeneration"]);
  });

  test("the OAuth disk will not mount: moved aside, and one more boot with a fresh disk", async () => {
    const w = world({ consoleAtBoot: { 1: `[init] LOCKED\n[proxy] ${OAUTH_MOUNT_FAILED_EVENT} /dev/vdb failed: bad superblock; powering the proxy VM off\n` } });
    await w.proxy.ensureReady();
    expect(w.events.filter((e) => /^(launch|oauth)/.test(e))).toEqual(["oauth ensure", "launch 1", "oauth quarantine", "oauth ensure", "launch 2"]);
    expect(w.proxy.status().state).toBe("ready");
  });
});

describe("helper died (spec §15): sessions end with a message, then a fresh boot", () => {
  test("QEMU exits on its own", async () => {
    const w = world();
    await w.proxy.ensureReady();
    w.vms[0]?.end("QEMU exited (code 0)");
    await waitFor(() => w.proxy.status().boots === 2 && w.proxy.status().state === "ready");
    expect(w.died).toEqual(["the proxy VM stopped: QEMU exited (code 0)"]);
    expect(w.events.indexOf("sessions ended")).toBeLessThan(w.events.indexOf("launch 2"));
  });

  test("a mux violation stops the VM and takes the same path (VM-MX-2)", async () => {
    const w = world();
    await w.proxy.ensureReady();
    w.violate();
    await waitFor(() => w.proxy.status().boots === 2 && w.proxy.status().state === "ready");
    expect(w.events).toContain("kill 1");
    expect(w.died).toHaveLength(1);
  });

  test("macOS (rf-vz): no netns proof and no QMP (no waiter, no QMP on the framework); its exit takes the same path", async () => {
    const w = world({ launcher: "vz" });
    await w.proxy.ensureReady();
    expect(w.events.slice(5, 10)).toEqual(["launch 1", "mux rf.ctl", "mux rf.net", "time", "hello"]);
    expect(w.events.some((e) => e.startsWith("netns"))).toBe(false);
    expect(w.qmp()).toBeUndefined();
    w.vms[0]?.end("rf-vz exited (code 0)");
    await waitFor(() => w.proxy.status().boots === 2 && w.proxy.status().state === "ready");
    expect(w.died).toEqual(["the proxy VM stopped: rf-vz exited (code 0)"]);
  });

  test("QMP VSERPORT_CHANGE re-syncs the named port's mux only (VM-MX-10)", async () => {
    const w = world();
    await w.proxy.ensureReady();
    w.qmp()?.onPortChange("port-net", true);
    w.qmp()?.onPortChange("other", true);
    expect(w.events.filter((e) => e.startsWith("resync"))).toEqual(["resync rf.net guest opened port-net"]);
  });
});

describe("SEC-17: tokens bound to the proxy boot and generation", () => {
  test("the current boot and generation: put with the binding", async () => {
    const w = world();
    await w.proxy.ensureReady();
    await w.proxy.setToken("github", Buffer.from("tok"), { bootId: w.vms[0]?.bootId as string, controlGeneration: GEN_A });
    expect(w.events.slice(-2)).toEqual([`get ${STATUS}`, `put ${PROXY_VM_PATHS.secretsDir}/github`]);
  });

  test("after a restart the old boot id is refused before any write; reclaim: re-read the status and push again", async () => {
    const w = world();
    await w.proxy.ensureReady();
    const old = { bootId: w.vms[0]?.bootId as string, controlGeneration: GEN_A };
    await w.proxy.restart("test");
    const before = w.events.length;
    await expect(w.proxy.setToken("github", Buffer.from("tok"), old)).rejects.toMatchObject({ code: "binding-stale" });
    expect(w.events.length).toBe(before);
    const status = w.proxy.status();
    await w.proxy.setToken("github", Buffer.from("tok"), { bootId: status.bootId as string, controlGeneration: status.controlGeneration as string });
  });

  test("after a generation change the old generation is refused before any write", async () => {
    const w = world();
    await w.proxy.ensureReady();
    const bind = { bootId: w.vms[0]?.bootId as string, controlGeneration: GEN_A };
    w.setGeneration(generation(GEN_B));
    await w.proxy.applyGeneration();
    const before = w.events.length;
    await expect(w.proxy.setToken("github", Buffer.from("tok"), bind)).rejects.toBeInstanceOf(ProxyVmError);
    expect(w.events.length).toBe(before);
  });

  test("a revoke is never refused for its binding", async () => {
    const w = world();
    await w.proxy.ensureReady();
    await w.proxy.setToken("github", null, undefined);
    expect(w.events.at(-1)).toBe(`delete ${PROXY_VM_PATHS.secretsDir}/github`);
  });
});

describe("policy change on a live proxy (setPolicy)", () => {
  test("host side first, then payloads, active.json last, wait for the proxy's status, then host services; old payloads removed", async () => {
    const w = world();
    await w.proxy.ensureReady();
    const start = w.events.length;
    w.setGeneration(generation(GEN_B, ["api.github.com"], [3000]));
    expect(await w.proxy.applyGeneration()).toBe(GEN_B);
    const after = w.events.slice(start).filter((e) => e !== `get ${STATUS}`);
    const hexA = "a".repeat(64);
    const hexB = "b".repeat(64);
    expect(after).toEqual([
      "readGeneration",
      "host side b api.github.com",
      `put ${PROXY_VM_PATHS.effectiveRoot}/generations/${hexB}/manifest.json`,
      `put ${PROXY_VM_PATHS.effectiveRoot}/generations/${hexB}/network-policy.json`,
      `put ${PROXY_VM_PATHS.effectiveRoot}/active.json`,
      "hostsvc [3000]",
      "put /run/runfree-proxy-status/host-service-gateway.json",
      `delete ${PROXY_VM_PATHS.effectiveRoot}/generations/${hexA}/manifest.json`,
      `delete ${PROXY_VM_PATHS.effectiveRoot}/generations/${hexA}/network-policy.json`,
    ]);
    // The same generation again is a no-op.
    const n = w.events.length;
    await w.proxy.applyGeneration();
    expect(w.events.slice(n)).toEqual(["readGeneration"]);
  });
});

describe("review fixes", () => {
  test("M1: a push that fails after active.json fails closed into a fresh boot; tokens then bind to it", async () => {
    const w = world();
    await w.proxy.ensureReady();
    w.setGeneration(generation(GEN_B));
    w.failHostsvc(1);
    expect(await w.proxy.applyGeneration()).toBe(GEN_B);
    const status = w.proxy.status();
    expect(status).toMatchObject({ state: "ready", boots: 2, controlGeneration: GEN_B });
    expect(w.events).toContain("kill 1");
    await w.proxy.setToken("github", Buffer.from("tok"), { bootId: status.bootId as string, controlGeneration: GEN_B });
  });

  test("M1: a push that fails before active.json keeps the VM and restores the host side", async () => {
    const w = world();
    await w.proxy.ensureReady();
    w.setGeneration({ ...generation(GEN_B, ["api.github.com"]), files: [{ path: "/etc/passwd", data: Buffer.from("x") }] });
    await expect(w.proxy.applyGeneration()).rejects.toMatchObject({ code: "refused-locally" });
    expect(w.proxy.status()).toMatchObject({ state: "ready", boots: 1, controlGeneration: GEN_A });
    expect(w.events.slice(-2)).toEqual(["host side b api.github.com", "host side a api.example.com"]);
  });

  test("L1: the OAuth marker counts only as a whole line before start", async () => {
    const inline = world({ consoleAtBoot: { 1: `[init] LOCKED\nnoise [proxy] ${OAUTH_MOUNT_FAILED_EVENT} x\n` } });
    await expect(inline.proxy.ensureReady()).rejects.toThrow();
    expect(inline.events).not.toContain("oauth quarantine");
    const late = world();
    await late.proxy.ensureReady();
    late.vms[0]?.emit(`[proxy] ${OAUTH_MOUNT_FAILED_EVENT} /dev/vdb failed\n`);
    late.vms[0]?.end("QEMU exited (code 0)");
    await waitFor(() => late.proxy.status().boots === 2 && late.proxy.status().state === "ready");
    expect(late.events).not.toContain("oauth quarantine");
  });
});

async function waitFor(check: () => boolean): Promise<void> {
  for (let i = 0; i < 500; i += 1) {
    if (check()) return;
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
  throw new Error("timed out");
}
