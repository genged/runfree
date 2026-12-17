import fs from "node:fs";
import path from "node:path";
import { Duplex, PassThrough } from "node:stream";

import { afterEach, describe, expect, test } from "vitest";

import { mkShortTmp } from "../../../../../tests/support/short-tmp.ts";

import { hostServiceService, MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";

import { HostServices } from "./host-services.ts";
import type { DialerClient } from "./dialer-process.ts";
import {
  DIALER_RESTART_MAX_MS,
  DIALER_RESTART_MIN_MS,
  type DialerHandle,
  type DialerLauncher,
  DialerSupervisor,
  defaultDialerLauncher,
  ProxyNet,
  type SupervisorClock,
} from "./proxy-net.ts";
import { ensureVmFolder, projectdPathsForVmDir } from "./state.ts";

type FakeDialer = DialerHandle & { calls: string[]; exit(code?: number): void; exitedFlag: boolean };

async function settle(rounds = 10): Promise<void> {
  for (let i = 0; i < rounds; i++) await new Promise((r) => setImmediate(r));
}

function harness(o: { failStarts?: number; exitDuringReplay?: number } = {}) {
  const dialers: FakeDialer[] = [];
  const timers: Array<{ fn: () => void; ms: number; live: boolean }> = [];
  const logs: string[] = [];
  let now = 1_000;
  let failures = o.failStarts ?? 0;
  let replayExits = o.exitDuringReplay ?? 0;
  const clock: SupervisorClock = {
    now: () => now,
    setTimeout: (fn, ms) => {
      const t = { fn, ms, live: true };
      timers.push(t);
      return { cancel: () => (t.live = false) };
    },
  };
  const launcher: DialerLauncher = {
    socketPath: "/state/vm/dialer/dialer.sock",
    start: async (events) => {
      if (failures > 0) {
        failures -= 1;
        throw new Error("rfconfine refused");
      }
      const d: FakeDialer = {
        calls: [],
        exitedFlag: false,
        get exited() {
          return d.exitedFlag;
        },
        setAllowed: async (hosts) => {
          d.calls.push(`allow ${hosts.join(",")}`);
          if (replayExits > 0) {
            replayExits -= 1;
            d.exitedFlag = true;
            events.onExit(1, null);
            throw new Error("dialer exited (1)");
          }
          return 0;
        },
        setAudit: async (ms) => {
          d.calls.push(`audit ${ms}`);
          return 0;
        },
        stop: () => d.calls.push("stop"),
        kill: () => d.calls.push("kill"),
        exit: (code = 1) => {
          d.exitedFlag = true;
          events.onExit(code, null);
        },
      };
      dialers.push(d);
      return d;
    },
  };
  const supervisor = new DialerSupervisor(launcher, (l) => logs.push(l), clock);
  const connects: string[] = [];
  const net = new ProxyNet({
    dialer: supervisor,
    log: (l) => logs.push(l),
    connectDialer: (p) => {
      connects.push(p);
      const s = new PassThrough();
      return s as unknown as Duplex;
    },
  });
  const fire = () => {
    const live = timers.filter((t) => t.live);
    for (const t of live) t.live = false;
    for (const t of live) t.fn();
    return live.map((t) => t.ms);
  };
  return { supervisor, net, dialers, timers, logs, connects, fire, advance: (ms: number) => (now += ms) };
}

function guestStream(service: number): Duplex & { service: number; opener: "guest" } {
  const s = new PassThrough() as unknown as Duplex & { service: number; opener: "guest" };
  Object.assign(s, { service, opener: "guest" });
  return s;
}

describe("dialer supervisor", () => {
  test("streams attach only once a dialer is ready; before that they are reset with no connect", async () => {
    const h = harness();
    const early = guestStream(MUX_SERVICES.dialer);
    h.net.onGuestOpen(early);
    expect(early.destroyed).toBe(true);
    expect(h.connects).toEqual([]);
    h.net.start();
    await settle();
    expect(h.supervisor.ready).toBe(true);
    const s = guestStream(MUX_SERVICES.dialer);
    h.net.onGuestOpen(s);
    expect(s.destroyed).toBe(false);
    expect(h.connects).toEqual(["/state/vm/dialer/dialer.sock"]);
  });

  test("refusal then reclaim: a dialer exit fails dialer streams closed; the restart replays the allowlist and audit window before it serves", async () => {
    const h = harness();
    h.net.start();
    await settle();
    await h.supervisor.setAllowed(["api.example.com"]);
    await h.supervisor.setAudit(60_000);
    expect(h.dialers[0]?.calls).toEqual(["allow api.example.com", "audit 60000"]);

    h.dialers[0]?.exit(1);
    expect(h.supervisor.ready).toBe(false);
    const refused = guestStream(MUX_SERVICES.dialer);
    h.net.onGuestOpen(refused);
    expect(refused.destroyed).toBe(true);
    expect(h.connects).toEqual([]);
    expect(h.logs.join("\n")).toMatch(/dialer exited \(1\); dialer streams are refused until it restarts/);

    // The restart waits for its backoff, then replays what the old dialer had (audit time keeps running).
    h.advance(10_000);
    expect(h.fire()).toEqual([DIALER_RESTART_MIN_MS]);
    await settle();
    expect(h.dialers).toHaveLength(2);
    expect(h.dialers[1]?.calls).toEqual(["allow api.example.com", "audit 50000"]);
    expect(h.supervisor.ready).toBe(true);
    const s = guestStream(MUX_SERVICES.dialer);
    h.net.onGuestOpen(s);
    expect(s.destroyed).toBe(false);
    expect(h.connects).toHaveLength(1);
  });

  test("a dialer that exits during its replay is never ready; the next one is", async () => {
    const h = harness({ exitDuringReplay: 1 });
    await h.supervisor.setAllowed(["a.example"]);
    h.supervisor.start();
    await settle();
    expect(h.supervisor.ready).toBe(false);
    const refused = guestStream(MUX_SERVICES.dialer);
    h.net.onGuestOpen(refused);
    expect(refused.destroyed).toBe(true);
    expect(h.fire()).toEqual([DIALER_RESTART_MIN_MS]);
    await settle();
    expect(h.dialers).toHaveLength(2);
    expect(h.dialers[1]?.calls).toEqual(["allow a.example"]);
    expect(h.supervisor.ready).toBe(true);
    expect(h.connects).toEqual([]);
  });

  test("start failures back off up to the cap and recover", async () => {
    const h = harness({ failStarts: 12 });
    h.supervisor.start();
    const delays: number[] = [];
    for (let i = 0; i < 12; i++) {
      await settle();
      delays.push(...h.fire());
    }
    await settle();
    expect(delays[0]).toBe(DIALER_RESTART_MIN_MS);
    expect(Math.max(...delays)).toBe(DIALER_RESTART_MAX_MS);
    expect(h.supervisor.ready).toBe(true);
    expect(h.supervisor.starts).toBe(13);
    expect(h.logs.filter((l) => l.startsWith("dialer start failed: rfconfine refused"))).toHaveLength(12);
  });

  test("close stops the dialer and never restarts it", async () => {
    const h = harness();
    h.net.start();
    await settle();
    h.net.close();
    expect(h.dialers[0]?.calls).toEqual(["stop"]);
    h.dialers[0]?.exit(0);
    expect(h.fire()).toEqual([]);
    expect(h.dialers).toHaveLength(1);
    const s = guestStream(MUX_SERVICES.dialer);
    h.net.onGuestOpen(s);
    expect(s.destroyed).toBe(true);
  });

  test("no dialer at all: every dialer stream is refused", () => {
    const logs: string[] = [];
    const net = new ProxyNet({ log: (l) => logs.push(l) });
    const s = guestStream(MUX_SERVICES.dialer);
    net.onGuestOpen(s);
    expect(s.destroyed).toBe(true);
    expect(logs).toEqual(["dialer stream refused: no dialer is ready"]);
  });
});

describe("the proxy VM rf.net mux options", () => {
  test("approvedHostServices reads the live approved ports at each call; host-service streams go to HostServices", () => {
    const hostServices = new HostServices({ deps: { connect: () => { throw new Error("no connect in this test"); }, setTimeout: () => ({ cancel: () => {} }) } });
    const net = new ProxyNet({ hostServices, log: () => {} });
    const { approvedHostServices, onOpen } = net.muxOptions();
    expect([...(approvedHostServices?.() ?? [])]).toEqual([]);
    hostServices.setApproved([5432]);
    expect([...(approvedHostServices?.() ?? [])]).toEqual([5432]);
    // An unapproved port: refused by HostServices, no connect.
    const s = guestStream(hostServiceService(6379));
    onOpen(s as never);
    expect(s.destroyed).toBe(true);
  });
});

describe("the default dialer launcher on macOS: sandbox-exec, not rfconfine (D41)", () => {
  const roots: string[] = [];
  afterEach(() => {
    for (const r of roots.splice(0)) fs.rmSync(r, { recursive: true, force: true });
  });
  const setup = () => {
    // Short: ensureVmFolder refuses a folder too deep for unix sockets (macOS $TMPDIR is).
    const root = mkShortTmp("rf-dialer-launch-");
    roots.push(root);
    const paths = projectdPathsForVmDir(path.join(root, "state"), path.join(root, "state", "vm"));
    ensureVmFolder(paths);
    const bin = path.join(root, "bin", "runfree");
    fs.mkdirSync(path.dirname(bin));
    fs.writeFileSync(bin, "", { mode: 0o755 });
    return { paths, bin };
  };
  const handle = (): DialerHandle => ({ setAllowed: async () => 0, setAudit: async () => {}, stop: () => {}, kill: () => {}, exited: false }) as unknown as DialerHandle;

  test("a start runs the dialer through sandbox-exec with the dialer profile; no VM parts are read", async () => {
    const { paths, bin } = setup();
    const seen: Parameters<typeof DialerClient.start>[0][] = [];
    const launcher = defaultDialerLauncher(paths, bin, {
      platform: "darwin",
      sandboxExec: () => "/usr/bin/sandbox-exec",
      start: async (o) => {
        seen.push(o);
        return handle() as unknown as DialerClient;
      },
    });
    await launcher.start({ onExit: () => {}, onLog: () => {} });
    const o = seen[0] as Parameters<typeof DialerClient.start>[0];
    expect(o.confine).toMatchObject({ sandboxExec: "/usr/bin/sandbox-exec", profile: { helper: "dialer", net: "host", sock: [paths.dialerDir] } });
    expect("rfconfine" in o.confine).toBe(false);
    expect(o.command.slice(0, 3)).toEqual([bin, "runtime", "dialer"]);
    expect(o.socketPath).toBe(paths.dialerSocket);
    expect(fs.statSync(paths.dialerDir).mode & 0o777).toBe(0o700);
  });

  test("refusal then reclaim: no usable sandbox-exec refuses the start before any spawn; the next start checks again and runs", async () => {
    const { paths, bin } = setup();
    let present = false;
    let starts = 0;
    const launcher = defaultDialerLauncher(paths, bin, {
      platform: "darwin",
      sandboxExec: () => {
        if (!present) throw new Error("refusing to start the dialer: /usr/bin/sandbox-exec is missing; the dialer runs only under the macOS sandbox");
        return "/usr/bin/sandbox-exec";
      },
      start: async () => {
        starts += 1;
        return handle() as unknown as DialerClient;
      },
    });
    await expect(launcher.start({ onExit: () => {}, onLog: () => {} })).rejects.toThrow(/sandbox-exec is missing/);
    expect(starts).toBe(0);
    present = true;
    await launcher.start({ onExit: () => {}, onLog: () => {} });
    expect(starts).toBe(1);
  });
});
