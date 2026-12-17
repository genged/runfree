// Test support: fakes for every side effect of the proxy VM lifecycle, each
// recorded in `events` in order. Each launched VM answers control requests
// like vm-entry's receiver: the request proxy's status file names the active
// generation once started; a token put needs the VM's boot id and active
// generation. Shared by proxy-vm.test.ts and daemon-proxy.test.ts.

import { Duplex } from "node:stream";

import { PROXY_VM_PATHS, VM_CONTROL_PROTOCOL_VERSION } from "@runfree/runtime-contracts/vm-control";
import { MUX_SERVICES } from "@runfree/runtime-contracts/vm-mux-frames";

import type { BootProof } from "../console.ts";
import type { HostMuxOptions } from "../mux.ts";
import type { QmpEvents } from "../qmp.ts";
import type { EffectiveGeneration } from "./proxy-authority.ts";
import type { LaunchedQemu, ProxyVmDeps } from "./proxy-vm.ts";

export const GEN_A = `sha256:${"a".repeat(64)}`;
export const GEN_B = `sha256:${"b".repeat(64)}`;
export const BUILD = `sha256:${"c".repeat(64)}`;
export const STATUS = "/run/runfree-proxy-status/request-proxy/request-proxy.json";

export function generation(id: string, hosts = ["api.example.com"], ports: number[] = []): EffectiveGeneration {
  const hex = id.slice(7);
  return {
    controlGeneration: id,
    policyGeneration: `sha256:${"d".repeat(64)}`,
    files: [
      { path: `${PROXY_VM_PATHS.effectiveRoot}/generations/${hex}/manifest.json`, data: Buffer.from("{}") },
      { path: `${PROXY_VM_PATHS.effectiveRoot}/generations/${hex}/network-policy.json`, data: Buffer.from("{}") },
      { path: `${PROXY_VM_PATHS.effectiveRoot}/active.json`, data: Buffer.from(JSON.stringify({ controlGeneration: id })) },
    ],
    allowedHosts: hosts,
    hostServicePorts: ports,
  };
}

export type FakeProxyVm = {
  proof: BootProof;
  bootId: string;
  /** Resolve to end this QEMU. */
  end(why: string): void;
  killed: boolean;
  console(listener: (chunk: Buffer) => void): void;
  emit(text: string): void;
  started: boolean;
  active: string | null;
  /** Files the host put (and the test seeded as proxy-written), by VM path. */
  files: Map<string, string>;
};

/**
 * Fakes for every side effect, each recorded in `events` in order. Each
 * launched VM answers control requests like vm-entry's receiver: the status
 * file names the active generation once started.
 */
export type FakeWorldOptions = { proofs?: BootProof[]; netnsFails?: number[]; noCa?: boolean; consoleAtBoot?: Record<number, string>; launcher?: "vz" };

export function fakeProxyWorld(o: FakeWorldOptions = {}) {
  const events: string[] = [];
  const vms: FakeProxyVm[] = [];
  let gen: EffectiveGeneration | undefined = generation(GEN_A);
  let hostsvcFails = 0;
  let violation: HostMuxOptions["onViolation"] | undefined;

  const launch = (): LaunchedQemu => {
    const n = vms.length + 1;
    events.push(`launch ${n}`);
    let end!: (why: string) => void;
    const exited = new Promise<string>((resolve) => (end = resolve));
    const listeners: ((c: Buffer) => void)[] = [];
    const vm: FakeProxyVm = {
      proof: o.proofs?.[n - 1] ?? "locked",
      bootId: `0000000${n}-0000-4000-8000-000000000000`,
      end: (why) => end(why),
      killed: false,
      console: (l) => listeners.push(l),
      emit: (text) => {
        for (const l of listeners) l(Buffer.from(text));
      },
      started: false,
      active: null,
      files: new Map(),
    };
    vms.push(vm);
    setImmediate(() => {
      const text = o.consoleAtBoot?.[n];
      if (text !== undefined) {
        vm.emit(text);
        vm.end("QEMU exited (code 0)");
      }
    });
    return {
      ...(o.launcher === undefined ? {} : { launcher: o.launcher }),
      waiterPid: o.launcher === "vz" ? -1 : 1000 + n,
      get proof() {
        return vm.proof;
      },
      proofLine: vm.proof === "locked" ? "[init] LOCKED" : "[init] LOCK-FAILED",
      onConsole: (l) => vm.console(l),
      exited,
      kill: () => {
        if (!vm.killed) events.push(`kill ${n}`);
        vm.killed = true;
        end("killed");
      },
    };
  };

  const receiver = (vm: FakeProxyVm, request: Record<string, unknown>): Record<string, unknown> => {
    const op = String(request.op);
    const path = String(request.path ?? "");
    events.push(op === "put" || op === "delete" || op === "get" ? `${op} ${path}` : op === "hostsvc" ? `hostsvc ${JSON.stringify(request.ports)}` : op);
    if (op === "hello") return { ok: true, v: VM_CONTROL_PROTOCOL_VERSION, build: BUILD, bootId: vm.bootId, started: vm.started, controlGeneration: vm.active };
    if (op === "put" && path.endsWith("/active.json") && path.startsWith(PROXY_VM_PATHS.effectiveRoot)) {
      vm.active = JSON.parse(Buffer.from(String(request.data), "base64").toString()).controlGeneration as string;
    }
    if (op === "put" && path.startsWith(PROXY_VM_PATHS.secretsDir)) {
      const bind = request.bind as { bootId: string; controlGeneration: string } | undefined;
      if (bind?.bootId !== vm.bootId || bind.controlGeneration !== vm.active) return { ok: false, code: "binding-stale", message: "stale" };
    }
    if (op === "put") vm.files.set(path, Buffer.from(String(request.data), "base64").toString());
    if (op === "delete") vm.files.delete(path);
    if (op === "list") {
      const dir = `${String(request.dir)}/`;
      events[events.length - 1] = `list ${String(request.dir)}`;
      return { ok: true, names: [...vm.files.keys()].filter((f) => f.startsWith(dir) && !f.slice(dir.length).includes("/")).map((f) => f.slice(dir.length)).sort() };
    }
    if (op === "get" && path !== STATUS) {
      const text = vm.files.get(path);
      return text === undefined ? { ok: false, code: "not-found", message: "file does not exist" } : { ok: true, data: Buffer.from(text).toString("base64") };
    }
    if (op === "hostsvc" && hostsvcFails > 0) {
      hostsvcFails -= 1;
      return { ok: false, code: "io-error", message: "the bridge did not take the host-service ports" };
    }
    if (op === "start") vm.started = true;
    if (op === "get" && path === STATUS) {
      if (!vm.started) return { ok: false, code: "not-found", message: "no status" };
      const status = { generation: "g", controlGeneration: vm.active, policyGeneration: "g", appliedAt: "2026-11-23T00:00:00.000Z" };
      return { ok: true, data: Buffer.from(`${JSON.stringify(status)}\n`).toString("base64") };
    }
    return { ok: true };
  };

  const mux = (options: HostMuxOptions) => {
    const vm = vms.at(-1) as FakeProxyVm;
    if (options.port === "rf.ctl") violation = options.onViolation;
    events.push(`mux ${options.port}`);
    return {
      start: () => {},
      whenReady: () => Promise.resolve(),
      resync: (why: string) => events.push(`resync ${options.port} ${why}`),
      close: () => {},
      open: (service: number): Duplex => {
        if (vm.killed) throw new Error("mux closed");
        if (service === MUX_SERVICES.time) {
          events.push("time");
          // The guest bridge's answer: the clock is set.
          const t: Duplex = new Duplex({ read() {}, write(_c, _e, cb) { setImmediate(() => t.push("ok\n")); cb(); } });
          return t;
        }
        if (service !== MUX_SERVICES.control) {
          events.push(`open ${service}`);
          return new Duplex({ read() {}, write(_c, _e, cb) { cb(); } });
        }
        let text = "";
        const d: Duplex = new Duplex({
          read() {},
          write(chunk: Buffer, _e, cb) {
            text += chunk.toString();
            const nl = text.indexOf("\n");
            if (nl >= 0) {
              const reply = receiver(vm, JSON.parse(text.slice(0, nl)) as Record<string, unknown>);
              setImmediate(() => d.push(`${JSON.stringify(reply)}\n`));
            }
            cb();
          },
        });
        return d;
      },
    };
  };

  let qmpEvents: QmpEvents | undefined;
  const deps: ProxyVmDeps = {
    readCa: () => {
      events.push("readCa");
      if (o.noCa) throw new Error("the project CA is missing");
      return { cert: Buffer.from("CERT"), key: Buffer.from("KEY") };
    },
    readGeneration: () => {
      events.push("readGeneration");
      return gen;
    },
    oauthDisk: {
      ensure: () => {
        events.push("oauth ensure");
        return "/state/proxy-oauth.ext4";
      },
      quarantine: () => {
        events.push("oauth quarantine");
        return "/state/proxy-oauth.ext4.broken";
      },
    },
    prepareFolder: () => events.push("prepareFolder") && undefined,
    launch,
    helperPid: (waiter) => {
      if (waiter < 0) throw new Error("no rfconfine waiter to look up");
      return waiter + 1;
    },
    proveNetns: (pid) => {
      events.push(`netns ${pid}`);
      if (o.netnsFails?.includes(pid - 1001)) throw new Error(`the network namespace of helper process ${pid} is not empty (interface "eth0")`);
    },
    mux,
    qmp: (_path, ev) => {
      qmpEvents = ev;
      return { start: () => {}, close: () => {} };
    },
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, Math.min(ms, 2))),
    now: () => Date.now(),
  };

  return {
    deps,
    events,
    vms,
    setGeneration: (g: EffectiveGeneration | undefined) => (gen = g),
    failHostsvc: (n: number) => (hostsvcFails = n),
    violate: () => violation?.(Object.assign(new Error("oversize frame"), { code: "oversize" }) as never),
    qmp: () => qmpEvents,
  };
}
