import { describe, expect, test } from "vitest";

import { KERNEL_FALLBACK_TUNNELS, proveEmptyNetns } from "./netns-proof.ts";

const DEV_HEADER = [
  "Inter-|   Receive                                                |  Transmit",
  " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed",
];
const row = (name: string) => `${name.padStart(6)}:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0`;
const ROUTE_HEADER = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT";

type Files = { dev?: string; route?: string; if_inet6?: string };

function proc(pid: number, files: Files) {
  const reads: string[] = [];
  return {
    reads,
    deps: {
      readFile(path: string): string {
        reads.push(path);
        const name = path.slice(`/proc/${pid}/net/`.length) as keyof Files;
        const text = files[name];
        if (text === undefined) throw Object.assign(new Error(`EACCES: ${path}`), { code: "EACCES" });
        return text;
      },
    },
  };
}

const empty = (names: string[]): Files => ({ dev: [...DEV_HEADER, ...names.map(row), ""].join("\n"), route: `${ROUTE_HEADER}\n`, if_inet6: "" });

describe("proveEmptyNetns (VM-CF-3)", () => {
  test("lo alone passes, reading the helper's own /proc files", () => {
    const { deps, reads } = proc(42, empty(["lo"]));
    expect(() => proveEmptyNetns(42, deps)).not.toThrow();
    expect(reads).toEqual(["/proc/42/net/dev", "/proc/42/net/route", "/proc/42/net/if_inet6"]);
  });

  test("lo plus every kernel fallback tunnel name passes (unpadded names too)", () => {
    const files = empty(["lo", ...KERNEL_FALLBACK_TUNNELS]);
    files.dev = `${files.dev}gretap0:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n`;
    expect(() => proveEmptyNetns(7, proc(7, files).deps)).not.toThrow();
  });

  test.each(["tap0", "veth1a2b", "eth0", "wg0", "gre1", "sit1", "lo0", "tun0"])("interface %s fails", (name) => {
    expect(() => proveEmptyNetns(7, proc(7, empty(["lo", name])).deps)).toThrow(`interface "${name}"`);
  });

  test("any IPv4 route fails, even a loopback one", () => {
    const files = empty(["lo"]);
    files.route = `${ROUTE_HEADER}\nlo\t0000007F\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n`;
    expect(() => proveEmptyNetns(7, proc(7, files).deps)).toThrow(/IPv4 route/);
  });

  test("any IPv6 address fails, even ::1 on lo", () => {
    const files = empty(["lo"]);
    files.if_inet6 = "00000000000000000000000000000001 01 80 10 80       lo\n";
    expect(() => proveEmptyNetns(7, proc(7, files).deps)).toThrow(/IPv6 address/);
  });

  test.each(["dev", "route", "if_inet6"] as const)("unreadable %s fails closed", (name) => {
    const files = empty(["lo"]);
    delete files[name];
    expect(() => proveEmptyNetns(7, proc(7, files).deps)).toThrow(/cannot read/);
  });

  test.each([
    ["no header", row("lo")],
    ["header only", DEV_HEADER.join("\n")],
    ["unparsable row", [...DEV_HEADER, "lo 0 0 0"].join("\n")],
    ["empty file", ""],
  ])("net/dev with %s fails closed", (_label, dev) => {
    expect(() => proveEmptyNetns(7, proc(7, { ...empty(["lo"]), dev }).deps)).toThrow(/not empty/);
  });

  test("an empty net/route passes: the kernel prints no header when the namespace has no IPv4 table (seen live)", () => {
    expect(() => proveEmptyNetns(7, proc(7, { ...empty(["lo"]), route: "" }).deps)).not.toThrow();
  });

  test("a net/route row without its header fails closed", () => {
    const route = "lo\t0000007F\t00000000\t0001\t0\t0\t0\t000000FF\t0\t0\t0\n";
    expect(() => proveEmptyNetns(7, proc(7, { ...empty(["lo"]), route }).deps)).toThrow(/route header/);
  });

  test.each([0, -1, 1.5, Number.NaN])("bad pid %s fails before any read", (pid) => {
    const { deps, reads } = proc(7, empty(["lo"]));
    expect(() => proveEmptyNetns(pid, deps)).toThrow(/bad pid/);
    expect(reads).toEqual([]);
  });
});
