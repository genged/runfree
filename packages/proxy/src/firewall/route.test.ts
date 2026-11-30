import { describe, expect, test } from "vitest";

import type { CommandRunner, FirewallCommand, CommandRunOptions, CommandResult } from "./command.ts";
import type { FirewallPlan } from "./nftables.ts";
import { discoverInterfaces, ensureDefaultRoute, hasIpv6DefaultRoute, verifyFirewallState } from "./route.ts";

const plan: FirewallPlan = {
  policyPath: "/app/proxy/policy/network-policy.json",
  policyGeneration: `sha256:${"a".repeat(64)}`,
  internal: {
    iface: "eth0",
    proxyIp: "172.30.0.10",
    proxyPort: 8080,
  },
  egress: {
    iface: "eth1",
    sourceIp: "172.30.1.10",
    gatewayIp: "172.30.1.1",
  },
  allowedHosts: ["api.github.com"],
  nftables: {
    tableName: "runfree_proxy",
    setName: "allowed_ipv4",
    maxElements: 65536,
    sessionSetName: "session_ipv4",
    sessionMaxElements: 256,
    auditSetName: "audit_ipv4",
    auditDrainingSetName: "audit_draining_ipv4",
    auditMaxElements: 256,
    hostServiceSetName: "host_service",
    hostServiceDrainingSetName: "host_service_draining",
    hostServiceGatewaySetName: "host_service_gateways",
    hostServiceGatewayMaxElements: 8,
    hostServiceMaxElements: 64,
  },
  hostServiceDrainSeconds: 30,
  refresh: {
    policyCheckIntervalSeconds: 1,
    dnsRefreshIntervalSeconds: 300,
    maxStaleHostSeconds: 600,
  },
  audit: {
    markerPath: "/run/runfree-proxy-audit/active.json",
    spoolPath: "/run/runfree-proxy-audit-spool/spool.txt",
    resolvedHostsPath: "/run/runfree-proxy-audit/resolved-hosts.json",
    resolveBudgetPerTick: 8,
    drainSeconds: 30,
  },
};

type RecordedCall = {
  args: readonly string[];
  command: FirewallCommand;
  input?: string;
};

function routeJson(dev: string, src: string): string {
  return JSON.stringify([{ dev, src }]);
}

function createRunner(options: {
  routes: string[];
  nftFails?: boolean;
  nftSetOutputs?: Record<string, string>;
  nftMissingSets?: readonly string[];
}): { calls: RecordedCall[]; runner: CommandRunner } {
  const calls: RecordedCall[] = [];
  const routes = [...options.routes];
  return {
    calls,
    runner: {
      async run(command: FirewallCommand, args: readonly string[], runOptions?: CommandRunOptions): Promise<CommandResult> {
        calls.push({ command, args, input: runOptions?.input });
        if (command === "ip" && args.join(" ") === "-json route get 1.1.1.1") {
          return { stdout: routes.shift() ?? routeJson("eth9", "172.30.9.10"), stderr: "" };
        }
        if (command === "ip" && args[0] === "route" && args[1] === "replace") {
          return { stdout: "", stderr: "" };
        }
        if (command === "nft") {
          if (options.nftFails) throw new Error("nft unavailable");
          const setName = args[0] === "list" && args[1] === "set" ? args[4] : undefined;
          if (setName && options.nftMissingSets?.includes(setName)) {
            throw new Error(`Error: No such file or directory; set ${setName}`);
          }
          return { stdout: (setName && options.nftSetOutputs?.[setName]) ?? "", stderr: "" };
        }
        throw new Error(`unexpected command: ${command} ${args.join(" ")}`);
      },
    },
  };
}

describe("proxy firewall route verification", () => {
  test("leaves the default route untouched when it already uses proxy egress", async () => {
    const { calls, runner } = createRunner({
      routes: [routeJson("eth1", "172.30.1.10")],
    });

    await ensureDefaultRoute(plan, runner);

    expect(calls).toEqual([
      { command: "ip", args: ["-json", "route", "get", "1.1.1.1"], input: undefined },
    ]);
  });

  test("repairs the default route through the proxy egress interface and source", async () => {
    const { calls, runner } = createRunner({
      routes: [
        routeJson("eth0", "172.30.0.10"),
        routeJson("eth1", "172.30.1.10"),
      ],
    });

    await ensureDefaultRoute(plan, runner);

    expect(calls).toEqual([
      { command: "ip", args: ["-json", "route", "get", "1.1.1.1"], input: undefined },
      {
        command: "ip",
        args: ["route", "replace", "default", "via", "172.30.1.1", "dev", "eth1", "src", "172.30.1.10"],
        input: undefined,
      },
      { command: "ip", args: ["-json", "route", "get", "1.1.1.1"], input: undefined },
    ]);
  });

  test("fails when route repair does not put egress traffic on the proxy egress interface", async () => {
    const { runner } = createRunner({
      routes: [
        routeJson("eth0", "172.30.0.10"),
        routeJson("eth0", "172.30.0.10"),
      ],
    });

    await expect(ensureDefaultRoute(plan, runner))
      .rejects.toThrow("default egress route still uses eth0 src 172.30.0.10");
  });

  test("verifies route and nftables inspectability without mutating firewall state", async () => {
    const { calls, runner } = createRunner({
      routes: [routeJson("eth1", "172.30.1.10")],
    });

    await verifyFirewallState(plan, runner);

    expect(calls).toEqual([
      { command: "ip", args: ["-json", "route", "get", "1.1.1.1"], input: undefined },
      { command: "nft", args: ["list", "ruleset"], input: undefined },
      { command: "nft", args: ["list", "set", "inet", "runfree_proxy", "allowed_ipv4"], input: undefined },
      { command: "nft", args: ["list", "set", "inet", "runfree_proxy", "session_ipv4"], input: undefined },
      { command: "nft", args: ["list", "set", "inet", "runfree_proxy", "host_service"], input: undefined },
      { command: "nft", args: ["list", "set", "inet", "runfree_proxy", "host_service_draining"], input: undefined },
      { command: "nft", args: ["list", "set", "inet", "runfree_proxy", "host_service_gateways"], input: undefined },
      { command: "nft", args: ["list", "set", "inet", "runfree_proxy", "audit_ipv4"], input: undefined },
      { command: "nft", args: ["list", "set", "inet", "runfree_proxy", "audit_draining_ipv4"], input: undefined },
    ]);
  });

  test("fails verification when any host-service set is missing, and passes once it exists", async () => {
    for (const hostServiceSet of ["host_service", "host_service_draining", "host_service_gateways"] as const) {
      const missing = createRunner({ routes: [routeJson("eth1", "172.30.1.10")], nftMissingSets: [hostServiceSet] });
      await expect(verifyFirewallState(plan, missing.runner)).rejects.toThrow(`set ${hostServiceSet}`);
    }
    // Members legitimately change at runtime: a populated accept set verifies.
    const populated = createRunner({
      routes: [routeJson("eth1", "172.30.1.10")],
      nftSetOutputs: { host_service: "set host_service {\n  elements = { 192.168.65.254 . 10882 }\n}" },
    });
    await expect(verifyFirewallState(plan, populated.runner)).resolves.toBeUndefined();
  });

  test("fails when nftables state cannot be inspected", async () => {
    const { runner } = createRunner({
      routes: [routeJson("eth1", "172.30.1.10")],
      nftFails: true,
    });

    await expect(verifyFirewallState(plan, runner)).rejects.toThrow("nft unavailable");
  });

  test("fails enforce-mode verification when an always-present audit set is not empty", async () => {
    for (const auditSet of ["audit_ipv4", "audit_draining_ipv4"] as const) {
      const { runner } = createRunner({
        routes: [routeJson("eth1", "172.30.1.10")],
        nftSetOutputs: {
          [auditSet]: [
            `set ${auditSet} {`,
            "  type ipv4_addr",
            "  size 256",
            "  elements = { 203.0.113.7 }",
            "}",
          ].join("\n"),
        },
      });

      await expect(verifyFirewallState(plan, runner))
        .rejects.toThrow(`proxy firewall audit set ${auditSet} is not empty in enforce mode`);
    }
  });
});

const ADDR_ARGS = ["-json", "-4", "addr", "show"];
const ROUTE_GET_ARGS = ["-json", "route", "get", "1.1.1.1"];
const IPV6_ARGS = ["-json", "-6", "route", "show", "default"];

type AddrEntry = { ifname?: string; addr_info?: Array<{ family?: string; local?: string }> };

function addrJson(entries: AddrEntry[]): string {
  return JSON.stringify(entries);
}

const standardAddrs = addrJson([
  { ifname: "lo", addr_info: [{ family: "inet", local: "127.0.0.1" }] },
  { ifname: "eth0@if12", addr_info: [{ family: "inet", local: "172.30.0.10" }] },
  { ifname: "eth1@if14", addr_info: [{ family: "inet", local: "172.30.1.10" }] },
]);

function withIfaces(internalIface: string, egressIface: string): FirewallPlan {
  return {
    ...plan,
    internal: { ...plan.internal, iface: internalIface },
    egress: { ...plan.egress, iface: egressIface },
  };
}

// Scripted runner: each `ip` call shape has its own queue of outputs (or errors).
function createScriptedRunner(script: {
  addr?: Array<string | Error>;
  route?: Array<string | Error>;
  replace?: Error;
  ipv6?: Array<string | Error>;
}): { calls: RecordedCall[]; runner: CommandRunner } {
  const calls: RecordedCall[] = [];
  const addr = [...(script.addr ?? [])];
  const route = [...(script.route ?? [])];
  const ipv6 = [...(script.ipv6 ?? [])];
  const next = (queue: Array<string | Error>, label: string): CommandResult => {
    const item = queue.shift();
    if (item === undefined) throw new Error(`unscripted ${label}`);
    if (item instanceof Error) throw item;
    return { stdout: item, stderr: "" };
  };
  return {
    calls,
    runner: {
      async run(command: FirewallCommand, args: readonly string[], runOptions?: CommandRunOptions): Promise<CommandResult> {
        calls.push({ command, args, input: runOptions?.input });
        const joined = args.join(" ");
        if (command === "ip" && joined === ADDR_ARGS.join(" ")) return next(addr, "addr");
        if (command === "ip" && joined === ROUTE_GET_ARGS.join(" ")) return next(route, "route");
        if (command === "ip" && joined === IPV6_ARGS.join(" ")) return next(ipv6, "ipv6");
        if (command === "ip" && args[0] === "route" && args[1] === "replace") {
          if (script.replace) throw script.replace;
          return { stdout: "", stderr: "" };
        }
        if (command === "nft") return { stdout: "", stderr: "" };
        throw new Error(`unexpected command: ${command} ${joined}`);
      },
    },
  };
}

describe("proxy firewall interface discovery", () => {
  // D1
  test("keeps both configured interfaces and runs no ip command", async () => {
    const { calls, runner } = createScriptedRunner({});
    const result = await discoverInterfaces(withIfaces("eth0", "eth1"), runner);
    expect(result.internal.iface).toBe("eth0");
    expect(result.egress.iface).toBe("eth1");
    expect(calls).toEqual([]);
  });

  // D2
  test("discovers both interfaces from the IPv4 address map without mutating the input plan", async () => {
    const input = withIfaces("", "");
    const snapshot = structuredClone(input);
    const { calls, runner } = createScriptedRunner({ addr: [standardAddrs] });

    const result = await discoverInterfaces(input, runner);

    expect(calls).toEqual([{ command: "ip", args: ADDR_ARGS, input: undefined }]);
    expect(result).toEqual(withIfaces("eth0", "eth1"));
    expect(result).not.toBe(input);
    expect(input).toEqual(snapshot);
  });

  test("maps internal by proxy IP and egress by source IP, not by list order", async () => {
    const { runner } = createScriptedRunner({
      addr: [addrJson([
        { ifname: "eth7", addr_info: [{ family: "inet", local: "172.30.1.10" }] },
        { ifname: "eth3", addr_info: [{ family: "inet", local: "172.30.0.10" }] },
      ])],
    });
    const result = await discoverInterfaces(withIfaces("", ""), runner);
    expect(result.internal.iface).toBe("eth3");
    expect(result.egress.iface).toBe("eth7");
  });

  // D3
  test("discovers only the missing egress interface and keeps the configured internal one", async () => {
    const { calls, runner } = createScriptedRunner({ addr: [standardAddrs] });
    const result = await discoverInterfaces(withIfaces("eth5", ""), runner);
    expect(result.internal.iface).toBe("eth5");
    expect(result.egress.iface).toBe("eth1");
    expect(calls).toHaveLength(1);
  });

  test("discovers only the missing internal interface and keeps the configured egress one", async () => {
    const { runner } = createScriptedRunner({ addr: [standardAddrs] });
    const result = await discoverInterfaces(withIfaces("", "eth6"), runner);
    expect(result.internal.iface).toBe("eth0");
    expect(result.egress.iface).toBe("eth6");
  });

  // D4
  test("strips @peer and trailing colon suffixes from configured interfaces", async () => {
    const { calls, runner } = createScriptedRunner({});
    const result = await discoverInterfaces(withIfaces("eth0@if12", "eth1:"), runner);
    expect(result.internal.iface).toBe("eth0");
    expect(result.egress.iface).toBe("eth1");
    expect(calls).toEqual([]);
  });

  test("strips @peer and trailing colon suffixes from discovered ifnames", async () => {
    const { runner } = createScriptedRunner({
      addr: [addrJson([
        { ifname: "eth0@if12", addr_info: [{ family: "inet", local: "172.30.0.10" }] },
        { ifname: "eth1:", addr_info: [{ family: "inet", local: "172.30.1.10" }] },
      ])],
    });
    const result = await discoverInterfaces(withIfaces("", ""), runner);
    expect(result.internal.iface).toBe("eth0");
    expect(result.egress.iface).toBe("eth1");
  });

  test("treats a configured iface that cleans to empty as missing", async () => {
    const { calls, runner } = createScriptedRunner({ addr: [standardAddrs] });
    const result = await discoverInterfaces(withIfaces("@if12", "eth1"), runner);
    expect(result.internal.iface).toBe("eth0");
    expect(calls).toHaveLength(1);
  });

  // Current behavior: whitespace is not trimmed, so the plan keeps "  " and
  // validateFirewallPlan rejects it (fail-closed). SPEC D4 expected it to be
  // treated as missing; recorded as a possible bug in EVIDENCE.md.
  test("whitespace-only configured iface is kept and rejected by validation (current behavior)", async () => {
    const { calls, runner } = createScriptedRunner({ addr: [standardAddrs] });
    await expect(discoverInterfaces(withIfaces("  ", "eth1"), runner))
      .rejects.toThrow("invalid internal interface:   ");
    expect(calls).toEqual([]);
  });

  test.fails("SPEC D4: whitespace-only configured iface is treated as missing", async () => {
    const { runner } = createScriptedRunner({ addr: [standardAddrs] });
    const result = await discoverInterfaces(withIfaces("  ", "eth1"), runner);
    expect(result.internal.iface).toBe("eth0");
  });

  // D5
  test("ignores entries without ifname, non-inet families, missing local, and missing addr_info", async () => {
    const { runner } = createScriptedRunner({
      addr: [addrJson([
        { addr_info: [{ family: "inet", local: "172.30.0.10" }] },
        { ifname: "", addr_info: [{ family: "inet", local: "172.30.0.10" }] },
        { ifname: "eth8", addr_info: [{ family: "inet6", local: "172.30.0.10" }] },
        { ifname: "eth9", addr_info: [{ family: "inet" }] },
        { ifname: "eth10" },
        { ifname: "eth0", addr_info: [{ local: "172.30.1.10" }] },
      ])],
    });
    await expect(discoverInterfaces(withIfaces("", ""), runner))
      .rejects.toThrow("could not identify internal interface for proxy IP 172.30.0.10");
    const egressOnly = createScriptedRunner({
      addr: [addrJson([{ ifname: "eth0", addr_info: [{ local: "172.30.1.10" }] }])],
    });
    await expect(discoverInterfaces(withIfaces("eth0", ""), egressOnly.runner))
      .rejects.toThrow("could not identify interface for proxy egress IP 172.30.1.10");
  });

  test("maps every IPv4 address on one interface to that interface", async () => {
    const { runner } = createScriptedRunner({
      addr: [addrJson([
        { ifname: "eth0", addr_info: [{ family: "inet", local: "10.0.0.5" }, { family: "inet", local: "172.30.0.10" }] },
        { ifname: "eth1", addr_info: [{ family: "inet6", local: "fd00::1" }, { family: "inet", local: "172.30.1.10" }] },
      ])],
    });
    const result = await discoverInterfaces(withIfaces("", ""), runner);
    expect(result.internal.iface).toBe("eth0");
    expect(result.egress.iface).toBe("eth1");
  });

  // D6
  test("fails when no interface holds the proxy IP", async () => {
    const { runner } = createScriptedRunner({
      addr: [addrJson([{ ifname: "eth1", addr_info: [{ family: "inet", local: "172.30.1.10" }] }])],
    });
    await expect(discoverInterfaces(withIfaces("", ""), runner))
      .rejects.toThrow("could not identify internal interface for proxy IP 172.30.0.10");
  });

  test("fails when no interface holds the egress source IP", async () => {
    const { runner } = createScriptedRunner({
      addr: [addrJson([{ ifname: "eth0", addr_info: [{ family: "inet", local: "172.30.0.10" }] }])],
    });
    await expect(discoverInterfaces(withIfaces("", ""), runner))
      .rejects.toThrow("could not identify interface for proxy egress IP 172.30.1.10");
  });

  test.each([
    ["malformed JSON", "{not json"],
    ["empty output", ""],
    ["empty list", "[]"],
  ])("treats %s from ip addr as no addresses", async (_label, stdout) => {
    const both = createScriptedRunner({ addr: [stdout] });
    await expect(discoverInterfaces(withIfaces("", ""), both.runner))
      .rejects.toThrow("could not identify internal interface for proxy IP 172.30.0.10");
    const egressOnly = createScriptedRunner({ addr: [stdout] });
    await expect(discoverInterfaces(withIfaces("eth0", ""), egressOnly.runner))
      .rejects.toThrow("could not identify interface for proxy egress IP 172.30.1.10");
  });

  test("propagates a runner error from ip addr", async () => {
    const { runner } = createScriptedRunner({ addr: [new Error("ip: permission denied")] });
    await expect(discoverInterfaces(withIfaces("", ""), runner)).rejects.toThrow("ip: permission denied");
  });

  // D7
  test("rejects a discovered plan whose internal and egress interfaces are the same", async () => {
    const { runner } = createScriptedRunner({
      addr: [addrJson([{
        ifname: "eth0",
        addr_info: [{ family: "inet", local: "172.30.0.10" }, { family: "inet", local: "172.30.1.10" }],
      }])],
    });
    await expect(discoverInterfaces(withIfaces("", ""), runner))
      .rejects.toThrow("internal and egress interfaces must differ: eth0");
  });

  test("rejects a discovered ifname that fails interface validation", async () => {
    const { runner } = createScriptedRunner({
      addr: [addrJson([
        { ifname: "eth 0;drop", addr_info: [{ family: "inet", local: "172.30.0.10" }] },
        { ifname: "eth1", addr_info: [{ family: "inet", local: "172.30.1.10" }] },
      ])],
    });
    await expect(discoverInterfaces(withIfaces("", ""), runner))
      .rejects.toThrow("invalid internal interface: eth 0;drop");
  });
});

describe("proxy firewall default route edge cases", () => {
  const good = routeJson("eth1", "172.30.1.10");
  const replaceCall = {
    command: "ip",
    args: ["route", "replace", "default", "via", "172.30.1.1", "dev", "eth1", "src", "172.30.1.10"],
    input: undefined,
  };

  // D8
  test.each([
    ["malformed JSON", "{oops"],
    ["empty list", "[]"],
    ["empty output", ""],
  ])("treats %s route output as no route and repairs", async (_label, stdout) => {
    const { calls, runner } = createScriptedRunner({ route: [stdout, good] });
    await ensureDefaultRoute(plan, runner);
    expect(calls).toHaveLength(3);
    expect(calls[1]).toEqual(replaceCall);
  });

  test("prefers prefsrc over src when both are present", async () => {
    const ok = createScriptedRunner({
      route: [JSON.stringify([{ dev: "eth1", prefsrc: "172.30.1.10", src: "172.30.9.9" }])],
    });
    await ensureDefaultRoute(plan, ok.runner);
    expect(ok.calls).toHaveLength(1);

    const repair = createScriptedRunner({
      route: [JSON.stringify([{ dev: "eth1", prefsrc: "172.30.9.9", src: "172.30.1.10" }]), good],
    });
    await ensureDefaultRoute(plan, repair.runner);
    expect(repair.calls[1]).toEqual(replaceCall);
  });

  test("repairs when the route has the right dev but the wrong source", async () => {
    const { calls, runner } = createScriptedRunner({ route: [routeJson("eth1", "172.30.9.9"), good] });
    await ensureDefaultRoute(plan, runner);
    expect(calls[1]).toEqual(replaceCall);
  });

  test("repairs when the route has the right source but the wrong dev", async () => {
    const { calls, runner } = createScriptedRunner({ route: [routeJson("eth0", "172.30.1.10"), good] });
    await ensureDefaultRoute(plan, runner);
    expect(calls[1]).toEqual(replaceCall);
  });

  test("fails with right dev but wrong source after repair", async () => {
    const { runner } = createScriptedRunner({ route: ["[]", routeJson("eth1", "172.30.9.9")] });
    await expect(ensureDefaultRoute(plan, runner))
      .rejects.toThrow("default egress route still uses eth1 src 172.30.9.9");
  });

  test("reports <none> when the repaired route is unparseable", async () => {
    const { runner } = createScriptedRunner({ route: ["[]", "garbage"] });
    await expect(ensureDefaultRoute(plan, runner))
      .rejects.toThrow("default egress route still uses <none> src <none>");
  });

  test("propagates a failing route replace and does not look up the route again", async () => {
    const { calls, runner } = createScriptedRunner({
      route: ["[]"],
      replace: new Error("RTNETLINK answers: Network is unreachable"),
    });
    await expect(ensureDefaultRoute(plan, runner)).rejects.toThrow("RTNETLINK answers: Network is unreachable");
    expect(calls).toEqual([
      { command: "ip", args: ROUTE_GET_ARGS, input: undefined },
      replaceCall,
    ]);
  });

  test("validates the plan before any route lookup", async () => {
    const { calls, runner } = createScriptedRunner({});
    await expect(ensureDefaultRoute(withIfaces("eth1", "eth1"), runner))
      .rejects.toThrow("internal and egress interfaces must differ: eth1");
    expect(calls).toEqual([]);
  });

  // D9
  test("verification fails on right dev but wrong source before any nft call", async () => {
    const { calls, runner } = createScriptedRunner({ route: [routeJson("eth1", "172.30.9.9")] });
    await expect(verifyFirewallState(plan, runner))
      .rejects.toThrow("proxy egress route verification failed: dev=eth1 src=172.30.9.9");
    expect(calls.filter((call) => call.command === "nft")).toEqual([]);
  });

  test("verification fails on wrong dev with right source before any nft call", async () => {
    const { calls, runner } = createScriptedRunner({ route: [routeJson("eth0", "172.30.1.10")] });
    await expect(verifyFirewallState(plan, runner))
      .rejects.toThrow("proxy egress route verification failed: dev=eth0 src=172.30.1.10");
    expect(calls.filter((call) => call.command === "nft")).toEqual([]);
  });

  test("verification reports <none> for an unparseable route before any nft call", async () => {
    const { calls, runner } = createScriptedRunner({ route: ["not json"] });
    await expect(verifyFirewallState(plan, runner))
      .rejects.toThrow("proxy egress route verification failed: dev=<none> src=<none>");
    expect(calls).toEqual([{ command: "ip", args: ROUTE_GET_ARGS, input: undefined }]);
  });
});

describe("proxy IPv6 default route detection", () => {
  // D10
  test("runs exactly ip -json -6 route show default and reports a non-empty list as true", async () => {
    const { calls, runner } = createScriptedRunner({ ipv6: [JSON.stringify([{ dst: "default", dev: "eth1" }])] });
    await expect(hasIpv6DefaultRoute(runner)).resolves.toBe(true);
    expect(calls).toEqual([{ command: "ip", args: IPV6_ARGS, input: undefined }]);
  });

  test.each([
    ["an empty list", "[]"],
    ["malformed JSON", "{nope"],
    ["empty output", ""],
  ])("reports %s as false", async (_label, stdout) => {
    const { runner } = createScriptedRunner({ ipv6: [stdout] });
    await expect(hasIpv6DefaultRoute(runner)).resolves.toBe(false);
  });

  test("propagates a runner error", async () => {
    const { runner } = createScriptedRunner({ ipv6: [new Error("ip: not found")] });
    await expect(hasIpv6DefaultRoute(runner)).rejects.toThrow("ip: not found");
  });
});
