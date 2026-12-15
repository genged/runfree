import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { describe, expect, test } from "vitest";

import { refusedHostServicePortReason } from "@runfree/runtime-contracts/host-services";
import { validateNetworkPolicy } from "@runfree/runtime-contracts/network-policy";
import {
  harnessSessionFile,
  openConnectTunnel,
  parseHttpResponse,
  rawConnectViaProxy,
  readUntil,
  replaceJson,
  sharedProxyFamily,
  startProxy,
  tmp,
  waitUntil,
  writeHarnessSessionFiles,
  type RunningProxy,
  installProxyServerTestFixture,
} from "./server.test-harness.ts";

installProxyServerTestFixture();

type EchoServer = {
  port: number;
  connections: () => number;
  received: () => string;
  openSockets: () => net.Socket[];
  stop: () => Promise<void>;
};

async function listenOnce(): Promise<net.Server> {
  const server = net.createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  return server;
}

// A local TCP echo server standing in for the host service behind the
// gateway. The kernel may hand out a port the policy refuses (the MCP
// callback block sits inside the Linux ephemeral range), so re-listen until
// the port is one the policy accepts.
async function startEchoServer(): Promise<EchoServer> {
  let server = await listenOnce();
  for (;;) {
    const address = server.address();
    if (address && typeof address !== "string" && refusedHostServicePortReason(address.port) === undefined) break;
    await new Promise<void>((resolve) => server.close(() => resolve()));
    server = await listenOnce();
  }
  const address = server.address() as net.AddressInfo;
  let connections = 0;
  let received = "";
  const sockets = new Set<net.Socket>();
  server.on("connection", (socket) => {
    connections += 1;
    sockets.add(socket);
    socket.on("data", (chunk: Buffer) => {
      received += chunk.toString("latin1");
      socket.write(chunk);
    });
    socket.on("error", () => {});
    socket.once("close", () => sockets.delete(socket));
  });
  return {
    port: address.port,
    connections: () => connections,
    received: () => received,
    openSockets: () => Array.from(sockets),
    stop: async () => {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function hostServicePolicy(services: Record<string, number>): Record<string, unknown> {
  return {
    hosts: [],
    tokens: {},
    hostServices: Object.fromEntries(Object.entries(services).map(([name, port]) => [name, { target: "host-loopback", port }])),
  };
}

function policyGenerationOf(policy: unknown): string {
  return validateNetworkPolicy(policy).generation;
}

type GatewayFile = { dir: string; path: string };

function gatewayFile(): GatewayFile {
  const dir = fs.mkdtempSync(path.join(tmp, "host-service-gateway-"));
  return { dir, path: path.join(dir, "host-service-gateway.json") };
}

function writeGateway(file: GatewayFile, contents: Record<string, unknown>): void {
  const tmpPath = `${file.path}.tmp`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(contents)}\n`, { mode: 0o644 });
  fs.renameSync(tmpPath, file.path);
}

function availableGateway(policyGeneration: string): Record<string, unknown> {
  return {
    schemaVersion: 1,
    policyGeneration,
    gatewayIp: "127.0.0.1",
    writtenAt: new Date().toISOString(),
  };
}

async function startHostServiceProxy(options: {
  policy: Record<string, unknown>;
  gateway?: Record<string, unknown> | "missing";
  extraEnv?: NodeJS.ProcessEnv;
}): Promise<{ proxy: RunningProxy; gateway: GatewayFile }> {
  const gateway = gatewayFile();
  const contents = options.gateway ?? availableGateway(policyGenerationOf(options.policy));
  if (contents !== "missing") writeGateway(gateway, contents);
  const proxy = await startProxy({
    extraEnv: {
      PROXY_HOST_SERVICE_GATEWAY_PATH: gateway.path,
      PROXY_STATUS_DEBUG: "1",
      ...options.extraEnv,
    },
    policy: options.policy,
  });
  return { proxy, gateway };
}

// CONNECT head plus `early` payload in one write; resolves with the full bytes
// read until `until` appears (the response head, plus any echoed bytes).
async function connectWithEarlyBytes(proxyPort: number, authority: string, early: string, until: string): Promise<{
  socket: net.Socket;
  raw: string;
}> {
  const socket = net.connect({ host: "127.0.0.1", port: proxyPort });
  await new Promise<void>((resolve, reject) => {
    socket.once("connect", () => resolve());
    socket.once("error", reject);
  });
  socket.on("error", () => {});
  socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n${early}`);
  const raw = await readUntil(socket, until);
  return { socket, raw: raw.toString("latin1") };
}

function statusDebugLines(output: string): Array<{ index: number; status: Record<string, unknown> }> {
  const prefix = "proxy-debug: request-proxy status ";
  const lines: Array<{ index: number; status: Record<string, unknown> }> = [];
  let offset = 0;
  for (const line of output.split("\n")) {
    if (line.startsWith(prefix)) {
      lines.push({ index: offset, status: JSON.parse(line.slice(prefix.length)) as Record<string, unknown> });
    }
    offset += line.length + 1;
  }
  return lines;
}

async function expectNoDialFor(echo: EchoServer, settleMs = 150): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, settleMs));
  expect(echo.connections()).toBe(0);
}

// The at-once check of a case on a shared proxy (server.test-harness.ts,
// "Shared proxy families"). `expected` is the count of dials the family's
// cases made on purpose so far. The family's `finalCheck` repeats the check
// after the settle time.
function expectNoDialYet(echo: EchoServer, family: string, expected = 0): void {
  expect(
    echo.connections(),
    `shared proxy family "${family}": the echo server saw a dial that this case or an earlier case of the family caused`,
  ).toBe(expected);
}

function readSpool(spoolPath: string): string {
  return fs.existsSync(spoolPath) ? fs.readFileSync(spoolPath, "utf8") : "";
}

describe("proxy server: host-service CONNECT splice", () => {
  // Three shared families. Each has one or two cases that keep a proxy of
  // their own, unchanged, in the same `test.each` table.
  //
  // Why sharing is sound here: every shared case sends one CONNECT that the
  // guard refuses raw, before it keeps any state for the connection. The
  // refusals hold no denied tunnel and no splice. Each family emits at most
  // five denial events for one host, reason and port, under the limit of 10
  // a minute, and no shared case counts events.

  // Family 1: one approved pair, a valid gateway, enforce mode.
  const NOT_CONFIGURED_FAMILY = "host-service not-configured refusals";
  const notConfiguredFamily = sharedProxyFamily(NOT_CONFIGURED_FAMILY, {
    setup: async (scope) => {
      const echo = await startEchoServer();
      scope.onStop(() => echo.stop());
      const { proxy } = await startHostServiceProxy({ policy: hostServicePolicy({ echo: echo.port }) });
      return { echo, proxy };
    },
    // The full settle time, after the last case's refusal.
    finalCheck: async ({ echo }) => {
      await expectNoDialFor(echo);
    },
  });

  // Family 2: the same policy under an active audit marker.
  const ACTIVE_AUDIT_FAMILY = "reserved and IP-literal refusals under an active audit marker";
  const activeAuditFamily = sharedProxyFamily(ACTIVE_AUDIT_FAMILY, {
    setup: async (scope) => {
      const auditDir = fs.mkdtempSync(path.join(scope.tmp, "audit-state-"));
      const markerPath = path.join(auditDir, "active.json");
      const spoolPath = path.join(auditDir, "spool.txt");
      const now = new Date();
      fs.writeFileSync(markerPath, `${JSON.stringify({
        v: 1,
        enabledAt: now.toISOString(),
        expiresAt: new Date(now.getTime() + 600_000).toISOString(),
        sessionHint: "server-test",
      })}\n`);
      const echo = await startEchoServer();
      scope.onStop(() => echo.stop());
      const { proxy } = await startHostServiceProxy({
        policy: hostServicePolicy({ echo: echo.port }),
        extraEnv: {
          PROXY_AUDIT_MARKER_PATH: markerPath,
          PROXY_AUDIT_SPOOL_PATH: spoolPath,
          PROXY_AUDIT_RESOLVED_HOSTS_PATH: path.join(auditDir, "audit-resolved-hosts.json"),
          PROXY_AUDIT_WATCH_MS: "100",
        },
      });
      await proxy.waitForOutput("proxy-audit: network audit mode ACTIVE");
      return { echo, proxy, spoolPath };
    },
    // The full settle time after the last case's refusal, then the strictest
    // of the cases' assertions, over the family's whole output.
    finalCheck: async ({ echo, proxy, spoolPath }) => {
      await new Promise((resolve) => setTimeout(resolve, 150));
      expect(readSpool(spoolPath)).toBe("");
      expect(proxy.output()).not.toMatch(/proxy-audit: \{/);
      expect(echo.connections()).toBe(0);
    },
  });

  // Family 3: one approved pair; each case puts the gateway file in its own
  // state first. The proxy reads that file again on every admit, so a case
  // sees only the state it wrote. A recovery dials the echo server on
  // purpose; `dials.expected` counts those, so a dial that nobody asked for
  // still shows as a wrong count.
  const GATEWAY_FAMILY = "host-service refusals for an unusable gateway file";
  const gatewayFamily = sharedProxyFamily(GATEWAY_FAMILY, {
    setup: async (scope) => {
      const echo = await startEchoServer();
      scope.onStop(() => echo.stop());
      const policy = hostServicePolicy({ echo: echo.port });
      const generation = policyGenerationOf(policy);
      const { proxy, gateway } = await startHostServiceProxy({ policy });
      return { dials: { expected: 0 }, echo, gateway, generation, proxy };
    },
    finalCheck: async ({ dials, echo }) => {
      await new Promise((resolve) => setTimeout(resolve, 150));
      expect(echo.connections()).toBe(dials.expected);
    },
  });

  test("an approved pair splices to the gateway, forwards early bytes, and echoes", async () => {
    const echo = await startEchoServer();
    const { proxy } = await startHostServiceProxy({ policy: hostServicePolicy({ echo: echo.port }) });

    const { socket, raw } = await connectWithEarlyBytes(proxy.port, `echo.runfree.internal:${echo.port}`, "early-bytes", "early-bytes");
    expect(raw.startsWith("HTTP/1.1 200 Connection Established\r\n\r\n")).toBe(true);
    expect(echo.received()).toBe("early-bytes");

    socket.write("ping-after-200");
    await readUntil(socket, "ping-after-200");
    expect(echo.connections()).toBe(1);
    socket.destroy();
    await echo.stop();
  }, 20_000);

  const notConfiguredCases: Array<[string, (port: number) => string]> = [
    ["a wrong port for a known name", (port: number) => `echo.runfree.internal:${port === 65535 ? port - 1 : port + 1}`],
    ["an unknown name", (port: number) => `other.runfree.internal:${port}`],
  ];

  test.each(notConfiguredCases.slice(0, 1))("%s gets a raw not-configured 403 with an agent-labelled remedy and no dial", async (_label, authorityFor) => {
    const echo = await startEchoServer();
    const { proxy } = await startHostServiceProxy({ policy: hostServicePolicy({ echo: echo.port }) });
    const authority = authorityFor(echo.port);
    const [name, port] = authority.replace(".runfree.internal", "").split(":");

    const response = await rawConnectViaProxy({ proxyPort: proxy.port, authority });
    expect(response.statusCode).toBe(403);
    expect(response.body).toContain("host-service-not-configured");
    expect(response.body).toContain("this host service is not approved for the project");
    expect(response.body).toContain(`requested by the agent; to approve: runfree host-service add ${name} --port ${port}`);
    await proxy.waitForOutput(/proxy-denial: [^\n]*"reason":"host-service-not-configured"/);
    await expectNoDialFor(echo);
    await echo.stop();
  }, 20_000);

  // Shared (family 1). The wait names this case's own host and port, so a
  // sibling's denial event cannot satisfy it.
  test.each(notConfiguredCases.slice(1))("%s gets a raw not-configured 403 with an agent-labelled remedy and no dial", async (_label, authorityFor) => {
    const { echo, proxy } = await notConfiguredFamily.get();
    const since = proxy.mark();
    const authority = authorityFor(echo.port);
    const [name, port] = authority.replace(".runfree.internal", "").split(":");

    const response = await rawConnectViaProxy({ proxyPort: proxy.port, authority });
    expect(response.statusCode).toBe(403);
    expect(response.body).toContain("host-service-not-configured");
    expect(response.body).toContain("this host service is not approved for the project");
    expect(response.body).toContain(`requested by the agent; to approve: runfree host-service add ${name} --port ${port}`);
    await since.waitForOutput(new RegExp(`proxy-denial: [^\\n]*"reason":"host-service-not-configured","host":"${name}\\.runfree\\.internal","port":${port}[,}]`));
    expectNoDialYet(echo, NOT_CONFIGURED_FAMILY);
  }, 20_000);

  // Shared (family 1).
  test("a not-configured request on a statically refused port gets no add remedy, and the denial carries the port", async () => {
    const { echo, proxy } = await notConfiguredFamily.get();
    const since = proxy.mark();

    const response = await rawConnectViaProxy({ proxyPort: proxy.port, authority: "docker.runfree.internal:2375" });
    expect(response.statusCode).toBe(403);
    expect(response.body).toContain("host-service-not-configured");
    expect(response.body).not.toContain("runfree host-service add");
    await since.waitForOutput(/proxy-denial: [^\n]*"reason":"host-service-not-configured","host":"docker\.runfree\.internal","port":2375/);
    expectNoDialYet(echo, NOT_CONFIGURED_FAMILY);
  }, 20_000);

  const malformedAuthorityCases: Array<[string, (port: number) => string]> = [
    ["the bare suffix", () => "runfree.internal:1"],
    ["a trailing dot", (port: number) => `echo.runfree.internal.:${port}`],
    ["an upper-case name", (port: number) => `ECHO.runfree.internal:${port}`],
    ["no port", () => "echo.runfree.internal"],
    ["a bracketed approved pair", (port: number) => `[echo.runfree.internal]:${port}`],
    ["a trailing colon", () => "x.runfree.internal:443:"],
  ];

  // Shared (family 1).
  test.each(malformedAuthorityCases.slice(1))("a malformed reserved authority (%s) gets a raw 403 without a remedy and no dial", async (_label, authorityFor) => {
    const { echo, proxy } = await notConfiguredFamily.get();

    const response = await rawConnectViaProxy({ proxyPort: proxy.port, authority: authorityFor(echo.port) });
    expect(response.statusCode).toBe(403);
    expect(response.body).toContain("host-service-not-configured");
    expect(response.body).not.toContain("runfree host-service add");
    expect(response.body).not.toContain("requested by the agent");
    expectNoDialYet(echo, NOT_CONFIGURED_FAMILY);
  }, 20_000);

  test.each(malformedAuthorityCases.slice(0, 1))("a malformed reserved authority (%s) gets a raw 403 without a remedy and no dial", async (_label, authorityFor) => {
    const echo = await startEchoServer();
    const { proxy } = await startHostServiceProxy({ policy: hostServicePolicy({ echo: echo.port }) });

    const response = await rawConnectViaProxy({ proxyPort: proxy.port, authority: authorityFor(echo.port) });
    expect(response.statusCode).toBe(403);
    expect(response.body).toContain("host-service-not-configured");
    expect(response.body).not.toContain("runfree host-service add");
    expect(response.body).not.toContain("requested by the agent");
    await expectNoDialFor(echo);
    await echo.stop();
  }, 20_000);

  test("an ordinary host that only contains the reserved suffix keeps the normal path", async () => {
    const echo = await startEchoServer();
    const { proxy } = await startHostServiceProxy({ policy: hostServicePolicy({ echo: echo.port }) });

    // Not allowlisted, so the normal path adopts it into a denied tunnel.
    const tunnel = await openConnectTunnel({ proxyPort: proxy.port, authority: "x.runfree.internal.example.com:443" });
    expect(tunnel.head.statusCode).toBe(200);
    tunnel.socket.destroy();
    await proxy.waitForOutput(/proxy-denial: [^\n]*"reason":"host-not-allowlisted","host":"x\.runfree\.internal\.example\.com"/);
    expect(proxy.output()).not.toContain("host-service-not-configured");
    await expectNoDialFor(echo);
    await echo.stop();
  }, 20_000);

  const reservedUnderAuditCases: Array<[string, string, boolean]> = [
    ["x.runfree.internal:443", "without", false],
    ["x.runfree.internal:443", "with", true],
    ["[x.runfree.internal]:443", "without", false],
    ["[x.runfree.internal]:443", "with", true],
  ];

  // Shared (family 2): the only reserved-name case of the family, so only its
  // own request can write the denial event it waits for.
  test.each(reservedUnderAuditCases.slice(3))("%s %s an active audit marker gets a raw 403, no spool write, and no audit pass", async (authority) => {
    const { proxy, spoolPath } = await activeAuditFamily.get();
    const since = proxy.mark();

    const response = await rawConnectViaProxy({ proxyPort: proxy.port, authority });
    expect(response.statusCode).toBe(403);
    expect(response.raw).not.toContain("200 Connection Established");
    expect(response.body).toContain("host-service-not-configured");
    await since.waitForOutput(/proxy-denial: [^\n]*"reason":"host-service-not-configured"/);
    expect(
      readSpool(spoolPath),
      `shared proxy family "${ACTIVE_AUDIT_FAMILY}": this case or an earlier case of the family wrote the spool`,
    ).not.toContain("runfree.internal");
    expect(since.output()).not.toMatch(/proxy-audit: \{[^\n]*runfree\.internal/);
  }, 20_000);

  test.each(reservedUnderAuditCases.slice(0, 3))("%s %s an active audit marker gets a raw 403, no spool write, and no audit pass", async (authority, _label, auditActive) => {
    const auditDir = fs.mkdtempSync(path.join(tmp, "audit-state-"));
    const markerPath = path.join(auditDir, "active.json");
    const spoolPath = path.join(auditDir, "spool.txt");
    if (auditActive) {
      const now = new Date();
      fs.writeFileSync(markerPath, `${JSON.stringify({
        v: 1,
        enabledAt: now.toISOString(),
        expiresAt: new Date(now.getTime() + 600_000).toISOString(),
        sessionHint: "server-test",
      })}\n`);
    }
    const echo = await startEchoServer();
    const { proxy } = await startHostServiceProxy({
      policy: hostServicePolicy({ echo: echo.port }),
      extraEnv: {
        PROXY_AUDIT_MARKER_PATH: markerPath,
        PROXY_AUDIT_SPOOL_PATH: spoolPath,
        PROXY_AUDIT_RESOLVED_HOSTS_PATH: path.join(auditDir, "audit-resolved-hosts.json"),
        PROXY_AUDIT_WATCH_MS: "100",
      },
    });
    if (auditActive) await proxy.waitForOutput("proxy-audit: network audit mode ACTIVE");

    const response = await rawConnectViaProxy({ proxyPort: proxy.port, authority });
    expect(response.statusCode).toBe(403);
    expect(response.raw).not.toContain("200 Connection Established");
    expect(response.body).toContain("host-service-not-configured");
    await proxy.waitForOutput(/proxy-denial: [^\n]*"reason":"host-service-not-configured"/);
    await new Promise((resolve) => setTimeout(resolve, 150));
    const spool = fs.existsSync(spoolPath) ? fs.readFileSync(spoolPath, "utf8") : "";
    expect(spool).not.toContain("runfree.internal");
    expect(proxy.output()).not.toMatch(/proxy-audit: \{[^\n]*runfree\.internal/);
    await echo.stop();
  }, 20_000);

  const ipLiteralUnderAuditCases: Array<[string, string]> = [
    ["192.168.65.254:443", "the gateway IPv4 literal"],
    ["127.0.0.1:443", "a loopback IPv4 literal"],
    ["[::1]:443", "a bracketed IPv6 literal"],
    ["[fdc4:f303:9324::254]:443", "the gateway IPv6 literal"],
  ];

  // Shared (family 2). Every case of the family waits for its own denial
  // event before it ends, so the next case's mark starts after it.
  test.each(ipLiteralUnderAuditCases.slice(1))("%s (%s) under an active audit marker gets a raw 403 with no spool write, no audit pass, and no hand-off (R20)", async (authority) => {
    const { echo, proxy, spoolPath } = await activeAuditFamily.get();
    const since = proxy.mark();

    const response = await rawConnectViaProxy({ proxyPort: proxy.port, authority });
    // A raw refusal: no 200, so neither the audit pass nor the denied tunnel
    // (both answer 200 first) took the connection, and nothing was dialled.
    expect(response.statusCode).toBe(403);
    expect(response.raw).not.toContain("200 Connection Established");
    await since.waitForOutput(/proxy-denial: [^\n]*"reason":"host-not-allowlisted"/);
    expect(response.raw).toContain("blocked IP-literal CONNECT host in audit mode");
    expect(
      readSpool(spoolPath),
      `shared proxy family "${ACTIVE_AUDIT_FAMILY}": this case or an earlier case of the family wrote the spool`,
    ).toBe("");
    expect(since.output()).not.toMatch(/proxy-audit: \{/);
    expectNoDialYet(echo, ACTIVE_AUDIT_FAMILY);
  }, 20_000);

  test.each(ipLiteralUnderAuditCases.slice(0, 1))("%s (%s) under an active audit marker gets a raw 403 with no spool write, no audit pass, and no hand-off (R20)", async (authority) => {
    const auditDir = fs.mkdtempSync(path.join(tmp, "audit-state-"));
    const markerPath = path.join(auditDir, "active.json");
    const spoolPath = path.join(auditDir, "spool.txt");
    const now = new Date();
    fs.writeFileSync(markerPath, `${JSON.stringify({
      v: 1,
      enabledAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + 600_000).toISOString(),
      sessionHint: "server-test",
    })}\n`);
    const echo = await startEchoServer();
    const { proxy } = await startHostServiceProxy({
      policy: hostServicePolicy({ echo: echo.port }),
      extraEnv: {
        PROXY_AUDIT_MARKER_PATH: markerPath,
        PROXY_AUDIT_SPOOL_PATH: spoolPath,
        PROXY_AUDIT_RESOLVED_HOSTS_PATH: path.join(auditDir, "audit-resolved-hosts.json"),
        PROXY_AUDIT_WATCH_MS: "100",
      },
    });
    await proxy.waitForOutput("proxy-audit: network audit mode ACTIVE");

    const response = await rawConnectViaProxy({ proxyPort: proxy.port, authority });
    // A raw refusal: no 200, so neither the audit pass nor the denied tunnel
    // (both answer 200 first) took the connection, and nothing was dialled.
    expect(response.statusCode).toBe(403);
    expect(response.raw).not.toContain("200 Connection Established");
    await proxy.waitForOutput(/proxy-denial: [^\n]*"reason":"host-not-allowlisted"/);
    expect(response.raw).toContain("blocked IP-literal CONNECT host in audit mode");
    await new Promise((resolve) => setTimeout(resolve, 150));
    const spool = fs.existsSync(spoolPath) ? fs.readFileSync(spoolPath, "utf8") : "";
    expect(spool).toBe("");
    expect(proxy.output()).not.toMatch(/proxy-audit: \{/);
    await expectNoDialFor(echo);
    await echo.stop();
  }, 20_000);

  const unavailableGatewayCases: Array<[string, (generation: string) => Record<string, unknown> | "missing"]> = [
    ["the gateway file is missing", (_generation: string) => "missing" as const],
    ["the gateway file names another policy generation", (_generation: string) => availableGateway(`sha256:${"9".repeat(64)}`)],
    ["the gateway file reports unavailable", (generation: string) => ({
      schemaVersion: 1,
      policyGeneration: generation,
      unavailableReason: "gateway address changed",
      writtenAt: new Date().toISOString(),
    })],
    ["the gateway file is malformed", (generation: string) => ({ ...availableGateway(generation), extra: true })],
  ];

  // Shared (family 3). Every case of the family waits for its own denial
  // event before it ends, so the next case's mark starts after it.
  test.each(unavailableGatewayCases.slice(1))("refuses unavailable when %s, then recovers on a valid file", async (_label, gatewayFor) => {
    const { dials, echo, gateway, generation, proxy } = await gatewayFamily.get();
    const since = proxy.mark();
    const contents = gatewayFor(generation);
    if (contents === "missing") fs.rmSync(gateway.path, { force: true });
    else writeGateway(gateway, contents);

    const refused = await rawConnectViaProxy({ proxyPort: proxy.port, authority: `echo.runfree.internal:${echo.port}` });
    expect(refused.statusCode).toBe(403);
    expect(refused.body).toContain("host-service-unavailable");
    expect(refused.body).not.toContain("runfree host-service add");
    await since.waitForOutput(/proxy-denial: [^\n]*"reason":"host-service-unavailable"/);
    expectNoDialYet(echo, GATEWAY_FAMILY, dials.expected);

    // Reclaim: the gateway is re-read on every admit, so the next valid file
    // written by the supervisor restores service with no proxy restart.
    writeGateway(gateway, availableGateway(generation));
    const recovered = await openConnectTunnel({ proxyPort: proxy.port, authority: `echo.runfree.internal:${echo.port}` });
    // A 200 is written only after the dial connected.
    if (recovered.head.statusCode === 200) dials.expected += 1;
    expect(recovered.head.statusCode).toBe(200);
    recovered.socket.destroy();
  }, 20_000);

  test.each(unavailableGatewayCases.slice(0, 1))("refuses unavailable when %s, then recovers on a valid file", async (_label, gatewayFor) => {
    const echo = await startEchoServer();
    const policy = hostServicePolicy({ echo: echo.port });
    const generation = policyGenerationOf(policy);
    const { proxy, gateway } = await startHostServiceProxy({ policy, gateway: gatewayFor(generation) });

    const refused = await rawConnectViaProxy({ proxyPort: proxy.port, authority: `echo.runfree.internal:${echo.port}` });
    expect(refused.statusCode).toBe(403);
    expect(refused.body).toContain("host-service-unavailable");
    expect(refused.body).not.toContain("runfree host-service add");
    await proxy.waitForOutput(/proxy-denial: [^\n]*"reason":"host-service-unavailable"/);
    await expectNoDialFor(echo);

    // Reclaim: the gateway is re-read on every admit, so the next valid file
    // written by the supervisor restores service with no proxy restart.
    writeGateway(gateway, availableGateway(generation));
    const recovered = await openConnectTunnel({ proxyPort: proxy.port, authority: `echo.runfree.internal:${echo.port}` });
    expect(recovered.head.statusCode).toBe(200);
    recovered.socket.destroy();
    await echo.stop();
  }, 20_000);

  const unsafeGatewayFileCases: Array<[string, (file: GatewayFile, contents: Record<string, unknown>) => void]> = [
    ["a symlink to a valid file", (file: GatewayFile, contents: Record<string, unknown>) => {
      const target = path.join(file.dir, "target.json");
      fs.writeFileSync(target, `${JSON.stringify(contents)}\n`, { mode: 0o644 });
      fs.symlinkSync(target, file.path);
    }],
    ["group- and other-writable", (file: GatewayFile, contents: Record<string, unknown>) => {
      writeGateway(file, contents);
      fs.chmodSync(file.path, 0o666);
    }],
  ];

  // Shared (family 3).
  test.each(unsafeGatewayFileCases.slice(1))("a gateway file that is %s is refused as unavailable", async (_label, plant) => {
    const { dials, echo, gateway, generation, proxy } = await gatewayFamily.get();
    const since = proxy.mark();
    // As on a fresh proxy: no gateway file until the case plants one.
    fs.rmSync(gateway.path, { force: true });
    plant(gateway, availableGateway(generation));

    const refused = await rawConnectViaProxy({ proxyPort: proxy.port, authority: `echo.runfree.internal:${echo.port}` });
    expect(refused.statusCode).toBe(403);
    expect(refused.body).toContain("host-service-unavailable");
    // More than the case on its own proxy asks: it keeps this case's denial
    // event out of the next case's mark.
    await since.waitForOutput(/proxy-denial: [^\n]*"reason":"host-service-unavailable"/);
    expectNoDialYet(echo, GATEWAY_FAMILY, dials.expected);
  }, 20_000);

  test.each(unsafeGatewayFileCases.slice(0, 1))("a gateway file that is %s is refused as unavailable", async (_label, plant) => {
    const echo = await startEchoServer();
    const policy = hostServicePolicy({ echo: echo.port });
    const { proxy, gateway } = await startHostServiceProxy({ policy, gateway: "missing" });
    plant(gateway, availableGateway(policyGenerationOf(policy)));

    const refused = await rawConnectViaProxy({ proxyPort: proxy.port, authority: `echo.runfree.internal:${echo.port}` });
    expect(refused.statusCode).toBe(403);
    expect(refused.body).toContain("host-service-unavailable");
    await expectNoDialFor(echo);
    await echo.stop();
  }, 20_000);

  test("no listener at the target gets a raw refusal, never a 200", async () => {
    const echo = await startEchoServer();
    const port = echo.port;
    await echo.stop();
    const { proxy } = await startHostServiceProxy({ policy: hostServicePolicy({ echo: port }) });

    const response = await rawConnectViaProxy({ proxyPort: proxy.port, authority: `echo.runfree.internal:${port}` });
    expect(response.statusCode).toBe(403);
    expect(response.raw).not.toContain("200 Connection Established");
    expect(response.body).toContain("host-service-unavailable");
    await proxy.waitForOutput(/proxy-denial: [^\n]*"reason":"host-service-unavailable"/);
  }, 20_000);

  test("the per-session cap refuses a second concurrent splice and reclaims when the first closes", async () => {
    const echo = await startEchoServer();
    const { proxy } = await startHostServiceProxy({
      policy: hostServicePolicy({ echo: echo.port }),
      extraEnv: { PROXY_HOST_SERVICE_MAX_PER_SESSION: "1" },
    });
    const authority = `echo.runfree.internal:${echo.port}`;

    const first = await openConnectTunnel({ proxyPort: proxy.port, authority });
    expect(first.head.statusCode).toBe(200);
    await waitUntil(() => echo.connections() === 1, "first splice dialled");

    const overCap = await rawConnectViaProxy({ proxyPort: proxy.port, authority });
    expect(overCap.statusCode).toBe(403);
    expect(overCap.body).toContain("host-service-capacity");
    await proxy.waitForOutput(/proxy-denial: [^\n]*"reason":"host-service-capacity"/);
    expect(echo.connections()).toBe(1);

    first.socket.destroy();
    await waitUntil(() => echo.openSockets().length === 0, "first splice upstream closed");
    // Reclaim: once the first splice is gone, a new one is admitted.
    // The proxy sees the client close asynchronously, so retry briefly.
    let reclaimed: Awaited<ReturnType<typeof openConnectTunnel>> | undefined;
    for (let attempt = 0; attempt < 40 && reclaimed === undefined; attempt += 1) {
      const next = await openConnectTunnel({ proxyPort: proxy.port, authority });
      if (next.head.statusCode === 200) reclaimed = next;
      else {
        next.socket.destroy();
        await new Promise((resolve) => setTimeout(resolve, 25));
      }
    }
    expect(reclaimed?.head.statusCode).toBe(200);
    reclaimed?.socket.destroy();
    await echo.stop();
  }, 20_000);

  test("removing the entry cuts an open splice on both legs before the status drops the name", async () => {
    const echo = await startEchoServer();
    const keep = await startEchoServer();
    const policy = hostServicePolicy({ echo: echo.port, keep: keep.port });
    const { proxy, gateway } = await startHostServiceProxy({ policy });

    const tunnel = await openConnectTunnel({ proxyPort: proxy.port, authority: `echo.runfree.internal:${echo.port}` });
    expect(tunnel.head.statusCode).toBe(200);
    const kept = await openConnectTunnel({ proxyPort: proxy.port, authority: `keep.runfree.internal:${keep.port}` });
    expect(kept.head.statusCode).toBe(200);
    await waitUntil(() => echo.openSockets().length === 1 && keep.openSockets().length === 1, "both splices dialled");
    const upstreamLeg = echo.openSockets()[0];

    const nextPolicy = hostServicePolicy({ keep: keep.port });
    // The supervisor follows the new effective policy generation; the cut must
    // not depend on it.
    writeGateway(gateway, availableGateway(policyGenerationOf(nextPolicy)));
    replaceJson(proxy.policyPath, nextPolicy);

    await waitUntil(() => tunnel.socket.destroyed || tunnel.socket.readableEnded, "client leg closed");
    await waitUntil(() => upstreamLeg.destroyed, "upstream leg closed");
    await proxy.waitForOutput("proxy: host-service splices cut: 1");
    await proxy.waitForOutput(`proxy: policy reloaded, generation=${policyGenerationOf(nextPolicy)}`);

    // The unchanged entry's splice survives.
    expect(kept.socket.destroyed).toBe(false);
    kept.socket.write("still-here");
    await readUntil(kept.socket, "still-here");

    const output = proxy.output();
    const cutIndex = output.indexOf("proxy: host-service splices cut: 1");
    const statuses = statusDebugLines(output);
    // The status is level-triggered (startup and each reload). The first
    // status naming the new generation comes after the cut, no longer names
    // echo, and still counts the surviving splice.
    expect(cutIndex).toBeGreaterThan(-1);
    const after = statuses.find((line) => line.status.generation === policyGenerationOf(nextPolicy));
    expect(after?.index).toBeGreaterThan(cutIndex);
    expect(after?.status.hostServiceSplices).toEqual({ keep: 1 });

    // New CONNECTs for the removed entry are refused.
    const refused = await rawConnectViaProxy({ proxyPort: proxy.port, authority: `echo.runfree.internal:${echo.port}` });
    expect(refused.statusCode).toBe(403);
    expect(refused.body).toContain("host-service-not-configured");
    kept.socket.destroy();
    await echo.stop();
    await keep.stop();
  }, 20_000);

  // R16: the request proxy cuts on its own when the pinned gateway is
  // withdrawn or changes, with no policy reload. The harness watch tick is
  // 50 ms; the waits allow a wide margin under load.
  const GATEWAY_CUT_WAIT_MS = 5_000;

  test.each([
    ["the gateway turns unavailable", (generation: string) => ({
      schemaVersion: 1,
      policyGeneration: generation,
      unavailableReason: "gateway address changed; run `runfree rebuild`",
      writtenAt: new Date().toISOString(),
    }), "the host-service gateway is unavailable: gateway address changed"],
    ["the gateway address changes", (generation: string) => ({
      ...availableGateway(generation),
      gatewayIp: "127.0.0.2",
    }), "the pinned host-service gateway address changed"],
  ])("when %s an open splice is cut on both legs, then a valid file reclaims", async (_label, gatewayFor, reason) => {
    const echo = await startEchoServer();
    const policy = hostServicePolicy({ echo: echo.port });
    const generation = policyGenerationOf(policy);
    const { proxy, gateway } = await startHostServiceProxy({ policy });
    const authority = `echo.runfree.internal:${echo.port}`;

    const tunnel = await openConnectTunnel({ proxyPort: proxy.port, authority });
    expect(tunnel.head.statusCode).toBe(200);
    await waitUntil(() => echo.openSockets().length === 1, "splice dialled");
    const upstreamLeg = echo.openSockets()[0];
    let upstreamClosed = false;
    upstreamLeg.once("close", () => {
      upstreamClosed = true;
    });

    writeGateway(gateway, gatewayFor(generation));

    await waitUntil(() => tunnel.socket.destroyed || tunnel.socket.readableEnded, "client leg closed", GATEWAY_CUT_WAIT_MS);
    await waitUntil(() => upstreamClosed, "the echo server saw the close", GATEWAY_CUT_WAIT_MS);
    await proxy.waitForOutput(`proxy: host-service splices cut: 1; reason: ${reason}`);
    // The cut republishes the status; the splice is no longer counted.
    const output = proxy.output();
    const cutIndex = output.indexOf("proxy: host-service splices cut: 1");
    await waitUntil(() => statusDebugLines(proxy.output()).some((line) => line.index > cutIndex), "status republished after the cut");
    const after = statusDebugLines(proxy.output()).find((line) => line.index > cutIndex);
    expect(after?.status.hostServiceSplices).toEqual({});

    // Reclaim: the supervisor publishes a valid gateway again.
    writeGateway(gateway, availableGateway(generation));
    const recovered = await openConnectTunnel({ proxyPort: proxy.port, authority });
    expect(recovered.head.statusCode).toBe(200);
    recovered.socket.write("after-reclaim");
    await readUntil(recovered.socket, "after-reclaim");
    recovered.socket.destroy();
    await echo.stop();
  }, 20_000);

  test("a gateway file for a new policy generation with the same address keeps an open splice", async () => {
    const echo = await startEchoServer();
    const policy = hostServicePolicy({ echo: echo.port });
    const { proxy, gateway } = await startHostServiceProxy({ policy });

    const tunnel = await openConnectTunnel({ proxyPort: proxy.port, authority: `echo.runfree.internal:${echo.port}` });
    expect(tunnel.head.statusCode).toBe(200);
    await waitUntil(() => echo.openSockets().length === 1, "splice dialled");

    // The policy is unchanged; only the file's policyGeneration skews.
    writeGateway(gateway, availableGateway(`sha256:${"8".repeat(64)}`));
    // Many watch ticks.
    await new Promise((resolve) => setTimeout(resolve, 750));

    expect(tunnel.socket.destroyed).toBe(false);
    tunnel.socket.write("still-open");
    await readUntil(tunnel.socket, "still-open");
    expect(echo.openSockets()).toHaveLength(1);
    expect(proxy.output()).not.toContain("host-service splices cut");
    tunnel.socket.destroy();
    await echo.stop();
  }, 20_000);

  test("revoking the session closes an open splice on both legs", async () => {
    const echo = await startEchoServer();
    const { proxy } = await startHostServiceProxy({ policy: hostServicePolicy({ echo: echo.port }) });

    const tunnel = await openConnectTunnel({ proxyPort: proxy.port, authority: `echo.runfree.internal:${echo.port}` });
    expect(tunnel.head.statusCode).toBe(200);
    await waitUntil(() => echo.openSockets().length === 1, "splice dialled");
    const upstreamLeg = echo.openSockets()[0];

    const registryDir = proxy.sessionRegistryDir;
    if (registryDir === undefined) throw new Error("the harness did not provision a session registry");
    writeHarnessSessionFiles(registryDir, [harnessSessionFile({
      selectedAgentImageId: `sha256:${"9".repeat(64)}`,
    })]);

    await waitUntil(() => tunnel.socket.destroyed || tunnel.socket.readableEnded, "client leg closed");
    await waitUntil(() => upstreamLeg.destroyed, "upstream leg closed");
    await echo.stop();
  }, 20_000);
});

describe("proxy server: host-service response framing", () => {
  test("a refused host-service CONNECT is a well-formed raw 403", async () => {
    const echo = await startEchoServer();
    const { proxy } = await startHostServiceProxy({ policy: hostServicePolicy({ echo: echo.port }) });
    const socket = net.connect({ host: "127.0.0.1", port: proxy.port });
    await new Promise<void>((resolve) => socket.once("connect", () => resolve()));
    socket.write("CONNECT nope.runfree.internal:80 HTTP/1.1\r\nHost: nope.runfree.internal:80\r\n\r\n");
    const chunks: Buffer[] = [];
    await new Promise<void>((resolve) => {
      socket.on("data", (chunk: Buffer) => chunks.push(chunk));
      socket.once("end", () => resolve());
      socket.once("close", () => resolve());
    });
    const response = parseHttpResponse(Buffer.concat(chunks));
    expect(response.statusCode).toBe(403);
    expect(Number(response.headers["content-length"])).toBe(Buffer.byteLength(response.body));
    socket.destroy();
    await echo.stop();
  }, 20_000);
});
