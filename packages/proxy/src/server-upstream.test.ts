// The VM upstream seam on the compiled proxy (spec VM-PX-2, D25 fix 6): with
// RUNFREE_PROXY_UPSTREAM set, every upstream connection is an HTTP CONNECT to
// that loopback endpoint (the dialer in the proxy VM); without it, the proxy
// connects directly, as the Docker runtime always has.
import net from "node:net";
import { describe, expect, test } from "vitest";

import { httpsViaProxy, startHttpsUpstream, startProxy, installProxyServerTestFixture } from "./server.test-harness.ts";

installProxyServerTestFixture();

/** A minimal HTTP CONNECT proxy that records each CONNECT line and splices to 127.0.0.1. */
async function startConnectProxy(): Promise<{ port: number; connects: string[]; stop: () => Promise<void> }> {
  const connects: string[] = [];
  const sockets = new Set<net.Socket>();
  const server = net.createServer((client) => {
    sockets.add(client);
    client.on("error", () => {});
    let head = Buffer.alloc(0);
    const onData = (chunk: Buffer) => {
      head = Buffer.concat([head, chunk]);
      const end = head.indexOf("\r\n\r\n");
      if (end < 0) return;
      client.off("data", onData);
      const requestLine = head.subarray(0, head.indexOf("\r\n")).toString("latin1");
      connects.push(requestLine);
      const match = /^CONNECT [^ ]+:(\d+) HTTP\/1\.1$/.exec(requestLine);
      if (!match) {
        client.end("HTTP/1.1 400 Bad Request\r\n\r\n");
        return;
      }
      const upstream = net.connect({ host: "127.0.0.1", port: Number(match[1]) }, () => {
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        const rest = head.subarray(end + 4);
        if (rest.length > 0) upstream.write(rest);
        client.pipe(upstream).pipe(client);
      });
      sockets.add(upstream);
      upstream.on("error", () => client.destroy());
    };
    client.on("data", onData);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("CONNECT proxy has no port");
  return {
    port: address.port,
    connects,
    stop: async () => {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

describe("proxy server: upstream seam", () => {
  test("with the seam set, the allowed request reaches upstream through one CONNECT to the dialer endpoint", async () => {
    const upstream = await startHttpsUpstream();
    const dialer = await startConnectProxy();
    try {
      const proxy = await startProxy({
        extraEnv: { NODE_EXTRA_CA_CERTS: upstream.certPath, RUNFREE_PROXY_UPSTREAM: `http://127.0.0.1:${dialer.port}` },
        policy: { hosts: ["127.0.0.1"], tokens: {}, writeApproval: "allow" },
      });
      expect(proxy.output()).toContain(`proxy: upstream connections go through http://127.0.0.1:${dialer.port}`);
      const response = await httpsViaProxy({ path: "/via-dialer", proxyPort: proxy.port, targetPort: upstream.port });
      expect(response.statusCode).toBe(200);
      expect(upstream.requests.map((request) => request.url)).toEqual(["/via-dialer"]);
      expect(dialer.connects).toEqual([`CONNECT 127.0.0.1:${upstream.port} HTTP/1.1`]);
    } finally {
      await dialer.stop();
      await upstream.stop();
    }
  }, 30_000);

  test("without the seam (the Docker runtime), the proxy connects directly and never dials the endpoint", async () => {
    const upstream = await startHttpsUpstream();
    const dialer = await startConnectProxy();
    try {
      const proxy = await startProxy({
        extraEnv: { NODE_EXTRA_CA_CERTS: upstream.certPath },
        policy: { hosts: ["127.0.0.1"], tokens: {}, writeApproval: "allow" },
      });
      expect(proxy.output()).not.toContain("upstream connections go through");
      const response = await httpsViaProxy({ path: "/direct", proxyPort: proxy.port, targetPort: upstream.port });
      expect(response.statusCode).toBe(200);
      expect(upstream.requests.map((request) => request.url)).toEqual(["/direct"]);
      expect(dialer.connects).toEqual([]);
    } finally {
      await dialer.stop();
      await upstream.stop();
    }
  }, 30_000);

  test("a malformed seam value refuses the start before the listener", async () => {
    await expect(startProxy({
      extraEnv: { RUNFREE_PROXY_UPSTREAM: "http://10.0.0.1:9201" },
      policy: { hosts: ["127.0.0.1"], tokens: {} },
    })).rejects.toThrow(/proxy exited before listening[\s\S]*RUNFREE_PROXY_UPSTREAM must be http:\/\/127\.0\.0\.1:<port>/);
  }, 30_000);
});
