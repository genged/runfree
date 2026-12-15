// Live-proxy GraphQL classification tests (MED-5): proven against the real
// mockttp request-body buffering in the spawned server subprocess, not a unit
// mock. A declared GraphQL endpoint under a deny posture forwards provably
// pure queries (with credential injection) and blocks everything unproven
// before any token read or upstream contact.
import path from "node:path";
import { describe, expect, test } from "vitest";

import { GRAPHQL_BODY_CAP_BYTES } from "./graphql-classify.ts";
import {
  httpsViaProxy,
  openConnectTunnel,
  parseHttpResponse,
  sharedProxyFamily,
  startHttpsUpstream,
  startProxy,
  tlsHandshakeOverTunnel,
  tmp,
  type ProxyResponse,
  installProxyServerTestFixture,
} from "./server.test-harness.ts";

installProxyServerTestFixture();

// Like httpsViaProxy, but resolves as soon as a complete HTTP response
// (headers plus content-length bytes) has arrived instead of waiting for the
// server to close the socket: after an over-cap request body mockttp delivers
// the synthetic 403 but can leave the connection lingering.
async function postUntilResponse(options: {
  body: string;
  headers?: Record<string, string>;
  path: string;
  proxyPort: number;
  targetPort: number;
}): Promise<ProxyResponse> {
  const tunnel = await openConnectTunnel({
    authority: "127.0.0.1:443",
    proxyPort: options.proxyPort,
  });
  if (tunnel.head.statusCode !== 200) return tunnel.head;
  const socket = await tlsHandshakeOverTunnel(tunnel.socket);
  socket.write([
    `POST https://127.0.0.1:${options.targetPort}${options.path} HTTP/1.1`,
    `Host: 127.0.0.1:${options.targetPort}`,
    ...Object.entries(options.headers ?? {}).map(([name, value]) => `${name}: ${value}`),
    `Content-Length: ${Buffer.byteLength(options.body)}`,
    "Connection: close",
    "",
    options.body,
  ].join("\r\n"));
  const chunks: Buffer[] = [];
  const raw = await new Promise<Buffer>((resolve, reject) => {
    const check = () => {
      const buffered = Buffer.concat(chunks);
      const headerEnd = buffered.indexOf("\r\n\r\n");
      if (headerEnd === -1) return;
      const contentLength = /content-length:\s*(\d+)/i.exec(buffered.subarray(0, headerEnd).toString("latin1"));
      if (!contentLength) return;
      if (buffered.length >= headerEnd + 4 + Number(contentLength[1])) resolve(buffered);
    };
    socket.on("data", (chunk: Buffer) => {
      chunks.push(chunk);
      check();
    });
    socket.once("end", () => resolve(Buffer.concat(chunks)));
    socket.once("error", reject);
  });
  socket.destroy();
  return parseHttpResponse(raw);
}

function graphqlPolicy(writeAction: "deny" | "ask"): unknown {
  return {
    hosts: ["127.0.0.1"],
    tokens: {
      example: {
        description: "Example token",
        credentials: [
          { host: "127.0.0.1", header: "Authorization", scheme: "bearer" },
        ],
      },
    },
    requests: {
      "127.0.0.1": {
        writeAction,
        graphql: { endpoints: ["/graphql"], writeOps: "mutation" },
      },
    },
  };
}

async function startGraphqlProxy(writeAction: "deny" | "ask" = "deny") {
  const upstream = await startHttpsUpstream();
  const proxy = await startProxy({
    extraEnv: { NODE_EXTRA_CA_CERTS: path.join(tmp, "upstream.crt") },
    policy: graphqlPolicy(writeAction),
    secretFiles: { example: "real-proxy-token\n" },
  });
  return { proxy, upstream };
}

describe("proxy server GraphQL endpoint classification", () => {
  // Shared family (server.test-harness.ts, "Shared proxy families"): the three
  // cases after the first, on one deny-posture proxy and one upstream. The
  // first case keeps a proxy of its own.
  //
  // Why sharing is sound: under a deny posture a request is classified from
  // its own method, path and body alone; there is no hold, grant or OAuth
  // state. No case reads proxy output, and the family sends eight
  // `write-denied` refusals, under the event limit. The upstream records a
  // request before it answers, so `forwarded.expected`, the count of
  // requests the cases forwarded on purpose, is exact when a case checks it:
  // a denied request that reached upstream shows as a wrong count.
  const GRAPHQL_FAMILY = "GraphQL classification under a deny posture";
  const graphqlFamily = sharedProxyFamily(GRAPHQL_FAMILY, {
    setup: async () => ({ ...await startGraphqlProxy(), forwarded: { expected: 0 } }),
    finalCheck: ({ forwarded, upstream }) => {
      expect(upstream.requests).toHaveLength(forwarded.expected);
    },
  });
  const graphqlFamilyReached = `shared proxy family "${GRAPHQL_FAMILY}": the upstream saw a request that this case or an earlier case of the family should not have forwarded`;

  test("a pure query POST is a read: forwarded with the injected credential", async () => {
    const { proxy, upstream } = await startGraphqlProxy();
    const body = JSON.stringify({ query: "query Viewer { viewer { login } }" });
    const response = await httpsViaProxy({
      proxyPort: proxy.port,
      targetPort: upstream.port,
      method: "POST",
      path: "/graphql",
      headers: { "content-type": "application/json", Authorization: "Bearer agent-forged" },
      body,
    });
    expect(response.statusCode).toBe(200);
    expect(upstream.requests).toHaveLength(1);
    expect(upstream.requests[0].headers.authorization).toBe("Bearer real-proxy-token");
  }, 20_000);

  // Shared (GraphQL family).
  test("mutations, batches, persisted-query, oversize, and compressed bodies classify write and never reach upstream", async () => {
    const { forwarded, proxy, upstream } = await graphqlFamily.get();
    const cases: Array<{ label: string; body: string; headers?: Record<string, string> }> = [
      {
        label: "mutation",
        body: JSON.stringify({ query: "mutation { createIssue { id } }" }),
      },
      {
        // A bare `\r` ends a GraphQL comment, so the mutation after it is real.
        label: "mutation after a CR-terminated comment",
        body: JSON.stringify({ query: "{ a } # c\rmutation { deleteRepo(id: 1) { id } }" }),
      },
      {
        label: "batch",
        body: JSON.stringify([{ query: "query { a }" }]),
      },
      {
        label: "persisted-query",
        body: JSON.stringify({ query: "query { a }", extensions: { persistedQuery: { sha256Hash: "x" } } }),
      },
      {
        label: "unparseable",
        body: "not-json",
      },
      {
        label: "oversize",
        body: JSON.stringify({ query: `query { ${"a ".repeat(GRAPHQL_BODY_CAP_BYTES / 2)} }` }),
      },
      {
        // The content-encoding header alone classifies write (the proxy never
        // decompresses); a plain body keeps the raw-socket harness framing
        // valid, which real gzip bytes would break.
        label: "compressed",
        body: JSON.stringify({ query: "query { a }" }),
        headers: { "content-encoding": "gzip" },
      },
    ];
    for (const testCase of cases) {
      const response = await postUntilResponse({
        proxyPort: proxy.port,
        targetPort: upstream.port,
        path: "/graphql",
        headers: { "content-type": "application/json", ...(testCase.headers ?? {}) },
        body: testCase.body,
      });
      expect(response.statusCode, testCase.label).toBe(403);
      expect(response.raw, testCase.label).toContain("x-runfree-blocked: write-denied");
      expect(response.raw, testCase.label).not.toContain("real-proxy-token");
    }
    expect(upstream.requests, graphqlFamilyReached).toHaveLength(forwarded.expected);
  }, 30_000);

  // Shared (GraphQL family).
  test("GET-based GraphQL is a read by construction and needs no parsing", async () => {
    const { forwarded, proxy, upstream } = await graphqlFamily.get();
    const response = await httpsViaProxy({
      proxyPort: proxy.port,
      targetPort: upstream.port,
      path: "/graphql?query=%7Bviewer%7Blogin%7D%7D",
    });
    // Counted only when the forward happened, so a failure here does not
    // also fail the cases after it.
    if (response.statusCode === 200) forwarded.expected += 1;
    expect(response.statusCode).toBe(200);
    expect(upstream.requests, graphqlFamilyReached).toHaveLength(forwarded.expected);
    expect(upstream.requests.at(-1)?.url).toBe("/graphql?query=%7Bviewer%7Blogin%7D%7D");
  }, 20_000);

  // Shared (GraphQL family).
  test("non-declared endpoints keep the plain conservative classification", async () => {
    const { forwarded, proxy, upstream } = await graphqlFamily.get();
    // POST off the declared endpoint: plain method write, denied — even with
    // a query-shaped body.
    const response = await httpsViaProxy({
      proxyPort: proxy.port,
      targetPort: upstream.port,
      method: "POST",
      path: "/api/other",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ query: "query { viewer { login } }" }),
    });
    expect(response.statusCode).toBe(403);
    expect(upstream.requests, graphqlFamilyReached).toHaveLength(forwarded.expected);
  }, 20_000);
});
