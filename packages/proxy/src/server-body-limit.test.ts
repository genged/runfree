// The request body limit (VM runtime spec VM-PX-13, D38; security rule
// NET-10). The proxy buffers a request body before it decides, so a body
// over the limit is refused with a 413 without waiting for the body (declared
// size) or as soon as it passes the limit (chunked or under-declared body),
// and the proxy keeps nothing past the limit. The refusal happens before
// credential injection, DNS lookup and upstream connect. A body at
// the limit passes intact, a request pipelined after a refused body on the
// same connection is refused too, and the next request on a new connection
// after a 413 works, so the refusal wedges nothing. HTTP/1.1 and HTTP/2 inside the CONNECT tunnel's
// MITM are both covered; the proxy VM's cap is why this exists, but the
// limit is one proxy flow on every backend.
import fs from "node:fs";
import http2 from "node:http2";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";

import { describe, expect, test } from "vitest";

import { REQUEST_BODY_LIMIT_BYTES } from "./denial.ts";
import {
  createUpstreamCertificate,
  httpsViaProxy,
  openConnectTunnel,
  parseHttpResponse,
  type ProxyResponse,
  type RunningProxy,
  servers,
  startProxy,
  tlsHandshakeOverTunnel,
  installProxyServerTestFixture,
} from "./server.test-harness.ts";

installProxyServerTestFixture();

const MIB = 1024 * 1024;
const TOKEN = "placeholder-token-for-body-limit-test";
const SECRET_HEADER = "Bearer placeholder-token-for-body-limit-test";

// A credential host, so a refusal can be shown to read no token and inject
// nothing; `writeApproval: "allow"` keeps approvals out of the way.
const POLICY = {
  hosts: ["127.0.0.1"],
  tokens: {
    service: {
      description: "placeholder token",
      credentials: [{ host: "127.0.0.1", header: "Authorization", scheme: "bearer" }],
    },
  },
  writeApproval: "allow",
};

type Upstream = {
  acceptedConnections: () => number;
  certPath: string;
  port: number;
  requests: Array<{ authorization: string | undefined; bytes: number; url: string | undefined }>;
};

/** An HTTPS upstream that counts every body byte it receives and records the Authorization it saw. */
async function startCountingUpstream(): Promise<Upstream> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-body-limit-"));
  const { certPath, keyPath } = createUpstreamCertificate(dir);
  const requests: Upstream["requests"] = [];
  let acceptedConnections = 0;
  const server = https.createServer({ cert: fs.readFileSync(certPath), key: fs.readFileSync(keyPath) }, (request, response) => {
    if (request.url?.startsWith("/big?mib=")) {
      // A download for the concurrency case: N MiB, streamed with backpressure.
      let left = Number(request.url.slice("/big?mib=".length)) * MIB;
      const chunk = Buffer.alloc(64 * 1024, 121);
      response.writeHead(200, { "content-type": "application/octet-stream", "content-length": String(left) });
      const pump = (): void => {
        while (left > 0) {
          left -= chunk.length;
          if (!response.write(chunk)) {
            response.once("drain", pump);
            return;
          }
        }
        response.end();
      };
      pump();
      return;
    }
    let bytes = 0;
    request.on("data", (chunk: Buffer) => {
      bytes += chunk.length;
    });
    request.on("end", () => {
      requests.push({ authorization: request.headers.authorization, bytes, url: request.url });
      response.setHeader("content-type", "application/json");
      response.end(JSON.stringify({ bytes }));
    });
  });
  server.on("connection", () => {
    acceptedConnections += 1;
  });
  servers.add(server);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("upstream has no port");
  return { acceptedConnections: () => acceptedConnections, certPath, port: address.port, requests };
}

function observed(proxy: RunningProxy) {
  const reads = proxy.observedReads;
  if (reads === undefined) throw new Error("proxy was started without observe: true");
  return reads();
}

function expectNoSideEffects(proxy: RunningProxy, upstream: Upstream, label: string): void {
  expect(observed(proxy).filter((read) => read.kind === "secret"), `${label}: secret read`).toEqual([]);
  expect(upstream.acceptedConnections(), `${label}: upstream connection`).toBe(0);
  expect(upstream.requests, `${label}: upstream request`).toEqual([]);
  expect(proxy.output(), `${label}: injection log`).not.toContain("injected Authorization");
}

/** Reads the whole HTTP/1.1 response on a TLS socket the proxy closes after answering (a 413 lingers about 2 s so a still-sending client reads it before the close). */
async function readResponse(socket: tls.TLSSocket): Promise<ProxyResponse> {
  const chunks: Buffer[] = [];
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("no response within 20 s")), 20_000);
    const done = () => {
      clearTimeout(timer);
      resolve();
    };
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.once("end", done);
    socket.once("close", done);
    socket.once("error", (error: NodeJS.ErrnoException) => {
      // The proxy closes the connection on a 413 while the client may still
      // be writing; a reset after the response is the expected shape.
      if (chunks.length > 0 && (error.code === "ECONNRESET" || error.code === "EPIPE")) return done();
      clearTimeout(timer);
      reject(error);
    });
  });
  return parseHttpResponse(Buffer.concat(chunks));
}

async function mitmSocket(proxyPort: number, alpn?: string[]): Promise<tls.TLSSocket> {
  const tunnel = await openConnectTunnel({ authority: "127.0.0.1:443", proxyPort });
  expect(tunnel.head.statusCode).toBe(200);
  if (alpn === undefined) return await tlsHandshakeOverTunnel(tunnel.socket);
  const socket = tls.connect({ socket: tunnel.socket, rejectUnauthorized: false, ALPNProtocols: alpn });
  await new Promise<void>((resolve, reject) => {
    socket.once("secureConnect", resolve);
    socket.once("error", reject);
  });
  return socket;
}

function expect413(response: ProxyResponse, label: string): void {
  expect(response.statusCode, label).toBe(413);
  expect(response.headers["x-runfree-blocked"], label).toBe("request-body-too-large");
  expect(response.body, label).toContain("the request body is larger than the proxy's limit of 64 MiB");
  expect(response.body, label).toContain("The request was not sent, and no credential was added to it.");
  expect(response.body, label).not.toContain(TOKEN);
}

/** Waits for the socket to drain, or to close (the proxy closes it on a 413 mid-upload). */
async function drainedOrClosed(socket: tls.TLSSocket): Promise<void> {
  await new Promise<void>((resolve) => {
    const done = () => {
      socket.off("drain", done);
      socket.off("close", done);
      resolve();
    };
    socket.once("drain", done);
    socket.once("close", done);
  });
}

/** A POST that declares `declared` body bytes and then sends only `send` of them. */
async function postDeclared(socket: tls.TLSSocket, upstreamPort: number, declared: number, send: number): Promise<ProxyResponse> {
  socket.on("error", () => {});
  socket.write([
    `POST https://127.0.0.1:${upstreamPort}/upload HTTP/1.1`,
    `Host: 127.0.0.1:${upstreamPort}`,
    `Content-Length: ${declared}`,
    "Content-Type: application/octet-stream",
    "Connection: close",
    "",
    "",
  ].join("\r\n"));
  const response = readResponse(socket);
  const chunk = Buffer.alloc(MIB, 120);
  for (let sent = 0; sent < send && !socket.destroyed; sent += MIB) {
    const part = chunk.subarray(0, Math.min(MIB, send - sent));
    if (!socket.write(part)) await drainedOrClosed(socket);
  }
  return await response;
}

/** A chunked POST that streams `total` body bytes, or stops when the proxy answers. */
async function postChunked(socket: tls.TLSSocket, upstreamPort: number, total: number): Promise<ProxyResponse> {
  socket.on("error", () => {});
  socket.write([
    `POST https://127.0.0.1:${upstreamPort}/upload HTTP/1.1`,
    `Host: 127.0.0.1:${upstreamPort}`,
    "Transfer-Encoding: chunked",
    "Content-Type: application/octet-stream",
    "Connection: close",
    "",
    "",
  ].join("\r\n"));
  const response = readResponse(socket);
  const chunk = Buffer.alloc(MIB, 120);
  const frame = Buffer.concat([Buffer.from(`${MIB.toString(16)}\r\n`), chunk, Buffer.from("\r\n")]);
  for (let sent = 0; sent < total && !socket.destroyed; sent += MIB) {
    if (!socket.write(frame)) await drainedOrClosed(socket);
  }
  if (!socket.destroyed) socket.write("0\r\n\r\n");
  return await response;
}

async function startLimitProxy(upstream: Upstream): Promise<RunningProxy> {
  return await startProxy({
    extraEnv: { NODE_EXTRA_CA_CERTS: upstream.certPath },
    observe: true,
    policy: POLICY,
    secretFiles: { service: `${TOKEN}\n` },
  });
}

describe("proxy request body limit (VM-PX-13, NET-10)", () => {
  test("the limit is 64 MiB", () => {
    expect(REQUEST_BODY_LIMIT_BYTES).toBe(64 * MIB);
  });

  test("a declared body over the limit gets 413 without waiting for the body, with no upstream connection, no token read and no injection; the next request works", async () => {
    const upstream = await startCountingUpstream();
    const proxy = await startLimitProxy(upstream);

    // One byte over, and the client sends none of it: the refusal must not
    // wait for the body.
    const socket = await mitmSocket(proxy.port);
    const response = await postDeclared(socket, upstream.port, REQUEST_BODY_LIMIT_BYTES + 1, 0);
    expect413(response, "declared");
    expect(response.body).toContain("The request declared a body of 64.0 MiB; the proxy accepts at most 64 MiB per request.");
    expectNoSideEffects(proxy, upstream, "declared");
    await proxy.waitForOutput(/proxy-denial: [^\n]*"reason":"request-body-too-large","host":"127\.0\.0\.1","method":"POST","path":"\/upload"/);
    socket.destroy();

    // Reclaim: nothing is wedged. A request within the limit on a fresh
    // connection reaches the upstream with the credential.
    const next = await httpsViaProxy({ proxyPort: proxy.port, targetPort: upstream.port, path: "/after", method: "POST", body: "small" });
    expect(next.statusCode).toBe(200);
    expect(upstream.requests).toEqual([{ authorization: SECRET_HEADER, bytes: 5, url: "/after" }]);
    expect(proxy.output()).not.toContain(TOKEN);
  }, 60_000);

  test("a chunked body that grows past the limit gets 413 once it does, with no upstream side effect", async () => {
    const upstream = await startCountingUpstream();
    const proxy = await startLimitProxy(upstream);

    const socket = await mitmSocket(proxy.port);
    const response = await postChunked(socket, upstream.port, REQUEST_BODY_LIMIT_BYTES + 8 * MIB);
    expect413(response, "chunked");
    expect(response.body).toContain("The request body grew past 64 MiB, the most the proxy accepts per request.");
    expectNoSideEffects(proxy, upstream, "chunked");
    await proxy.waitForOutput(/proxy-denial: [^\n]*"reason":"request-body-too-large"/);
    socket.destroy();
  }, 60_000);

  test("a body exactly at the limit passes to the upstream intact, with the credential", async () => {
    const upstream = await startCountingUpstream();
    const proxy = await startLimitProxy(upstream);

    const socket = await mitmSocket(proxy.port);
    const response = await postDeclared(socket, upstream.port, REQUEST_BODY_LIMIT_BYTES, REQUEST_BODY_LIMIT_BYTES);
    expect(response.statusCode).toBe(200);
    expect(response.body).toBe(JSON.stringify({ bytes: REQUEST_BODY_LIMIT_BYTES }));
    expect(upstream.requests).toEqual([{ authorization: SECRET_HEADER, bytes: REQUEST_BODY_LIMIT_BYTES, url: "/upload" }]);
    expect(proxy.output()).not.toContain("request-body-too-large");
    socket.destroy();
  }, 120_000);

  // M3: under load the 413 used to be lost: the proxy closed the socket while
  // the client was still sending, the close became a TCP reset, and the reset
  // discarded the 413 unread in the client's buffer. The lingering close keeps
  // reading (and discarding) the body after the 413, so the close is clean.
  test("a chunked 256 MiB upload refused past the limit still gets its 413 while a 256 MiB download runs on another connection", async () => {
    const upstream = await startCountingUpstream();
    const proxy = await startLimitProxy(upstream);

    const download = (async () => {
      const socket = await mitmSocket(proxy.port);
      socket.write(`GET https://127.0.0.1:${upstream.port}/big?mib=256 HTTP/1.1\r\nHost: 127.0.0.1:${upstream.port}\r\nConnection: close\r\n\r\n`);
      let bytes = 0;
      await new Promise<void>((resolve, reject) => {
        socket.on("data", (chunk: Buffer) => {
          bytes += chunk.length;
        });
        socket.once("close", () => resolve());
        socket.once("error", reject);
      });
      return bytes;
    })();
    const socket = await mitmSocket(proxy.port);
    const response = await postChunked(socket, upstream.port, 256 * MIB);
    expect413(response, "chunked under load");
    expect(await download).toBeGreaterThan(256 * MIB);
    expect(upstream.requests).toEqual([]);
    socket.destroy();
  }, 120_000);

  // M3, deterministic: a client that keeps sending after the 413 (its upload
  // is still in flight when the refusal arrives) must not be reset. The proxy
  // keeps reading and dropping the body after the refusal and closes once the
  // client is done, so every write succeeds and the connection ends cleanly.
  // Two things used to break this: the adapter stopped reading and destroyed
  // the socket after 2 s, and the guard's connection to mockttp closed itself
  // on mockttp's FIN, so the guard then reset the client while the 413 was
  // still unread in its receive buffer (the 413 lost under load).
  test("after a 413 the proxy keeps reading (lingering close): a client that sends for 3 s more is not reset", async () => {
    const upstream = await startCountingUpstream();
    const proxy = await startLimitProxy(upstream);
    const tunnel = await openConnectTunnel({ authority: "127.0.0.1:443", proxyPort: proxy.port });
    expect(tunnel.head.statusCode).toBe(200);
    // TLSSocket takes allowHalfOpen from the socket it wraps.
    tunnel.socket.allowHalfOpen = true;
    const socket = await tlsHandshakeOverTunnel(tunnel.socket);
    const errors: string[] = [];
    socket.on("error", (error: NodeJS.ErrnoException) => errors.push(error.code ?? error.message));
    let received = "";
    let ended = false;
    socket.on("data", (chunk: Buffer) => {
      received += chunk.toString("latin1");
    });
    socket.on("end", () => {
      ended = true;
    });
    const closed = new Promise<void>((resolve) => socket.once("close", () => resolve()));
    socket.write(`POST https://127.0.0.1:${upstream.port}/upload HTTP/1.1\r\nHost: 127.0.0.1:${upstream.port}\r\nTransfer-Encoding: chunked\r\n\r\n`);
    const chunk = Buffer.alloc(MIB, 120);
    const frame = Buffer.concat([Buffer.from(`${MIB.toString(16)}\r\n`), chunk, Buffer.from("\r\n")]);
    // A write that cannot drain within 5 s means the proxy stopped reading.
    const write = async () => {
      if (socket.write(frame)) return;
      const drained = await Promise.race([
        drainedOrClosed(socket).then(() => true),
        new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 5_000)),
      ]);
      if (!drained) throw new Error("the proxy stopped reading the body after the 413");
    };
    while (!received.includes("\r\n\r\n") && !socket.destroyed) await write();
    expect(received).toMatch(/^HTTP\/1\.1 413 /);
    const until = Date.now() + 3_000;
    let afterRefusal = 0;
    while (Date.now() < until && !socket.destroyed) {
      await write();
      afterRefusal += MIB;
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    expect(socket.destroyed, "the proxy reset the connection while the client was still sending").toBe(false);
    socket.end("0\r\n\r\n");
    await closed;
    expect(errors).toEqual([]);
    expect(ended).toBe(true);
    expect(afterRefusal).toBeGreaterThan(16 * MIB);
    expect(received).toContain("request-body-too-large");
    expectNoSideEffects(proxy, upstream, "linger");
  }, 60_000);

  // The lingering close must end: a client that sends its whole body after
  // the 413 and then waits, never closing its side (as one that missed the
  // proxy's FIN would; the VM egress chain does not always deliver it), must
  // find the connection fully closed by the proxy once it has been quiet for
  // the linger's idle time. A half-open client cannot see that close until it
  // writes: a byte sent 8 s after it went quiet must meet a reset.
  test("after a 413 and the body, a client that goes quiet without closing finds the connection closed by the proxy", async () => {
    const upstream = await startCountingUpstream();
    const proxy = await startLimitProxy(upstream);
    const tunnel = await openConnectTunnel({ authority: "127.0.0.1:443", proxyPort: proxy.port });
    expect(tunnel.head.statusCode).toBe(200);
    tunnel.socket.allowHalfOpen = true;
    const socket = await tlsHandshakeOverTunnel(tunnel.socket);
    socket.on("error", () => {});
    let received = "";
    socket.on("data", (chunk: Buffer) => {
      received += chunk.toString("latin1");
    });
    const declared = REQUEST_BODY_LIMIT_BYTES + 8 * MIB;
    socket.write(`POST https://127.0.0.1:${upstream.port}/upload HTTP/1.1\r\nHost: 127.0.0.1:${upstream.port}\r\nContent-Length: ${declared}\r\n\r\n`);
    const chunk = Buffer.alloc(MIB, 120);
    for (let sent = 0; sent < declared && !socket.destroyed; sent += MIB) {
      if (!socket.write(chunk)) await drainedOrClosed(socket);
    }
    await new Promise((resolve) => setTimeout(resolve, 8_000));
    expect(received).toMatch(/^HTTP\/1\.1 413 /);
    // The TLS socket owns the tunnel's handle. After the proxy's FIN it no
    // longer reads, so the reset to the first write shows on the second.
    const closed = new Promise<void>((resolve) => socket.once("close", () => resolve()));
    socket.write("x");
    await new Promise((resolve) => setTimeout(resolve, 300));
    if (!socket.destroyed) socket.write("x");
    await Promise.race([closed, new Promise((_, reject) => setTimeout(() => reject(new Error("the proxy still held the refused connection 8 s after the client went quiet")), 5_000))]);
    expectNoSideEffects(proxy, upstream, "quiet client");
  }, 60_000);

  // F1: after a 413 on a keep-alive HTTP/1.1 connection, mockttp's parser
  // keeps running while the proxy reads and drops the refused body. A request
  // the client pipelines after that body must be refused too: it must never
  // reach admission, policy, credential injection or the upstream.
  for (const kind of ["declared", "chunked"] as const) {
    test(`a request pipelined after a refused ${kind} body on the same connection never reaches the upstream and gets no credential`, async () => {
      const upstream = await startCountingUpstream();
      const proxy = await startLimitProxy(upstream);
      const socket = await mitmSocket(proxy.port);
      socket.on("error", () => {});
      let received = "";
      socket.on("data", (chunk: Buffer) => {
        received += chunk.toString("latin1");
      });
      const closed = new Promise<void>((resolve) => socket.once("close", () => resolve()));
      const total = REQUEST_BODY_LIMIT_BYTES + MIB;
      socket.write([
        `POST https://127.0.0.1:${upstream.port}/upload HTTP/1.1`,
        `Host: 127.0.0.1:${upstream.port}`,
        kind === "declared" ? `Content-Length: ${total}` : "Transfer-Encoding: chunked",
        "Content-Type: application/octet-stream",
        "",
        "",
      ].join("\r\n"));
      const chunk = Buffer.alloc(MIB, 120);
      const frame = kind === "declared" ? chunk : Buffer.concat([Buffer.from(`${MIB.toString(16)}\r\n`), chunk, Buffer.from("\r\n")]);
      for (let sent = 0; sent < total && !socket.destroyed; sent += MIB) {
        if (!socket.write(frame)) await drainedOrClosed(socket);
      }
      const smuggled = `GET https://127.0.0.1:${upstream.port}/smuggled HTTP/1.1\r\nHost: 127.0.0.1:${upstream.port}\r\nConnection: close\r\n\r\n`;
      if (!socket.destroyed) socket.write(kind === "declared" ? smuggled : `0\r\n\r\n${smuggled}`);
      await Promise.race([closed, new Promise((resolve) => setTimeout(resolve, 8_000))]);
      // Give a smuggled request time to reach the upstream, were it sent.
      await new Promise((resolve) => setTimeout(resolve, 1_000));
      expect(received).toMatch(/^HTTP\/1\.1 413 /);
      expectNoSideEffects(proxy, upstream, `pipelined after ${kind}`);
      socket.destroy();
    }, 60_000);
  }

  test("over HTTP/2 inside the tunnel, a declared body over the limit gets 413 with no upstream side effect", async () => {
    const upstream = await startCountingUpstream();
    const proxy = await startLimitProxy(upstream);

    const socket = await mitmSocket(proxy.port, ["h2"]);
    expect(socket.alpnProtocol).toBe("h2");
    const client = http2.connect(`https://127.0.0.1:${upstream.port}`, { createConnection: () => socket });
    client.on("error", () => {});
    const headers = await new Promise<http2.IncomingHttpHeaders>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("no h2 response within 20 s")), 20_000);
      const request = client.request({
        ":method": "POST",
        ":path": "/upload",
        ":authority": `127.0.0.1:${upstream.port}`,
        "content-length": String(REQUEST_BODY_LIMIT_BYTES + 1),
        "content-type": "application/octet-stream",
      });
      request.on("error", () => {});
      request.on("response", (received) => {
        clearTimeout(timer);
        resolve(received);
      });
      // Only the first megabyte: the refusal must not wait for the rest.
      request.write(Buffer.alloc(MIB, 120));
    });
    expect(headers[":status"]).toBe(413);
    expect(headers["x-runfree-blocked"]).toBe("request-body-too-large");
    expectNoSideEffects(proxy, upstream, "h2");
    client.destroy();
    socket.destroy();
  }, 60_000);

  // M1: an HTTP/2 refusal must stop the stream, not keep buffering it.
  for (const declared of [true, false]) {
    test(`over HTTP/2, ${declared ? "a declared-oversize body that keeps sending" : "a body with no content-length that grows past the limit"} gets 413 and the proxy stops reading the stream`, async () => {
      const upstream = await startCountingUpstream();
      const proxy = await startLimitProxy(upstream);
      const socket = await mitmSocket(proxy.port, ["h2"]);
      expect(socket.alpnProtocol).toBe("h2");
      const client = http2.connect(`https://127.0.0.1:${upstream.port}`, { createConnection: () => socket });
      client.on("error", () => {});
      const total = REQUEST_BODY_LIMIT_BYTES + 64 * MIB;
      const request = client.request({
        ":method": "POST",
        ":path": "/upload",
        ":authority": `127.0.0.1:${upstream.port}`,
        "content-type": "application/octet-stream",
        ...(declared ? { "content-length": String(total) } : {}),
      });
      request.on("error", () => {});
      // Read the 413's body: an unread response keeps the client stream open.
      request.resume();
      const status = new Promise<number | undefined>((resolve) => {
        request.on("response", (received) => resolve(received[":status"]));
        request.once("close", () => resolve(undefined));
      });
      const closed = new Promise<void>((resolve) => request.once("close", () => resolve()));
      let acknowledged = 0;
      const chunk = Buffer.alloc(MIB, 120);
      const send = (async () => {
        for (let sent = 0; sent < total && !request.closed && !request.destroyed; sent += MIB) {
          const accepted = request.write(chunk, () => {
            acknowledged += MIB;
          });
          if (!accepted) {
            await new Promise<void>((resolve) => {
              request.once("drain", resolve);
              request.once("close", resolve);
            });
          }
        }
        if (!request.closed && !request.destroyed) request.end();
      })();
      expect(await status).toBe(413);
      await Promise.race([closed, new Promise((_, reject) => setTimeout(() => reject(new Error("the proxy did not stop the refused h2 stream within 20 s")), 20_000))]);
      await send;
      // The stream ended with a reset the client did not ask for, and the
      // client could not hand over the whole body: the proxy stopped reading.
      expect([http2.constants.NGHTTP2_NO_ERROR, http2.constants.NGHTTP2_CANCEL]).toContain(request.rstCode);
      expect(acknowledged).toBeLessThan(total);
      expectNoSideEffects(proxy, upstream, "h2 stop");
      client.destroy();
      socket.destroy();
    }, 120_000);
  }
});
