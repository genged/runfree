// The request body limit's memory contract, in process against the real,
// patched mockttp (VM runtime spec VM-PX-13, D38; security rule NET-10),
// with a small limit so the test stays fast. The compiled-proxy behaviour
// (413 shape, side effects, HTTP/2, lingering close under Bun) is in
// server-body-limit.test.ts; this file proves what the proxy keeps after a
// request is done: no traffic record, and no body, accepted or refused.
import net from "node:net";
import tls from "node:tls";
import v8 from "node:v8";
import { runInNewContext } from "node:vm";

import { afterAll, beforeAll, describe, expect, test, vi } from "vitest";

// Only the server class is wrapped, so the test can read the real instance's
// traffic record and the options the adapter passed. The adapter reads the
// class both as a named import and from the module object (its one-copy
// check), so both name the wrapper.
const captured = vi.hoisted(() => ({ instances: [] as Array<{ options: Record<string, unknown>; instance: unknown }> }));
vi.mock("mockttp/dist/server/mockttp-server", async (importOriginal) => {
  const actual = await importOriginal<typeof import("mockttp/dist/server/mockttp-server")>();
  class CapturingMockttpServer extends actual.MockttpServer {
    constructor(options: ConstructorParameters<typeof actual.MockttpServer>[0]) {
      super(options);
      captured.instances.push({ options: options as Record<string, unknown>, instance: this });
    }
  }
  return { ...actual, MockttpServer: CapturingMockttpServer, default: { ...actual, MockttpServer: CapturingMockttpServer } };
});

import { AdmissionRegistry } from "./admission.ts";
import { createMockttpAdapter, generateProxyCA, type MockttpAdapter, requestBodyRefusalOf } from "./mockttp-adapter.ts";

const KIB = 1024;
const MIB = 1024 * KIB;
const LIMIT = 2 * MIB;
const HOST = "body-limit.invalid";

v8.setFlagsFromString("--expose-gc");
const gc = runInNewContext("gc") as () => void;

async function collect(): Promise<void> {
  for (let i = 0; i < 6; i += 1) {
    gc();
    await new Promise((resolve) => setImmediate(resolve));
  }
}

let adapter: MockttpAdapter;
const registry = new AdmissionRegistry();
const accepted: Array<WeakRef<object>> = [];
let refusals = 0;

beforeAll(async () => {
  const ca = await generateProxyCA();
  adapter = await createMockttpAdapter({
    admissions: registry,
    cert: ca.cert,
    key: ca.key,
    missingAdmissionResponse: () => ({ response: { statusCode: 403 } }),
    onMissingWebSocket: () => {},
    onProxyAuthRefused: () => {},
    onSniObservation: () => {},
    requestBodyLimitBytes: LIMIT,
    requestBodyTooLargeResponse: () => {
      refusals += 1;
      return { response: { statusCode: 413, headers: { "content-type": "text/plain" }, body: "too large\n" } };
    },
  });
  await adapter.forAnyRequest().always().thenPassThrough({
    beforeRequest: (_admission, request) => {
      expect(requestBodyRefusalOf(request)).toBeUndefined();
      const buffer = (request.body as unknown as { buffer: Buffer }).buffer;
      accepted.push(new WeakRef(buffer));
      return { response: { statusCode: 200, body: String(buffer.length) } };
    },
  });
  await adapter.start();
});

afterAll(async () => {
  await adapter.stop();
});

/** CONNECT + admission + TLS to the adapter, as the guard hands a session's tunnel over. */
async function tunnel(): Promise<tls.TLSSocket> {
  const socket = net.connect({ host: "127.0.0.1", port: adapter.port });
  await new Promise<void>((resolve, reject) => {
    socket.once("connect", resolve);
    socket.once("error", reject);
  });
  registry.bind(socket.localPort as number, registry.mint(HOST, "body-limit-test"));
  socket.write(`CONNECT ${HOST}:443 HTTP/1.1\r\nHost: ${HOST}:443\r\n\r\n`);
  await new Promise((resolve) => socket.once("data", resolve));
  const secure = tls.connect({ socket, servername: HOST, rejectUnauthorized: false });
  await new Promise<void>((resolve, reject) => {
    secure.once("secureConnect", resolve);
    secure.once("error", reject);
  });
  secure.on("error", () => {});
  return secure;
}

/** Sends one POST and returns the response's status line once the whole response is in; then closes. */
async function post(options: { bytes: number; chunked: boolean }): Promise<string> {
  const socket = await tunnel();
  let received = "";
  const response = new Promise<string>((resolve) => {
    const finish = () => resolve(received.split("\r\n", 1)[0] ?? "");
    socket.on("data", (data: Buffer) => {
      received += data.toString("latin1");
      const headEnd = received.indexOf("\r\n\r\n");
      const length = /content-length: (\d+)/i.exec(received)?.[1];
      if (headEnd >= 0 && length !== undefined && received.length >= headEnd + 4 + Number(length)) finish();
    });
    socket.once("close", finish);
  });
  socket.write([
    `POST https://${HOST}/upload HTTP/1.1`,
    `Host: ${HOST}`,
    options.chunked ? "Transfer-Encoding: chunked" : `Content-Length: ${options.bytes}`,
    "",
    "",
  ].join("\r\n"));
  const part = Buffer.alloc(256 * KIB, 120);
  for (let sent = 0; sent < options.bytes && !socket.destroyed; sent += part.length) {
    const frame = options.chunked ? Buffer.concat([Buffer.from(`${part.length.toString(16)}\r\n`), part, Buffer.from("\r\n")]) : part;
    if (!socket.write(frame)) {
      await new Promise<void>((resolve) => {
        socket.once("drain", resolve);
        socket.once("close", resolve);
      });
    }
  }
  if (options.chunked && !socket.destroyed) socket.write("0\r\n\r\n");
  const status = await response;
  socket.destroy();
  return status;
}

async function seenRequests(): Promise<number> {
  let seen = 0;
  for (const { instance } of captured.instances) {
    const endpoints = await (instance as { getMockedEndpoints(): Promise<Array<{ getSeenRequests(): Promise<unknown[]> }>> }).getMockedEndpoints();
    for (const endpoint of endpoints) seen += (await endpoint.getSeenRequests()).length;
  }
  return seen;
}

describe("the request body limit keeps nothing after a request (H1)", () => {
  test("the adapter turns off mockttp's traffic record", () => {
    expect(captured.instances.map(({ options }) => options.recordTraffic)).toEqual([false]);
  });

  test("near-limit accepted uploads and refused chunked uploads leave no body, no traffic record, and bounded memory", async () => {
    await collect();
    const baseline = process.memoryUsage().arrayBuffers;
    const rounds = 6;
    for (let i = 0; i < rounds; i += 1) {
      expect(await post({ bytes: LIMIT, chunked: false })).toBe("HTTP/1.1 200 OK");
      expect(await post({ bytes: 3 * LIMIT, chunked: true })).toBe("HTTP/1.1 413 Payload Too Large");
    }
    expect(accepted).toHaveLength(rounds);
    expect(refusals).toBe(rounds);
    // Let the refused connections finish closing, then measure.
    await new Promise((resolve) => setTimeout(resolve, 200));
    await collect();
    expect(accepted.filter((ref) => ref.deref() !== undefined), "an accepted body is still referenced").toEqual([]);
    expect(await seenRequests(), "mockttp kept a traffic record").toBe(0);
    // Retention would hold at least one limit per request (12 bodies of
    // 2 MiB and more); one limit of slack covers allocator noise.
    const grown = process.memoryUsage().arrayBuffers - baseline;
    expect(grown, `retained ${(grown / MIB).toFixed(1)} MiB`).toBeLessThan(LIMIT);
  }, 60_000);
});
