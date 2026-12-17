// Response bodies are streamed, not kept (VM runtime spec VM-PX-13, §22),
// in process against the real, patched mockttp. mockttp's response tracking
// copies every byte a response writes into a tracking stream that nothing in
// the proxy reads, so the whole body stayed in memory until the response
// ended: a 256 MiB download cost 256 MiB of proxy memory. This file proves a
// download in flight holds no copy of what it has already sent, that
// downloads in a row leave nothing behind, and that the bytes arrive exact.
import crypto from "node:crypto";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import v8 from "node:v8";
import { runInNewContext } from "node:vm";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { AdmissionRegistry } from "./admission.ts";
import { createMockttpAdapter, generateProxyCA, type MockttpAdapter } from "./mockttp-adapter.ts";

const KIB = 1024;
const MIB = 1024 * KIB;
const HOST = "download.invalid";
// Sent before the upstream holds the response open; the rest follows on release.
const HELD_BYTES = 32 * MIB;
const TAIL_BYTES = 3 * MIB + 17;
// An odd-sized, non-repeating-looking chunk, so a lost or duplicated chunk
// changes the digest even when the byte count happened to match.
const CHUNK = pattern(256 * KIB + 13);

function pattern(size: number): Buffer {
  const out = Buffer.alloc(size);
  let state = 0x9e3779b9;
  for (let i = 0; i < size; i += 1) {
    state = (state * 1103515245 + 12345) >>> 0;
    out[i] = state >>> 24;
  }
  return out;
}

v8.setFlagsFromString("--expose-gc");
const gc = runInNewContext("gc") as () => void;

async function collect(): Promise<void> {
  for (let i = 0; i < 6; i += 1) {
    gc();
    await new Promise((resolve) => setImmediate(resolve));
  }
}

let adapter: MockttpAdapter;
let upstream: http.Server;
let upstreamPort: number;
const registry = new AdmissionRegistry();
// The upstream response being held open, and how to finish it.
const gate: { release?: () => void } = {};
const releaseHeld = (): void => gate.release?.();
let held: Promise<void> | undefined;

/** Writes `bytes` of CHUNK copies (the same buffer each time), honouring backpressure. */
async function writeBytes(res: http.ServerResponse, bytes: number, digest: crypto.Hash): Promise<void> {
  let left = bytes;
  while (left > 0) {
    const part = left >= CHUNK.length ? CHUNK : CHUNK.subarray(0, left);
    digest.update(part);
    left -= part.length;
    if (!res.write(part)) await new Promise((resolve) => res.once("drain", resolve));
  }
}

let expectedDigest = "";

beforeAll(async () => {
  upstream = http.createServer((req, res) => {
    const hold = req.url === "/held";
    const total = HELD_BYTES + TAIL_BYTES;
    res.writeHead(200, { "content-type": "application/octet-stream", "content-length": String(total) });
    const digest = crypto.createHash("sha256");
    held = (async () => {
      await writeBytes(res, HELD_BYTES, digest);
      if (hold) await new Promise<void>((resolve) => { gate.release = resolve; });
      await writeBytes(res, TAIL_BYTES, digest);
      expectedDigest = digest.digest("hex");
      res.end();
    })();
  });
  await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", () => resolve()));
  upstreamPort = (upstream.address() as net.AddressInfo).port;

  const ca = await generateProxyCA();
  adapter = await createMockttpAdapter({
    admissions: registry,
    cert: ca.cert,
    key: ca.key,
    missingAdmissionResponse: () => ({ response: { statusCode: 403 } }),
    onMissingWebSocket: () => {},
    onProxyAuthRefused: () => {},
    onSniObservation: () => {},
    requestBodyLimitBytes: 2 * MIB,
    requestBodyTooLargeResponse: () => ({ response: { statusCode: 413 } }),
  });
  // A real pass-through: the response is piped from the upstream to the
  // client through mockttp's own response path, as every proxied download is.
  await adapter.forAnyRequest().always().thenPassThrough({
    beforeRequest: (_admission, request) => ({ url: `http://127.0.0.1:${upstreamPort}${new URL(request.url).pathname}` }),
  });
  await adapter.start();
});

afterAll(async () => {
  releaseHeld();
  await adapter.stop();
  await new Promise((resolve) => upstream.close(resolve));
});

async function tunnel(): Promise<tls.TLSSocket> {
  const socket = net.connect({ host: "127.0.0.1", port: adapter.port });
  await new Promise<void>((resolve, reject) => {
    socket.once("connect", resolve);
    socket.once("error", reject);
  });
  registry.bind(socket.localPort as number, registry.mint(HOST, "download-test"));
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

type Download = {
  /** Resolves once at least `bytes` of body have arrived. */
  reached(bytes: number): Promise<void>;
  done: Promise<{ status: string; bytes: number; digest: string }>;
};

/** One GET; the body is hashed as it arrives and never kept. */
async function download(path: string): Promise<Download> {
  const socket = await tunnel();
  const digest = crypto.createHash("sha256");
  let head = Buffer.alloc(0);
  let status = "";
  let length = -1;
  let bodyBytes = 0;
  const waiters: Array<{ bytes: number; resolve: () => void }> = [];
  const notify = () => {
    for (const waiter of waiters.splice(0)) {
      if (bodyBytes >= waiter.bytes) waiter.resolve();
      else waiters.push(waiter);
    }
  };
  const done = new Promise<{ status: string; bytes: number; digest: string }>((resolve) => {
    const finish = () => resolve({ status, bytes: bodyBytes, digest: digest.digest("hex") });
    const onBody = (chunk: Buffer) => {
      digest.update(chunk);
      bodyBytes += chunk.length;
      notify();
      if (bodyBytes >= length) {
        socket.off("data", onData);
        socket.destroy();
        finish();
      }
    };
    const onData = (chunk: Buffer) => {
      if (length >= 0) return onBody(chunk);
      head = Buffer.concat([head, chunk]);
      const end = head.indexOf("\r\n\r\n");
      if (end < 0) return;
      const text = head.subarray(0, end).toString("latin1");
      status = text.split("\r\n", 1)[0] ?? "";
      length = Number(/content-length: (\d+)/i.exec(text)?.[1] ?? 0);
      const rest = head.subarray(end + 4);
      head = Buffer.alloc(0);
      if (rest.length > 0 || length === 0) onBody(rest);
    };
    socket.on("data", onData);
    socket.once("close", () => {
      if (length < 0 || bodyBytes < length) finish();
    });
  });
  socket.write(`GET https://${HOST}${path} HTTP/1.1\r\nHost: ${HOST}\r\nConnection: close\r\n\r\n`);
  return {
    reached: (bytes) => new Promise<void>((resolve) => {
      waiters.push({ bytes, resolve });
      notify();
    }),
    done,
  };
}

describe("response bodies are streamed through the proxy, never kept (VM-PX-13)", () => {
  test("a download in flight holds no copy of the bytes it has sent; downloads in a row leave nothing; every byte arrives exact", async () => {
    await collect();
    const baseline = process.memoryUsage().arrayBuffers;
    const rounds = 3;
    for (let i = 0; i < rounds; i += 1) {
      gate.release = undefined;
      const active = await download("/held");
      // The client has read everything sent so far; the response is still open.
      await active.reached(HELD_BYTES);
      await collect();
      const inFlight = process.memoryUsage().arrayBuffers - baseline;
      // A tracking copy would hold all 32 MiB sent so far.
      expect(inFlight, `round ${i}: ${(inFlight / MIB).toFixed(1)} MiB retained mid-download`).toBeLessThan(8 * MIB);
      releaseHeld();
      const result = await active.done;
      await held;
      expect(result.status).toBe("HTTP/1.1 200 OK");
      expect(result.bytes).toBe(HELD_BYTES + TAIL_BYTES);
      expect(result.digest).toBe(expectedDigest);
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
    await collect();
    const after = process.memoryUsage().arrayBuffers - baseline;
    expect(after, `${(after / MIB).toFixed(1)} MiB retained after ${rounds} downloads`).toBeLessThan(8 * MIB);
  }, 120_000);

  test("a large download that is never held arrives byte-exact", async () => {
    const result = await (await download("/stream")).done;
    await held;
    expect(result).toEqual({ status: "HTTP/1.1 200 OK", bytes: HELD_BYTES + TAIL_BYTES, digest: expectedDigest });
  }, 60_000);
});
