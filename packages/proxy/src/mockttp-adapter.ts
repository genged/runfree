import crypto from "node:crypto";
import http from "node:http";
import http2 from "node:http2";
import net from "node:net";
import stream from "node:stream";
import tls from "node:tls";
import type { CompletedRequest, RequestRuleBuilder, WebSocketRuleBuilder } from "mockttp";
// The server class and certificate helpers come from their own modules, not
// the package root: the root also loads mockttp's remote admin API, GraphQL
// schema, and admin client, which the proxy never uses, at about a third of
// mockttp's load time. `getLocal()` is exactly `new MockttpServer(options)`.
import { MockttpServer } from "mockttp/dist/server/mockttp-server";
// Default imports of the CommonJS modules bind the same exports objects that
// mockttp's own `require` calls return, so the bundle keeps one mockttp
// instance. A runtime `createRequire` would not survive `bun build --compile`:
// the compiled proxy binary carries no `node_modules` to resolve from.
import mockttpServerModule from "mockttp/dist/server/mockttp-server";
import bufferUtilsModule from "mockttp/dist/util/buffer-utils";
import requestUtilsModule from "mockttp/dist/util/request-utils";
import socketExtensionsModule from "mockttp/dist/util/socket-extensions";
import socketMetadataModule from "mockttp/dist/util/socket-metadata";
import webSocketStepImplsModule from "mockttp/dist/rules/websockets/websocket-step-impls";
import { generateCACertificate, getCA } from "mockttp/dist/util/certificates";
import tlsClientHelloModule from "read-tls-client-hello";

import { AdmissionRegistry, type AdmissionRecord, type AdmissionObservation } from "./admission.js";
import type { ProxyRequest } from "./policy.js";
import type { ProxyUpstream } from "./proxy-upstream.js";

const tlsClientHello = tlsClientHelloModule as unknown as typeof import("read-tls-client-hello");
const trustedAdmissionSerial = Symbol("runfree.trusted-admission-serial");
// Set on the raw request stream, to the size it passed, when mockttp's body
// buffer dropped the body for passing the server's `maxBodySize` (the limit).
const requestBodyTruncated = Symbol("runfree.request-body-truncated");
// Set on the raw request stream to mockttp's body buffer for it, so a refusal
// can empty what the buffer holds and stop it.
const requestBodyBuffer = Symbol("runfree.request-body-buffer");
// Set on the completed request mockttp hands to `beforeRequest` when the body
// is over the limit; `thenPassThrough` turns it into the 413 before admission,
// policy, credential injection, DNS lookup and upstream connect. (mockttp's
// rule matchers run earlier, on headers only.)
const requestBodyRefusal = Symbol("runfree.request-body-refusal");
// Set on the raw request stream to the body bytes it has delivered, counted
// apart from mockttp's buffer, for the completion backstop.
const requestBodyBytesSeen = Symbol("runfree.request-body-bytes-seen");
// Set on an HTTP/1.x socket to its refusal state, and on every completed
// request from that socket to the same object. Once a body on the connection
// is refused, the connection carries no further request: mockttp's parser
// keeps running while the proxy reads and drops the refused body, so a
// request the client pipelines after that body would otherwise go through.
const connectionRefusal = Symbol("runfree.connection-refusal");
type ConnectionRefusal = { refused: boolean };

/**
 * Why a request body was refused. `declared`: the `Content-Length` header
 * is over the limit, refused without waiting for the body (mockttp starts
 * buffering it when the pass-through step begins; the refusal empties and
 * stops that buffer). `streamed`: a
 * chunked, undeclared, or under-declared body grew past the limit; mockttp
 * dropped what it had buffered and nothing past the limit is kept.
 */
export type RequestBodyRefusal =
  | { kind: "declared"; declaredBytes: number; limitBytes: number }
  | { kind: "streamed"; limitBytes: number };

type TrustedSocketMetadata = Record<PropertyKey, unknown> & {
  [trustedAdmissionSerial]?: number;
};

type SocketExtensionsModule = { SocketMetadata: symbol };
type MockttpServerModule = { MockttpServer?: unknown };
type SocketMetadataModule = {
  getSocketMetadataFromProxyAuth: (socket: unknown, proxyAuth: string | undefined) => unknown;
};
type RequestUtilsModule = {
  buildBodyReader: (body: Buffer, headers: unknown) => object;
  buildInitiatedRequest: (request: unknown) => object;
  trackResponse: (response: unknown, ...rest: unknown[]) => unknown;
  waitForCompletedRequest: (request: unknown) => Promise<object>;
};
// The parts of the live response mockttp tracks that the adapter restores.
type TrackedResponse = {
  body?: unknown;
  end?: unknown;
  write?: unknown;
};
// `streamToBuffer` is mockttp's one body buffer: every request body it
// collects goes through it with the server's `maxBodySize`, and it announces
// a dropped body on its promise's `events` before resolving it empty.
type BufferingPromise = Promise<Buffer> & {
  currentChunks?: unknown;
  events?: { once?: (event: string, listener: (chunks: unknown) => void) => unknown };
};
type BufferUtilsModule = {
  streamToBuffer: (input: stream.Readable, maxSize?: number) => BufferingPromise;
};
// The rejection step for WebSocket upgrades. Its `handle` writes the head,
// calls `socket.end(body)`, then destroys the socket at once, which drops
// the still-buffered body over TLS, so a refusal never reached the agent
// with its explanation.
type RejectWebSocketStep = {
  body?: Buffer | string;
  headers?: Record<string, string>;
  statusCode: number;
  statusMessage?: string;
};
type WebSocketStepImplsModule = {
  RejectWebSocketStepImpl?: { prototype: { handle?: unknown } };
};
type RawRequest = ProxyRequest & stream.Readable & {
  [trustedAdmissionSerial]?: number;
  [requestBodyBuffer]?: BufferingPromise;
  [requestBodyRefusal]?: HeldBodyRefusal;
  [requestBodyTruncated]?: number;
  [requestBodyBytesSeen]?: number;
  [connectionRefusal]?: ConnectionRefusal;
  complete?: boolean;
  httpVersionMajor?: number;
  socket?: Record<PropertyKey, unknown>;
  stream?: unknown;
};
// How the adapter learned a body is over the limit: its declared size, the
// body buffer's truncation signal, or one of two backstops, should the
// truncation signal ever stop firing: a body still arriving when mockttp
// called it complete (`incomplete`), or a body whose bytes, counted apart
// from mockttp's buffer, are over the limit (`counted`). The startup
// self-test is the control that proves the signal is wired; the backstops
// only keep a broken signal from failing open.
type RefusalSource = "declared" | "truncation" | "incomplete" | "counted";
// A refusal with the raw request it is for, so the pass-through can stop the
// body and close the connection. The pass-through takes `raw` once and drops
// it, so nothing keeps the request stream after the refusal is handled; only
// the refusal itself leaves the adapter.
type HeldBodyRefusal = { raw: RawRequest | undefined; refusal: RequestBodyRefusal; source: RefusalSource };

// After a 413 on HTTP/1.x the client may still be sending its body. Closing
// the socket then, with body bytes unread, makes the kernel send a TCP reset,
// and the reset discards the 413 still unread in the client's receive buffer:
// the client reports a reset instead of the refusal (seen under load on Bun).
// So the proxy does what nginx's lingering close does: after the 413 it ends
// its side and keeps reading, and throwing away, the body (any request that
// follows it on the connection is refused: `connectionRefusal`), holding nothing,
// until the client closes, goes idle for the idle cap, sends the byte cap, or
// the time cap passes. Only then is the socket destroyed.
const REFUSAL_LINGER_IDLE_MS = 5_000;
const REFUSAL_LINGER_MAX_MS = 30_000;
const REFUSAL_LINGER_MAX_BYTES = 512 * 1024 * 1024;
// An HTTP/2 refusal ends only its stream: once the 413 is sent the proxy
// resets the stream with NO_ERROR (RFC 9113 section 8.1: the server asks the
// client to stop sending without error). If the response never finishes, the
// stream is cancelled after this long.
const REFUSAL_H2_MAX_MS = 10_000;

// Self-test only: when false, the truncation listener does nothing, as if
// mockttp's request path had stopped using the patched body buffer.
let truncationSignalWired = true;
// Self-test only: when false, mockttp's response tracking copy is kept, as
// if the response tracking patch were not installed.
let responseTrackingCopyDropped = true;
// Self-test only: when true, the patch never runs mockttp's `trackResponse`,
// as if a later mockttp no longer sent responses through it.
let responseTrackingBypassed = false;
// Self-test only: while set, the responses the `trackResponse` patch saw.
// The positive control that the patch ran on the self-test's download: a
// tracking stream that receives no bytes proves nothing on its own.
let selfTestTrackedResponses: TrackedResponse[] | undefined;
// The body readers the patch installed, so the self-test can tell its own
// empty reader from any other.
const emptyResponseBodies = new WeakSet<object>();

// The response body as mockttp's completed-response helpers read it, with
// no bytes: the adapter keeps no copy of a response body (see the
// `trackResponse` patch). The proxy registers no `response` listener, so
// nothing reads it; should one appear, it sees an empty body, never a held copy.
function emptyResponseBody(): object {
  const empty = async (): Promise<Buffer> => Buffer.alloc(0);
  const body = {
    asStream: () => stream.Readable.from([]),
    asBuffer: empty,
    asDecodedBuffer: empty,
    asText: async () => "",
    asJson: async () => {
      throw new SyntaxError("the proxy keeps no response body");
    },
    asFormData: async () => ({}),
  };
  emptyResponseBodies.add(body);
  return body;
}

type AdapterContext = {
  admissions: AdmissionRegistry;
  onProxyAuthRefused: () => void;
  onSniObservation: (observation: AdmissionObservation) => void;
  requestBodyLimitBytes: number;
};

const contextsByListeningPort = new Map<number, AdapterContext>();
let securityPatchesInstalled = false;
let socketMetadataKey: symbol;

export class MockttpAdapterContractError extends Error {}

function loadMockttpInternals(): {
  bufferUtils: BufferUtilsModule;
  metadata: SocketMetadataModule;
  requestUtils: RequestUtilsModule;
  server: MockttpServerModule;
  socketExtensions: SocketExtensionsModule;
  webSocketSteps: WebSocketStepImplsModule;
} {
  // Typed loosely here; `installSecurityPatches` checks each shape at startup.
  return {
    bufferUtils: bufferUtilsModule as unknown as BufferUtilsModule,
    metadata: socketMetadataModule as unknown as SocketMetadataModule,
    requestUtils: requestUtilsModule as unknown as RequestUtilsModule,
    server: mockttpServerModule as unknown as MockttpServerModule,
    socketExtensions: socketExtensionsModule as unknown as SocketExtensionsModule,
    webSocketSteps: webSocketStepImplsModule as unknown as WebSocketStepImplsModule,
  };
}

// The request body limit of the server a raw request arrived on, from its
// listening port (the same lookup the ClientHello observer uses). Undefined
// for a server this adapter does not own.
function requestBodyLimitForOngoingRequest(request: unknown): number | undefined {
  if (request === null || typeof request !== "object") return undefined;
  const socket = (request as RawRequest).socket;
  const localPort = socket?.localPort;
  return typeof localPort === "number" ? contextsByListeningPort.get(localPort)?.requestBodyLimitBytes : undefined;
}

// The refusal state of the HTTP/1.x connection a raw request arrived on,
// created on first use. Undefined on HTTP/2: a refusal there ends only its
// own stream, and the session's other streams are separate requests.
function connectionRefusalOf(raw: RawRequest): ConnectionRefusal | undefined {
  if (raw.httpVersionMajor === 2) return undefined;
  const socket = raw.socket;
  if (socket === undefined) return undefined;
  const existing = socket[connectionRefusal] as ConnectionRefusal | undefined;
  if (existing !== undefined) return existing;
  const created: ConnectionRefusal = { refused: false };
  socket[connectionRefusal] = created;
  return created;
}

// Marks the connection refused as soon as a body on it is refused, before the
// parser can hand mockttp the next request on it.
function markConnectionRefused(raw: RawRequest): void {
  const state = connectionRefusalOf(raw);
  if (state !== undefined) state.refused = true;
}

function attachConnectionRefusal(request: object, raw: RawRequest): object {
  const state = connectionRefusalOf(raw);
  if (state === undefined) return request;
  // Enumerable, for the same spread as the body refusal.
  Object.defineProperty(request, connectionRefusal, {
    configurable: false,
    enumerable: true,
    value: state,
    writable: false,
  });
  return request;
}

/** Whether an earlier request body on this request's HTTP/1.x connection was refused. */
export function requestConnectionRefusedOf(request: ProxyRequest): boolean {
  return (request as RawRequest)[connectionRefusal]?.refused === true;
}

// The declared body size, or undefined when there is no single valid
// `Content-Length`. Node's parser has already refused conflicting values; an
// undeclared or chunked body is bounded by the streamed check instead.
function declaredContentLength(headers: unknown): number | undefined {
  if (headers === null || typeof headers !== "object") return undefined;
  const raw = (headers as Record<string, unknown>)["content-length"];
  const value = Array.isArray(raw) ? (raw.length === 1 ? raw[0] : undefined) : raw;
  if (typeof value !== "string" || !/^\d{1,15}$/.test(value)) return undefined;
  return Number(value);
}

function attachRequestBodyRefusal(request: object, raw: RawRequest, refusal: RequestBodyRefusal, source: RefusalSource): object {
  // Enumerable: mockttp spreads the completed request into the object it
  // hands `beforeRequest`, and a spread copies only enumerable keys.
  Object.defineProperty(request, requestBodyRefusal, {
    configurable: false,
    enumerable: true,
    value: { raw, refusal, source } satisfies HeldBodyRefusal,
    writable: false,
  });
  return request;
}

/** The body refusal recorded on a completed request, if its body is over the limit. */
export function requestBodyRefusalOf(request: ProxyRequest): RequestBodyRefusal | undefined {
  return (request as RawRequest)[requestBodyRefusal]?.refusal;
}

// Takes the raw request out of a held refusal, once: after this no adapter
// object refers to the request stream.
function takeRefusedRequest(held: HeldBodyRefusal): RawRequest | undefined {
  const raw = held.raw;
  held.raw = undefined;
  return raw;
}

// Stops a refused body: mockttp's buffer lets go of what it holds and gets no
// more, then HTTP/1.x lingers (reads and drops the rest of the connection's
// bytes, and refuses any later request on it) and HTTP/2 resets the stream
// once the 413 is out.
function stopRefusedBody(raw: RawRequest): void {
  markConnectionRefused(raw);
  // mockttp's buffer listens for `data`, and once it has dropped a body its
  // live stream copy is piped from the request; both are let go here.
  raw.removeAllListeners("data");
  raw.unpipe();
  const buffered = raw[requestBodyBuffer];
  delete raw[requestBodyBuffer];
  if (Array.isArray(buffered?.currentChunks)) buffered.currentChunks.length = 0;
  if (raw.httpVersionMajor === 2) {
    stopRefusedHttp2Stream(raw);
    return;
  }
  lingerAfterRefusal(raw);
}

function stopRefusedHttp2Stream(raw: RawRequest): void {
  // Paused, the stream returns no flow-control window, so the client stops
  // after what is already in flight.
  raw.pause();
  const h2stream = raw.stream;
  if (!(h2stream instanceof stream.Duplex)) return;
  const h2 = h2stream as stream.Duplex & { close?: (code?: number) => void; closed?: boolean };
  if (typeof h2.close !== "function") return;
  const close = (code: number) => {
    clearTimeout(timer);
    if (h2.closed !== true && !h2.destroyed) h2.close?.(code);
  };
  const timer = setTimeout(() => close(http2.constants.NGHTTP2_CANCEL), REFUSAL_H2_MAX_MS);
  timer.unref();
  // `finish`: the 413's headers and body are written and the stream ended
  // on the proxy's side.
  h2.once("finish", () => close(http2.constants.NGHTTP2_NO_ERROR));
  h2.once("close", () => clearTimeout(timer));
}

function lingerAfterRefusal(raw: RawRequest): void {
  const socket = raw.socket;
  if (!(socket instanceof net.Socket)) return;
  // Node's server destroys a `Connection: close` socket as soon as the
  // response is written (`destroySoon`), which is the reset above; end it
  // instead, so the proxy's side closes and the body is still read. (Bun's
  // server ends the socket itself, which already leaves it readable.)
  socket.destroySoon = () => {
    socket.end();
  };
  let discarded = 0;
  const destroy = () => socket.destroy();
  const maxTimer = setTimeout(destroy, REFUSAL_LINGER_MAX_MS);
  maxTimer.unref();
  let idleTimer = setTimeout(destroy, REFUSAL_LINGER_IDLE_MS);
  idleTimer.unref();
  const onData = (chunk: Buffer) => {
    discarded += chunk.length;
    if (discarded > REFUSAL_LINGER_MAX_BYTES) {
      destroy();
      return;
    }
    clearTimeout(idleTimer);
    idleTimer = setTimeout(destroy, REFUSAL_LINGER_IDLE_MS);
    idleTimer.unref();
  };
  raw.on("data", onData);
  socket.on("data", () => {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(destroy, REFUSAL_LINGER_IDLE_MS);
    idleTimer.unref();
  });
  raw.resume();
  socket.resume();
  socket.once("close", () => {
    clearTimeout(maxTimer);
    clearTimeout(idleTimer);
    raw.off("data", onData);
  });
}

function serialFromOngoingRequest(request: unknown): number | undefined {
  if (request === null || typeof request !== "object") return undefined;
  const socket = (request as RawRequest).socket;
  if (socket === undefined) return undefined;
  const metadata = socket[socketMetadataKey];
  if (metadata === null || typeof metadata !== "object") return undefined;
  const serial = (metadata as TrustedSocketMetadata)[trustedAdmissionSerial];
  return typeof serial === "number" ? serial : undefined;
}

function attachTrustedSerial(request: object, serial: number | undefined): object {
  if (serial === undefined) return request;
  Object.defineProperty(request, trustedAdmissionSerial, {
    configurable: false,
    enumerable: true,
    value: serial,
    writable: false,
  });
  return request;
}

function installSecurityPatches(): void {
  const { bufferUtils, metadata, requestUtils, server, socketExtensions, webSocketSteps } = loadMockttpInternals();
  // The patches below reach the server only if they land in the module
  // instances the server itself loaded. The internals and the server class
  // come from separate imports. Both must be one mockttp copy, or a patched
  // internal would be one the server never calls.
  if (server.MockttpServer !== MockttpServer) {
    throw new MockttpAdapterContractError("mockttp server class is not the instance the pinned internals belong to");
  }
  if (typeof metadata.getSocketMetadataFromProxyAuth !== "function") {
    throw new MockttpAdapterContractError("mockttp proxy-auth metadata parser has an unexpected shape");
  }
  if (typeof socketExtensions.SocketMetadata !== "symbol") {
    throw new MockttpAdapterContractError("mockttp SocketMetadata key has an unexpected shape");
  }
  if (typeof requestUtils.buildInitiatedRequest !== "function"
    || typeof requestUtils.waitForCompletedRequest !== "function"
    || typeof requestUtils.buildBodyReader !== "function") {
    throw new MockttpAdapterContractError("mockttp request mapping has an unexpected shape");
  }
  if (typeof requestUtils.trackResponse !== "function") {
    throw new MockttpAdapterContractError("mockttp response tracking has an unexpected shape");
  }
  if (typeof bufferUtils.streamToBuffer !== "function") {
    throw new MockttpAdapterContractError("mockttp body buffer has an unexpected shape");
  }
  const rejectStep = webSocketSteps.RejectWebSocketStepImpl?.prototype;
  if (rejectStep === undefined || typeof rejectStep.handle !== "function") {
    throw new MockttpAdapterContractError("mockttp WebSocket rejection step has an unexpected shape");
  }
  socketMetadataKey = socketExtensions.SocketMetadata;

  if (securityPatchesInstalled) return;
  securityPatchesInstalled = true;

  // A WebSocket refusal delivers its body: head and body go out in one
  // write with a Content-Length, the socket is ended, and it is destroyed
  // only once closed or after a short grace period. The status and headers
  // are the rule's own, unchanged.
  rejectStep.handle = async function handle(this: RejectWebSocketStep, _request: unknown, socket: net.Socket): Promise<void> {
    const body = this.body === undefined ? Buffer.alloc(0) : Buffer.from(this.body);
    const headers = Object.entries(this.headers ?? {})
      .filter(([name]) => name.toLowerCase() !== "content-length" && name.toLowerCase() !== "connection");
    const head = [
      `HTTP/1.1 ${this.statusCode} ${this.statusMessage ?? ""}`.trimEnd(),
      ...headers.map(([name, value]) => `${name}: ${value}`),
      `content-length: ${body.length}`,
      "connection: close",
      "",
      "",
    ].join("\r\n");
    const timer = setTimeout(() => socket.destroy(), 2_000);
    timer.unref();
    socket.once("close", () => clearTimeout(timer));
    socket.end(Buffer.concat([Buffer.from(head), body]));
  };

  // The header channel is closed at its sole interpreter. Existing trusted
  // metadata is preserved, but no agent-authored value is parsed or merged.
  metadata.getSocketMetadataFromProxyAuth = (socket: unknown, proxyAuth: string | undefined): unknown => {
    if (proxyAuth && socket !== null && typeof socket === "object") {
      const localPort = (socket as { localPort?: number }).localPort;
      contextsByListeningPort.get(localPort ?? -1)?.onProxyAuthRefused();
    }
    return socket !== null && typeof socket === "object"
      ? (socket as Record<PropertyKey, unknown>)[socketMetadataKey]
      : undefined;
  };

  // mockttp deliberately removes the socket before exposing a request. Carry
  // the adapter-owned serial across that mapping on a private symbol; it never
  // enters tags, destination, headers, logs, or any agent-visible channel.
  const originalBuildInitiatedRequest = requestUtils.buildInitiatedRequest;
  requestUtils.buildInitiatedRequest = (request: unknown): object => {
    return attachTrustedSerial(originalBuildInitiatedRequest(request), serialFromOngoingRequest(request));
  };

  // Response bodies are streamed, never kept (VM-PX-13). For every response,
  // mockttp's `trackResponse` wraps `write` and `end` so each byte also goes
  // into a tracking stream, which only its `response` and
  // `response-body-data` events read. The proxy listens to neither, so
  // nothing drains that stream and the whole body stayed in memory until the
  // response ended (a 256 MiB download held 256 MiB). After mockttp's own
  // tracking runs, the response gets its own `write` and `end` back, so no
  // byte reaches the tracking stream, and its body reader is empty. Timing
  // events, header, trailer and `writeHead` tracking stay as mockttp set
  // them. The OAuth `beforeResponse` mediation is unaffected: mockttp buffers
  // the upstream response for it with `streamToBuffer(serverRes)`, a
  // different path, and writes the result with the restored `end`.
  const originalTrackResponse = requestUtils.trackResponse;
  requestUtils.trackResponse = (response: unknown, ...rest: unknown[]): unknown => {
    if (responseTrackingBypassed) return response;
    const live = response as TrackedResponse | null;
    if (live !== null && typeof live === "object") selfTestTrackedResponses?.push(live);
    const ownWrite = live?.write;
    const ownEnd = live?.end;
    const tracked = originalTrackResponse(response, ...rest);
    if (!responseTrackingCopyDropped) return tracked;
    if (tracked !== response || live === null || typeof ownWrite !== "function" || typeof ownEnd !== "function") {
      throw new MockttpAdapterContractError("mockttp response tracking has an unexpected shape");
    }
    live.write = ownWrite;
    live.end = ownEnd;
    live.body = emptyResponseBody();
    return tracked;
  };

  // Request body limit, part 1: mockttp collects a body with `streamToBuffer`
  // under the server's `maxBodySize`. Past that size it drops what it has and
  // resolves the buffer empty, so nothing over the limit is ever held. That
  // drop is the signal; mark the stream it happened on, synchronously at the
  // buffer's creation, so no truncation can precede the listener.
  const originalStreamToBuffer = bufferUtils.streamToBuffer;
  bufferUtils.streamToBuffer = (input: stream.Readable, maxSize?: number): BufferingPromise => {
    const buffered = originalStreamToBuffer(input, maxSize);
    if (typeof buffered.events?.once !== "function") {
      throw new MockttpAdapterContractError("mockttp body buffer has no truncation signal");
    }
    // Only a request on a server this adapter owns: mockttp buffers other
    // streams (responses) with the same function.
    if (requestBodyLimitForOngoingRequest(input) === undefined) return buffered;
    const raw = input as unknown as RawRequest;
    raw[requestBodyBuffer] = buffered;
    // The backstop's own count of the body's bytes. mockttp's buffer has
    // already put the stream in flowing mode, so this listener loses nothing.
    raw[requestBodyBytesSeen] = 0;
    input.on("data", (chunk: Buffer) => {
      raw[requestBodyBytesSeen] = (raw[requestBodyBytesSeen] ?? 0) + chunk.length;
    });
    buffered.events.once("truncate", (chunks: unknown) => {
      if (!truncationSignalWired) return;
      raw[requestBodyTruncated] = maxSize ?? Number.POSITIVE_INFINITY;
      markConnectionRefused(raw);
      // mockttp's live body stream (`bufferThenStream`) copies the chunks
      // seen so far on this same event, after this listener. The body is
      // refused, so there is nothing to copy: empty the array (it is the
      // buffer's `currentChunks`) so no copy of the limit is ever made.
      if (Array.isArray(chunks)) chunks.length = 0;
    });
    return buffered;
  };

  // Request body limit, part 2: the completed request mockttp builds for
  // `beforeRequest` carries the refusal. A declared size over the limit is
  // refused here, without awaiting the body; an undeclared body that grew
  // past the limit is refused once the buffer reports the drop. The
  // pass-through then answers 413: no credential injection, no DNS lookup,
  // no upstream connect.
  const originalWaitForCompletedRequest = requestUtils.waitForCompletedRequest;
  requestUtils.waitForCompletedRequest = async (request: unknown): Promise<object> => {
    const serial = serialFromOngoingRequest(request);
    const limitBytes = requestBodyLimitForOngoingRequest(request);
    const headers = (request as RawRequest | null)?.headers;
    const declaredBytes = declaredContentLength(headers);
    const raw = request as RawRequest;
    if (limitBytes !== undefined && declaredBytes !== undefined && declaredBytes > limitBytes) {
      markConnectionRefused(raw);
      const completed = {
        ...originalBuildInitiatedRequest(request),
        body: requestUtils.buildBodyReader(Buffer.alloc(0), headers ?? {}),
        rawTrailers: [],
        trailers: {},
      };
      return attachRequestBodyRefusal(attachConnectionRefusal(attachTrustedSerial(completed, serial), raw), raw, { kind: "declared", declaredBytes, limitBytes }, "declared");
    }
    const completed = attachTrustedSerial(await originalWaitForCompletedRequest(request), serial);
    if (limitBytes === undefined) return completed;
    attachConnectionRefusal(completed, raw);
    const truncatedAt = raw[requestBodyTruncated];
    if (truncatedAt !== undefined) {
      return attachRequestBodyRefusal(completed, raw, { kind: "streamed", limitBytes: truncatedAt }, "truncation");
    }
    // Backstops, for a truncation signal that no longer fires (a dependency
    // change); each refuses rather than passes. mockttp resolves a body early
    // only when it dropped it for the limit, so a body still arriving here is
    // over the limit. A body that crossed the limit and completed before this
    // check (one socket read can do both) is caught by its counted bytes.
    const backstop: RefusalSource | undefined = raw.complete !== true
      ? "incomplete"
      : (raw[requestBodyBytesSeen] ?? 0) > limitBytes ? "counted" : undefined;
    if (backstop !== undefined) {
      markConnectionRefused(raw);
      return attachRequestBodyRefusal(completed, raw, { kind: "streamed", limitBytes }, backstop);
    }
    return completed;
  };

  const originalReadTlsClientHello = tlsClientHello.readTlsClientHello;
  if (typeof originalReadTlsClientHello !== "function") {
    throw new MockttpAdapterContractError("TLS ClientHello parser has an unexpected shape");
  }
  // mockttp reads this CommonJS export at call time. Wrapping that exact
  // parser observes each ClientHello once without adding a second parser.
  (tlsClientHello as { readTlsClientHello: typeof originalReadTlsClientHello }).readTlsClientHello = async (socket) => {
    const hello = await originalReadTlsClientHello(socket);
    const networkSocket = socket as net.Socket & Record<PropertyKey, unknown>;
    const context = contextsByListeningPort.get(networkSocket.localPort ?? -1);
    if (!context) return hello;
    const sni = tlsClientHello.getExtensionData(hello, "sni")?.serverName;
    const observation = context.admissions.observeTls(networkSocket.remotePort, sni);
    context.onSniObservation(observation);
    if (observation.kind !== "admitted") {
      socket.destroy();
      throw new MockttpAdapterContractError(
        observation.kind === "host-mismatch"
          ? `CONNECT host ${observation.record.host} disagrees with TLS SNI ${observation.observedHost}`
          : "TLS connection has no guard-minted admission record",
      );
    }
    const existing = networkSocket[socketMetadataKey];
    const trusted: TrustedSocketMetadata = existing !== null && typeof existing === "object"
      ? { ...(existing as Record<PropertyKey, unknown>) }
      : {};
    trusted[trustedAdmissionSerial] = observation.record.connectionSerial;
    networkSocket[socketMetadataKey] = trusted;
    return hello;
  };
}

export async function generateProxyCA(): Promise<{ cert: string; key: string }> {
  return await generateCACertificate();
}

export async function generateProxyLeaf(
  ca: { cert: string; key: string },
  hostname: string,
): Promise<{ ca: string; cert: string; key: string }> {
  const issuer = await getCA(ca);
  return await issuer.generateCertificate(hostname);
}

export type MockttpAdapterSelfTestMutations = {
  destinationHost?: (value: string | undefined) => string | undefined;
  leafSubjectAltName?: (value: string | undefined) => string | undefined;
  remotePort?: (value: number | undefined) => number | undefined;
  sealTargetExists?: (value: boolean) => boolean;
  trustedSerial?: (value: number | undefined) => number | undefined;
  // Disconnects the body truncation signal for the run, as a mockttp whose
  // request path no longer uses the patched body buffer would.
  unwireBodyTruncationSignal?: true;
  // Sends the over-limit body with its final chunk, in one write, so one read
  // both crosses the limit and completes the message, and holds the request
  // in a matcher until it has, so the message is complete when the
  // pass-through decides.
  completeOverLimitBody?: true;
  // The `maxBodySize` handed to the self-test's mockttp, as a mockttp that
  // ignores the limit would see it; the adapter still enforces the real one.
  serverBodyLimitBytes?: (value: number) => number;
  // Keeps mockttp's response tracking copy for the run, as if the response
  // tracking patch were not installed.
  keepResponseTrackingCopy?: true;
  // Never runs mockttp's response tracking, as a mockttp that no longer
  // calls `trackResponse` would: no tracking bytes, and no patch either.
  bypassResponseTracking?: true;
};

// The self-test server's body limit: small, so the over-limit body is a
// couple of kilobytes.
const SELF_TEST_BODY_LIMIT_BYTES = 1024;
// The passed-through download: a few MiB, written in odd-sized chunks.
const SELF_TEST_DOWNLOAD_BYTES = 4 * 1024 * 1024 + 7;
const SELF_TEST_DOWNLOAD_CHUNK_BYTES = 64 * 1024 + 3;
// How long the self-test waits after the download for mockttp's
// `response-body-data` events, which it batches for 20 ms and then announces
// asynchronously.
const SELF_TEST_BODY_DATA_SETTLE_MS = 100;

export class MockttpAdapterSelfTestError extends Error {}

// How long each self-test step waits for the loopback server to answer. A
// dependency that stops answering (one that ignores `maxBodySize` waits for
// the rest of the over-limit body) fails startup with a diagnosis instead of
// hanging it.
const SELF_TEST_READ_TIMEOUT_MS = 5_000;

async function readUntil(socket: net.Socket | tls.TLSSocket, delimiter: string, step: string): Promise<Buffer> {
  const target = Buffer.from(delimiter);
  return await new Promise((resolve, reject) => {
    let buffered = Buffer.alloc(0);
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`no response to ${step} within ${SELF_TEST_READ_TIMEOUT_MS / 1000} s`));
    }, SELF_TEST_READ_TIMEOUT_MS);
    const cleanup = () => {
      clearTimeout(timer);
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("end", onEnd);
    };
    const onData = (chunk: Buffer) => {
      buffered = Buffer.concat([buffered, chunk]);
      if (!buffered.includes(target)) return;
      cleanup();
      resolve(buffered);
    };
    const onError = (error: Error) => {
      cleanup();
      reject(error);
    };
    const onEnd = () => {
      cleanup();
      reject(new Error(`connection ended before ${JSON.stringify(delimiter)}`));
    };
    socket.on("data", onData);
    socket.once("error", onError);
    socket.once("end", onEnd);
  });
}

// The self-test download's bytes: a counter pattern, so a lost, repeated or
// reordered chunk changes the digest.
function selfTestDownloadChunk(offset: number, length: number): Buffer {
  const chunk = Buffer.alloc(length);
  for (let i = 0; i < length; i += 1) chunk[i] = ((offset + i) * 31 + ((offset + i) >>> 8)) & 0xff;
  return chunk;
}

// A loopback HTTP upstream that sends the self-test download.
async function startSelfTestDownloadUpstream(): Promise<{ server: http.Server; port: number; digest: string }> {
  const digest = crypto.createHash("sha256");
  for (let offset = 0; offset < SELF_TEST_DOWNLOAD_BYTES; offset += SELF_TEST_DOWNLOAD_CHUNK_BYTES) {
    digest.update(selfTestDownloadChunk(offset, Math.min(SELF_TEST_DOWNLOAD_CHUNK_BYTES, SELF_TEST_DOWNLOAD_BYTES - offset)));
  }
  const server = http.createServer((_req, res) => {
    res.writeHead(200, { "content-length": String(SELF_TEST_DOWNLOAD_BYTES), "content-type": "application/octet-stream" });
    let offset = 0;
    const pump = () => {
      while (offset < SELF_TEST_DOWNLOAD_BYTES) {
        const length = Math.min(SELF_TEST_DOWNLOAD_CHUNK_BYTES, SELF_TEST_DOWNLOAD_BYTES - offset);
        const chunk = selfTestDownloadChunk(offset, length);
        offset += length;
        if (!res.write(chunk)) {
          res.once("drain", pump);
          return;
        }
      }
      res.end();
    };
    pump();
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  return { server, port: (server.address() as net.AddressInfo).port, digest: digest.digest("hex") };
}

// Reads one whole HTTP/1.1 response with a `Content-Length` body; returns
// its status line, body size and body digest.
async function readWholeResponse(socket: tls.TLSSocket, step: string): Promise<{ status: string; bytes: number; digest: string }> {
  return await new Promise((resolve, reject) => {
    let head = Buffer.alloc(0);
    let status = "";
    let length = -1;
    let bytes = 0;
    const digest = crypto.createHash("sha256");
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`no whole response to ${step} within ${SELF_TEST_READ_TIMEOUT_MS / 1000} s (${bytes} body bytes)`));
    }, SELF_TEST_READ_TIMEOUT_MS);
    const cleanup = () => {
      clearTimeout(timer);
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("end", onEnd);
    };
    const onBody = (chunk: Buffer) => {
      digest.update(chunk);
      bytes += chunk.length;
      if (bytes < length) return;
      cleanup();
      resolve({ status, bytes, digest: digest.digest("hex") });
    };
    const onData = (chunk: Buffer) => {
      if (length >= 0) {
        onBody(chunk);
        return;
      }
      head = Buffer.concat([head, chunk]);
      const end = head.indexOf("\r\n\r\n");
      if (end === -1) return;
      const text = head.subarray(0, end).toString("latin1");
      status = text.split("\r\n", 1)[0] ?? "";
      const declared = /\r\ncontent-length: *(\d+)/i.exec(text)?.[1];
      if (declared === undefined) {
        cleanup();
        reject(new Error(`${step} answered without a Content-Length (${status})`));
        return;
      }
      length = Number(declared);
      onBody(head.subarray(end + 4));
    };
    const onError = (error: Error) => {
      cleanup();
      reject(error);
    };
    const onEnd = () => {
      cleanup();
      reject(new Error(`connection ended during ${step} after ${bytes} body bytes`));
    };
    socket.on("data", onData);
    socket.once("error", onError);
    socket.once("end", onEnd);
  });
}

/**
 * Pins the dependency behaviours Runfree's boundary relies on. This runs on a
 * throwaway loopback server before the public guard is made ready; any failure
 * aborts startup with no agent-reachable listener and no credential sync.
 */
export async function runMockttpAdapterSelfTest(options: {
  cert: string;
  key: string;
  mutations?: MockttpAdapterSelfTestMutations;
}): Promise<void> {
  installSecurityPatches();
  const hostname = "runfree-adapter-self-test.invalid";
  const registry = new AdmissionRegistry();
  const raw = new MockttpServer({
    https: { cert: options.cert, key: options.key },
    maxBodySize: options.mutations?.serverBodyLimitBytes?.(SELF_TEST_BODY_LIMIT_BYTES) ?? SELF_TEST_BODY_LIMIT_BYTES,
    recordTraffic: false,
  });
  let socket: net.Socket | undefined;
  let tlsSocket: tls.TLSSocket | undefined;
  let listeningPort: number | undefined;
  let downloadUpstream: http.Server | undefined;
  if (options.mutations?.unwireBodyTruncationSignal === true) truncationSignalWired = false;
  if (options.mutations?.keepResponseTrackingCopy === true) responseTrackingCopyDropped = false;
  if (options.mutations?.bypassResponseTracking === true) responseTrackingBypassed = true;
  try {
    // Response bodies, end to end: a download of a few MiB, passed through
    // from a loopback upstream by mockttp's own response path, must arrive
    // whole, and mockttp's response tracking stream must receive none of it.
    // `response-body-data` is mockttp's own reader of that stream; with the
    // tracking copy in place it reports every byte the response wrote.
    const upstream = await startSelfTestDownloadUpstream();
    downloadUpstream = upstream.server;
    let trackedResponseBytes = 0;
    // mockttp's typings omit this event from `on`; the server emits it.
    const subscribe = raw.on as unknown as (event: string, listener: (value: { content: Buffer }) => void) => Promise<void>;
    await subscribe.call(raw, "response-body-data", (event) => {
      trackedResponseBytes += event.content.length;
    });
    await raw.forGet("/adapter-self-test-download").thenPassThrough({
      beforeRequest: () => ({ url: `http://127.0.0.1:${upstream.port}/download` }),
    } as never);

    // The body limit, end to end: a chunked body over the server's limit,
    // through mockttp's own request path to a pass-through `beforeRequest`,
    // must arrive there carrying the refusal from the truncation signal. A
    // dependency change that routes request bodies around the patched buffer
    // fails startup here instead of letting oversize bodies through.
    let bodyRefusalSource: RefusalSource | undefined;
    const bodyRule = raw.forPost("/adapter-self-test-body");
    if (options.mutations?.completeOverLimitBody === true) {
      bodyRule.matching(async () => {
        await new Promise((resolve) => setTimeout(resolve, 200));
        return true;
      });
    }
    await bodyRule.thenPassThrough({
      beforeRequest: (request: ProxyRequest) => {
        const held = (request as RawRequest)[requestBodyRefusal];
        bodyRefusalSource = held?.source;
        const refusedRequest = held === undefined ? undefined : takeRefusedRequest(held);
        if (refusedRequest !== undefined) stopRefusedBody(refusedRequest);
        return { response: { statusCode: held === undefined ? 200 : 413, body: "" } };
      },
    } as never);
    await raw.forAnyRequest().thenReply(204, "");
    const observedRequest = new Promise<CompletedRequest>((resolve) => {
      void raw.on("request", resolve);
    });
    await raw.start();
    listeningPort = raw.port;
    contextsByListeningPort.set(listeningPort, {
      admissions: registry,
      onProxyAuthRefused: () => {},
      onSniObservation: () => {},
      requestBodyLimitBytes: SELF_TEST_BODY_LIMIT_BYTES,
    });

    socket = net.connect({ host: "127.0.0.1", port: listeningPort });
    await new Promise<void>((resolve, reject) => {
      socket?.once("connect", resolve);
      socket?.once("error", reject);
    });
    const clientPort = socket.localPort;
    if (clientPort === undefined) throw new Error("self-test client has no local port");
    const admission = registry.mint(hostname, "sha256:self-test");
    registry.bind(clientPort, admission);
    const metadataCredential = Buffer.from(JSON.stringify({ tags: ["agent-authored-self-test"] }))
      .toString("base64url");
    socket.write([
      `CONNECT ${hostname}:443 HTTP/1.1`,
      `Host: ${hostname}:443`,
      `Proxy-Authorization: Basic metadata:${metadataCredential}`,
      "",
      "",
    ].join("\r\n"));
    const connectHead = (await readUntil(socket, "\r\n\r\n", "the CONNECT")).toString("latin1");
    if (!/^HTTP\/1\.1 200\b/.test(connectHead)) {
      throw new Error(`self-test CONNECT was not admitted: ${connectHead.split("\r\n", 1)[0]}`);
    }

    tlsSocket = tls.connect({ socket, servername: hostname, rejectUnauthorized: false });
    await new Promise<void>((resolve, reject) => {
      tlsSocket?.once("secureConnect", resolve);
      tlsSocket?.once("error", reject);
    });
    const peer = tlsSocket.getPeerCertificate();
    tlsSocket.write([
      "GET /adapter-self-test HTTP/1.1",
      `Host: ${hostname}`,
      "",
      "",
    ].join("\r\n"));
    await readUntil(tlsSocket, "\r\n\r\n", "the tunnelled request");
    const request = await observedRequest;

    const trackedDownload: TrackedResponse[] = [];
    selfTestTrackedResponses = trackedDownload;
    tlsSocket.write([
      "GET /adapter-self-test-download HTTP/1.1",
      `Host: ${hostname}`,
      "",
      "",
    ].join("\r\n"));
    const downloaded = await readWholeResponse(tlsSocket, "the passed-through download");
    selfTestTrackedResponses = undefined;
    if (!/^HTTP\/1\.1 200\b/.test(downloaded.status)
      || downloaded.bytes !== SELF_TEST_DOWNLOAD_BYTES
      || downloaded.digest !== upstream.digest) {
      throw new Error(`a passed-through response body did not arrive whole: ${downloaded.status}, ${downloaded.bytes} of ${SELF_TEST_DOWNLOAD_BYTES} bytes${downloaded.digest === upstream.digest ? "" : ", digest differs"}`);
    }
    await new Promise((resolve) => setTimeout(resolve, SELF_TEST_BODY_DATA_SETTLE_MS));
    if (trackedResponseBytes !== 0) {
      throw new Error(`response body tracking copy is kept: mockttp's tracking stream received ${trackedResponseBytes} bytes of a passed-through response`);
    }
    // Positive control: the patch ran on the download, and left mockttp its
    // empty body reader. Without it, a mockttp that stopped sending
    // responses through `trackResponse`, or stopped emitting
    // `response-body-data`, would pass the zero-byte check above unseen.
    if (trackedDownload.length < 1) {
      throw new Error("response tracking patch did not run: mockttp's trackResponse was not called for a passed-through download");
    }
    if (!trackedDownload.every((tracked) => typeof tracked.body === "object" && tracked.body !== null && emptyResponseBodies.has(tracked.body))) {
      throw new Error("response tracking patch did not run: a passed-through download's body reader is not the adapter's empty reader");
    }

    // Twice the limit, and no final chunk: the body is still arriving when
    // the refusal is decided, so the completion backstop would also see it.
    const bodyChunk = "x".repeat(2 * SELF_TEST_BODY_LIMIT_BYTES);
    tlsSocket.write([
      "POST /adapter-self-test-body HTTP/1.1",
      `Host: ${hostname}`,
      "Transfer-Encoding: chunked",
      "",
      `${bodyChunk.length.toString(16)}\r\n${bodyChunk}\r\n${options.mutations?.completeOverLimitBody === true ? "0\r\n\r\n" : ""}`,
    ].join("\r\n"));
    const bodyHead = (await readUntil(tlsSocket, "\r\n\r\n", "the over-limit body")).toString("latin1");
    if (!/^HTTP\/1\.1 413\b/.test(bodyHead) || bodyRefusalSource === undefined) {
      throw new Error(`request body limit failed: an over-limit body reached beforeRequest with no refusal (${bodyHead.split("\r\n", 1)[0]})`);
    }
    if (bodyRefusalSource !== "truncation") {
      throw new Error(`request body truncation signal is not wired: the refusal came from the ${bodyRefusalSource} backstop`);
    }

    const remotePort = options.mutations?.remotePort?.(request.remotePort) ?? request.remotePort;
    if (remotePort !== clientPort) {
      throw new Error(`remotePort propagation failed: expected ${clientPort}, got ${String(remotePort)}`);
    }
    const destinationHost = options.mutations?.destinationHost?.(request.destination?.hostname)
      ?? request.destination?.hostname;
    if (destinationHost !== hostname) {
      throw new Error(`tunnel destination propagation failed: expected ${hostname}, got ${String(destinationHost)}`);
    }
    const sealTargetExists = options.mutations?.sealTargetExists?.(true) ?? true;
    if (!sealTargetExists || request.tags.includes("socket-metadata:agent-authored-self-test")) {
      throw new Error("proxy-auth socket metadata seal failed");
    }
    const subjectAltName = options.mutations?.leafSubjectAltName?.(peer.subjectaltname)
      ?? peer.subjectaltname;
    if (subjectAltName !== `DNS:${hostname}`) {
      throw new Error(`leaf SAN contract failed: expected one DNS name, got ${String(subjectAltName)}`);
    }
    const observedSerial = options.mutations?.trustedSerial?.(requestSerial(request)) ?? requestSerial(request);
    const resolved = registry.resolveRequest(remotePort, observedSerial);
    if (resolved?.connectionSerial !== admission.connectionSerial) {
      throw new Error("trusted socket admission serial did not survive request mapping");
    }
  } catch (error) {
    throw new MockttpAdapterSelfTestError(`mockttp adapter self-test failed: ${String(error)}`);
  } finally {
    truncationSignalWired = true;
    responseTrackingCopyDropped = true;
    responseTrackingBypassed = false;
    selfTestTrackedResponses = undefined;
    tlsSocket?.destroy();
    socket?.destroy();
    if (listeningPort !== undefined) contextsByListeningPort.delete(listeningPort);
    await raw.stop().catch(() => {});
    downloadUpstream?.closeAllConnections?.();
    downloadUpstream?.close();
  }
}

type MissingAdmissionResponse = {
  response: { statusCode: number; headers?: Record<string, string>; body?: string };
};

// The answer to a request on a connection whose earlier body was refused.
// The proxy has usually ended its side already, so the client rarely reads it.
function refusedConnectionResponse(): MissingAdmissionResponse {
  return { response: {
    statusCode: 413,
    headers: {
      connection: "close",
      "content-type": "text/plain; charset=utf-8",
      "x-runfree-blocked": "request-body-too-large",
    },
    body: "blocked by agent proxy policy\nan earlier request on this connection had a body over the proxy's limit; the proxy takes no more requests on it. Retry on a new connection.\n",
  } };
}

type RequestRuleOptions = {
  beforeRequest?: (admission: AdmissionRecord, request: ProxyRequest) => unknown;
  beforeResponse?: (response: unknown, request: ProxyRequest) => unknown;
};

export type AdmittedRequestRuleBuilder = {
  matching(matcher: (admission: AdmissionRecord, request: ProxyRequest) => boolean | Promise<boolean>): AdmittedRequestRuleBuilder;
  always(): AdmittedRequestRuleBuilder;
  thenPassThrough(options: RequestRuleOptions): Promise<unknown>;
};

export type AdmittedWebSocketRuleBuilder = {
  matching(matcher: (admission: AdmissionRecord, request: ProxyRequest) => boolean | Promise<boolean>): AdmittedWebSocketRuleBuilder;
  always(): AdmittedWebSocketRuleBuilder;
  thenPassThrough(): Promise<unknown>;
  thenRejectConnection(
    statusCode: number,
    statusMessage: string,
    headers?: Record<string, string>,
    body?: string,
  ): Promise<unknown>;
};

export type MockttpAdapter = {
  readonly port: number;
  start(): Promise<void>;
  stop(): Promise<void>;
  on<T>(event: string, listener: (event: T) => void | Promise<void>): Promise<void>;
  forAnyRequest(): AdmittedRequestRuleBuilder;
  forAnyWebSocket(): AdmittedWebSocketRuleBuilder;
  revalidateAdmission(admission: AdmissionRecord, request: ProxyRequest): AdmissionRecord | undefined;
};

/**
 * The pass-through options the upstream seam adds (spec VM-PX-2): mockttp's
 * `proxyConfig` when an upstream proxy is set, and nothing at all otherwise,
 * so the Docker runtime calls mockttp exactly as before.
 */
export function upstreamPassThroughOptions(upstream: ProxyUpstream | undefined): { proxyConfig?: { proxyUrl: string } } {
  return upstream === undefined ? {} : { proxyConfig: { proxyUrl: upstream.proxyUrl } };
}

function requestSerial(request: ProxyRequest): number | undefined {
  const serial = (request as RawRequest)[trustedAdmissionSerial];
  return typeof serial === "number" ? serial : undefined;
}

export async function createMockttpAdapter(options: {
  admissions: AdmissionRegistry;
  cert: string;
  key: string;
  missingAdmissionResponse: (request: ProxyRequest) => MissingAdmissionResponse;
  onMissingWebSocket: (request: ProxyRequest) => void;
  onProxyAuthRefused: () => void;
  onSniObservation: (observation: AdmissionObservation) => void;
  // The request body limit: mockttp keeps at most this much of any body,
  // and a request whose body is over it gets `requestBodyTooLargeResponse`
  // before the rule's `beforeRequest`, so before credential injection, DNS
  // lookup and upstream connect.
  requestBodyLimitBytes: number;
  requestBodyTooLargeResponse: (request: ProxyRequest, refusal: RequestBodyRefusal) => MissingAdmissionResponse;
  // The proxy VM's dialer (proxy-upstream.ts). Absent in the Docker runtime.
  upstream?: ProxyUpstream;
}): Promise<MockttpAdapter> {
  installSecurityPatches();
  if (!Number.isInteger(options.requestBodyLimitBytes) || options.requestBodyLimitBytes <= 0) {
    throw new MockttpAdapterContractError("request body limit must be a positive byte count");
  }
  const raw = new MockttpServer({
    https: { cert: options.cert, key: options.key },
    maxBodySize: options.requestBodyLimitBytes,
    // mockttp records every completed request, body included, for the
    // server's lifetime unless told not to. The proxy never reads that record.
    recordTraffic: false,
  });
  const upstreamOptions = upstreamPassThroughOptions(options.upstream);
  let registeredPort: number | undefined;

  // A request on a connection whose earlier body was refused has no
  // admission: no matcher, WebSocket rule or revalidation can admit it.
  const resolveAdmission = (request: ProxyRequest): AdmissionRecord | undefined => {
    if (requestConnectionRefusedOf(request)) return undefined;
    return options.admissions.resolveRequest(request.remotePort, requestSerial(request));
  };

  const wrapRequestBuilder = (builder: RequestRuleBuilder): AdmittedRequestRuleBuilder => {
    const wrapped: AdmittedRequestRuleBuilder = {
      matching(matcher) {
        builder.matching((request) => {
          const admission = resolveAdmission(request);
          return admission !== undefined && matcher(admission, request);
        });
        return wrapped;
      },
      always() {
        builder.always();
        return wrapped;
      },
      async thenPassThrough(ruleOptions) {
        return await builder.thenPassThrough({
          beforeRequest: async (request: ProxyRequest) => {
            // First, before admission: the limit guards proxy memory, which
            // every request spends, and it decides nothing about policy.
            const held = (request as RawRequest)[requestBodyRefusal];
            if (held !== undefined) {
              const refusedRequest = takeRefusedRequest(held);
              if (refusedRequest !== undefined) stopRefusedBody(refusedRequest);
              return options.requestBodyTooLargeResponse(request, held.refusal);
            }
            // A later request on a connection whose body was refused (one the
            // client pipelined after that body) is refused too, before
            // admission: no credential, no DNS lookup, no upstream connect.
            if (requestConnectionRefusedOf(request)) return refusedConnectionResponse();
            const admission = resolveAdmission(request);
            if (!admission) return options.missingAdmissionResponse(request);
            return await ruleOptions.beforeRequest?.(admission, request);
          },
          ...(ruleOptions.beforeResponse ? { beforeResponse: ruleOptions.beforeResponse } : {}),
          ...upstreamOptions,
        } as never);
      },
    };
    return wrapped;
  };

  const wrapWebSocketBuilder = (builder: WebSocketRuleBuilder): AdmittedWebSocketRuleBuilder => {
    const wrapped: AdmittedWebSocketRuleBuilder = {
      matching(matcher) {
        builder.matching((request) => {
          const admission = resolveAdmission(request);
          return admission !== undefined && matcher(admission, request);
        });
        return wrapped;
      },
      always() {
        builder.always();
        return wrapped;
      },
      async thenPassThrough() {
        return options.upstream === undefined
          ? await builder.thenPassThrough()
          : await builder.thenPassThrough(upstreamOptions);
      },
      async thenRejectConnection(statusCode, statusMessage, headers, body) {
        return await builder.thenRejectConnection(statusCode, statusMessage, headers, body);
      },
    };
    return wrapped;
  };

  // This first always-rule makes missing admission a property of the adapter
  // boundary. No caller can accidentally register a WebSocket policy matcher
  // that sees an unadmitted request.
  await raw.forAnyWebSocket()
    .matching((request) => {
      if (resolveAdmission(request) !== undefined) return false;
      options.onMissingWebSocket(request);
      return true;
    })
    .always()
    .thenRejectConnection(
      403,
      "Forbidden",
      {
        "content-type": "text/plain; charset=utf-8",
        "x-runfree-blocked": "missing-admission-record",
      },
      "blocked by agent proxy policy\nconnection did not pass the Runfree CONNECT admission boundary\n",
    );

  return {
    get port() {
      return raw.port;
    },
    async start() {
      await raw.start();
      registeredPort = raw.port;
      contextsByListeningPort.set(registeredPort, {
        admissions: options.admissions,
        onProxyAuthRefused: options.onProxyAuthRefused,
        onSniObservation: options.onSniObservation,
        requestBodyLimitBytes: options.requestBodyLimitBytes,
      });
    },
    async stop() {
      if (registeredPort !== undefined) contextsByListeningPort.delete(registeredPort);
      await raw.stop();
    },
    async on(event, listener) {
      const subscribe = raw.on as unknown as (
        eventName: string,
        callback: (value: unknown) => void | Promise<void>,
      ) => Promise<void>;
      await subscribe.call(raw, event, listener as (value: unknown) => void | Promise<void>);
    },
    forAnyRequest() {
      return wrapRequestBuilder(raw.forAnyRequest());
    },
    forAnyWebSocket() {
      return wrapWebSocketBuilder(raw.forAnyWebSocket());
    },
    revalidateAdmission(admission, request) {
      const current = resolveAdmission(request);
      return current?.connectionSerial === admission.connectionSerial ? current : undefined;
    },
  };
}
