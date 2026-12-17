// The project daemon's API on `projectd.sock` (VM runtime spec VM-PD-3,
// VM-PD-7; plan WP2.3).
//
//   CLI ──JSON line──▶ projectd      one request, one reply, in order
//       ◀─JSON line──                 {ok:true,...} | {ok:false,code,message}
//
// Every request carries the protocol version `v` and an `op`. The first
// request on a connection must be `hello`. `hello` and `stop` keep their
// shape across protocol versions and are accepted at any `v`, so a CLI can
// always learn a running daemon's protocol and stop a daemon it no longer
// speaks to (VM-PD-7). Every other op at another `v` is refused with
// `protocol-mismatch`.
//
// A request line is at most `PROJECTD_MAX_REQUEST_BYTES`; a longer line is
// refused with `too-large` and the connection is closed, since the stream
// cannot be resynchronized. A reply line is at most
// `PROJECTD_MAX_REPLY_BYTES`.
//
// Requests never carry secrets in a process argv or env: the sync client
// pipes the request to a child's stdin (plan S11).

export const PROJECTD_PROTOCOL_VERSION = 1;
/** Protocol versions this CLI can talk to. A daemon with another one is replaced (VM-PD-7). */
export const PROJECTD_SUPPORTED_PROTOCOLS: readonly number[] = Object.freeze([PROJECTD_PROTOCOL_VERSION]);

export const PROJECTD_MAX_REQUEST_BYTES = 1024 * 1024;
export const PROJECTD_MAX_REPLY_BYTES = 4 * 1024 * 1024;
/** Longest build label either side reports. */
export const PROJECTD_MAX_BUILD_BYTES = 128;

/** Every op of the API (VM-PD-3 table). */
export const PROJECTD_OPS = Object.freeze([
  "hello",
  "addSession",
  "removeSession",
  "status",
  "setPolicy",
  "setToken",
  "pending",
  "decide",
  "clearDeny",
  "audit",
  "verbose",
  "logs",
  "restart",
  "stop",
  "openStream",
  "forward",
  "unforward",
  "listForwards",
  "requestProxyStatus",
] as const);
export type ProjectdOp = (typeof PROJECTD_OPS)[number];

/** Ops whose request and reply shape never changes, so they are accepted at any `v`. */
export const PROJECTD_FROZEN_OPS: ReadonlySet<ProjectdOp> = new Set<ProjectdOp>(["hello", "stop"]);

export type ProjectdErrorCode =
  | "bad-request"
  | "too-large"
  | "unknown-op"
  | "protocol-mismatch"
  | "hello-first"
  | "not-built"
  | "sessions-live"
  | "stopping"
  | "slots-exhausted"
  | "eligibility-conflict"
  | "unknown-session"
  | "session-failed"
  | "stream-refused"
  | "build-mismatch"
  | "binding-stale"
  | "proxy-down"
  | "no-policy"
  | "not-pending"
  | "already-decided"
  | "forward-conflict"
  | "port-refused"
  | "port-in-use"
  | "forward-failed";

export type ProjectdError = Readonly<{ ok: false; code: ProjectdErrorCode; message: string }>;

export type HelloRequest = Readonly<{ v: number; op: "hello"; build: string }>;
export type StopRequest = Readonly<{ v: number; op: "stop"; force: boolean }>;
/** An op this daemon parses only as far as `v` and `op` (its fields are checked by the op itself). */
export type OtherRequest = Readonly<{ v: number; op: Exclude<ProjectdOp, "hello" | "stop">; body: Readonly<Record<string, unknown>> }>;
export type ProjectdRequest = HelloRequest | StopRequest | OtherRequest;

export type HelloReply = Readonly<{
  ok: true;
  protocol: number;
  /** The daemon's own build. */
  build: string;
  /** The running proxy VM's build label, or null when no proxy runs (OLD-2, plan S4). */
  proxyBuild: string | null;
  /**
   * The proxy build label of the parts this daemon boots (its parts
   * manifest's `proxyBuild`), whether or not a proxy runs now; null when its
   * manifest carries none or the daemon predates the field. Lets a CLI tell a
   * same-version daemon of another install (other parts) from its own.
   */
  partsProxyBuild?: string | null;
  pid: number;
  sessions: number;
  clients: number;
}>;

/** The proxy VM as `status` reports it (plan WP2.4). */
export type ProxyVmState = "down" | "booting" | "ready" | "failed";
export type ProxyVmStatus = Readonly<{
  state: ProxyVmState;
  /** The running proxy's kernel boot id; a `setToken` names it (SEC-17). */
  bootId: string | null;
  /** The effective control generation the request proxy reports applied (VM-PX-12). */
  controlGeneration: string | null;
  /** Proxy VM boots so far in this daemon (restarts included). */
  boots: number;
  /** Why the last boot failed or the last proxy VM ended, if it did. */
  lastFailure: string | null;
}>;

export type StatusReply = Readonly<{
  ok: true;
  protocol: number;
  build: string;
  proxyBuild: string | null;
  pid: number;
  sessions: number;
  clients: number;
  proxy: ProxyVmStatus;
  /** Live sessions (state live, not starting or ending), for the one-live-session rule of `forward` and `vnc` (plan WP5.1). */
  liveSessions: readonly ProjectdLiveSession[];
  /** The audit window (NET-8): active until `expiresAt`, by the daemon's clock. */
  audit: Readonly<{ active: boolean; expiresAt?: string }>;
  /** Token names this daemon pushed into the running proxy boot (names only; plan WP6.3 decisions). */
  tokens: readonly string[];
}>;
/**
 * One live session as `status` lists it. `key` is what `openStream` names;
 * every client of `projectd.sock` is the user (0700 folder, VM-PD-1), who
 * may already exec into any session, so listing it grants nothing new.
 */
export type ProjectdLiveSession = Readonly<{ key: string; sessionId: string; agent: string; name: string }>;
/** The most sessions a `status` reply lists (the slot range, VM-BR-5). */
export const PROJECTD_MAX_LIVE_SESSIONS = 4096;
export type StopReply = Readonly<{ ok: true; stopping: true }>;

/**
 * `addSession` reply. `key` names the session in later ops; `ip` is its
 * source address at the proxy (127.1.x.y, D4); `networkId` is this daemon's
 * stand-in for the agent network id, which the eligibility file must carry.
 */
export type AddSessionReply = Readonly<{ ok: true; key: string; slot: number; ip: string; networkId: string }>;
export type RemoveSessionReply = Readonly<{ ok: true; removed: true }>;

/** `openStream` services (VM-MX-7 agent rf.ctl). After `{ok:true}` the connection carries that stream's raw bytes only. */
export const PROJECTD_STREAM_SERVICES = Object.freeze(["exec", "ingress"] as const);
export type ProjectdStreamService = (typeof PROJECTD_STREAM_SERVICES)[number];

/**
 * What a host forward is for (D36): `runfree forward` owns `port`, `runfree
 * vnc` owns `vnc`, so `forward stop` never closes a VNC forward (today's
 * forwarder purposes).
 */
export const PROJECTD_FORWARD_PURPOSES = Object.freeze(["port", "vnc"] as const);
export type ProjectdForwardPurpose = (typeof PROJECTD_FORWARD_PURPOSES)[number];

/** One host forward projectd holds: `127.0.0.1:hostPort` → the session's guest `127.0.0.1:guestPort`. */
export type ProjectdForward = Readonly<{ hostPort: number; guestPort: number; key: string; sessionId: string; purpose: ProjectdForwardPurpose }>;

/** The most forwards a `listForwards` reply carries (one per host port). */
export const PROJECTD_MAX_FORWARDS = 65535;

/** The shape check a CLI applies to a `listForwards` reply; undefined for anything malformed. */
export function parseForwards(reply: Readonly<Record<string, unknown>>): readonly ProjectdForward[] | undefined {
  if (reply.ok !== true || !Array.isArray(reply.forwards) || reply.forwards.length > PROJECTD_MAX_FORWARDS) return undefined;
  const out: ProjectdForward[] = [];
  const ports = new Set<number>();
  const isPort = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 1 && v <= 65535;
  for (const item of reply.forwards as unknown[]) {
    if (!isPlainObject(item)) return undefined;
    const { hostPort, guestPort, key, sessionId, purpose } = item;
    if (!isPort(hostPort) || !isPort(guestPort) || ports.has(hostPort)) return undefined;
    if (typeof key !== "string" || !LIVE_SESSION_KEY.test(key)) return undefined;
    if (typeof sessionId !== "string" || !LIVE_SESSION_ID.test(sessionId)) return undefined;
    if (typeof purpose !== "string" || !(PROJECTD_FORWARD_PURPOSES as readonly string[]).includes(purpose)) return undefined;
    ports.add(hostPort);
    out.push(Object.freeze({ hostPort, guestPort, key, sessionId, purpose: purpose as ProjectdForwardPurpose }));
  }
  return Object.freeze(out);
}

export function projectdError(code: ProjectdErrorCode, message: string): ProjectdError {
  return Object.freeze({ ok: false, code, message });
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype;
}

/** Printable ASCII, 1..128 bytes, no spaces: what a build label may hold. */
export function isBuildLabel(value: unknown): value is string {
  return typeof value === "string" && value.length >= 1 && value.length <= PROJECTD_MAX_BUILD_BYTES && /^[\x21-\x7e]+$/.test(value);
}

function isProjectdOp(value: unknown): value is ProjectdOp {
  return typeof value === "string" && (PROJECTD_OPS as readonly string[]).includes(value);
}

function shown(value: unknown): string {
  const text = typeof value === "string" ? value : String(value);
  return JSON.stringify(text.length > 64 ? `${text.slice(0, 64)}…` : text);
}

/**
 * One request line (without its newline). Checks only the envelope and the
 * frozen ops; it never throws. The protocol check is the daemon's, since it
 * depends on the op.
 */
export function parseProjectdRequest(line: string): ProjectdRequest | ProjectdError {
  if (Buffer.byteLength(line) > PROJECTD_MAX_REQUEST_BYTES) {
    return projectdError("too-large", `request is over ${PROJECTD_MAX_REQUEST_BYTES} bytes`);
  }
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return projectdError("bad-request", "request is not one JSON object");
  }
  if (!isPlainObject(value)) return projectdError("bad-request", "request is not one JSON object");
  const { v, op } = value;
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 1) return projectdError("bad-request", "request has no protocol version v");
  if (!isProjectdOp(op)) return projectdError("unknown-op", `unknown op ${shown(op)}`);
  if (op === "hello") {
    if (!isBuildLabel(value.build)) return projectdError("bad-request", "hello needs a build label");
    return Object.freeze({ v, op, build: value.build });
  }
  if (op === "stop") {
    const force = value.force ?? false;
    if (typeof force !== "boolean") return projectdError("bad-request", "stop force must be true or false");
    return Object.freeze({ v, op, force });
  }
  const { v: _v, op: _op, ...body } = value;
  return Object.freeze({ v, op, body: Object.freeze(body) });
}

/** A reply line from the daemon; anything else is a protocol error, reported as `bad-request`. */
export function parseProjectdReply(line: string): Readonly<Record<string, unknown> & { ok: boolean }> {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return projectdError("bad-request", "projectd sent a reply that is not JSON");
  }
  if (!isPlainObject(value) || typeof value.ok !== "boolean") return projectdError("bad-request", "projectd sent a reply without ok");
  if (value.ok === false && (typeof value.code !== "string" || typeof value.message !== "string")) {
    return projectdError("bad-request", "projectd sent a refusal without code and message");
  }
  return value as Record<string, unknown> & { ok: boolean };
}

const LIVE_SESSION_KEY = /^[a-f0-9]{64}$/;
const LIVE_SESSION_ID = /^rf-[0-9]{8}-[a-z0-9]{6,32}$/;
const LIVE_SESSION_LABEL = /^[\x21-\x7e]{1,128}$/;

/**
 * The shape check a CLI applies to a `status` reply's `liveSessions` before
 * it acts on one; `undefined` for anything malformed, so no caller picks a
 * session from a partial list.
 */
export function parseLiveSessions(reply: Readonly<Record<string, unknown>>): readonly ProjectdLiveSession[] | undefined {
  if (reply.ok !== true) return undefined;
  const list = reply.liveSessions;
  if (!Array.isArray(list) || list.length > PROJECTD_MAX_LIVE_SESSIONS) return undefined;
  const out: ProjectdLiveSession[] = [];
  const keys = new Set<string>();
  for (const item of list) {
    if (!isPlainObject(item)) return undefined;
    const { key, sessionId, agent, name } = item;
    if (typeof key !== "string" || !LIVE_SESSION_KEY.test(key) || keys.has(key)) return undefined;
    if (typeof sessionId !== "string" || !LIVE_SESSION_ID.test(sessionId)) return undefined;
    if (typeof agent !== "string" || !LIVE_SESSION_LABEL.test(agent)) return undefined;
    if (typeof name !== "string" || name.length > 256) return undefined;
    keys.add(key);
    out.push(Object.freeze({ key, sessionId, agent, name }));
  }
  return Object.freeze(out);
}

/** The shape check a CLI applies to a `hello` reply before trusting any field. */
export function parseHelloReply(reply: Readonly<Record<string, unknown>>): HelloReply | undefined {
  const { protocol, build, proxyBuild, partsProxyBuild, pid, sessions, clients } = reply;
  if (reply.ok !== true) return undefined;
  if (typeof protocol !== "number" || !Number.isSafeInteger(protocol) || protocol < 1) return undefined;
  if (!isBuildLabel(build)) return undefined;
  if (proxyBuild !== null && !isBuildLabel(proxyBuild)) return undefined;
  if (partsProxyBuild !== undefined && partsProxyBuild !== null && !isBuildLabel(partsProxyBuild)) return undefined;
  for (const n of [pid, sessions, clients]) {
    if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0) return undefined;
  }
  return Object.freeze({
    ok: true, protocol, build, proxyBuild, partsProxyBuild: (partsProxyBuild ?? null) as string | null,
    pid: pid as number, sessions: sessions as number, clients: clients as number,
  });
}
