// The proxy VM's control channel (VM runtime spec D5, VM-PX-5, VM-PX-6,
// SEC-2, SEC-4, SEC-17; plan WP2.1). Shared by the receiver inside the proxy
// VM (`packages/proxy/src/vm-control-receiver.ts`) and the host client in
// projectd (plan WP2.4).
//
//   projectd ──control stream 930──▶ vsockbridge ──unix socket──▶ vm-entry (root)
//            ◀─────────── one JSON line per reply ──────────────
//
// Only the host opens the control stream (the host mux, VM-MX-5); inside the
// VM the socket sits in a root-only 0700 folder, so the uid-1001 server cannot
// reach it (VM-PX-4 probes that). Requests are JSON lines, one at a time: the
// receiver reads no next line before it answers the current one.
//
// Every request carries the protocol version `v` and an `op`. Every reply is
// `{ok:true,...}` or `{ok:false,code,message}`. File data travels as base64.
//
// The write allowlist below is the whole authority surface of the host into
// the proxy VM: any other path is refused before any filesystem call (SEC-4).
// Token puts are bound to the proxy's boot id and the active effective
// control generation the host checked (SEC-17, CRED-3). A token delete is
// never bound: it cannot widen authority, and a revoke must not be refused.
//
// Pure module: no filesystem, no process state. The receiver enforces; the
// host may call the same classifiers to fail early.

export const VM_CONTROL_PROTOCOL_VERSION = 1;

/** Longest request line, newline excluded. A longer line ends the connection. */
export const VM_CONTROL_MAX_LINE_BYTES = 2 * 1024 * 1024;
/** Largest file a `put` may carry (decoded). The effective control files are capped at 1 MiB too. */
export const VM_CONTROL_MAX_FILE_BYTES = 1024 * 1024;
/** Largest file a `get` returns. Proxy-written state files are small. */
export const VM_CONTROL_MAX_READ_BYTES = 256 * 1024;
/** Most names a `list` returns. */
export const VM_CONTROL_MAX_LIST_ENTRIES = 1024;
/** Longest path the channel accepts, in bytes. */
export const VM_CONTROL_MAX_PATH_BYTES = 512;

/** Fixed places inside the proxy VM. `/` is the read-only image; everything writable is under the `/run` tmpfs. */
export const PROXY_VM_PATHS = Object.freeze({
  /** The receiver's socket; its folder is root-owned 0700. */
  controlDir: "/run/runfree-control",
  controlSocket: "/run/runfree-control/sock",
  caPublicDir: "/run/runfree-ca/public",
  caPrivateDir: "/run/runfree-ca/private",
  caCert: "/run/runfree-ca/public/proxy-ca.crt",
  caKey: "/run/runfree-ca/private/proxy-ca.key",
  /** Effective-root mode (`RUNFREE_EFFECTIVE_PROXY_ROOT`), as the Docker runtime runs it. */
  effectiveRoot: "/run/runfree-effective",
  secretsDir: "/run/runfree-proxy-secrets",
  verboseDir: "/run/runfree-proxy-verbose",
  oauthDir: "/run/runfree-oauth",
  /** The guest bridge, from the proxy image (WP2.8). */
  bridge: "/usr/local/bin/vsockbridge",
});

/**
 * The one upstream of the request proxy in the VM: the bridge's listener for
 * the dialer stream (spec §7, `vsockbridge proxy --dialer-listen` default).
 */
export const PROXY_VM_DIALER_UPSTREAM = "http://127.0.0.1:9201";
/** Where session streams land: the request proxy's own listener. */
export const PROXY_VM_SESSION_TARGET = "127.0.0.1:8080";
/** The serial QEMU gives the per-project OAuth disk (VM-PX-7); the guest finds the disk by it. */
export const PROXY_VM_OAUTH_DISK_SERIAL = "rf-oauth";
/**
 * Every line of the proxy's own output on the VM console starts with this
 * (VM-PX-8). The host keeps only these lines for the event log, strips the
 * prefix and stamps each with its receive time; kernel and init lines stay
 * console-only.
 */
export const PROXY_EVENT_LINE_PREFIX = "[proxy] ";
/** Longest proxy output line forwarded whole; a longer one is cut and marked. */
export const PROXY_EVENT_MAX_LINE_BYTES = 64 * 1024;

/**
 * The proxy VM's in-guest address of the host-service gateway (spec §7): the
 * bridge listens on `127.2.0.1:P` for each approved port P and opens host-service
 * stream 200000+P. The host writes it into `host-service-gateway.json`.
 */
export const PROXY_VM_HOST_SERVICE_GATEWAY_IP = "127.2.0.1";
/** Most host-service ports a `hostsvc` request names (the policy's `hostServices` cap). */
export const VM_CONTROL_MAX_HOST_SERVICES = 64;

export const VM_CONTROL_OPS = Object.freeze(["hello", "put", "delete", "list", "get", "start", "hostsvc"] as const);
export type VmControlOp = (typeof VM_CONTROL_OPS)[number];

export type VmControlErrorCode =
  | "bad-request"
  | "too-large"
  | "unknown-op"
  | "protocol-mismatch"
  | "path-refused"
  | "binding-required"
  | "binding-stale"
  | "generation-active"
  | "generation-incomplete"
  | "not-ready"
  | "already-started"
  | "not-found"
  | "io-error";

export type VmControlError = Readonly<{ ok: false; code: VmControlErrorCode; message: string }>;

/** What a token write was checked against (SEC-17): the proxy boot and the active effective generation. */
export type VmControlBinding = Readonly<{ bootId: string; controlGeneration: string }>;

export type HelloRequest = Readonly<{ v: number; op: "hello" }>;
export type PutRequest = Readonly<{ v: number; op: "put"; path: string; data: Buffer; bind?: VmControlBinding }>;
export type DeleteRequest = Readonly<{ v: number; op: "delete"; path: string; bind?: VmControlBinding }>;
export type ListRequest = Readonly<{ v: number; op: "list"; dir: string }>;
export type GetRequest = Readonly<{ v: number; op: "get"; path: string }>;
export type StartRequest = Readonly<{ v: number; op: "start"; projectId: string; writeApprovalHoldSeconds: number }>;
/**
 * The bridge's host-service listeners: exactly these ports, strictly
 * increasing. Not a security control (the host mux refuses an unapproved
 * port at OPEN, SEC-6); it only lets the proxy reach an approved one.
 */
export type HostsvcRequest = Readonly<{ v: number; op: "hostsvc"; ports: readonly number[] }>;
export type VmControlRequest = HelloRequest | PutRequest | DeleteRequest | ListRequest | GetRequest | StartRequest | HostsvcRequest;

export type HelloReply = Readonly<{
  ok: true;
  v: number;
  /** The proxy binary's build label, `sha256:<hex>` of the executable (OLD-2, plan S4). */
  build: string;
  /** This boot's kernel boot id; a restarted proxy VM has another one. */
  bootId: string;
  started: boolean;
  /** The active effective control generation, or null before the first `active.json`. */
  controlGeneration: string | null;
}>;
export type OkReply = Readonly<{ ok: true }>;
export type ListReply = Readonly<{ ok: true; names: readonly string[] }>;
export type GetReply = Readonly<{ ok: true; data: string }>;
export type VmControlReply = HelloReply | OkReply | ListReply | GetReply | VmControlError;

export const BOOT_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
export const CONTROL_GENERATION_PATTERN = /^sha256:[a-f0-9]{64}$/;
export const PROJECT_ID_PATTERN = /^[a-f0-9]{12}$/;
export const BUILD_LABEL_PATTERN = /^sha256:[a-f0-9]{64}$/;
const WRITE_APPROVAL_HOLD_MIN = 5;
const WRITE_APPROVAL_HOLD_MAX = 300;

// Names the host picks. No leading dot, so `.` and `..` are out and the
// receiver's temp names (`.rf-put-*`) can never be a target.
const NAME = "[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}";
const TOKEN_NAME = "[a-z][a-z0-9_-]{0,63}"; // TOKEN_NAME_PATTERN in network-policy.ts
const HEX64 = "[a-f0-9]{64}";
const IPV4 = "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}";
const EFFECTIVE_PAYLOADS = "(?:manifest|network-policy|oauth-mediation-policy|mcp-operation-policy)\\.json";

export type WriteOwner = "root" | "proxy";
export type WriteKind = "ca" | "active" | "generation-payload" | "token" | "plain";

export type WriteRule = Readonly<{
  /** Who owns the written file: root (0) or the server user (1001). */
  owner: WriteOwner;
  mode: number;
  /** Who must own the folder the file lands in. */
  parentOwner: WriteOwner;
  kind: WriteKind;
  /** `delete` is allowed on this path. */
  deletable: boolean;
  /** `put` needs a binding that matches the proxy (SEC-17); `delete` never does. */
  bound: boolean;
}>;

const p = PROXY_VM_PATHS;
const escapeRegExp = (value: string): string => value.replace(/[.*+?^${}()|[\]\\/-]/g, "\\$&");
const exact = (value: string): RegExp => new RegExp(`^${escapeRegExp(value)}$`);
const under = (dir: string, name: string): RegExp => new RegExp(`^${escapeRegExp(dir)}/${name}$`);

/** The write allowlist (VM-PX-5 table). Order does not matter: the patterns do not overlap. */
export const VM_CONTROL_WRITE_RULES: readonly Readonly<{ pattern: RegExp; rule: WriteRule }>[] = Object.freeze([
  { pattern: exact(p.caCert), rule: { owner: "proxy", mode: 0o644, parentOwner: "root", kind: "ca", deletable: false, bound: false } },
  { pattern: exact(p.caKey), rule: { owner: "proxy", mode: 0o600, parentOwner: "proxy", kind: "ca", deletable: false, bound: false } },
  { pattern: exact(`${p.effectiveRoot}/active.json`), rule: { owner: "root", mode: 0o644, parentOwner: "root", kind: "active", deletable: false, bound: false } },
  { pattern: under(`${p.effectiveRoot}/generations`, `${HEX64}/${EFFECTIVE_PAYLOADS}`), rule: { owner: "root", mode: 0o644, parentOwner: "root", kind: "generation-payload", deletable: true, bound: false } },
  { pattern: under(p.secretsDir, TOKEN_NAME), rule: { owner: "proxy", mode: 0o600, parentOwner: "proxy", kind: "token", deletable: true, bound: true } },
  { pattern: exact("/run/runfree-sessions/eligibility.json"), rule: { owner: "root", mode: 0o644, parentOwner: "root", kind: "plain", deletable: true, bound: false } },
  { pattern: under("/run/runfree-sessions/sessions", `${HEX64}\\.json`), rule: { owner: "root", mode: 0o644, parentOwner: "root", kind: "plain", deletable: true, bound: false } },
  { pattern: under("/run/runfree-sessions/ip-reuse/requests", `${IPV4}\\.json`), rule: { owner: "root", mode: 0o644, parentOwner: "root", kind: "plain", deletable: true, bound: false } },
  { pattern: under("/run/runfree-approvals/decisions", NAME), rule: { owner: "root", mode: 0o644, parentOwner: "root", kind: "plain", deletable: true, bound: false } },
  { pattern: exact("/run/runfree-proxy-audit/active.json"), rule: { owner: "root", mode: 0o644, parentOwner: "root", kind: "plain", deletable: true, bound: false } },
  { pattern: exact("/run/runfree-proxy-status/host-service-gateway.json"), rule: { owner: "root", mode: 0o644, parentOwner: "root", kind: "plain", deletable: true, bound: false } },
  { pattern: under(p.verboseDir, NAME), rule: { owner: "root", mode: 0o644, parentOwner: "root", kind: "plain", deletable: true, bound: false } },
].map((entry) => Object.freeze({ pattern: entry.pattern, rule: Object.freeze(entry.rule as WriteRule) })));

/**
 * Folders whose proxy-written contents the host may read: pending approval
 * holds, the status files (readiness, VM-PX-12) and IP-reuse acks. Never
 * secrets, the CA key or OAuth state. A read path is the folder itself or up
 * to `maxDepth` names below it. Every folder a deeper path passes through is
 * an entry of a root-owned folder, so the uid-1001 server cannot swap it for
 * a link between the receiver's check and its open (`pending` is owned by
 * uid 1001, so only its direct entries are readable).
 */
export const VM_CONTROL_READ_ROOTS: readonly Readonly<{ root: string; maxDepth: number }>[] = Object.freeze([
  Object.freeze({ root: "/run/runfree-approvals/pending", maxDepth: 1 }),
  Object.freeze({ root: "/run/runfree-proxy-status", maxDepth: 2 }),
  Object.freeze({ root: "/run/runfree-sessions/ip-reuse", maxDepth: 2 }),
]);
/** A name a read path or a `list` reply may hold. */
export const VM_CONTROL_READ_NAME_PATTERN = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$/;
const READ_NAME = VM_CONTROL_READ_NAME_PATTERN;

/**
 * The shape check every path goes through first: absolute, at most 512
 * bytes, no empty, `.` or `..` component, no NUL, no trailing slash. A path
 * that passes is in normal form, so a pattern match on it is the whole check.
 */
export function isCanonicalVmPath(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0) return false;
  if (Buffer.byteLength(value, "utf8") > VM_CONTROL_MAX_PATH_BYTES) return false;
  if (!value.startsWith("/") || value.includes("\0")) return false;
  const parts = value.split("/").slice(1);
  return parts.every((part) => part !== "" && part !== "." && part !== "..");
}

/** The rule for a write path, or undefined when the path is not on the allowlist. */
export function classifyVmControlWrite(value: unknown): WriteRule | undefined {
  if (!isCanonicalVmPath(value)) return undefined;
  return VM_CONTROL_WRITE_RULES.find((entry) => entry.pattern.test(value))?.rule;
}

/** For a readable path: its read root and the names below it. Undefined when not readable. */
export function classifyVmControlRead(value: unknown): Readonly<{ root: string; names: readonly string[] }> | undefined {
  if (!isCanonicalVmPath(value)) return undefined;
  for (const { root, maxDepth } of VM_CONTROL_READ_ROOTS) {
    if (value === root) return { root, names: [] };
    if (!value.startsWith(`${root}/`)) continue;
    const names = value.slice(root.length + 1).split("/");
    if (names.length > maxDepth || !names.every((name) => READ_NAME.test(name))) return undefined;
    return { root, names };
  }
  return undefined;
}

/** The generation folder name of a generation-payload path (64 hex), else undefined. */
export function generationOfPayloadPath(value: string): string | undefined {
  const prefix = `${p.effectiveRoot}/generations/`;
  if (!value.startsWith(prefix)) return undefined;
  const hex = value.slice(prefix.length).split("/")[0] ?? "";
  return /^[a-f0-9]{64}$/.test(hex) ? `sha256:${hex}` : undefined;
}

export function vmControlError(code: VmControlErrorCode, message: string): VmControlError {
  return Object.freeze({ ok: false, code, message });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, required: readonly string[], optional: readonly string[] = []): boolean {
  const keys = Object.keys(value);
  return required.every((key) => Object.hasOwn(value, key))
    && keys.every((key) => required.includes(key) || optional.includes(key));
}

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function parseBinding(value: unknown): VmControlBinding | undefined {
  if (!isRecord(value) || !exactKeys(value, ["bootId", "controlGeneration"])) return undefined;
  const { bootId, controlGeneration } = value;
  if (typeof bootId !== "string" || !BOOT_ID_PATTERN.test(bootId)) return undefined;
  if (typeof controlGeneration !== "string" || !CONTROL_GENERATION_PATTERN.test(controlGeneration)) return undefined;
  return Object.freeze({ bootId, controlGeneration });
}

/**
 * Parses one request line (newline excluded). Checks shape only: whether a
 * path is on the allowlist is the receiver's next step, still before any
 * filesystem call.
 */
export function parseVmControlRequest(line: string): VmControlRequest | VmControlError {
  if (Buffer.byteLength(line, "utf8") > VM_CONTROL_MAX_LINE_BYTES) return vmControlError("too-large", "request line is too long");
  let raw: unknown;
  try {
    raw = JSON.parse(line) as unknown;
  } catch {
    return vmControlError("bad-request", "request is not JSON");
  }
  if (!isRecord(raw)) return vmControlError("bad-request", "request must be an object");
  const { v, op } = raw;
  if (typeof v !== "number" || !Number.isInteger(v)) return vmControlError("bad-request", "request needs an integer v");
  if (typeof op !== "string") return vmControlError("bad-request", "request needs an op");
  if (!(VM_CONTROL_OPS as readonly string[]).includes(op)) return vmControlError("unknown-op", `unknown op ${JSON.stringify(op.slice(0, 32))}`);
  // hello keeps its shape across versions, so a host can always learn the version.
  if (v !== VM_CONTROL_PROTOCOL_VERSION && op !== "hello") {
    return vmControlError("protocol-mismatch", `protocol ${v} is not ${VM_CONTROL_PROTOCOL_VERSION}`);
  }
  switch (op as VmControlOp) {
    case "hello":
      if (!exactKeys(raw, ["v", "op"])) return vmControlError("bad-request", "hello takes no fields");
      return Object.freeze({ v, op: "hello" });
    case "put": {
      if (!exactKeys(raw, ["v", "op", "path", "data"], ["bind"])) return vmControlError("bad-request", "put takes path, data and an optional bind");
      if (typeof raw.path !== "string") return vmControlError("bad-request", "put needs a path");
      if (typeof raw.data !== "string" || !BASE64.test(raw.data)) return vmControlError("bad-request", "put data must be base64");
      // Decoded size from the text length, before decoding.
      if (raw.data.length > Math.ceil(VM_CONTROL_MAX_FILE_BYTES / 3) * 4) return vmControlError("too-large", "put data is too large");
      const data = Buffer.from(raw.data, "base64");
      if (data.length > VM_CONTROL_MAX_FILE_BYTES) return vmControlError("too-large", "put data is too large");
      const bind = raw.bind === undefined ? undefined : parseBinding(raw.bind);
      if (raw.bind !== undefined && bind === undefined) return vmControlError("bad-request", "bind needs bootId and controlGeneration");
      return Object.freeze({ v, op: "put", path: raw.path, data, ...(bind ? { bind } : {}) });
    }
    case "delete": {
      if (!exactKeys(raw, ["v", "op", "path"], ["bind"])) return vmControlError("bad-request", "delete takes path and an optional bind");
      if (typeof raw.path !== "string") return vmControlError("bad-request", "delete needs a path");
      const bind = raw.bind === undefined ? undefined : parseBinding(raw.bind);
      if (raw.bind !== undefined && bind === undefined) return vmControlError("bad-request", "bind needs bootId and controlGeneration");
      return Object.freeze({ v, op: "delete", path: raw.path, ...(bind ? { bind } : {}) });
    }
    case "list":
      if (!exactKeys(raw, ["v", "op", "dir"]) || typeof raw.dir !== "string") return vmControlError("bad-request", "list takes dir");
      return Object.freeze({ v, op: "list", dir: raw.dir });
    case "get":
      if (!exactKeys(raw, ["v", "op", "path"]) || typeof raw.path !== "string") return vmControlError("bad-request", "get takes path");
      return Object.freeze({ v, op: "get", path: raw.path });
    case "start": {
      if (!exactKeys(raw, ["v", "op", "projectId", "writeApprovalHoldSeconds"])) {
        return vmControlError("bad-request", "start takes projectId and writeApprovalHoldSeconds");
      }
      const { projectId, writeApprovalHoldSeconds: hold } = raw;
      if (typeof projectId !== "string" || !PROJECT_ID_PATTERN.test(projectId)) return vmControlError("bad-request", "projectId must be 12 hex");
      if (typeof hold !== "number" || !Number.isInteger(hold) || hold < WRITE_APPROVAL_HOLD_MIN || hold > WRITE_APPROVAL_HOLD_MAX) {
        return vmControlError("bad-request", `writeApprovalHoldSeconds must be an integer ${WRITE_APPROVAL_HOLD_MIN}-${WRITE_APPROVAL_HOLD_MAX}`);
      }
      return Object.freeze({ v, op: "start", projectId, writeApprovalHoldSeconds: hold });
    }
    case "hostsvc": {
      if (!exactKeys(raw, ["v", "op", "ports"]) || !Array.isArray(raw.ports)) return vmControlError("bad-request", "hostsvc takes ports");
      const ports = raw.ports as unknown[];
      if (ports.length > VM_CONTROL_MAX_HOST_SERVICES) return vmControlError("too-large", `hostsvc takes at most ${VM_CONTROL_MAX_HOST_SERVICES} ports`);
      if (!isHostServicePortList(ports)) return vmControlError("bad-request", "hostsvc ports must be strictly increasing integers 1-65535");
      return Object.freeze({ v, op: "hostsvc", ports: Object.freeze([...ports]) });
    }
  }
}

/** Strictly increasing whole numbers 1-65535 (so each port is named once, in one canonical order). */
export function isHostServicePortList(ports: readonly unknown[]): ports is readonly number[] {
  let last = 0;
  for (const port of ports) {
    if (typeof port !== "number" || !Number.isInteger(port) || port <= last || port > 65535) return false;
    last = port;
  }
  return true;
}

/** Serializes a request for the wire (host side). */
export function serializeVmControlRequest(request: VmControlRequest): string {
  const wire = request.op === "put" ? { ...request, data: request.data.toString("base64") } : request;
  return `${JSON.stringify(wire)}\n`;
}

/** Parses one reply line (host side). Undefined when the line is not a reply this protocol knows. */
export function parseVmControlReply(line: string): VmControlReply | undefined {
  let raw: unknown;
  try {
    raw = JSON.parse(line) as unknown;
  } catch {
    return undefined;
  }
  if (!isRecord(raw) || typeof raw.ok !== "boolean") return undefined;
  if (raw.ok === false) {
    if (typeof raw.code !== "string" || typeof raw.message !== "string" || !exactKeys(raw, ["ok", "code", "message"])) return undefined;
    return vmControlError(raw.code as VmControlErrorCode, raw.message);
  }
  return Object.freeze(raw) as VmControlReply;
}
