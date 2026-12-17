// projectd's proxy operations (VM runtime spec VM-PD-3, VM-PD-7, VM-PD-8,
// VM-PX-5, VM-PX-6, VM-PX-8, VM-PX-10, VM-DL-2, VM-DL-3, VM-HS-1, VM-HS-2,
// SEC-6, SEC-17; plan WP2.4 and the WP2.6 ops).
//
//   setPolicy {build, writeApprovalHoldSeconds?}
//     build ≠ this daemon's → build-mismatch: the CLI's save stays on disk, not applied (OLD-2)
//     ─▶ dialer allowlist + host services (host side first) ─▶ payloads ─▶ active.json
//     ─▶ the request proxy reports the generation ─▶ bridge listeners + gateway file
//   setToken {name, data|null, bootId, controlGeneration}   token in the request body only (S11)
//   pending {heartbeat?} / decide {record} / clearDeny {denyId}   approvals, as the root exec scripts do today;
//     `pending` also carries the proxy's write-approval snapshot (raw text, the CLI parses it strictly)
//   audit {on, durationMs?} / verbose {on, name}   markers; kept and re-pushed after a boot
//   logs {tail?, since?, match?}   the event log
//   restart   fresh proxy VM; live sessions are re-pushed, tokens are the CLI's to push again
//
// The policy itself is never in a request: projectd pushes the generation the
// CLI saved under the project's state (the Docker runtime's bind mount), so
// "saved, not applied" (VM-PD-7) is that file waiting for a matching daemon.
// Proxy-written state (pending holds, the process epoch, status files) is
// read through the control channel and parsed strictly: the uid-1001 server
// writes it while handling hostile traffic.

import crypto from "node:crypto";

import { isBuildLabel, type ProjectdError, projectdError } from "@runfree/runtime-contracts/projectd-api";
import { isTokenName } from "@runfree/runtime-contracts/network-policy";
import {
  APPROVAL_CONTROL_FILE_PREFIX,
  APPROVALS_DECISIONS_DIR,
  APPROVALS_PENDING_DIR,
  APPROVALS_PROCESS_EPOCH_FILE,
  APPROVALS_WATCHER_HEARTBEAT_FILE,
  type ApprovalDecisionRecord,
  parseApprovalDecisionRecord,
  parsePendingApprovalRecord,
  type PendingApprovalRecord,
  writeApprovalsStatusPath,
} from "@runfree/runtime-contracts/write-approvals";
import { requestProxyStatusPath } from "@runfree/runtime-contracts/proxy-status";
import { BOOT_ID_PATTERN, CONTROL_GENERATION_PATTERN, PROXY_VM_PATHS, VM_CONTROL_MAX_FILE_BYTES } from "@runfree/runtime-contracts/vm-control";

import type { ProxyControlClient } from "./control-client.ts";
import { type EventLogQuery, readEventLogResult } from "./event-log.ts";
import type { EffectiveGeneration } from "./proxy-authority.ts";
import type { ProxyNet } from "./proxy-net.ts";
import { type ProxyVm, ProxyVmError } from "./proxy-vm.ts";
import type { SessionProxy, SessionTable } from "./sessions.ts";

export const DEFAULT_WRITE_APPROVAL_HOLD_SECONDS = 120;
const HOLD_MIN = 5;
const HOLD_MAX = 300;
/** Today's audit cap (runtime/audit.ts). */
export const AUDIT_MAX_MS = 8 * 60 * 60 * 1000;
const AUDIT_MARKER = "/run/runfree-proxy-audit/active.json";
const PENDING_NAME = /^[0-9a-f]{32}\.json$/;
const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const MARKER_NAME = /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$/;
/** Most pending holds one `pending` reply carries. */
export const PENDING_MAX_RECORDS = 256;
/** Decisions older than this are removed, as the Docker writer does. */
const DECISION_MAX_AGE_MS = 60 * 60 * 1000;
/** A `logs` reply stays under the reply cap. */
const LOGS_MAX_BYTES = 3 * 1024 * 1024;

type Reply = Readonly<Record<string, unknown>>;

function fields(body: Readonly<Record<string, unknown>>, op: string, allowed: readonly string[]): ProjectdError | undefined {
  for (const key of Object.keys(body)) {
    if (!allowed.includes(key)) return projectdError("bad-request", `${op} has an unknown field ${JSON.stringify(key.slice(0, 64))}`);
  }
  return undefined;
}

/** A refusal from the proxy VM side, as a daemon reply. Messages never carry request data. */
export function proxyFailure(op: string, error: unknown): ProjectdError {
  const message = error instanceof Error ? error.message : String(error);
  if (error instanceof ProxyVmError) {
    if (error.code === "binding-stale") return projectdError("binding-stale", message);
    if (error.code === "no-policy") return projectdError("no-policy", message);
    return projectdError("proxy-down", message);
  }
  const code = (error as { code?: unknown }).code;
  if (code === "binding-stale") return projectdError("binding-stale", `${op}: ${message}`);
  return projectdError("proxy-down", `${op} failed: ${message}`);
}

export type ProxyOpsOptions = Readonly<{
  build: string;
  proxy: ProxyVm;
  proxyNet: ProxyNet | undefined;
  sessions: () => SessionTable | undefined;
  eventLogFile: string;
  log(line: string): void;
  now?: () => number;
  randomHex?: (bytes: number) => string;
}>;

export class ProxyOps {
  readonly #o: ProxyOpsOptions;
  readonly #now: () => number;
  readonly #randomHex: (bytes: number) => string;
  #hold = DEFAULT_WRITE_APPROVAL_HOLD_SECONDS;
  #audit: { enabledAt: string; expiresAtMs: number } | undefined;
  readonly #verbose = new Set<string>();
  /** Decisions this daemon wrote into the current proxy boot: id → when. */
  #decided = new Map<string, number>();
  #controlFiles: string[] = [];
  #decidedBoot = -1;
  /**
   * Token names this daemon pushed into the current proxy boot (names only,
   * never values): the CLI's held-token evidence (`status`), since the
   * secrets folder is not readable over the control channel (SEC-4). The
   * daemon is the only host writer of that folder; a new boot starts empty.
   */
  #tokens = new Set<string>();
  #tokensBoot = -1;

  constructor(options: ProxyOpsOptions) {
    this.#o = options;
    this.#now = options.now ?? (() => Date.now());
    this.#randomHex = options.randomHex ?? ((n) => crypto.randomBytes(n).toString("hex"));
  }

  /** The audit window as `status` reports it (spec VM-PD-3 `status`: audit). */
  get auditState(): Readonly<{ active: boolean; expiresAt?: string }> {
    const audit = this.#audit;
    if (audit === undefined || audit.expiresAtMs <= this.#now()) return { active: false };
    return { active: true, expiresAt: new Date(audit.expiresAtMs).toISOString() };
  }

  /** Token names pushed into the running proxy boot, sorted; empty when no proxy is ready. */
  get tokenNames(): readonly string[] {
    if (this.#o.proxy.status().state !== "ready") return [];
    this.#resetTokensOnBoot();
    return [...this.#tokens].sort();
  }

  #resetTokensOnBoot(): void {
    const boots = this.#o.proxy.status().boots;
    if (boots === this.#tokensBoot) return;
    this.#tokensBoot = boots;
    this.#tokens = new Set();
  }

  /** VM-PX-10: the hold window the next `start` uses. */
  get writeApprovalHoldSeconds(): number {
    return this.#hold;
  }

  // ------------------------------------------------------------ proxy VM hooks

  /** Host side of a generation, before the proxy VM gets it (VM-DL-2, VM-HS-2: removals cut first). */
  async onGeneration(generation: EffectiveGeneration): Promise<void> {
    const net = this.#o.proxyNet;
    if (net === undefined) return;
    const cut = await net.dialer?.setAllowed(generation.allowedHosts) ?? 0;
    const closed = net.hostServices.setApproved(generation.hostServicePorts);
    if (cut > 0 || closed > 0) this.#o.log(`policy ${generation.controlGeneration.slice(0, 19)}: dialer cut ${cut} connection(s), host services closed ${closed}`);
  }

  /** Before `start` on every boot: what the daemon keeps. Tokens are not kept (the CLI pushes them again). */
  async onPushed(control: ProxyControlClient): Promise<void> {
    if (this.#audit !== undefined && this.#audit.expiresAtMs > this.#now()) await control.put(AUDIT_MARKER, this.#auditMarker(this.#audit));
    for (const name of this.#verbose) await control.put(`${PROXY_VM_PATHS.verboseDir}/${name}`, "");
    await this.#o.sessions()?.republish();
  }

  /** Helper died: every session ends with a message to run it again. */
  async onHelperDied(reason: string): Promise<void> {
    await this.#o.sessions()?.endAll(`${reason}; run the session again`);
  }

  /** The proxy VM as the session table uses it. Writes never wait for a boot (no deadlock with its re-push). */
  sessionProxy(): SessionProxy {
    const proxy = this.#o.proxy;
    const control = (): ProxyControlClient => {
      const c = proxy.pushControl();
      if (c === undefined) throw new ProxyVmError("proxy-down", "no proxy VM is serving");
      return c;
    };
    return {
      put: (path, data) => control().put(path, data),
      remove: (path) => control().remove(path),
      open: (service) => proxy.open(service),
      restart: (reason) => proxy.restart(reason),
    };
  }

  // ------------------------------------------------------------ ops

  /** OLD-2 / VM-PD-7: a policy change reaches only a proxy of this CLI's build. */
  async setPolicy(body: Readonly<Record<string, unknown>>, liveSessions: number): Promise<Reply> {
    const bad = fields(body, "setPolicy", ["build", "writeApprovalHoldSeconds"]);
    if (bad) return bad;
    if (!isBuildLabel(body.build)) return projectdError("bad-request", "setPolicy needs the CLI's build label");
    if (body.build !== this.#o.build) {
      return projectdError(
        "build-mismatch",
        `the policy change is saved but this project daemon does not apply it: it and its proxy are build ${this.#o.build}, not ${body.build} (its proxy reads the saved policy only at its next boot, and refuses it if it cannot load it). ` +
          (liveSessions > 0
            ? `${liveSessions} session(s) are live; when they end, run runfree stop, then runfree again to apply it.`
            : "No session is live: stop this daemon (runfree stop) and run runfree again to apply it."),
      );
    }
    const hold = body.writeApprovalHoldSeconds;
    if (hold !== undefined) {
      if (typeof hold !== "number" || !Number.isInteger(hold) || hold < HOLD_MIN || hold > HOLD_MAX) {
        return projectdError("bad-request", `writeApprovalHoldSeconds must be a whole number ${HOLD_MIN}-${HOLD_MAX}`);
      }
      if (hold !== this.#hold && this.#o.proxy.status().state === "ready") {
        this.#o.log(`write-approval hold ${hold}s takes effect at the next proxy VM restart (now ${this.#hold}s)`);
      }
      this.#hold = hold;
    }
    try {
      const controlGeneration = await this.#o.proxy.applyGeneration();
      return { ok: true, controlGeneration, bootId: this.#o.proxy.status().bootId };
    } catch (error) {
      return proxyFailure("setPolicy", error);
    }
  }

  async setToken(body: Readonly<Record<string, unknown>>): Promise<Reply> {
    const bad = fields(body, "setToken", ["name", "data", "bootId", "controlGeneration"]);
    if (bad) return bad;
    const { name, data, bootId, controlGeneration } = body;
    if (typeof name !== "string" || !isTokenName(name)) return projectdError("bad-request", "setToken needs a token name");
    if (data !== null && (typeof data !== "string" || data === "" || Buffer.byteLength(data, "utf8") > VM_CONTROL_MAX_FILE_BYTES)) {
      return projectdError("bad-request", "setToken data must be a non-empty string up to 1 MiB, or null to remove");
    }
    if (data === null) {
      if (bootId !== undefined || controlGeneration !== undefined) return projectdError("bad-request", "a token removal takes no binding");
      if (this.#o.proxy.status().state !== "ready") return { ok: true, removed: true };
      try {
        await this.#o.proxy.setToken(name, null, undefined);
      } catch (error) {
        return proxyFailure("setToken", error);
      }
      this.#resetTokensOnBoot();
      this.#tokens.delete(name);
      this.#o.log(`token ${name} removed`);
      return { ok: true, removed: true };
    }
    if (typeof bootId !== "string" || !BOOT_ID_PATTERN.test(bootId) || typeof controlGeneration !== "string" || !CONTROL_GENERATION_PATTERN.test(controlGeneration)) {
      return projectdError("bad-request", "setToken needs the proxy bootId and controlGeneration it was checked against (status)");
    }
    try {
      await this.#o.proxy.setToken(name, Buffer.from(data as string, "utf8"), { bootId, controlGeneration });
    } catch (error) {
      return proxyFailure("setToken", error);
    }
    // The push was bound to this boot id, so it landed in this boot's store.
    this.#resetTokensOnBoot();
    if (this.#o.proxy.status().bootId === bootId) this.#tokens.add(name);
    // The name only: never the value (S11).
    this.#o.log(`token ${name} pushed to proxy boot ${bootId.slice(0, 8)}`);
    return { ok: true, pushed: true };
  }

  /** Pending holds; with `heartbeat`, also renew the attached approver's heartbeat (WRITE-7). */
  async pending(body: Readonly<Record<string, unknown>>): Promise<Reply> {
    const bad = fields(body, "pending", ["heartbeat"]);
    if (bad) return bad;
    if (body.heartbeat !== undefined && typeof body.heartbeat !== "boolean") return projectdError("bad-request", "pending heartbeat must be true or false");
    try {
      const control = this.#o.proxy.control();
      const epoch = await this.#processEpoch(control);
      const records: PendingApprovalRecord[] = [];
      for (const name of await control.list(APPROVALS_PENDING_DIR)) {
        if (!PENDING_NAME.test(name) || records.length >= PENDING_MAX_RECORDS) continue;
        const data = await control.get(`${APPROVALS_PENDING_DIR}/${name}`);
        const record = data === undefined ? undefined : parsePendingApprovalRecord(data.toString("utf8").trim());
        if (record !== undefined && `${record.id}.json` === name) records.push(record);
      }
      records.sort((a, b) => Date.parse(a.expiresAt) - Date.parse(b.expiresAt));
      if (body.heartbeat === true && epoch !== undefined) {
        await control.put(`${APPROVALS_DECISIONS_DIR}/${APPROVALS_WATCHER_HEARTBEAT_FILE}`, epoch);
      }
      // The request proxy's level-triggered snapshot (held count, grants, the
      // deny nonce `clearDeny` names). Proxy-written: passed on as text for
      // the CLI's strict parse, as `docker exec cat` passes it today.
      const snapshot = await control.get(writeApprovalsStatusPath());
      return { ok: true, processEpoch: epoch ?? null, records, writeApprovals: snapshot === undefined ? null : snapshot.toString("utf8").trim() };
    } catch (error) {
      return proxyFailure("pending", error);
    }
  }

  /**
   * `requestProxyStatus`: the request proxy's own status file (generation,
   * OAuth state epochs), as text for the CLI's strict parse, as `docker exec
   * cat` passes it today (`runfree mcp` OAuth clear reads it). Read-only.
   */
  async requestProxyStatus(body: Readonly<Record<string, unknown>>): Promise<Reply> {
    const bad = fields(body, "requestProxyStatus", []);
    if (bad) return bad;
    try {
      const data = await this.#o.proxy.control().get(requestProxyStatusPath());
      return { ok: true, status: data === undefined ? null : data.toString("utf8").trim() };
    } catch (error) {
      return proxyFailure("requestProxyStatus", error);
    }
  }

  /** One decision for one pending hold, once, bound to the proxy's process epoch. */
  async decide(body: Readonly<Record<string, unknown>>): Promise<Reply> {
    const bad = fields(body, "decide", ["record"]);
    if (bad) return bad;
    const raw = body.record;
    if (raw === null || typeof raw !== "object" || Array.isArray(raw) || Object.hasOwn(raw, "decidedAt")) {
      return projectdError("bad-request", "decide needs a decision record without decidedAt");
    }
    const text = JSON.stringify({ ...(raw as Record<string, unknown>), decidedAt: new Date(this.#now()).toISOString() });
    const record = parseApprovalDecisionRecord(text);
    if (record === undefined || !HEX32.test(record.id) || record.processEpoch === undefined) {
      return projectdError("bad-request", "decide record does not parse as an approval decision with an id and processEpoch");
    }
    try {
      const control = this.#o.proxy.control();
      this.#resetDecidedOnBoot();
      const epoch = await this.#processEpoch(control);
      if (epoch === undefined || record.processEpoch !== epoch) {
        return projectdError("not-pending", "the proxy restarted; the held request was interrupted; wait for a new request");
      }
      const data = await control.get(`${APPROVALS_PENDING_DIR}/${record.id}.json`);
      const pending = data === undefined ? undefined : parsePendingApprovalRecord(data.toString("utf8").trim());
      if (pending === undefined || pending.id !== record.id || pending.processEpoch !== epoch) {
        return projectdError("not-pending", "the request is no longer pending (expired, cancelled, or already handled)");
      }
      if (this.#decided.has(record.id)) return projectdError("already-decided", "already decided");
      await control.put(`${APPROVALS_DECISIONS_DIR}/${record.id}.json`, `${JSON.stringify(record satisfies ApprovalDecisionRecord)}\n`);
      this.#decided.set(record.id, this.#now());
      await this.#expireDecisions(control);
      return { ok: true, decided: record.id };
    } catch (error) {
      return proxyFailure("decide", error);
    }
  }

  /** The runtime-wide write deny is lifted only while `denyId` is the proxy's current deny nonce. */
  async clearDeny(body: Readonly<Record<string, unknown>>): Promise<Reply> {
    const bad = fields(body, "clearDeny", ["denyId"]);
    if (bad) return bad;
    if (typeof body.denyId !== "string" || !HEX32.test(body.denyId)) return projectdError("bad-request", "clearDeny needs the deny id (32 hex)");
    try {
      const control = this.#o.proxy.control();
      this.#resetDecidedOnBoot();
      const epoch = await this.#processEpoch(control);
      if (epoch === undefined) return projectdError("proxy-down", "the proxy has no process epoch yet");
      const requestId = this.#randomHex(16);
      const name = `${APPROVAL_CONTROL_FILE_PREFIX}${requestId}.json`;
      const record = { v: 1, processEpoch: epoch, control: "clear-write-deny", denyId: body.denyId, issuedAt: new Date(this.#now()).toISOString() };
      await control.put(`${APPROVALS_DECISIONS_DIR}/${name}`, `${JSON.stringify(record)}\n`);
      // Only the control files this daemon wrote before, so the folder holds one.
      for (const old of this.#controlFiles.splice(0)) await control.remove(`${APPROVALS_DECISIONS_DIR}/${old}`).catch(() => undefined);
      this.#controlFiles.push(name);
      return { ok: true, requestId };
    } catch (error) {
      return proxyFailure("clearDeny", error);
    }
  }

  /** Audit window (NET-8): the dialer follows it (VM-DL-3) and the proxy gets the marker; kept across boots. */
  async audit(body: Readonly<Record<string, unknown>>): Promise<Reply> {
    const bad = fields(body, "audit", ["on", "durationMs"]);
    if (bad) return bad;
    const { on, durationMs } = body;
    if (typeof on !== "boolean") return projectdError("bad-request", "audit needs on: true or false");
    if (on && (typeof durationMs !== "number" || !Number.isInteger(durationMs) || durationMs <= 0 || durationMs > AUDIT_MAX_MS)) {
      return projectdError("bad-request", `audit on needs durationMs, a whole number 1-${AUDIT_MAX_MS}`);
    }
    if (!on && durationMs !== undefined) return projectdError("bad-request", "audit off takes no durationMs");
    const now = this.#now();
    this.#audit = on ? { enabledAt: new Date(now).toISOString(), expiresAtMs: now + (durationMs as number) } : undefined;
    await this.#o.proxyNet?.dialer?.setAudit(on ? (durationMs as number) : 0);
    const control = this.#o.proxy.pushControl();
    if (control !== undefined) {
      try {
        if (this.#audit !== undefined) await control.put(AUDIT_MARKER, this.#auditMarker(this.#audit));
        else await control.remove(AUDIT_MARKER);
      } catch (error) {
        return proxyFailure("audit", error);
      }
    }
    return { ok: true, active: on, ...(this.#audit ? { expiresAt: new Date(this.#audit.expiresAtMs).toISOString() } : {}) };
  }

  /** `logs proxy --verbose`: a named marker; kept across boots. */
  async verbose(body: Readonly<Record<string, unknown>>): Promise<Reply> {
    const bad = fields(body, "verbose", ["on", "name"]);
    if (bad) return bad;
    const { on, name } = body;
    if (typeof on !== "boolean" || typeof name !== "string" || !MARKER_NAME.test(name)) return projectdError("bad-request", "verbose needs on: true or false and a marker name");
    if (on) this.#verbose.add(name);
    else this.#verbose.delete(name);
    const control = this.#o.proxy.pushControl();
    if (control !== undefined) {
      try {
        if (on) await control.put(`${PROXY_VM_PATHS.verboseDir}/${name}`, "");
        else await control.remove(`${PROXY_VM_PATHS.verboseDir}/${name}`);
      } catch (error) {
        return proxyFailure("verbose", error);
      }
    }
    return { ok: true, active: on };
  }

  logs(body: Readonly<Record<string, unknown>>): Reply {
    const bad = fields(body, "logs", ["tail", "since", "match"]);
    if (bad) return bad;
    const { tail, since, match } = body;
    if (tail !== undefined && (typeof tail !== "number" || !Number.isInteger(tail) || tail < 1)) return projectdError("bad-request", "logs tail must be a whole number from 1");
    if (since !== undefined && (typeof since !== "string" || !Number.isFinite(Date.parse(since)))) return projectdError("bad-request", "logs since must be an ISO time");
    if (match !== undefined && (typeof match !== "string" || match.length > 256)) return projectdError("bad-request", "logs match must be text up to 256 characters");
    const query: EventLogQuery = { ...(tail === undefined ? {} : { tail }), ...(since === undefined ? {} : { since }), ...(match === undefined ? {} : { match }) };
    const read = readEventLogResult(this.#o.eventLogFile, query);
    const { lines } = read;
    let complete = read.complete;
    let bytes = lines.reduce((n, l) => n + Buffer.byteLength(l) + 4, 0);
    while (bytes > LOGS_MAX_BYTES && lines.length > 0) {
      bytes -= Buffer.byteLength(lines.shift() as string) + 4;
      complete = false;
    }
    // `complete`: every line the query names is here (a headless run's denial count needs that).
    return { ok: true, lines, complete };
  }

  async restart(): Promise<Reply> {
    try {
      await this.#o.proxy.restart("restart requested");
    } catch (error) {
      return proxyFailure("restart", error);
    }
    const status = this.#o.proxy.status();
    return { ok: true, bootId: status.bootId, controlGeneration: status.controlGeneration };
  }

  // ------------------------------------------------------------ helpers

  #auditMarker(audit: { enabledAt: string; expiresAtMs: number }): string {
    return `${JSON.stringify({ v: 1, enabledAt: audit.enabledAt, expiresAt: new Date(audit.expiresAtMs).toISOString(), sessionHint: "runfree-cli" })}\n`;
  }

  /** The proxy's process epoch, read strictly; undefined before the server wrote it. */
  async #processEpoch(control: ProxyControlClient): Promise<string | undefined> {
    const data = await control.get(`${APPROVALS_PENDING_DIR}/${APPROVALS_PROCESS_EPOCH_FILE}`);
    const epoch = data?.toString("utf8").trim();
    return epoch !== undefined && HEX64.test(epoch) ? epoch : undefined;
  }

  /** Decisions belong to one proxy boot: a fresh VM has none. */
  #resetDecidedOnBoot(): void {
    const boots = this.#o.proxy.status().boots;
    if (boots === this.#decidedBoot) return;
    this.#decidedBoot = boots;
    this.#decided = new Map();
    this.#controlFiles = [];
  }

  async #expireDecisions(control: ProxyControlClient): Promise<void> {
    const now = this.#now();
    for (const [id, at] of [...this.#decided]) {
      if (now - at <= DECISION_MAX_AGE_MS) continue;
      this.#decided.delete(id);
      await control.remove(`${APPROVALS_DECISIONS_DIR}/${id}.json`).catch(() => undefined);
    }
  }
}
