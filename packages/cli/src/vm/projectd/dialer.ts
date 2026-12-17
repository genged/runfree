// Host dialer core (VM runtime spec §11 VM-DL-1..4, SEC-5; plan WP2.5).
//
// The dialer makes every real upstream connection for the proxy VM. It runs
// as its own process (D28, `dialer-process.ts`); this module is the policy
// core, with every side effect injected so tests can prove what was NOT done.
//
//   proxy VM ─ dialer stream 9200 ─ projectd ─ unix socket ─▶ dialer ─▶ host:443
//
// Order for one CONNECT (each step refuses before the next side effect):
//   1. connection cap (512) ─ over → 503, before reading or DNS   VM-DL-4
//   2. bounded head: `CONNECT name:443 HTTP/1.x` + headers ─ else 400
//   3. name checks: exact lowercase name, no trailing dot, no IP
//      literal (IPv4 or IPv6), not `runfree.internal`, port 443
//   4. exact allowlist, or the audit window (any valid name, 443) ─ else 403
//      ── nothing above touches DNS (SEC-5) ──
//   5. resolve IPv4 only (cache, TTL ≤ 60 s, 5 s timeout)
//   6. re-check policy (it may have changed during the lookup), then check
//      EVERY answer: public IPv4, not one of this host's addresses ─ else 403
//      ── nothing above opens a socket (SEC-5) ──
//   7. connect to that exact checked address (no second lookup, so no DNS
//      rebinding window), 10 s timeout; re-check policy once connected
//
// Address checks run on every use, also for cached answers (VM-DL-1). A
// policy change cuts open connections to removed hosts (VM-DL-2); the audit
// window ends on a monotonic clock and cuts audited connections (VM-DL-3).

import net from "node:net";
import type { Duplex } from "node:stream";

import { normalizeHostname, isIpLiteralHostname } from "@runfree/runtime-contracts/network-policy";
import { isReservedRunfreeHostname } from "@runfree/runtime-contracts/host-services";

import { endThenDestroy } from "./relay.ts";

// ---------------------------------------------------------------- limits

export type DialerLimits = Readonly<{
  /** Concurrent connections per project, pending ones included (VM-DL-4). */
  maxConnections: number;
  connectTimeoutMs: number;
  dnsTimeoutMs: number;
  /** Time for the client to send its whole CONNECT head. */
  headTimeoutMs: number;
  /** CONNECT head size, request line and headers together. */
  maxHeadBytes: number;
  /** Most names kept in the DNS cache. */
  maxCacheEntries: number;
  /** After the upstream closes, how long the client may go without write progress before it is destroyed. */
  drainIdleMs: number;
}>;

export const DIALER_LIMITS: DialerLimits = Object.freeze({
  maxConnections: 512,
  connectTimeoutMs: 10_000,
  dnsTimeoutMs: 5_000,
  headTimeoutMs: 10_000,
  maxHeadBytes: 8_192,
  maxCacheEntries: 1_024,
  drainIdleMs: 5_000,
});

/** VM-DL-1: DNS answers are kept at most this long. */
export const DIALER_DNS_TTL_CAP_S = 60;
/** NET-8: an audit window lasts at most 8 h. */
export const DIALER_AUDIT_MAX_MS = 8 * 60 * 60 * 1000;
export const DIALER_PORT = 443;
/** Longest gap between audit end checks (a host sleep delays timers). */
export const DIALER_AUDIT_RECHECK_MS = 60_000;

// ---------------------------------------------------------------- addresses

// IANA IPv4 special-purpose blocks that are not globally reachable, plus
// multicast, class E and broadcast (same set as the proxy firewall's
// `classifyResolvedIpv4` and the CLI's MCP discovery check).
const BLOCKED_IPV4: ReadonlyArray<readonly [string, number, string]> = [
  ["0.0.0.0", 8, "current-network"],
  ["10.0.0.0", 8, "private"],
  ["100.64.0.0", 10, "carrier-grade-nat"],
  ["127.0.0.0", 8, "loopback"],
  ["169.254.0.0", 16, "link-local"],
  ["172.16.0.0", 12, "private"],
  ["192.0.0.0", 24, "ietf-protocol"],
  ["192.0.2.0", 24, "documentation"],
  ["192.31.196.0", 24, "as112"],
  ["192.52.193.0", 24, "amt"],
  ["192.88.99.0", 24, "6to4-relay"],
  ["192.168.0.0", 16, "private"],
  ["192.175.48.0", 24, "as112"],
  ["198.18.0.0", 15, "benchmarking"],
  ["198.51.100.0", 24, "documentation"],
  ["203.0.113.0", 24, "documentation"],
  ["224.0.0.0", 4, "multicast"],
  ["240.0.0.0", 4, "reserved"],
];
const BLOCK_LISTS = BLOCKED_IPV4.map(([base, bits, reason]) => {
  const list = new net.BlockList();
  list.addSubnet(base, bits, "ipv4");
  return [list, reason] as const;
});

/**
 * Why `ip` may not be dialled, or undefined when it may. IPv4 only, like the
 * shipped firewall: any IPv6 answer is refused (VM-DL-1).
 */
export function refusedAddressReason(ip: string, ownAddresses: ReadonlySet<string>): string | undefined {
  if (net.isIPv6(ip)) return "ipv6";
  // net.isIPv4 accepts only the dotted-quad form, so `BlockList` sees the same value.
  if (!net.isIPv4(ip)) return "invalid-ipv4";
  for (const [list, reason] of BLOCK_LISTS) if (list.check(ip, "ipv4")) return reason;
  if (ownAddresses.has(ip)) return "own-address";
  return undefined;
}

// ---------------------------------------------------------------- names

export type CheckedTarget = Readonly<{ ok: true; host: string }> | Readonly<{ ok: false; reason: string }>;

/**
 * The name checks (step 3), before any allowlist or DNS. `host` is the
 * authority's host part as the client sent it.
 */
export function checkTargetName(host: string, port: number): CheckedTarget {
  if (host.startsWith("[") || net.isIP(host) !== 0 || isIpLiteralHostname(host)) return { ok: false, reason: "ip-literal" };
  if (port !== DIALER_PORT) return { ok: false, reason: "port" };
  if (isReservedRunfreeHostname(host)) return { ok: false, reason: "reserved-name" };
  let normalized: string;
  try {
    normalized = normalizeHostname(host);
  } catch {
    return { ok: false, reason: "bad-name" };
  }
  // Exact names only: no case folding, no trailing dot, no whitespace.
  if (normalized !== host) return { ok: false, reason: "bad-name" };
  return { ok: true, host };
}

// ---------------------------------------------------------------- deps

export type DnsAnswer = Readonly<{ address: string; ttl: number }>;

export type DialerClock = Readonly<{
  /** Monotonic milliseconds (`performance.now()`); a wall-clock change does not move it. */
  now(): number;
  /** Wall-clock milliseconds (`Date.now()`). The monotonic clock stops during host sleep; this one does not. */
  wallNow(): number;
  setTimeout(fn: () => void, ms: number): { cancel(): void };
}>;

export type DialerDeps = Readonly<{
  /** IPv4 (A) lookup with TTLs, no /etc/hosts and no search domains. */
  resolve4(host: string): Promise<readonly DnsAnswer[]>;
  /** Opens a TCP connection to an address the dialer already checked. */
  connect(ip: string, port: number): net.Socket;
  /** This host's own IPv4 addresses, read on every use. */
  ownAddresses(): ReadonlySet<string>;
  clock: DialerClock;
}>;

export type DialerEvent =
  | Readonly<{ kind: "deny"; host?: string; reason: string; detail?: string }>
  | Readonly<{ kind: "allow" | "audit"; host: string; ip: string }>
  | Readonly<{ kind: "policy"; hosts: number; cut: number }>
  | Readonly<{ kind: "audit-start"; remainingMs: number }>
  | Readonly<{ kind: "audit-end"; cut: number }>;

export type DialerOptions = Readonly<{
  deps: DialerDeps;
  limits?: Partial<DialerLimits>;
  onEvent?(event: DialerEvent): void;
}>;

// ---------------------------------------------------------------- dialer

type Entry = {
  host?: string;
  audited: boolean;
  client: net.Socket;
  upstream?: net.Socket;
  cut: boolean;
};

type CacheEntry = { ips: readonly string[]; untilMs: number };

class Refusal extends Error {
  constructor(
    readonly status: 400 | 403 | 502 | 503,
    readonly reason: string,
    readonly host?: string,
    readonly detail?: string,
  ) {
    super(reason);
  }
}

const STATUS_TEXT = { 400: "Bad Request", 403: "Forbidden", 502: "Bad Gateway", 503: "Service Unavailable" } as const;
const REQUEST_LINE = /^CONNECT ([^\s]+) HTTP\/1\.[01]$/;

export class Dialer {
  readonly #deps: DialerDeps;
  readonly #limits: DialerLimits;
  readonly #onEvent: (event: DialerEvent) => void;
  readonly #open = new Set<Entry>();
  readonly #cache = new Map<string, CacheEntry>();
  #allowed: ReadonlySet<string> = new Set();
  #auditUntil = 0;
  #auditWallUntil = 0;
  #auditTimer: { cancel(): void } | undefined;
  #closed = false;

  constructor(options: DialerOptions) {
    this.#deps = options.deps;
    this.#limits = Object.freeze({ ...DIALER_LIMITS, ...options.limits });
    this.#onEvent = options.onEvent ?? (() => {});
  }

  /** Connections from accept to close, pending ones included. */
  get live(): number {
    return this.#open.size;
  }

  get allowed(): ReadonlySet<string> {
    return this.#allowed;
  }

  auditActive(): boolean {
    // Both clocks must be before their end: the monotonic one so a clock
    // change cannot extend the window, the wall one so a host sleep cannot.
    return this.#auditUntil > this.#deps.clock.now() && this.#auditWallUntil > this.#deps.clock.wallNow();
  }

  /**
   * Replaces the allowlist (exact hostnames, port 443) and cuts every open or
   * pending connection to a host no longer on it, before returning the count
   * (VM-DL-2). Audited connections stay until the window ends.
   */
  setAllowed(hosts: Iterable<string>): number {
    const next = new Set<string>();
    for (const host of hosts) {
      const checked = checkTargetName(host, DIALER_PORT);
      if (!checked.ok) {
        // Fail closed: never keep an older, wider list.
        this.setAllowed([]);
        throw new Error(`dialer allowlist entry ${JSON.stringify(host)} refused: ${checked.reason}`);
      }
      next.add(host);
    }
    this.#allowed = next;
    const cut = this.#cut((e) => !e.audited && e.host !== undefined && !next.has(e.host));
    this.#onEvent({ kind: "policy", hosts: next.size, cut });
    return cut;
  }

  /**
   * Starts (remainingMs > 0) or ends (0) the audit window. The host sends the
   * time left of the shared end time; the dialer keeps it on its monotonic
   * clock and also on the wall clock, so neither a clock change nor a host
   * sleep can extend it (VM-DL-3, NET-8). Ending
   * it cuts audited connections; returns the count.
   */
  setAudit(remainingMs: number): number {
    if (!Number.isFinite(remainingMs) || remainingMs < 0) throw new Error(`bad audit window ${remainingMs}`);
    this.#auditTimer?.cancel();
    this.#auditTimer = undefined;
    const ms = Math.min(remainingMs, DIALER_AUDIT_MAX_MS);
    if (ms <= 0) return this.#endAudit();
    this.#auditUntil = this.#deps.clock.now() + ms;
    this.#auditWallUntil = this.#deps.clock.wallNow() + ms;
    this.#scheduleAuditCheck();
    this.#onEvent({ kind: "audit-start", remainingMs: ms });
    return 0;
  }

  /** Cuts everything and refuses new connections. */
  close(): void {
    this.#closed = true;
    this.#auditTimer?.cancel();
    this.#auditUntil = 0;
    this.#cut(() => true);
  }

  /** Serves one client connection (one CONNECT). Never throws. */
  handle(client: net.Socket): void {
    client.on("error", () => {});
    if (this.#closed) {
      client.destroy();
      return;
    }
    if (this.#open.size >= this.#limits.maxConnections) {
      this.#refuse(client, new Refusal(503, "over-limit"));
      return;
    }
    const entry: Entry = { audited: false, client, cut: false };
    this.#open.add(entry);
    client.once("close", () => this.#forget(entry));
    void this.#serve(entry).catch((error: unknown) => {
      if (entry.cut) return;
      const refusal = error instanceof Refusal ? error : new Refusal(502, "internal", entry.host, String(error));
      this.#refuse(client, refusal);
      this.#forget(entry);
    });
  }

  async #serve(entry: Entry): Promise<void> {
    const { head, rest } = await this.#readHead(entry.client);
    const lines = head.split("\r\n");
    const match = REQUEST_LINE.exec(lines[0] ?? "");
    if (!match) throw new Refusal(400, "malformed");
    const authority = match[1];
    const colon = authority.lastIndexOf(":");
    const portText = colon === -1 ? "" : authority.slice(colon + 1);
    if (!/^[0-9]{1,5}$/.test(portText)) throw new Refusal(400, "malformed");
    const host = authority.slice(0, colon);
    const port = Number(portText);

    const checked = checkTargetName(host, port);
    if (!checked.ok) throw new Refusal(403, checked.reason, host);
    entry.host = host;
    if (this.#allowed.has(host)) entry.audited = false;
    else if (this.auditActive()) entry.audited = true;
    else throw new Refusal(403, "not-allowed", host);

    const ips = await this.#lookup(host);
    this.#assertStillAllowed(entry);
    const own = this.#deps.ownAddresses();
    if (ips.length === 0) throw new Refusal(502, "resolve-empty", host);
    for (const ip of ips) {
      const reason = refusedAddressReason(ip, own);
      if (reason !== undefined) throw new Refusal(403, "non-public", host, `${ip} ${reason}`);
    }
    const ip = ips[0];

    const upstream = await this.#connect(entry, ip);
    this.#assertStillAllowed(entry);
    this.#onEvent({ kind: entry.audited ? "audit" : "allow", host, ip });
    const client = entry.client;
    let upstreamFailed = false;
    upstream.on("error", () => {
      upstreamFailed = true;
    });
    client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    if (rest.length > 0) upstream.write(rest);
    client.pipe(upstream);
    upstream.pipe(client);
    client.once("close", () => upstream.destroy());
    // A clean upstream close may leave piped bytes queued for the client:
    // end it and let them go out. A failed upstream resets the client.
    upstream.once("close", () => {
      if (upstreamFailed) client.destroy();
      // The entry stays open, and cuttable, until the client closes.
      else endThenDestroy(client, this.#limits.drainIdleMs, (fn, ms) => this.#deps.clock.setTimeout(fn, ms));
    });
    client.resume();
  }

  /** Step 2: the bounded CONNECT head; extra bytes after it go upstream later. */
  #readHead(client: Duplex): Promise<{ head: string; rest: Buffer }> {
    return new Promise((resolve, reject) => {
      let buf = Buffer.alloc(0);
      const timer = this.#deps.clock.setTimeout(() => finish(new Refusal(400, "head-timeout")), this.#limits.headTimeoutMs);
      const finish = (result: Refusal | { head: string; rest: Buffer }) => {
        timer.cancel();
        client.off("data", onData);
        client.off("end", onEnd);
        client.off("close", onEnd);
        client.pause();
        if (result instanceof Refusal) reject(result);
        else resolve(result);
      };
      const onData = (chunk: Buffer) => {
        buf = Buffer.concat([buf, chunk]);
        const end = buf.indexOf("\r\n\r\n");
        if (end !== -1 && end + 4 <= this.#limits.maxHeadBytes) {
          finish({ head: buf.subarray(0, end).toString("latin1"), rest: buf.subarray(end + 4) });
        } else if (buf.length > this.#limits.maxHeadBytes || end !== -1) {
          finish(new Refusal(400, "head-too-large"));
        }
      };
      const onEnd = () => finish(new Refusal(400, "malformed"));
      client.on("data", onData);
      client.once("end", onEnd);
      client.once("close", onEnd);
    });
  }

  /** Step 5: cached IPv4 lookup; the cache is on the monotonic clock. */
  async #lookup(host: string): Promise<readonly string[]> {
    const now = this.#deps.clock.now();
    const hit = this.#cache.get(host);
    if (hit && hit.untilMs > now) return hit.ips;
    this.#cache.delete(host);
    let answers: readonly DnsAnswer[];
    try {
      answers = await this.#withTimeout(this.#deps.resolve4(host), this.#limits.dnsTimeoutMs, "dns-timeout");
    } catch (error) {
      throw new Refusal(502, error instanceof Refusal ? error.reason : "resolve-failed", host, error instanceof Error ? error.message : undefined);
    }
    const ips = answers.map((a) => a.address);
    const ttl = Math.min(DIALER_DNS_TTL_CAP_S, ...answers.map((a) => (Number.isFinite(a.ttl) ? Math.max(0, a.ttl) : 0)));
    if (ips.length > 0 && ttl > 0) {
      if (this.#cache.size >= this.#limits.maxCacheEntries) {
        const oldest = this.#cache.keys().next().value;
        if (oldest !== undefined) this.#cache.delete(oldest);
      }
      this.#cache.set(host, { ips, untilMs: this.#deps.clock.now() + ttl * 1000 });
    }
    return ips;
  }

  /** Step 7: connect to the checked address with a timeout. */
  #connect(entry: Entry, ip: string): Promise<net.Socket> {
    return new Promise((resolve, reject) => {
      const upstream = this.#deps.connect(ip, DIALER_PORT);
      entry.upstream = upstream;
      const timer = this.#deps.clock.setTimeout(() => {
        upstream.destroy();
        reject(new Refusal(502, "upstream-timeout", entry.host, ip));
      }, this.#limits.connectTimeoutMs);
      const onError = (error: Error) => {
        timer.cancel();
        reject(new Refusal(502, "upstream-failed", entry.host, `${ip}: ${error.message}`));
      };
      // A cut destroys the socket without an error.
      const onClose = () => {
        timer.cancel();
        reject(new Refusal(502, "upstream-closed", entry.host, ip));
      };
      upstream.once("connect", () => {
        timer.cancel();
        upstream.removeListener("error", onError);
        upstream.removeListener("close", onClose);
        resolve(upstream);
      });
      upstream.once("error", onError);
      upstream.once("close", onClose);
    });
  }

  #withTimeout<T>(promise: Promise<T>, ms: number, reason: string): Promise<T> {
    return new Promise((resolve, reject) => {
      const timer = this.#deps.clock.setTimeout(() => reject(new Refusal(502, reason)), ms);
      promise.then(
        (value) => {
          timer.cancel();
          resolve(value);
        },
        (error: unknown) => {
          timer.cancel();
          reject(error);
        },
      );
    });
  }

  /** The policy may change during any await: re-check before the next side effect. */
  #assertStillAllowed(entry: Entry): void {
    if (entry.cut) throw new Refusal(403, "cut", entry.host);
    const host = entry.host as string;
    const ok = entry.audited ? this.auditActive() : this.#allowed.has(host);
    if (!ok) throw new Refusal(403, entry.audited ? "audit-ended" : "not-allowed", host);
  }

  // Timers run on the monotonic clock, so after a host sleep the end timer
  // fires late. Re-check at least once a minute and end the window as soon as
  // either clock has passed its end.
  #scheduleAuditCheck(): void {
    const left = Math.min(this.#auditUntil - this.#deps.clock.now(), this.#auditWallUntil - this.#deps.clock.wallNow());
    if (left <= 0) {
      this.#endAudit();
      return;
    }
    this.#auditTimer = this.#deps.clock.setTimeout(() => this.#scheduleAuditCheck(), Math.min(left, DIALER_AUDIT_RECHECK_MS));
  }

  #endAudit(): number {
    this.#auditUntil = 0;
    this.#auditWallUntil = 0;
    this.#auditTimer?.cancel();
    this.#auditTimer = undefined;
    const cut = this.#cut((e) => e.audited);
    this.#onEvent({ kind: "audit-end", cut });
    return cut;
  }

  #cut(pred: (e: Entry) => boolean): number {
    let n = 0;
    for (const entry of [...this.#open]) {
      if (!pred(entry)) continue;
      entry.cut = true;
      entry.upstream?.destroy();
      entry.client.destroy();
      this.#forget(entry);
      n += 1;
    }
    return n;
  }

  #forget(entry: Entry): void {
    if (!this.#open.delete(entry)) return;
    entry.upstream?.destroy();
  }

  #refuse(client: Duplex, refusal: Refusal): void {
    this.#onEvent({ kind: "deny", host: refusal.host, reason: refusal.reason, detail: refusal.detail });
    if (client.destroyed) return;
    const body = `HTTP/1.1 ${refusal.status} ${STATUS_TEXT[refusal.status]}\r\nx-runfree-dialer: ${refusal.reason}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n`;
    client.end(body);
    client.resume();
    // Do not wait on a client that never reads.
    this.#deps.clock.setTimeout(() => client.destroy(), 1_000);
  }
}
