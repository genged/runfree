import type * as Dns from "node:dns";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { afterAll, afterEach, beforeEach, describe, expect, test } from "vitest";

import {
  createResolvedHostLookup,
  DEFAULT_RESOLVED_HOSTS_PATH,
  type DnsLookupFunction,
  installResolvedHostLookup,
  readResolvedHostsFile,
  resolvedHostsPathFromEnv,
  writeResolvedHostsFile,
} from "./resolved-hosts.ts";

// The same module object installResolvedHostLookup mutates (it uses require).
const dns = createRequire(import.meta.url)("node:dns") as typeof Dns & Record<symbol, unknown>;
const INSTALLED = Symbol.for("runfree.resolved-host-lookup.installed");
const ORIGINAL_LOOKUP = dns.lookup;

const GEN = `sha256:${"c".repeat(64)}`;

type Outcome = {
  error: NodeJS.ErrnoException | null;
  address: string | Dns.LookupAddress[];
  family: number | undefined;
};

let tmp: string;
let snapshotPath: string;

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-resolved-gate-")));
  snapshotPath = path.join(tmp, "hosts.json");
});

afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

function call(lookup: DnsLookupFunction, host: string, options?: Dns.LookupOptions | number): Promise<Outcome> {
  return new Promise((resolve) => {
    const cb = (error: NodeJS.ErrnoException | null, address: string | Dns.LookupAddress[], family?: number) =>
      resolve({ error, address, family });
    if (options === undefined) lookup(host, cb);
    else lookup(host, options, cb);
  });
}

function recordingFallback(): { calls: unknown[][]; fn: DnsLookupFunction } {
  const calls: unknown[][] = [];
  const fn: DnsLookupFunction = (hostname, optionsOrCallback, callback) => {
    calls.push([hostname, optionsOrCallback]);
    callback?.(null, "192.0.2.99", 4);
  };
  return { calls, fn };
}

function expectNotFound(outcome: Outcome, hostname: string): void {
  expect(outcome.error).toBeInstanceOf(Error);
  expect(outcome.error?.message).toBe(`getaddrinfo ENOTFOUND ${hostname}`);
  expect(outcome.error).toMatchObject({ code: "ENOTFOUND", errno: -3008, syscall: "getaddrinfo", hostname });
  expect(outcome.address).toBe("");
  expect(outcome.family).toBe(0);
}

function writeRaw(text: string): void {
  fs.writeFileSync(snapshotPath, text);
}

describe("resolvedHostsPathFromEnv", () => {
  test.each([
    [{}, DEFAULT_RESOLVED_HOSTS_PATH],
    [{ PROXY_RESOLVED_HOSTS_PATH: "/x/hosts.json" }, "/x/hosts.json"],
  ])("%o -> %s", (env, expected) => {
    expect(resolvedHostsPathFromEnv(env)).toBe(expected);
  });

  test("default path is the supervisor snapshot path", () => {
    expect(DEFAULT_RESOLVED_HOSTS_PATH).toBe("/run/runfree-resolved-hosts.json");
  });
});

describe("writeResolvedHostsFile refusals and cleanup", () => {
  test.each([
    ["sha256:abc", "invalid resolved-host generation: sha256:abc"],
    ["", "invalid resolved-host generation: <empty>"],
    [`sha256:${"A".repeat(64)}`, `invalid resolved-host generation: sha256:${"A".repeat(64)}`],
  ])("generation %j is refused before any write", (generation, message) => {
    expect(() => writeResolvedHostsFile(snapshotPath, { generation, hosts: { "a.example": ["192.0.2.1"] } }))
      .toThrow(new Error(message));
    expect(fs.existsSync(snapshotPath)).toBe(false);
    expect(fs.readdirSync(tmp)).toEqual([]);
  });

  test("a failed rename removes the temp file", () => {
    fs.mkdirSync(snapshotPath);
    let caught: unknown;
    try {
      writeResolvedHostsFile(snapshotPath, { generation: GEN, hosts: { "a.example": ["192.0.2.1"] } });
    } catch (error) {
      caught = error;
    }
    expect(caught).toMatchObject({ code: "EISDIR" });
    expect(fs.readdirSync(tmp)).toEqual(["hosts.json"]);
    expect(fs.readdirSync(snapshotPath)).toEqual([]);
  });

  test("overwrite replaces the snapshot and leaves only the target", () => {
    writeResolvedHostsFile(snapshotPath, { generation: GEN, hosts: { "a.example": ["192.0.2.1"] } });
    const second = `sha256:${"d".repeat(64)}`;
    writeResolvedHostsFile(snapshotPath, { generation: second, hosts: { "b.example": ["198.51.100.2"] } });
    expect(readResolvedHostsFile(snapshotPath)).toEqual({
      schemaVersion: 1,
      generation: second,
      hosts: { "b.example": ["198.51.100.2"] },
      unresolvedHosts: [],
    });
    expect(fs.readdirSync(tmp)).toEqual(["hosts.json"]);
  });
});

describe("writeResolvedHostsFile normalization", () => {
  test("normalizes host keys, keeps only IPv4, drops blank keys", () => {
    writeResolvedHostsFile(snapshotPath, {
      generation: GEN,
      hosts: {
        "A.example.": ["203.0.113.2", "bogus", "2001:db8::1", "192.0.2.1"],
        "v6only.example": ["::1"],
        "  ": ["192.0.2.5"],
      },
      unresolvedHosts: [" V6Only.Example. ", " Z.Example. ", "  "],
    });
    const text = fs.readFileSync(snapshotPath, "utf8");
    expect(text.endsWith("\n")).toBe(true);
    expect(JSON.parse(text)).toEqual({
      schemaVersion: 1,
      generation: GEN,
      hosts: { "a.example": ["192.0.2.1", "203.0.113.2"] },
      unresolvedHosts: ["v6only.example", "z.example"],
    });
  });
});

describe("readResolvedHostsFile fails closed", () => {
  test("missing file reads as undefined", () => {
    expect(readResolvedHostsFile(path.join(tmp, "absent.json"))).toBeUndefined();
  });

  test.each([
    ["not json", "not json"],
    ["array", "[]"],
    ["null", "null"],
    ["schemaVersion 2", JSON.stringify({ schemaVersion: 2, generation: GEN, hosts: {}, unresolvedHosts: [] })],
    ["no generation", JSON.stringify({ schemaVersion: 1 })],
    ["non-string generation", JSON.stringify({ schemaVersion: 1, generation: 7, hosts: {} })],
    ["bad generation", JSON.stringify({ schemaVersion: 1, generation: "sha256:xyz", hosts: {} })],
  ])("%s reads as undefined", (_name, text) => {
    writeRaw(text);
    expect(readResolvedHostsFile(snapshotPath)).toBeUndefined();
  });

  test.each([
    ["string host value", { hosts: { "x.example": "198.51.100.1" } }, {}, []],
    ["mixed host array", { hosts: { "x.example": ["198.51.100.1", 5, "2001:db8::1"] } }, { "x.example": ["198.51.100.1"] }, []],
    ["hosts not an object", { hosts: [], unresolvedHosts: [3, "Y.example"] }, {}, ["y.example"]],
    ["unresolvedHosts not an array", { hosts: {}, unresolvedHosts: "y.example" }, {}, []],
    ["unnormalized key", { hosts: { "X.Example.": ["198.51.100.1"] } }, { "x.example": ["198.51.100.1"] }, []],
  ])("%s is filtered on read", (_name, fields, hosts, unresolvedHosts) => {
    writeRaw(JSON.stringify({ schemaVersion: 1, generation: GEN, ...fields }));
    expect(readResolvedHostsFile(snapshotPath)).toEqual({ schemaVersion: 1, generation: GEN, hosts, unresolvedHosts });
  });
});

describe("createResolvedHostLookup gate", () => {
  beforeEach(() => {
    writeResolvedHostsFile(snapshotPath, { generation: GEN, hosts: { "api.example": ["198.51.100.7"] } });
  });

  test.each(["API.Example.", "  api.example  "])("%j answers from the snapshot (two-argument form)", async (host) => {
    const fallback = recordingFallback();
    const lookup = createResolvedHostLookup({ path: snapshotPath, fallbackLookup: fallback.fn });
    await expect(call(lookup, host)).resolves.toEqual({ error: null, address: "198.51.100.7", family: 4 });
    expect(fallback.calls).toEqual([]);
  });

  test.each([
    ["6", 6],
    ["{family: 6}", { family: 6 }],
    ["{family: 6, all: true}", { family: 6, all: true }],
  ] as const)("IPv6 options %s are refused", async (_name, options) => {
    const fallback = recordingFallback();
    const lookup = createResolvedHostLookup({ path: snapshotPath, fallbackLookup: fallback.fn });
    expectNotFound(await call(lookup, "api.example", options as Dns.LookupOptions | number), "api.example");
    expect(fallback.calls).toEqual([]);
  });

  test.each([
    ["4", 4, "198.51.100.7", 4],
    ["{family: 0, all: true}", { family: 0, all: true }, [{ address: "198.51.100.7", family: 4 }], undefined],
  ] as const)("IPv4/any options %s answer from the snapshot", async (_name, options, address, family) => {
    const fallback = recordingFallback();
    const lookup = createResolvedHostLookup({ path: snapshotPath, fallbackLookup: fallback.fn });
    await expect(call(lookup, "api.example", options as Dns.LookupOptions | number)).resolves.toEqual({
      error: null,
      address,
      family,
    });
    expect(fallback.calls).toEqual([]);
  });

  test("localhost and IP literals pass through with the raw hostname and options", async () => {
    const fallback = recordingFallback();
    const lookup = createResolvedHostLookup({ path: snapshotPath, fallbackLookup: fallback.fn });
    const answers = [
      await call(lookup, "localhost"),
      await call(lookup, "LOCALHOST."),
      await call(lookup, "127.0.0.1", { family: 4 }),
      await call(lookup, "::1"),
    ];
    for (const answer of answers) expect(answer).toEqual({ error: null, address: "192.0.2.99", family: 4 });
    expect(fallback.calls).toEqual([
      ["localhost", {}],
      ["LOCALHOST.", {}],
      ["127.0.0.1", { family: 4 }],
      ["::1", {}],
    ]);
  });

  test("unknown host fails closed without the fallback", async () => {
    const fallback = recordingFallback();
    const lookup = createResolvedHostLookup({ path: snapshotPath, fallbackLookup: fallback.fn });
    expectNotFound(await call(lookup, "evil.example", {}), "evil.example");
    expect(fallback.calls).toEqual([]);
  });

  test.each([
    ["hit", "api.example", {}],
    ["miss", "evil.example", {}],
    ["IPv6 refusal", "api.example", { family: 6 }],
  ])("callback is never synchronous (%s)", async (_name, host, options) => {
    const lookup = createResolvedHostLookup({ path: snapshotPath, fallbackLookup: recordingFallback().fn });
    let returned = false;
    const seen = await new Promise<boolean>((resolve) => {
      lookup(host, options, () => resolve(returned));
      returned = true;
    });
    expect(seen).toBe(true);
  });

  test("missing callback throws", () => {
    const lookup = createResolvedHostLookup({ path: snapshotPath, fallbackLookup: recordingFallback().fn });
    expect(() => lookup("api.example", {})).toThrow(new Error("dns.lookup callback is required"));
  });

  test.each([
    ["missing", () => fs.rmSync(snapshotPath)],
    ["malformed", () => writeRaw("{not json")],
  ])("%s snapshot at lookup time fails closed", async (_name, damage) => {
    const fallback = recordingFallback();
    const lookup = createResolvedHostLookup({ path: snapshotPath, fallbackLookup: fallback.fn });
    damage();
    expectNotFound(await call(lookup, "api.example", {}), "api.example");
    expect(fallback.calls).toEqual([]);
  });

  test("IPv6 fails without waiting for the audit retry window", async () => {
    const auditPath = path.join(tmp, "audit.json");
    writeResolvedHostsFile(auditPath, { generation: GEN, hosts: {} });
    const lookup = createResolvedHostLookup({
      path: snapshotPath,
      auditPath,
      auditRetry: { totalMs: 1000, intervalMs: 20 },
      fallbackLookup: recordingFallback().fn,
    });
    const started = Date.now();
    expectNotFound(await call(lookup, "api.example", { family: 6 }), "api.example");
    expect(Date.now() - started).toBeLessThan(200);
  });

  test("default fallback answers an IP literal through the real resolver", async () => {
    const lookup = createResolvedHostLookup({ path: snapshotPath });
    await expect(call(lookup, "127.0.0.1", {})).resolves.toEqual({ error: null, address: "127.0.0.1", family: 4 });
  });
});

describe("installResolvedHostLookup", () => {
  const savedEnv = process.env.PROXY_RESOLVED_HOSTS_PATH;

  beforeEach(() => {
    writeResolvedHostsFile(snapshotPath, { generation: GEN, hosts: { "api.example": ["198.51.100.7"] } });
  });

  afterEach(() => {
    dns.lookup = ORIGINAL_LOOKUP;
    delete dns[INSTALLED];
    if (savedEnv === undefined) delete process.env.PROXY_RESOLVED_HOSTS_PATH;
    else process.env.PROXY_RESOLVED_HOSTS_PATH = savedEnv;
  });

  const globalLookup = () => dns.lookup as unknown as DnsLookupFunction;

  test("replaces node:dns lookup with the gate", async () => {
    installResolvedHostLookup({ path: snapshotPath });
    expect(dns.lookup).not.toBe(ORIGINAL_LOOKUP);
    expect(dns[INSTALLED]).toBe(true);
    await expect(call(globalLookup(), "api.example")).resolves.toEqual({
      error: null,
      address: "198.51.100.7",
      family: 4,
    });
    expectNotFound(await call(globalLookup(), "evil.example"), "evil.example");
    await expect(call(globalLookup(), "127.0.0.1")).resolves.toEqual({ error: null, address: "127.0.0.1", family: 4 });
  });

  test("a second install is a no-op and the first path still governs", async () => {
    installResolvedHostLookup({ path: snapshotPath });
    const installed = dns.lookup;
    const otherPath = path.join(tmp, "other.json");
    writeResolvedHostsFile(otherPath, { generation: GEN, hosts: { "other.example": ["203.0.113.4"] } });
    installResolvedHostLookup({ path: otherPath });
    expect(dns.lookup).toBe(installed);
    await expect(call(globalLookup(), "api.example")).resolves.toMatchObject({ address: "198.51.100.7" });
    expectNotFound(await call(globalLookup(), "other.example"), "other.example");
  });

  test("with no argument the path comes from PROXY_RESOLVED_HOSTS_PATH", async () => {
    process.env.PROXY_RESOLVED_HOSTS_PATH = snapshotPath;
    installResolvedHostLookup();
    await expect(call(globalLookup(), "api.example")).resolves.toMatchObject({ address: "198.51.100.7" });
  });
});

afterAll(() => {
  // Guard: the install tests must leave the process-global resolver untouched.
  expect(dns.lookup).toBe(ORIGINAL_LOOKUP);
  expect(dns[INSTALLED]).toBeUndefined();
});

test("node:dns lookup is restored after the install tests", () => {
  expect(dns.lookup).toBe(ORIGINAL_LOOKUP);
  expect(dns[INSTALLED]).toBeUndefined();
});
