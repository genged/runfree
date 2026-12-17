// Shared harness for the proxy server test files. A test file calls
// `installProxyServerTestFixture()` once at its top to register the per-test
// temp-dir and child/server cleanup hooks: a hook registered when this module
// loads would reach only the first file that imports it wherever files share
// one module cache. The tests are split across several files so their proxy
// subprocess spawns run on parallel workers.
//
// A proxy start costs about half a second, so a family of cases that send
// independent requests to identically configured proxies may share one:
// `sharedProxyFamily` below, which also states when sharing is sound.
import childProcess from "node:child_process";
import fs from "node:fs";
import type { ServerResponse } from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { afterAll, afterEach, beforeEach } from "vitest";

import {
  createSessionAdmissionEligibility,
  serializeSessionAdmissionEligibility,
} from "@runfree/runtime-contracts/session-admission";
import {
  serializeSessionFileV1,
  type SessionFileV1,
} from "@runfree/runtime-contracts/session-file";

import { proxyServerCommand, type ProxyServerCommand } from "../../../tests/support/prebuilt-entry.ts";
import {
  assertObserverActive,
  OBSERVE_LOG_ENV,
  type ObservedRead,
  readObservedReads,
  TEST_EXIT_WITH_STDIN_ENV,
  TEST_UMASK_ENV,
} from "./server-observe.test-harness.ts";

const repoRoot = path.resolve(new URL("../../..", import.meta.url).pathname);

// The temp dir of the running test. While a shared family sets itself up
// (`sharedProxyFamily`), it is that family's own temp dir.
export let tmp: string;
const children = new Set<childProcess.ChildProcess>();
export const servers = new Set<https.Server>();

// Who owns what `startProxy` and the upstream starters create: the running
// test (stopped by the per-test `afterEach`) or the shared family that is
// setting itself up (stopped when its suite ends).
type ResourceOwner = {
  children: Set<childProcess.ChildProcess>;
  servers: Set<https.Server>;
  // Spawn proxies that exit when this process goes away, however it goes.
  exitWithParent: boolean;
};
const perTestOwner: ResourceOwner = { children, servers, exitWithParent: false };
let currentOwner: ResourceOwner = perTestOwner;

// A shared family's proxy gets `TEST_EXIT_WITH_STDIN_ENV`: its stdin is a
// pipe only this process holds, so the pipe ends when this process exits or
// is killed, and the proxy exits with it (`server.test-entry.ts`). A per-test
// proxy never outlives its test; a shared one would otherwise outlive a
// worker that died before its `afterAll`.

// Output of a proxy from one point on (`RunningProxy.mark`).
export type ProxyOutputView = {
  output: () => string;
  waitForOutput: (pattern: string | RegExp, label?: string) => Promise<void>;
};

export type RunningProxy = {
  caCertPath: string;
  caKeyPath: string;
  // Present with `observe: true`: secret-dir and resolved-hosts reads so far.
  observedReads?: () => ObservedRead[];
  // A view of the output written from now on. A case on a shared proxy reads
  // and waits through its own mark, so a sibling's earlier output can neither
  // satisfy its waits nor break its "never logged" checks.
  mark: () => ProxyOutputView;
  output: () => string;
  policyPath: string;
  port: number;
  secretDir: string;
  // Present when the harness provisioned the default session-identity fixture.
  sessionRegistryDir?: string;
  stop: () => Promise<void>;
  verboseDir: string;
  waitForOutput: (pattern: string | RegExp, label?: string) => Promise<void>;
};

export type ProxyResponse = {
  body: string;
  headers: Record<string, string>;
  raw: string;
  statusCode: number;
};

const HOST_PROXY_ENV_KEYS = [
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "ALL_PROXY",
  "NO_PROXY",
  "http_proxy",
  "https_proxy",
  "all_proxy",
  "no_proxy",
] as const;

// Test-only self-signed pair for the local HTTPS upstream (127.0.0.1 and
// *.test SANs). Not a secret: excluded from the proxy build and trusted by
// nothing outside these tests. Allowlisted in .github/secret_scanning.yml.
const TEST_UPSTREAM_CERT = `-----BEGIN CERTIFICATE-----
MIIDsTCCApmgAwIBAgIUO+k0qSqcKuQLuiXidd08ZSoySYIwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJMTI3LjAuMC4xMB4XDTI2MDYyMjA3MDIxM1oXDTM2MDYx
OTA3MDIxM1owFDESMBAGA1UEAwwJMTI3LjAuMC4xMIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEA9VYOjFJ+oxqYo8SL0YEi3LoXh94Gd/xiBXtn+p96bX/D
o3FD+X0AWu765yjM3qN+TilPg/988nK41c2y86oeXfWZvkTFnwlx97qyxY9C2h18
sP7RZkGy11tibSkI3riQhGIo49VRHd6PHU3E2y2GZjklaB7c8g48FkJaYwVOvVvi
rpOirE4MnUNSVLBM43gDe1WW8SUBrshID39DMYdbDYgkyauIJWp6ojoOcAD7uqFr
z09zDU2SOP+D5RoVsE+MnnIrtYAWzlKpyqeuR8K0En2PrTBDY9oM22k9+4GGbu1S
2Zi1jtNy4VddVFoAdM4hz5oTJZUG3ybHhC/dnCj+uwIDAQABo4H6MIH3MB0GA1Ud
DgQWBBQV/GoZu9RJh0rCwcAwVUED1NCf7TAfBgNVHSMEGDAWgBQV/GoZu9RJh0rC
wcAwVUED1NCf7TAPBgNVHRMBAf8EBTADAQH/MIGjBgNVHREEgZswgZiHBH8AAAGC
EGJsb2NrZWQtZG5zLnRlc3SCE2RlbmllZC5leGFtcGxlLnRlc3SCGmFsbG93ZWQt
bGF0ZXIuZXhhbXBsZS50ZXN0gh51cGdyYWRlLWtlZXBhbGl2ZS5leGFtcGxlLnRl
c3SCFGF1ZGl0ZWQuZXhhbXBsZS50ZXN0ghdhdWRpdGVkLXdzLmV4YW1wbGUudGVz
dDANBgkqhkiG9w0BAQsFAAOCAQEAnZoNzVY6pFdmtqIPuNrCroFcKaBCbNz4jsT9
f65VMhqCBmWbHldpfSQlXRVbNwHe7yGtiKyBA2V0DtJemqplwmna6irElkMGlywi
pVmRbUNjRtSbBmnPYkRHoSRPTYUa54Zc82Iw6MGN29mcCAU4RhTI0XU55MBjA0qN
w9LwTPWVHIIDlPOCNtc3DHj7YDhTQ3mmT8XMuQYKy14kUI5o02p53cThDX2B9qxL
2jNLJq03Vyj7yXRuuuBv+epumslalkKS0Uoh6495ONf0sWrge38A4mnhuYUtGLmj
SsXJcxZgwwxzFgQZzvggPdx5pyxVNRLFKYKl/jDEMlLhkSST/w==
-----END CERTIFICATE-----
`;

const TEST_UPSTREAM_KEY = `-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQD1Vg6MUn6jGpij
xIvRgSLcuheH3gZ3/GIFe2f6n3ptf8OjcUP5fQBa7vrnKMzeo35OKU+D/3zycrjV
zbLzqh5d9Zm+RMWfCXH3urLFj0LaHXyw/tFmQbLXW2JtKQjeuJCEYijj1VEd3o8d
TcTbLYZmOSVoHtzyDjwWQlpjBU69W+Kuk6KsTgydQ1JUsEzjeAN7VZbxJQGuyEgP
f0Mxh1sNiCTJq4glanqiOg5wAPu6oWvPT3MNTZI4/4PlGhWwT4yeciu1gBbOUqnK
p65HwrQSfY+tMENj2gzbaT37gYZu7VLZmLWO03LhV11UWgB0ziHPmhMllQbfJseE
L92cKP67AgMBAAECggEAPVmWTL/KXDYn6ngZcLwGwESm4rqCSpnp1y4be+BKiLxU
63fFBEwefR7azlh1Fs2ypZAOCtemYqiOkSSdtfIaIuvqVNq0wobloYnl76JaGNob
1tT5/0S5mMII9Hw49B0aQoibahHrdXk0t6K9cgPJ4qEyuf1RyhQGMZjJKo7muFIX
GfO1VseFqjYvmtwoSBopZfx525MqlH8UmfZf65w3lHXhzw7ZumHkSjZxJTwlHoJ7
Q5Mr6IsnpiJ1GntWJq4iTh9aHuiOJEnpUQy1ZOfwSxOcYOQ19WdBmSJRgG6nfc0N
GFVLwhnS6nEA368SFSaqib8/oXjBNttEVTYkA4s6fQKBgQD/g349rqSkRUDN1Rnu
4h60DGkt3gDlBn3obWkNxbyKrm87lO2JSq8ztLvOSHWWAdMULvtm6MM9ggUjh6HO
fz9YGbxskwBShGDfcN8poAoejomayin8ffW4Z1sh5G7SXG2QUnPtbF6kqgnfMB+R
wPplACMSOMu2Y+DBg2udzWEeXwKBgQD1zZq6c7Op2HgU9z7nlqMKPzJEyX0xxieh
r0VgktGFI609swp6VR4xSJjq2NXFE3uQWh0+ECuCnJfOV/rnebn0pCznyJliSXWc
qSbWP4aUO/tmiwYbgnx1wCcXyl94+tVA7rfvbBtMcV27vSXnFHnyXgvU8v9V8HHc
Kct4ZhBFJQKBgAMSfa4YL3qaKpFPAqTQqzXXAFzA0pnuXg0xY5X6zq2MM2IwBDsm
Xrzsa2WrkV5gXz1a40L1gYN30MAAnX1yIjzY8l8L1XEojlGhdc12UyjS5eyqiZ6z
lQTGmV3q9ToqSlb15tbv+qNYOA4q8fY6r8gPHFzXuftTcBxjjCO1mHlZAoGBAIHX
kSNq2P4gThZtILp/FTLlfS1e7hYr4WWES3afN7RHy0yrVh6W9fL8sWJlFk8bYos3
Pvk423MMOxiR2wUJhRRY4SuzCGsl+M2/gLduKS4GnV9mktxXSl19GmlzyokCn0HE
mD8N8UGpJOV2Hh5574z65u8fSYfhEpRFM6ku6OtNAoGAJ3e1rzY7vglPuPc1qw4Q
/AWUOOMI16Oxg/rHqs6HItDzbcoYkwz+w/xL5+V8KXifwcQs0T8mfSFhUiSsyKd2
uv34B2gBz1xKF/M5FmyOIkhFsyjG1+URtU1pfpl8LwOoRGoBI0oWbFQTwjGRWuqq
2q8jzM9nunrH1LBgvdj/xzs=
-----END PRIVATE KEY-----
`;

// Source-IP session identity is mandatory, so every harness-spawned proxy gets
// one served session file for 127.0.0.1 (the address every harness client
// connects from) unless the caller manages identity env itself.
const HARNESS_UID = String(process.getuid?.() ?? 0);
export const HARNESS_PROJECT_ID = "0123456789ab";
export const HARNESS_SESSION_KEY = "a".repeat(64);
const HARNESS_DIGEST = `sha256:${"c".repeat(64)}`;

export function harnessSessionFile(overrides: Partial<SessionFileV1> = {}): SessionFileV1 {
  const inspectedAt = new Date(Date.now() - 1_000);
  return {
    v: 1,
    projectId: HARNESS_PROJECT_ID,
    sessionKey: HARNESS_SESSION_KEY,
    sessionId: "rf-20260805-aaaaaa",
    sessionIncarnation: "d".repeat(64),
    sourceIp: "127.0.0.1",
    containerId: "f".repeat(64),
    networkId: "2".repeat(64),
    selectedAgentImageId: HARNESS_DIGEST,
    sessionAgentGenerationDigest: HARNESS_DIGEST,
    controlPlaneGenerationDigest: HARNESS_DIGEST,
    admissionContractEpoch: 1,
    launchMode: "interactive",
    name: "harness",
    command: "codex",
    startedAt: new Date(Date.now() - 60_000).toISOString(),
    nonce: "3".repeat(32),
    inspectedAt: inspectedAt.toISOString(),
    // Comfortably longer than any single test, well under the five-minute
    // maximum the file validity rule clamps to.
    aliveUntil: new Date(inspectedAt.getTime() + 240_000).toISOString(),
    ...overrides,
  };
}

export function harnessSessionEligibility(): string {
  return serializeSessionAdmissionEligibility(createSessionAdmissionEligibility({
    projectId: HARNESS_PROJECT_ID,
    controlPlaneGenerationDigest: HARNESS_DIGEST,
    admissionContractEpoch: 1,
    agentInternalNetworkId: "2".repeat(64),
    allowedSessionAgents: [{
      sessionAgentGenerationDigest: HARNESS_DIGEST,
      selectedAgentImageId: HARNESS_DIGEST,
    }],
  }));
}

export function writeHarnessSessionFiles(registryDir: string, files: readonly SessionFileV1[]): void {
  fs.mkdirSync(path.join(registryDir, "sessions"), { recursive: true, mode: 0o755 });
  // Atomic like the host publisher: the proxy scans every 100 ms and reads a
  // torn eligibility file as "nothing is admitted".
  replaceFileAtomically(path.join(registryDir, "eligibility.json"), harnessSessionEligibility());
  for (const file of files) {
    replaceFileAtomically(
      path.join(registryDir, "sessions", `${file.sessionKey}.json`),
      serializeSessionFileV1(file),
    );
  }
}

function provisionHarnessSessionIdentity(
  stateDir: string,
  sessionFile: Partial<SessionFileV1> = {},
): { registryDir: string; env: NodeJS.ProcessEnv } {
  const registryDir = path.join(stateDir, "session-registry");
  fs.mkdirSync(registryDir, { recursive: true, mode: 0o755 });
  writeHarnessSessionFiles(registryDir, [harnessSessionFile(sessionFile)]);
  return {
    registryDir,
    env: {
      RUNFREE_PROJECT_ID: HARNESS_PROJECT_ID,
      RUNFREE_SESSION_IDENTITY_MODE: "source-ip-v1",
      RUNFREE_SESSION_ADMISSION_SOURCE: "files",
      RUNFREE_SESSION_REGISTRY_DIR: registryDir,
      RUNFREE_SESSION_REGISTRY_OWNER_UID: HARNESS_UID,
    },
  };
}

function proxyServerEnv(extraEnv: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  const env = { ...process.env, ...extraEnv };
  for (const key of HOST_PROXY_ENV_KEYS) {
    delete env[key];
  }
  return env;
}

export function writeJson(filePath: string, value: unknown): void {
  const policy = value !== null && typeof value === "object" && !Array.isArray(value) && "servers" in value
    ? {
      providers: Object.fromEntries(Object.entries((value as { servers: Record<string, unknown> }).servers)
        .map(([name, provider]) => [name, { kind: "mcp", ...(provider as Record<string, unknown>) }])),
    }
    : value;
  fs.writeFileSync(filePath, `${JSON.stringify(policy, null, 2)}\n`);
}

export function readJson<T = unknown>(filePath: string): T {
  return JSON.parse(fs.readFileSync(filePath, "utf8")) as T;
}

export function replaceJson(filePath: string, value: unknown): void {
  const tmpPath = `${filePath}.${process.pid}.tmp`;
  writeJson(tmpPath, value);
  fs.renameSync(tmpPath, filePath);
}

/**
 * Replaces a file the proxy process polls, the way the publisher does: a
 * sibling temp file renamed over the target. A plain writeFileSync truncates
 * first, and the proxy's 100ms session-admission poll can read the empty
 * selection in that window; the registry treats an unreadable selection as
 * "no sessions" and revokes every live grant and socket, which turned a valid
 * lease-only rollover into a 403 under load.
 */
export function replaceFileAtomically(filePath: string, contents: string): void {
  const tmpPath = `${filePath}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, contents);
  fs.renameSync(tmpPath, filePath);
}

// For a test that waits a write-approval hold out: the proxy's test seam for
// a hold shorter than the host's 5 s minimum. A test that decides a hold
// keeps the ordinary window, so a loaded host cannot time its decision out.
export const SHORT_WRITE_APPROVAL_HOLD_ENV = { PROXY_TEST_WRITE_APPROVAL_HOLD_MS: "1500" } as const;

// A hang backstop, not a budget: every caller waits for something that must
// happen, and a loaded host can take well past 8 s to start a proxy child.
export async function waitUntil(predicate: () => boolean, label: string, timeoutMs = 20_000): Promise<void> {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error(`timed out waiting for ${label}`);
}

async function stopChild(child: childProcess.ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  const exited = await Promise.race([
    new Promise<boolean>((resolve) => child.once("exit", () => resolve(true))),
    new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 2_000)),
  ]);
  if (!exited && child.exitCode === null && child.signalCode === null) {
    child.kill("SIGKILL");
  }
}

export async function unusedTcpPort(): Promise<number> {
  const server = net.createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("temporary server did not report a TCP port");
  }
  const port = address.port;
  await new Promise<void>((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  });
  return port;
}

export async function startProxy(options: {
  extraEnv?: NodeJS.ProcessEnv;
  // Load the test-only read observer (server-observe.test-harness.ts).
  observe?: boolean;
  policy: unknown;
  // Set false to spawn without any session-identity env (startup-refusal
  // tests). Callers that set RUNFREE_SESSION_IDENTITY_MODE in extraEnv manage
  // identity themselves and skip the default fixture automatically.
  provisionSession?: boolean;
  secretFiles?: Record<string, string>;
  // Overrides for the default served session file (for example a headless
  // launchMode). Ignored when the caller manages identity itself.
  sessionFile?: Partial<SessionFileV1>;
  stateDir?: string;
  umask?: number;
  // The proxy command to spawn instead of the compiled test build. Only for
  // the harness's own tests (a build without the observer).
  serverCommand?: ProxyServerCommand;
}): Promise<RunningProxy> {
  // Read before the first await: the owner is whoever called.
  const owner = currentOwner;
  const stateDir = options.stateDir ?? fs.mkdtempSync(path.join(tmp, "proxy-state-"));
  const policyPath = path.join(stateDir, "network-policy.json");
  const secretDir = path.join(stateDir, "secrets");
  const verboseDir = path.join(stateDir, "verbose");
  const caCertPath = path.join(stateDir, "ca", "public", "proxy-ca.crt");
  const caKeyPath = path.join(stateDir, "ca", "private", "proxy-ca.key");
  fs.mkdirSync(secretDir, { recursive: true });
  fs.mkdirSync(verboseDir, { recursive: true });
  writeJson(policyPath, options.policy);
  for (const [name, value] of Object.entries(options.secretFiles ?? {})) {
    fs.writeFileSync(path.join(secretDir, name), value);
  }
  const sessionIdentity = options.provisionSession !== false
    && options.extraEnv?.RUNFREE_SESSION_IDENTITY_MODE === undefined
    ? provisionHarnessSessionIdentity(stateDir, options.sessionFile)
    : undefined;

  const registryRoot = options.extraEnv?.RUNFREE_SESSION_REGISTRY_DIR ?? sessionIdentity?.registryDir;
  if (registryRoot && fs.existsSync(registryRoot)) {
    for (const directory of ["requests", "firewall", "request-proxy"]) {
      fs.mkdirSync(path.join(registryRoot, "ip-reuse", directory), { recursive: true, mode: 0o755 });
    }
  }
  let output = "";
  const observeLogPath = options.observe === true ? path.join(stateDir, "observed-reads.jsonl") : undefined;
  const serverCommand = options.serverCommand ?? proxyServerCommand();
  const child = childProcess.spawn(serverCommand.command, [...serverCommand.args], {
    cwd: repoRoot,
    env: proxyServerEnv({
      PORT: "0",
      PROXY_POLICY_PATH: policyPath,
      PROXY_SECRET_DIR: secretDir,
      PROXY_POLICY_WATCH_MS: "50",
      PROXY_VERBOSE_MARKER_DIR: verboseDir,
      CA_CERT: caCertPath,
      CA_KEY: caKeyPath,
      ...sessionIdentity?.env,
      RUNFREE_APPROVALS_PENDING_DIR: fs.mkdtempSync(path.join(tmp, "proxy-approvals-pending-")),
      RUNFREE_APPROVALS_DECISIONS_DIR: fs.mkdtempSync(path.join(tmp, "proxy-approvals-decisions-")),
      ...options.extraEnv,
      ...(observeLogPath === undefined ? {} : { [OBSERVE_LOG_ENV]: observeLogPath }),
      ...(options.umask === undefined ? {} : { [TEST_UMASK_ENV]: String(options.umask) }),
      ...(owner.exitWithParent ? { [TEST_EXIT_WITH_STDIN_ENV]: "1" } : {}),
    }),
    stdio: [owner.exitWithParent ? "pipe" : "ignore", "pipe", "pipe"],
  });
  owner.children.add(child);
  child.stdout?.setEncoding("utf8");
  child.stderr?.setEncoding("utf8");
  // Woken by each chunk the child writes, so a wait ends when the line it
  // waits for arrives, not at the next tick of a poll.
  const outputWaiters = new Set<() => void>();
  const appendOutput = (chunk: string): void => {
    output += chunk;
    for (const check of Array.from(outputWaiters)) check();
  };
  child.stdout?.on("data", appendOutput);
  child.stderr?.on("data", appendOutput);

  // The bound is the same hang backstop `waitUntil` uses. `from` is where the
  // searched output starts: 0, or a mark's offset.
  const waitForOutputFrom = (from: number, pattern: string | RegExp, label = String(pattern), timeoutMs = 20_000): Promise<void> => {
    const matched = (): boolean => {
      const searched = from === 0 ? output : output.slice(from);
      return typeof pattern === "string" ? searched.includes(pattern) : pattern.test(searched);
    };
    if (matched()) return Promise.resolve();
    return new Promise<void>((resolve, reject) => {
      const check = (): void => {
        if (!matched()) return;
        clearTimeout(timer);
        outputWaiters.delete(check);
        resolve();
      };
      const timer = setTimeout(() => {
        outputWaiters.delete(check);
        reject(new Error(`timed out waiting for ${label}\n${output}`));
      }, timeoutMs);
      outputWaiters.add(check);
    });
  };
  const waitForOutput = (pattern: string | RegExp, label?: string): Promise<void> => waitForOutputFrom(0, pattern, label);
  const mark = (): ProxyOutputView => {
    const from = output.length;
    return {
      output: () => output.slice(from),
      waitForOutput: (pattern, label) => waitForOutputFrom(from, pattern, label),
    };
  };

  await Promise.race([
    waitForOutput(/proxy: listening on :\d+/),
    new Promise<never>((_, reject) => {
      child.once("exit", (code, signal) => {
        reject(new Error(`proxy exited before listening: code=${code} signal=${signal}\n${output}`));
      });
    }),
  ]);
  const port = Number(/proxy: listening on :(\d+)/.exec(output)?.[1]);
  if (!Number.isInteger(port) || port < 1) {
    throw new Error(`proxy did not report a usable listen port\n${output}`);
  }
  if (observeLogPath !== undefined) {
    // No vacuous "no secret read" pass: a test that asked for the observer
    // fails here, before it can assert on reads, when the observer is absent.
    try {
      assertObserverActive(observeLogPath);
    } catch (error) {
      await stopChild(child);
      children.delete(child);
      throw error;
    }
  }

  return {
    caCertPath,
    caKeyPath,
    ...(observeLogPath !== undefined ? { observedReads: () => readObservedReads(observeLogPath) } : {}),
    mark,
    output: () => output,
    policyPath,
    port,
    secretDir,
    ...(sessionIdentity !== undefined ? { sessionRegistryDir: sessionIdentity.registryDir } : {}),
    stop: async () => {
      await stopChild(child);
      owner.children.delete(child);
    },
    verboseDir,
    waitForOutput,
  };
}

export function createUpstreamCertificate(dir: string, options: {
  commonName?: string;
  subjectAltName?: string;
} = {}): { certPath: string; keyPath: string } {
  const certPath = path.join(dir, "upstream.crt");
  const keyPath = path.join(dir, "upstream.key");
  if (options.commonName || options.subjectAltName) {
    const commonName = options.commonName ?? "127.0.0.1";
    const subjectAltName = options.subjectAltName ?? (commonName === "127.0.0.1" ? "IP:127.0.0.1" : `DNS:${commonName}`);
    childProcess.execFileSync("openssl", [
      "req",
      "-x509",
      // An EC key: generating it takes about 5 ms, an RSA-2048 key 80 ms or
      // more, and nothing here depends on the upstream's key type.
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:prime256v1",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-subj",
      `/CN=${commonName}`,
      "-days",
      "1",
      "-addext",
      `subjectAltName=${subjectAltName}`,
    ], { stdio: "ignore" });
    return { certPath, keyPath };
  }
  fs.writeFileSync(certPath, TEST_UPSTREAM_CERT);
  fs.writeFileSync(keyPath, TEST_UPSTREAM_KEY);
  return { certPath, keyPath };
}

export async function startHttpsUpstream(options: {
  commonName?: string;
  subjectAltName?: string;
} = {}): Promise<{
  acceptedConnections: () => number;
  certPath: string;
  keyPath: string;
  port: number;
  requests: Array<{ headers: Record<string, string | string[] | undefined>; url?: string }>;
  stop: () => Promise<void>;
}> {
  const { certPath, keyPath } = createUpstreamCertificate(tmp, options);
  const requests: Array<{ headers: Record<string, string | string[] | undefined>; url?: string }> = [];
  let acceptedConnections = 0;
  const server = https.createServer({
    cert: fs.readFileSync(certPath),
    key: fs.readFileSync(keyPath),
  }, (request, response) => {
    requests.push({ headers: request.headers, url: request.url });
    response.setHeader("content-type", "application/json");
    response.end(JSON.stringify({ ok: true, url: request.url }));
  });
  const owner = currentOwner;
  owner.servers.add(server);
  server.on("connection", () => {
    acceptedConnections += 1;
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("upstream server did not report a TCP port");
  }
  return {
    acceptedConnections: () => acceptedConnections,
    certPath,
    keyPath,
    port: address.port,
    requests,
    stop: async () => {
      await new Promise<void>((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
      });
      owner.servers.delete(server);
    },
  };
}

// An allowlisted upstream that opens a Server-Sent Events response, flushes one
// chunk immediately, then holds the connection open until the test releases it.
// A correctly streaming proxy delivers the first chunk to the client right away;
// a proxy that buffers the whole response (mockttp's beforeResponse behaviour)
// delivers nothing until the upstream ends, so a bounded read for the first
// chunk times out.
export async function startSseUpstream(): Promise<{
  certPath: string;
  finishAll: () => void;
  port: number;
  requests: Array<{ method?: string; url?: string }>;
  stop: () => Promise<void>;
}> {
  const { certPath, keyPath } = createUpstreamCertificate(tmp);
  const requests: Array<{ method?: string; url?: string }> = [];
  const open = new Set<ServerResponse>();
  const server = https.createServer({
    cert: fs.readFileSync(certPath),
    key: fs.readFileSync(keyPath),
  }, (request, response) => {
    requests.push({ method: request.method, url: request.url });
    response.statusCode = 200;
    response.setHeader("content-type", "text/event-stream");
    response.setHeader("cache-control", "no-cache");
    response.flushHeaders();
    response.write("data: first\n\n");
    open.add(response);
    response.once("close", () => open.delete(response));
  });
  const owner = currentOwner;
  owner.servers.add(server);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("upstream server did not report a TCP port");
  }
  return {
    certPath,
    finishAll: () => {
      for (const response of open) {
        response.write("data: last\n\n");
        response.end();
      }
      open.clear();
    },
    port: address.port,
    requests,
    stop: async () => {
      for (const response of open) {
        response.destroy();
      }
      open.clear();
      await new Promise<void>((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
      });
      owner.servers.delete(server);
    },
  };
}

export async function startMcpOAuthUpstream(options: {
  tokenContentType?: string | null;
  tokenResponseDelayMs?: number;
  tokenPaths?: string[];
  tokenResponseBody?: string;
} = {}): Promise<{
  port: number;
  requests: Array<{
    body: string;
    headers: Record<string, string | string[] | undefined>;
    method?: string;
    url?: string;
  }>;
  stop: () => Promise<void>;
}> {
  const { certPath, keyPath } = createUpstreamCertificate(tmp);
  const requests: Array<{
    body: string;
    headers: Record<string, string | string[] | undefined>;
    method?: string;
    url?: string;
  }> = [];
  const tokenPaths = new Set(options.tokenPaths ?? ["/oauth/token"]);
  const server = https.createServer({
    cert: fs.readFileSync(certPath),
    key: fs.readFileSync(keyPath),
  }, (request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      requests.push({ body, headers: request.headers, method: request.method, url: request.url });
      if (request.url === "/.well-known/oauth-authorization-server") {
        response.setHeader("content-type", "application/json");
        response.end(JSON.stringify({
          issuer: `https://${request.headers.host}`,
          token_endpoint: `https://${request.headers.host}/oauth/token`,
          registration_endpoint: `https://${request.headers.host}/oauth/register`,
        }));
        return;
      }
      if (request.url === "/oauth/register" && request.method === "POST") {
        response.setHeader("content-type", "application/json");
        response.end(JSON.stringify({
          client_id: "registered-client-id",
          client_secret: "real-registered-client-secret-1",
          registration_access_token: "real-registration-access-token-1",
          registration_client_uri: `https://${request.headers.host}/oauth/register/registered-client-id`,
        }));
        return;
      }
      if (request.url === "/oauth/register/registered-client-id") {
        response.setHeader("content-type", "application/json");
        response.end(JSON.stringify({ ok: request.headers.authorization === "Bearer real-registration-access-token-1" }));
        return;
      }
      if (request.url && tokenPaths.has(request.url) && request.method === "POST") {
        const writeTokenResponse = () => {
          if (options.tokenContentType !== null) {
            response.setHeader("content-type", options.tokenContentType ?? "application/json");
          }
          if (options.tokenResponseBody !== undefined) {
            response.end(options.tokenResponseBody);
            return;
          }
          const params = new URLSearchParams(body);
          if (params.get("grant_type") === "refresh_token") {
            response.end(JSON.stringify({
              access_token: "real-access-token-2",
              refresh_token: "real-refresh-token-2",
              expires_in: 3600,
              token_type: "Bearer",
            }));
            return;
          }
          response.end(JSON.stringify({
            access_token: "real-access-token-1",
            refresh_token: "real-refresh-token-1",
            id_token: "real-id-token-1",
            client_secret: "real-client-secret-1",
            registration_access_token: "real-registration-token-1",
            expires_in: 3600,
            token_type: "Bearer",
          }));
        };
        if (options.tokenResponseDelayMs && options.tokenResponseDelayMs > 0) {
          setTimeout(writeTokenResponse, options.tokenResponseDelayMs);
        } else {
          writeTokenResponse();
        }
        return;
      }
      if (request.url === "/mcp") {
        response.setHeader("content-type", "application/json");
        response.end(JSON.stringify({ ok: request.headers.authorization === "Bearer real-access-token-1" }));
        return;
      }
      response.setHeader("content-type", "application/json");
      response.statusCode = 404;
      response.end(JSON.stringify({ error: "not found" }));
    });
  });
  const owner = currentOwner;
  owner.servers.add(server);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("upstream server did not report a TCP port");
  }
  return {
    port: address.port,
    requests,
    stop: async () => {
      await new Promise<void>((resolve, reject) => {
        server.close((error) => error ? reject(error) : resolve());
      });
      owner.servers.delete(server);
    },
  };
}

export async function readUntil(socket: net.Socket | tls.TLSSocket, delimiter: string): Promise<Buffer> {
  const delimiterBuffer = Buffer.from(delimiter);
  let buffer = Buffer.alloc(0);
  return await new Promise((resolve, reject) => {
    const onData = (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.includes(delimiterBuffer)) {
        socket.off("data", onData);
        resolve(buffer);
      }
    };
    socket.on("data", onData);
    socket.once("error", reject);
    socket.once("end", () => reject(new Error(`socket ended before ${JSON.stringify(delimiter)}`)));
  });
}

// Resolve when `delimiter` arrives on the socket, or reject after `timeoutMs`.
// The timeout is the regression signal: a buffering proxy never delivers the
// first streamed chunk before the upstream ends, so this rejects instead of
// hanging for the whole test budget.
export async function readUntilWithTimeout(
  socket: net.Socket | tls.TLSSocket,
  delimiter: string,
  timeoutMs: number,
): Promise<Buffer> {
  const delimiterBuffer = Buffer.from(delimiter);
  let buffer = Buffer.alloc(0);
  return await new Promise((resolve, reject) => {
    const cleanup = () => {
      clearTimeout(timer);
      socket.off("data", onData);
      socket.off("error", onError);
    };
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`timed out after ${timeoutMs}ms before ${JSON.stringify(delimiter)}; received ${JSON.stringify(buffer.toString("utf8"))}`));
    }, timeoutMs);
    const onData = (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.includes(delimiterBuffer)) {
        cleanup();
        resolve(buffer);
      }
    };
    const onError = (error: Error) => {
      cleanup();
      reject(error);
    };
    socket.on("data", onData);
    socket.once("error", onError);
  });
}

export function parseHttpResponse(rawBuffer: Buffer): ProxyResponse {
  const raw = rawBuffer.toString("utf8");
  const [head, ...bodyParts] = raw.split("\r\n\r\n");
  const headerLines = head.split("\r\n").slice(1);
  const headers = Object.fromEntries(headerLines.flatMap((line) => {
    const separator = line.indexOf(":");
    if (separator === -1) return [];
    return [[line.slice(0, separator).toLowerCase(), line.slice(separator + 1).trim()]];
  }));
  const statusCode = Number(/^HTTP\/\S+\s+(\d+)/.exec(head)?.[1] ?? 0);
  return {
    body: bodyParts.join("\r\n\r\n"),
    headers,
    raw,
    statusCode,
  };
}

export function proxyRequestEvents(output: string): Array<Record<string, unknown>> {
  return output
    .split("\n")
    .filter((line) => line.startsWith("proxy-request: "))
    .map((line) => JSON.parse(line.slice("proxy-request: ".length)) as Record<string, unknown>);
}

export async function httpsViaProxy(options: {
  body?: string;
  headers?: Record<string, string>;
  method?: string;
  path: string;
  proxyPort: number;
  targetHost?: string;
  targetPort: number;
}): Promise<ProxyResponse> {
  const targetHost = options.targetHost ?? "127.0.0.1";
  const tunnel = await openConnectTunnel({
    authority: `${targetHost}:443`,
    proxyPort: options.proxyPort,
  });
  if (tunnel.head.statusCode !== 200) return tunnel.head;
  const socket = await tlsHandshakeOverTunnel(
    tunnel.socket,
    net.isIP(targetHost) === 0 ? targetHost : undefined,
  );
  const headerLines = Object.entries(options.headers ?? {})
    .map(([name, value]) => `${name}: ${value}`);
  const body = options.body ?? "";
  const method = options.method ?? "GET";
  socket.write([
    `${method} https://${targetHost}:${options.targetPort}${options.path} HTTP/1.1`,
    `Host: ${targetHost}:${options.targetPort}`,
    ...headerLines,
    ...(body === "" ? [] : [`Content-Length: ${Buffer.byteLength(body)}`]),
    "Connection: close",
    "",
    body,
  ].join("\r\n"));

  const chunks: Buffer[] = [];
  await new Promise<void>((resolve, reject) => {
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.once("end", () => resolve());
    socket.once("error", reject);
  });
  return parseHttpResponse(Buffer.concat(chunks));
}

// Absolute-form plain-HTTP proxy request (http:// origin) toward an allowlisted
// host. The proxy admits the host then denies the cleartext scheme.
export async function httpViaProxyPlain(options: {
  path: string;
  proxyPort: number;
  targetHost?: string;
  targetPort: number;
}): Promise<ProxyResponse> {
  const socket = net.connect({ host: "127.0.0.1", port: options.proxyPort });
  await new Promise<void>((resolve, reject) => {
    socket.once("connect", () => resolve());
    socket.once("error", reject);
  });
  const targetHost = options.targetHost ?? "127.0.0.1";
  socket.write([
    `GET http://${targetHost}:${options.targetPort}${options.path} HTTP/1.1`,
    `Host: ${targetHost}:${options.targetPort}`,
    "Connection: close",
    "",
    "",
  ].join("\r\n"));

  const chunks: Buffer[] = [];
  await new Promise<void>((resolve, reject) => {
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.once("end", () => resolve());
    socket.once("error", reject);
  });
  return parseHttpResponse(Buffer.concat(chunks));
}

export async function rawConnectViaProxy(options: {
  authority: string;
  proxyPort: number;
}): Promise<ProxyResponse> {
  const { socket, head } = await openConnectTunnel(options);
  socket.destroy();
  return head;
}

export async function openConnectTunnel(options: {
  authority: string;
  proxyPort: number;
}): Promise<{ socket: net.Socket; head: ProxyResponse }> {
  const socket = net.connect({ host: "127.0.0.1", port: options.proxyPort });
  await new Promise<void>((resolve, reject) => {
    socket.once("connect", () => resolve());
    socket.once("error", reject);
  });
  socket.on("error", () => {});
  socket.write([
    `CONNECT ${options.authority} HTTP/1.1`,
    `Host: ${options.authority}`,
    "",
    "",
  ].join("\r\n"));
  const raw = await readUntil(socket, "\r\n\r\n");
  return { socket, head: parseHttpResponse(raw) };
}

export async function tlsHandshakeOverTunnel(socket: net.Socket, servername?: string): Promise<tls.TLSSocket> {
  const tlsSocket = tls.connect({ socket, servername, rejectUnauthorized: false });
  await new Promise<void>((resolve, reject) => {
    tlsSocket.once("secureConnect", () => resolve());
    tlsSocket.once("error", reject);
  });
  return tlsSocket;
}

export async function httpsRequestOverTunnel(tlsSocket: tls.TLSSocket, options: {
  host: string;
  method?: string;
  path: string;
  targetPort?: number;
}): Promise<ProxyResponse> {
  const authority = options.targetPort === undefined ? options.host : `${options.host}:${options.targetPort}`;
  const requestTarget = options.targetPort === undefined ? options.path : `https://${authority}${options.path}`;
  tlsSocket.write([
    `${options.method ?? "GET"} ${requestTarget} HTTP/1.1`,
    `Host: ${authority}`,
    "Connection: close",
    "",
    "",
  ].join("\r\n"));
  const chunks: Buffer[] = [];
  await new Promise<void>((resolve, reject) => {
    tlsSocket.on("data", (chunk: Buffer) => chunks.push(chunk));
    tlsSocket.once("end", () => resolve());
    tlsSocket.once("close", () => resolve());
    tlsSocket.once("error", reject);
  });
  return parseHttpResponse(Buffer.concat(chunks));
}

// ---- Shared proxy families ----
//
// `sharedProxyFamily(name, { setup, finalCheck })` gives a family of cases one
// set of resources (a proxy, its temp dir, upstreams, and whatever `onStop`
// registers), created by the first case that calls `get()` and stopped when
// the suite that declared the family ends. The per-test `afterEach` never
// touches them.
//
// Sharing is sound only when every case would get the same answer from a
// fresh process: the cases start identical proxies, and none depends on, or
// changes, what the proxy keeps per process. That state includes the denial
// event limit (10 a minute for each host, reason and port), the denied-tunnel
// and host-service caps, write-approval grants and denies, OAuth handles, the
// session registry, and audit mode. A case about first use, a count, a cap or
// a limit keeps its own proxy. So does one case of every family, unchanged,
// so a failure that only a fresh process shows still shows.
//
// A case on a shared proxy:
// - takes `proxy.mark()` first and reads output only through it;
// - makes each negative check ("no dial", "no spool write") at once, after
//   its own refusal. That check can also catch what an earlier case caused
//   late, so its message must name the family.
// The wait that proves nothing happens later runs once, in `finalCheck`,
// after the family's last case. A failure there cannot name the case that
// caused it; the error says so and names the family.

type SharedFamilyScope = {
  // Runs when the family stops, after its proxies and upstreams.
  onStop: (stop: () => Promise<void> | void) => void;
  tmp: string;
};

export type SharedProxyFamily<T> = {
  // The family's resources. The first call creates them.
  get: () => Promise<T>;
};

type LiveFamily = {
  // The final check, once, then the stop. Never throws: a failed check goes
  // to `familyFailures`.
  finish: () => Promise<void>;
  // For the process exit hook: no awaiting there.
  killNow: () => void;
};
const liveFamilies = new Set<LiveFamily>();
// Failed final checks, thrown by the file's `afterAll`
// (`installProxyServerTestFixture`). A family's own hook does not throw:
// Vitest skips a suite's remaining `afterAll` hooks after one throws, and
// that would skip the other families' checks and stops.
const familyFailures: Error[] = [];
let exitHookInstalled = false;

function installExitHook(): void {
  if (exitHookInstalled) return;
  exitHookInstalled = true;
  // Reached only when a family's `afterAll` and the file's did not run.
  process.once("exit", () => {
    for (const family of Array.from(liveFamilies)) family.killNow();
  });
}

/**
 * Declares a shared family in the current suite (or file). Call it where the
 * suite's hooks are registered, not inside a test. The file must also call
 * `installProxyServerTestFixture()`: its `afterAll` reports a failed final check.
 */
export function sharedProxyFamily<T>(name: string, options: {
  // What must still hold after the family's last case; see the block comment.
  finalCheck?: (value: T) => Promise<void> | void;
  setup: (scope: SharedFamilyScope) => Promise<T>;
}): SharedProxyFamily<T> {
  const owner: ResourceOwner = { children: new Set(), servers: new Set(), exitWithParent: true };
  const stops: Array<() => Promise<void> | void> = [];
  let familyTmp: string | undefined;
  let created: Promise<T> | undefined;
  let finished: Promise<void> | undefined;

  const removeTmp = (): void => {
    if (familyTmp !== undefined) fs.rmSync(familyTmp, { recursive: true, force: true });
    familyTmp = undefined;
  };
  const stopAll = async (): Promise<void> => {
    for (const child of Array.from(owner.children)) {
      await stopChild(child);
      owner.children.delete(child);
    }
    for (const server of Array.from(owner.servers)) {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      owner.servers.delete(server);
    }
    for (const stop of stops.splice(0)) await stop();
    removeTmp();
  };
  const finishOnce = async (): Promise<void> => {
    try {
      // A failed setup already failed every case that asked for it.
      const value = await created?.catch(() => undefined);
      if (value !== undefined && options.finalCheck) await options.finalCheck(value);
    } catch (error) {
      familyFailures.push(new Error(
        `shared proxy family "${name}": the check after the family's last case failed. `
        + "The cases share one proxy, so this cannot name the case that caused it; "
        + `run the family's cases one at a time to find it.\n${error instanceof Error ? error.message : String(error)}`,
        { cause: error },
      ));
    }
    try {
      await stopAll();
    } catch (error) {
      familyFailures.push(new Error(`shared proxy family "${name}" did not stop cleanly`, { cause: error }));
    } finally {
      liveFamilies.delete(family);
    }
  };
  const family: LiveFamily = {
    finish: () => {
      finished ??= finishOnce();
      return finished;
    },
    killNow: () => {
      for (const child of owner.children) child.kill("SIGKILL");
      removeTmp();
    },
  };

  const create = async (): Promise<T> => {
    installExitHook();
    liveFamilies.add(family);
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-proxy-server-tests-shared-")));
    familyTmp = dir;
    // Tests in a file run one at a time, so nothing else starts a proxy or an
    // upstream while these two point at the family.
    const previousOwner = currentOwner;
    const previousTmp = tmp;
    currentOwner = owner;
    tmp = dir;
    try {
      return await options.setup({ onStop: (stop) => stops.push(stop), tmp: dir });
    } finally {
      currentOwner = previousOwner;
      tmp = previousTmp;
    }
  };

  // After the family's last case. The file's `afterAll` reports a failure.
  afterAll(async () => {
    if (created !== undefined) await family.finish();
  }, 30_000);

  return {
    get: () => {
      created ??= create();
      return created;
    },
  };
}

/** Registers the per-test temp dir and the child and server cleanup. Call once at the top of a test file. */
export function installProxyServerTestFixture(): void {
  // Its own variable: `tmp` names a shared family's dir while one sets up.
  let perTestTmp: string | undefined;
  beforeEach(() => {
    perTestTmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-proxy-server-tests-")));
    tmp = perTestTmp;
  });

  afterEach(async () => {
    for (const child of Array.from(children)) {
      await stopChild(child);
      children.delete(child);
    }
    for (const server of Array.from(servers)) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      servers.delete(server);
    }
    if (perTestTmp !== undefined) fs.rmSync(perTestTmp, { recursive: true, force: true });
    perTestTmp = undefined;
  });

  // Reports every failed family check of the file. Also the backstop: a
  // family finishes in the `afterAll` of the suite that declared it, and
  // whatever is still live when the file ends is finished here, so no proxy
  // outlives its file in a worker that goes on to run other files.
  afterAll(async () => {
    for (const family of Array.from(liveFamilies)) await family.finish();
    const failures = familyFailures.splice(0);
    if (failures.length === 1) throw failures[0];
    if (failures.length > 1) {
      throw new AggregateError(failures, failures.map((failure) => failure.message).join("\n\n"));
    }
  }, 60_000);
}
