import { describe, expect, test } from "vitest";

import { createSessionAdmissionEligibility, type SessionAdmissionEligibility } from "./session-admission.ts";
import { sameProxySessionStableIdentity, sessionMayUseCredential, sessionMayUseMcpServers } from "./session-registry.ts";
import {
  isSessionFileEligible,
  mintSessionFileNonce,
  parseSessionFileV1,
  serializeSessionFileV1,
  sessionFilePath,
  SESSION_FILE_MAX_BYTES,
  type SessionFileV1,
} from "./session-file.ts";

const SESSION_KEY = "5".repeat(64);

const base: SessionFileV1 = {
  v: 1 as const,
  projectId: "abcdef012345",
  sessionKey: SESSION_KEY,
  sessionId: "rf-20260907-abc123",
  sessionIncarnation: "1".repeat(64),
  sourceIp: "172.30.194.20",
  containerId: "c".repeat(64),
  networkId: "e".repeat(64),
  selectedAgentImageId: `sha256:${"a".repeat(64)}`,
  sessionAgentGenerationDigest: `sha256:${"b".repeat(64)}`,
  controlPlaneGenerationDigest: `sha256:${"d".repeat(64)}`,
  admissionContractEpoch: 3,
  launchMode: "interactive",
  name: "claude",
  command: "claude",
  startedAt: "2026-09-07T07:00:00.000Z",
  nonce: "0".repeat(32),
  inspectedAt: "2026-09-07T07:00:03.090Z",
  aliveUntil: "2026-09-07T07:05:03.090Z",
};

function eligibilityForBase(overrides: Partial<{
  selectedAgentImageId: string;
  sessionAgentGenerationDigest: string;
}> = {}): SessionAdmissionEligibility {
  return createSessionAdmissionEligibility({
    projectId: base.projectId,
    controlPlaneGenerationDigest: base.controlPlaneGenerationDigest,
    admissionContractEpoch: base.admissionContractEpoch,
    agentInternalNetworkId: base.networkId,
    allowedSessionAgents: [{
      selectedAgentImageId: overrides.selectedAgentImageId ?? base.selectedAgentImageId,
      sessionAgentGenerationDigest: overrides.sessionAgentGenerationDigest ?? base.sessionAgentGenerationDigest,
    }],
  });
}

describe("session file contract", () => {
  test("round-trips a valid file", () => {
    expect(parseSessionFileV1(serializeSessionFileV1(base), SESSION_KEY)).toEqual(base);
  });

  test("refuses a file whose name does not match its embedded key", () => {
    expect(parseSessionFileV1(serializeSessionFileV1(base), "6".repeat(64))).toBeUndefined();
  });

  test("refuses aliveUntil more than the lease maximum after inspectedAt", () => {
    expect(parseSessionFileV1(
      serializeSessionFileV1({ ...base, aliveUntil: "2026-09-07T07:05:03.091Z" }),
      SESSION_KEY,
    )).toBeUndefined();
  });

  test("refuses aliveUntil not after inspectedAt, unknown keys, bad nonce, and oversize input", () => {
    expect(parseSessionFileV1(
      serializeSessionFileV1({ ...base, aliveUntil: base.inspectedAt }),
      SESSION_KEY,
    )).toBeUndefined();
    expect(parseSessionFileV1(serializeSessionFileV1(base).replace("}\n", ',"extra":1}\n'), SESSION_KEY)).toBeUndefined();
    expect(parseSessionFileV1(serializeSessionFileV1({ ...base, nonce: "zz" }), SESSION_KEY)).toBeUndefined();
    expect(parseSessionFileV1(" ".repeat(SESSION_FILE_MAX_BYTES + 1), SESSION_KEY)).toBeUndefined();
  });

  test("nonce is 32 lowercase hex and path is confined to the sessions dir", () => {
    expect(mintSessionFileNonce()).toMatch(/^[a-f0-9]{32}$/);
    expect(sessionFilePath(SESSION_KEY)).toBe(`/run/runfree-sessions/sessions/${SESSION_KEY}.json`);
    expect(() => sessionFilePath("../x")).toThrow();
    expect(() => sessionFilePath("sk-1")).toThrow();
    expect(() => sessionFilePath("a".repeat(63))).toThrow();
  });

  test("refuses an over-long name and a name containing a control character", () => {
    expect(parseSessionFileV1(serializeSessionFileV1({ ...base, name: "x".repeat(81) }), SESSION_KEY)).toBeUndefined();
    expect(parseSessionFileV1(serializeSessionFileV1({ ...base, name: "badname" }), SESSION_KEY)).toBeUndefined();
  });

  test("refuses a projectId, sessionId, or sessionIncarnation that violates the registry's field shape", () => {
    expect(parseSessionFileV1(serializeSessionFileV1({ ...base, projectId: "bad id!" }), SESSION_KEY)).toBeUndefined();
    expect(parseSessionFileV1(serializeSessionFileV1({ ...base, sessionId: "not-an-rf-id" }), SESSION_KEY)).toBeUndefined();
    expect(parseSessionFileV1(serializeSessionFileV1({ ...base, sessionIncarnation: "zz" }), SESSION_KEY)).toBeUndefined();
  });

  test("refuses a source IP with an out-of-range or non-canonical octet", () => {
    expect(parseSessionFileV1(serializeSessionFileV1({ ...base, sourceIp: "999.1.1.1" }), SESSION_KEY)).toBeUndefined();
    expect(parseSessionFileV1(serializeSessionFileV1({ ...base, sourceIp: "192.168.001.001" }), SESSION_KEY)).toBeUndefined();
  });

  test("refuses an admissionContractEpoch below the registry's minimum", () => {
    expect(parseSessionFileV1(serializeSessionFileV1({ ...base, admissionContractEpoch: 0 }), SESSION_KEY)).toBeUndefined();
  });

  test("requires an exact launchMode", () => {
    const { launchMode: _launchMode, ...missing } = base;
    expect(parseSessionFileV1(`${JSON.stringify(missing)}\n`, SESSION_KEY)).toBeUndefined();
    for (const launchMode of ["batch", "", "Headless", null, true, 1]) {
      expect(parseSessionFileV1(`${JSON.stringify({ ...base, launchMode })}\n`, SESSION_KEY)).toBeUndefined();
    }
    const headless = { ...base, launchMode: "headless" as const, credentials: [], mcpServers: [] };
    expect(parseSessionFileV1(serializeSessionFileV1(headless), SESSION_KEY)).toEqual(headless);
  });

  test("a headless file needs its exact credential selection; an interactive one cannot carry any", () => {
    const headless: SessionFileV1 = { ...base, launchMode: "headless", credentials: ["gemini", "github"], mcpServers: [] };
    expect(parseSessionFileV1(serializeSessionFileV1(headless), SESSION_KEY)).toEqual(headless);
    const parse = (value: unknown) => parseSessionFileV1(`${JSON.stringify(value)}\n`, SESSION_KEY);
    expect(parse({ ...base, launchMode: "headless" })).toBeUndefined();
    for (const credentials of [
      null, "github", "All", ["github", "gemini"], ["github", "github"], ["Git Hub"], [""], [1],
      Array.from({ length: 33 }, (_, index) => `c${String(index).padStart(2, "0")}`),
    ]) {
      expect(parse({ ...headless, credentials }), JSON.stringify(credentials)).toBeUndefined();
    }
    for (const credentials of [[], ["github"], "all"]) expect(parse({ ...base, credentials })).toBeUndefined();
  });

  test("the largest credential and MCP server selections fit the session file", () => {
    const credentials = Array.from({ length: 32 }, (_, index) => `c${String(index).padStart(2, "0")}${"x".repeat(61)}`);
    const mcpServers = Array.from({ length: 16 }, (_, index) => `s${String(index).padStart(2, "0")}${"x".repeat(125)}`);
    const file: SessionFileV1 = { ...base, launchMode: "headless", credentials, mcpServers, name: "n".repeat(64) };
    expect(Buffer.byteLength(serializeSessionFileV1(file))).toBeLessThan(SESSION_FILE_MAX_BYTES);
  });

  test("the credential selection is part of the stable identity and decides what a session may use", () => {
    const some: SessionFileV1 = { ...base, launchMode: "headless", credentials: ["github"], mcpServers: ["claude:user:github"] };
    const rewritten: SessionFileV1 = { ...some, nonce: "1".repeat(32) };
    expect(sameProxySessionStableIdentity(some, rewritten)).toBe(true);
    expect(sameProxySessionStableIdentity(some, { ...some, credentials: [] })).toBe(false);
    expect(sessionMayUseCredential(some, "github")).toBe(true);
    expect(sessionMayUseCredential(some, "gemini")).toBe(false);
    expect(sessionMayUseCredential(base, "gemini")).toBe(true);
    // An MCP login says "all" outright, and a credential named "all" is not that.
    const login: SessionFileV1 = { ...some, credentials: "all" };
    expect(parseSessionFileV1(serializeSessionFileV1(login), SESSION_KEY)).toEqual(login);
    expect(sessionMayUseCredential(login, "gemini")).toBe(true);
    expect(sessionMayUseCredential({ ...some, credentials: ["all"] }, "gemini")).toBe(false);
    expect(sameProxySessionStableIdentity(login, { ...some, credentials: ["all"] })).toBe(false);
    // Never open by accident: a headless session with no selection uses none.
    expect(sessionMayUseCredential({ launchMode: "headless" }, "github")).toBe(false);
  });

  test("a headless file needs its exact MCP server selection; an interactive one cannot carry any", () => {
    const headless: SessionFileV1 = { ...base, launchMode: "headless", credentials: [], mcpServers: ["claude:user:github", "claude:user:linear"] };
    expect(parseSessionFileV1(serializeSessionFileV1(headless), SESSION_KEY)).toEqual(headless);
    const parse = (value: unknown) => parseSessionFileV1(`${JSON.stringify(value)}\n`, SESSION_KEY);
    const { mcpServers: _mcpServers, ...missing } = headless;
    expect(parse(missing)).toBeUndefined();
    for (const mcpServers of [
      null, "claude:user:github", "All", ["b", "a"], ["a", "a"], ["two words"], [""], [1],
      Array.from({ length: 17 }, (_, index) => `s${String(index).padStart(2, "0")}`),
    ]) {
      expect(parse({ ...headless, mcpServers }), JSON.stringify(mcpServers)).toBeUndefined();
    }
    for (const mcpServers of [[], ["claude:user:github"], "all"]) expect(parse({ ...base, mcpServers })).toBeUndefined();
  });

  test("the MCP server selection is part of the stable identity and decides which endpoint a session may reach", () => {
    const some: SessionFileV1 = { ...base, launchMode: "headless", credentials: [], mcpServers: ["claude:user:github"] };
    expect(sameProxySessionStableIdentity(some, { ...some, mcpServers: [] })).toBe(false);
    // One selected server of a shared endpoint is enough.
    expect(sessionMayUseMcpServers(some, ["claude:user:github", "codex:user:github"])).toBe(true);
    expect(sessionMayUseMcpServers(some, ["codex:user:github"])).toBe(false);
    expect(sessionMayUseMcpServers(some, [])).toBe(false);
    expect(sessionMayUseMcpServers(base, ["codex:user:github"])).toBe(true);
    expect(sessionMayUseMcpServers({ ...some, mcpServers: "all" }, ["codex:user:github"])).toBe(true);
    expect(sessionMayUseMcpServers({ launchMode: "headless" }, ["claude:user:github"])).toBe(false);
  });

  test("a parser from before launchMode refuses a current file", () => {
    // The exact key set at 549828a0. That parser refuses any key outside it,
    // so a proxy that predates launchMode fails closed on a current file
    // rather than serving a headless session as an attended one.
    const PRE_LAUNCH_MODE_KEYS = [
      "v", "projectId", "sessionKey", "sessionId", "sessionIncarnation", "sourceIp", "containerId",
      "networkId", "selectedAgentImageId", "sessionAgentGenerationDigest", "controlPlaneGenerationDigest",
      "admissionContractEpoch", "name", "command", "agentCommand", "hostTty", "hostTermProgram",
      "startedAt", "nonce", "inspectedAt", "aliveUntil",
    ];
    expect(PRE_LAUNCH_MODE_KEYS).toHaveLength(21);
    for (const launchMode of ["interactive", "headless"] as const) {
      const keys = Object.keys(JSON.parse(serializeSessionFileV1({ ...base, launchMode, ...(launchMode === "headless" ? { credentials: [], mcpServers: [] } : {}) })));
      expect(keys.filter((key) => !PRE_LAUNCH_MODE_KEYS.includes(key))).toEqual(launchMode === "headless" ? ["launchMode", "credentials", "mcpServers"] : ["launchMode"]);
    }
  });

  test("a rewritten nonce keeps the stable session identity", () => {
    const rewritten: SessionFileV1 = { ...base, nonce: "1".repeat(32) };
    expect(sameProxySessionStableIdentity(base, rewritten)).toBe(true);
  });

  test("eligibility requires a matching agent generation digest", () => {
    const eligibility = eligibilityForBase();
    expect(isSessionFileEligible(base, eligibility)).toBe(true);
    const mismatched = eligibilityForBase({ sessionAgentGenerationDigest: `sha256:${"9".repeat(64)}` });
    expect(isSessionFileEligible(base, mismatched)).toBe(false);
  });
});
