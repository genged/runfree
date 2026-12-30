import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import type { McpInventoryEntry } from "../runtime/mcp.ts";
import type { McpEnableInput } from "./admin-core.ts";

const seams = vi.hoisted(() => ({
  entries: [] as unknown[],
  configured: {} as Record<string, unknown>,
  saveMcpApproval: vi.fn(),
}));

vi.mock("../runtime/mcp.ts", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../runtime/mcp.ts")>()),
  mcpInventory: () => ({ entries: seams.entries }),
  saveMcpApproval: seams.saveMcpApproval,
}));

vi.mock("./admin-core.ts", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./admin-core.ts")>()),
  childEnv: () => ({}),
  loadTokenConfig: () => seams.configured,
  loadPolicy: () => ({ raw: { hosts: [] } }),
  projectRoot: () => "/nonexistent/runfree-project",
  stateDir: () => "/nonexistent/runfree-state",
}));

const { mcpEnableIntent, mcpExplainIntent } = await import("./mcp-admin.ts");

const credential = { host: "api.example.com", header: "authorization", scheme: "bearer" } as never;

function entry(overrides: Partial<McpInventoryEntry> & { bindings?: string[] } = {}): McpInventoryEntry {
  const { bindings = ["tok-a", "tok-b"], ...rest } = overrides;
  return {
    agent: "claude",
    auth: "static",
    decision: { status: "unapproved" },
    name: "srv",
    source: "project",
    target: "generated",
    transport: "http",
    endpoint: { host: "api.example.com", path: "/mcp" },
    descriptorDigest: "sha256:abc",
    tokenBindings: bindings.map((tokenName) => ({ tokenName, credential })),
    ...rest,
  };
}

const setSource = (name: string, env: string) => `runfree credential set-source ${name} --from-env ${env}`;
const ENABLE = "runfree mcp enable claude srv --source project";

function explain(e: McpInventoryEntry): string[] {
  seams.entries = [e];
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  mcpExplainIntent({ agent: "claude", server: "srv", source: "project", json: false });
  return log.mock.calls.map((call) => String(call[0]));
}

function enable(e: McpInventoryEntry, tokenSource: McpEnableInput["tokenSource"] = { kind: "none" }) {
  seams.entries = [e];
  return mcpEnableIntent({
    agent: "claude",
    server: "srv",
    source: "project",
    tokenSource,
    replaceSource: false,
    oauthHosts: [],
    discover: false,
    interactive: false,
  });
}

async function refusal(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    return (error as Error).message;
  }
  throw new Error("expected a refusal");
}

beforeEach(() => {
  seams.entries = [];
  seams.configured = {};
  seams.saveMcpApproval.mockReset().mockReturnValue({ digest: "sha256:abc" });
  vi.spyOn(console, "log").mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());

describe("mcp explain hints", () => {
  test.each(["unapproved", "changed"] as const)("multi-binding static %s lists each credential and no --from-env", (status) => {
    const lines = explain(entry({ decision: { status } }));
    expect(lines).toContain(`configure credential: ${setSource("tok-a", "TOK_A_TOKEN")}`);
    expect(lines).toContain(`configure credential: ${setSource("tok-b", "TOK_B_TOKEN")}`);
    expect(lines).toContain(`enable: ${ENABLE}`);
    expect(lines.filter((l) => l.startsWith("enable:")).join("\n")).not.toContain("--from-env");
  });

  test.each(["unapproved", "changed"] as const)("single-binding static %s keeps --from-env <ENV>", (status) => {
    const lines = explain(entry({ decision: { status }, bindings: ["tok-a"] }));
    expect(lines).toContain(`enable: ${ENABLE} --from-env <ENV>`);
    expect(lines.some((l) => l.startsWith("configure credential:"))).toBe(false);
  });

  test("static with no bindings prints a plain enable hint", () => {
    const lines = explain(entry({ bindings: [] }));
    expect(lines).toContain(`enable: ${ENABLE}`);
    expect(lines.some((l) => l.startsWith("configure credential:"))).toBe(false);
  });

  test.each(["oauth", "public"] as const)("non-static %s auth prints a plain enable hint", (auth) => {
    const lines = explain(entry({ auth, bindings: [] }));
    expect(lines).toContain(`enable: ${ENABLE}`);
    expect(lines.join("\n")).not.toContain("--from-env");
  });

  test("non-static auth ignores any bindings", () => {
    const lines = explain(entry({ auth: "oauth" }));
    expect(lines).toContain(`enable: ${ENABLE}`);
    expect(lines.some((l) => l.startsWith("configure credential:"))).toBe(false);
  });

  test("approved entries print no enable hint", () => {
    const lines = explain(entry({ decision: { status: "approved" } }));
    expect(lines.some((l) => l.startsWith("enable:"))).toBe(false);
  });

  test("env suggestion upper-cases and replaces unsafe characters", () => {
    const lines = explain(entry({ bindings: ["mcp-claude.a b", "x"] }));
    expect(lines).toContain(`configure credential: ${setSource("mcp-claude.a b", "MCP_CLAUDE_A_B_TOKEN")}`);
  });
});

describe("mcp enable multi-binding credential sources", () => {
  test("refuses with only the missing bindings and never asks for --from-*", async () => {
    seams.configured = { "tok-a": { kind: "env", env: "A" } };
    const message = await refusal(enable(entry()));
    expect(message).toBe([
      "static project MCP server has multiple credential bindings; configure each credential source explicitly:",
      setSource("tok-b", "TOK_B_TOKEN"),
    ].join("\n"));
    expect(message).not.toContain("tok-a");
    expect(message).not.toContain("require --from-env");
    expect(seams.saveMcpApproval).not.toHaveBeenCalled();
  });

  test("lists every binding when none is configured", async () => {
    const message = await refusal(enable(entry()));
    expect(message).toContain(setSource("tok-a", "TOK_A_TOKEN"));
    expect(message).toContain(setSource("tok-b", "TOK_B_TOKEN"));
    expect(message).not.toContain("require --from-env");
  });

  test("--from-env still refuses and lists all bindings, even configured ones", async () => {
    seams.configured = { "tok-a": { kind: "env", env: "A" }, "tok-b": { kind: "env", env: "B" } };
    const message = await refusal(enable(entry(), { kind: "env", env: "X" }));
    expect(message).toContain("configure each credential source explicitly");
    expect(message).toContain(setSource("tok-a", "TOK_A_TOKEN"));
    expect(message).toContain(setSource("tok-b", "TOK_B_TOKEN"));
    expect(seams.saveMcpApproval).not.toHaveBeenCalled();
  });

  test("succeeds without --from-* once every binding has a source", async () => {
    seams.configured = { "tok-a": { kind: "env", env: "A" }, "tok-b": { kind: "env", env: "B" } };
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    await expect(enable(entry())).resolves.toMatchObject({ applied: true });
    const lines = log.mock.calls.map((call) => String(call[0]));
    expect(lines.filter((l) => l.includes("credential source: keep"))).toHaveLength(2);
    expect(seams.saveMcpApproval).toHaveBeenCalledOnce();
  });
});

describe("mcp enable single-binding credential source", () => {
  test("still requires a --from-* flag when the source is missing", async () => {
    const message = await refusal(enable(entry({ bindings: ["tok-a"] })));
    expect(message).toBe("static project MCP credentials require --from-env, --from-1password, or --from-source");
    expect(seams.saveMcpApproval).not.toHaveBeenCalled();
  });

  test("zero bindings and no source also keeps the original path (nothing missing, succeeds)", async () => {
    await expect(enable(entry({ bindings: [] }))).resolves.toMatchObject({ applied: true });
  });
});
