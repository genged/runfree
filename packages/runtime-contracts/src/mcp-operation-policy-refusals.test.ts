import { createHash } from "node:crypto";

import { describe, expect, test } from "vitest";

import {
  effectiveMcpToolAction,
  McpOperationPolicyValidationError,
  mcpEndpointKey,
  mcpMostRestrictiveWriteAction,
  mcpOperationPolicyGeneration,
  validateMcpOperationPolicy,
  type LoadedMcpOperationServer,
} from "./mcp-operation-policy.ts";
import { DEFAULT_WRITE_ACTION, type WriteAction } from "./network-policy.ts";

const ID_RE_SOURCE = "^[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$";
const NAME_ISSUE = "must be a non-empty string up to 128 characters";

function server(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { id: "a", agent: "claude", name: "n", source: "user", host: "h.example.com", path: "/mcp", ...overrides };
}

function policyWith(...servers: unknown[]): Record<string, unknown> {
  return { schemaVersion: 1, servers };
}

function issuesOf(raw: unknown): string[] {
  let caught: unknown;
  try {
    validateMcpOperationPolicy(raw);
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(McpOperationPolicyValidationError);
  return (caught as McpOperationPolicyValidationError).issues;
}

function serverIssues(overrides: Record<string, unknown>): string[] {
  return issuesOf(policyWith(server(overrides)));
}

describe("B1 top-level policy shape", () => {
  test.each([
    ["null", null],
    ["array", []],
    ["string", "policy"],
  ])("refuses a non-object policy (%s)", (_label, raw) => {
    expect(issuesOf(raw)).toEqual(["policy must be a JSON object"]);
  });

  test.each([
    ["missing schemaVersion", { servers: [] }, ["schemaVersion must be 1"]],
    ["wrong schemaVersion and object servers", { schemaVersion: 2, servers: {} }, [
      "schemaVersion must be 1",
      "servers must be an array",
    ]],
    ["non-object server entries", { schemaVersion: 1, servers: [1, null] }, [
      "servers[0] must be an object",
      "servers[1] must be an object",
    ]],
  ])("collects top-level issues (%s)", (_label, raw, expected) => {
    expect(issuesOf(raw)).toEqual(expected);
  });

  test("error message lists each issue on its own line", () => {
    let caught: unknown;
    try {
      validateMcpOperationPolicy({ schemaVersion: 2, servers: {} });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(McpOperationPolicyValidationError);
    expect((caught as Error).name).toBe("McpOperationPolicyValidationError");
    expect((caught as Error).message).toBe(
      "invalid MCP operation policy:\n- schemaVersion must be 1\n- servers must be an array",
    );
  });
});

describe("B2 server fields", () => {
  test.each([
    ["unknown key", { extra: true }, ["servers[0].extra is not a known server policy field"]],
    ["id with leading dash", { id: "-x" }, [`servers[0].id must match ${ID_RE_SOURCE}`]],
    ["129-char id", { id: "a".repeat(129) }, [`servers[0].id must match ${ID_RE_SOURCE}`]],
    ["non-string id", { id: 7 }, [`servers[0].id must match ${ID_RE_SOURCE}`]],
    ["agent pi", { agent: "pi" }, ["servers[0].agent must be claude or codex"]],
    ["source global", { source: "global" }, ["servers[0].source must be user, local, or project"]],
  ])("refuses %s", (_label, overrides, expected) => {
    expect(serverIssues(overrides)).toEqual(expected);
  });

  test("accepts a 128-char id", () => {
    const id = "a".repeat(128);
    expect(validateMcpOperationPolicy(policyWith(server({ id }))).servers[0].id).toBe(id);
  });

  test("refuses a duplicate id across entries", () => {
    expect(issuesOf(policyWith(server(), server({ path: "/other" })))).toEqual(["servers[1].id duplicates a"]);
  });
});

describe("B3 server name", () => {
  test.each([
    ["blank", "  ", `servers[0].name ${NAME_ISSUE}`],
    ["129 chars", "n".repeat(129), `servers[0].name ${NAME_ISSUE}`],
    ["non-string", 5, `servers[0].name ${NAME_ISSUE}`],
    ["BEL control char", "a\u0007", "servers[0].name must not contain control characters"],
    ["DEL control char", "a\u007f", "servers[0].name must not contain control characters"],
  ])("refuses %s", (_label, name, expected) => {
    expect(serverIssues({ name })).toEqual([expected]);
  });

  test("accepts a 128-char name", () => {
    const name = "n".repeat(128);
    expect(validateMcpOperationPolicy(policyWith(server({ name }))).servers[0].name).toBe(name);
  });
});

describe("B4 server host", () => {
  test("refuses uppercase with both lowercase and normalized-host issues", () => {
    expect(serverIssues({ host: "MCP.example.com" })).toEqual([
      "servers[0].host must be stored lowercase",
      "servers[0].host must be stored as exact normalized hostname mcp.example.com",
    ]);
  });

  test("refuses surrounding whitespace with only the normalized-host issue", () => {
    expect(serverIssues({ host: " h.example.com" })).toEqual([
      "servers[0].host must be stored as exact normalized hostname h.example.com",
    ]);
  });

  test.each([
    ["mcp.example.com.", "must not end with a dot"],
    ["*.example.com", "wildcard"],
    ["bad host", "expected fully-qualified hostname"],
    ["bad host.example.com", "invalid hostname label: bad host"],
    ["", "empty value"],
  ])("refuses unnormalizable host %j with the normalizeHostname message", (host, fragment) => {
    const issues = serverIssues({ host });
    expect(issues).toHaveLength(1);
    expect(issues[0].startsWith(`servers[0].host ${host}: `)).toBe(true);
    expect(issues[0]).toContain(fragment);
  });

  test("refuses a non-string host", () => {
    expect(serverIssues({ host: 1 })).toEqual(["servers[0].host must be a string"]);
  });

  test("accepts a punycode host", () => {
    const host = "xn--bcher-kva.example";
    expect(validateMcpOperationPolicy(policyWith(server({ host }))).servers[0].host).toBe(host);
  });
});

describe("B5 server path", () => {
  test.each([
    ["mcp", "must start with /"],
    ["/mcp?x=1", "query or fragment"],
  ])("refuses unnormalizable path %j with the normalizePathPrefix message", (path, fragment) => {
    const issues = serverIssues({ path });
    expect(issues).toHaveLength(1);
    expect(issues[0].startsWith(`servers[0].path ${path}: `)).toBe(true);
    expect(issues[0]).toContain(fragment);
  });

  test("refuses a wildcard path", () => {
    expect(serverIssues({ path: "/mcp/*" })).toEqual(["servers[0].path must be an exact path without wildcards"]);
  });

  test("refuses a path that normalizes differently", () => {
    expect(serverIssues({ path: " /mcp " })).toEqual(["servers[0].path must be stored as exact normalized path /mcp"]);
  });

  test("refuses a non-string path", () => {
    expect(serverIssues({ path: ["/mcp"] })).toEqual(["servers[0].path must be a string"]);
  });

  test.each(["/", "/mcp/"])("accepts and stores %j verbatim", (path) => {
    const loaded = validateMcpOperationPolicy(policyWith(server({ path })));
    expect(loaded.servers[0].path).toBe(path);
    expect(loaded.raw.servers[0].path).toBe(path);
  });
});

describe("B6 defaultToolWriteAction", () => {
  test.each([null, "block", 1])("refuses %j", (value) => {
    expect(serverIssues({ defaultToolWriteAction: value })).toEqual([
      "servers[0].defaultToolWriteAction must be one of: allow, ask, deny",
    ]);
  });

  test("absent value stays absent in raw and loaded server", () => {
    const loaded = validateMcpOperationPolicy(policyWith(server()));
    expect(Object.hasOwn(loaded.raw.servers[0], "defaultToolWriteAction")).toBe(false);
    expect(Object.hasOwn(loaded.servers[0], "defaultToolWriteAction")).toBe(false);
  });
});

describe("B7 tools", () => {
  test.each([
    ["array", []],
    ["null", null],
  ])("refuses tools as %s", (_label, tools) => {
    expect(serverIssues({ tools })).toEqual(["servers[0].tools must be an object when present"]);
  });

  test.each([
    ["string rule", { t: "deny" }, "servers[0].tools.t must be an object"],
    ["unknown rule field", { t: { writeAction: "deny", note: 1 } },
      "servers[0].tools.t.note is not a known tool policy field (known: writeAction)"],
    ["bad writeAction", { t: { writeAction: "block" } }, "servers[0].tools.t.writeAction must be one of: allow, ask, deny"],
    ["empty tool name", { "": { writeAction: "deny" } }, `servers[0].tools. ${NAME_ISSUE}`],
    ["blank tool name", { "  ": { writeAction: "deny" } }, `servers[0].tools.   ${NAME_ISSUE}`],
    ["129-char tool name", { ["t".repeat(129)]: { writeAction: "deny" } }, `servers[0].tools.${"t".repeat(129)} ${NAME_ISSUE}`],
    ["control char tool name", { "a\n": { writeAction: "deny" } }, "servers[0].tools.a\n must not contain control characters"],
  ])("refuses %s", (_label, tools, expected) => {
    expect(serverIssues({ tools })).toEqual([expected]);
  });

  test("empty tools object loads as {} and is omitted from raw", () => {
    const loaded = validateMcpOperationPolicy(policyWith(server({ tools: {} })));
    expect(loaded.servers[0].tools).toEqual({});
    expect(Object.hasOwn(loaded.raw.servers[0], "tools")).toBe(false);
  });
});

describe("B8 issue collection", () => {
  test("collects every issue across servers in one throw and returns nothing", () => {
    let result: unknown;
    let caught: unknown;
    try {
      result = validateMcpOperationPolicy(policyWith(
        server({ extra: 1, agent: "pi" }),
        "nope",
        server({ id: "b", host: "MCP.example.com", path: "mcp", tools: { t: { writeAction: "block" } } }),
        server({ id: "c", defaultToolWriteAction: "block" }),
        server({ id: "b", name: "a\u0007" }),
      ));
    } catch (error) {
      caught = error;
    }
    expect(result).toBeUndefined();
    expect(caught).toBeInstanceOf(McpOperationPolicyValidationError);
    expect((caught as McpOperationPolicyValidationError).issues).toEqual([
      "servers[0].extra is not a known server policy field",
      "servers[0].agent must be claude or codex",
      "servers[1] must be an object",
      "servers[2].host must be stored lowercase",
      "servers[2].host must be stored as exact normalized hostname mcp.example.com",
      "servers[2].path mcp: pathPrefix must start with /",
      "servers[2].tools.t.writeAction must be one of: allow, ask, deny",
      "servers[3].defaultToolWriteAction must be one of: allow, ask, deny",
      "servers[4].id duplicates b",
      "servers[4].name must not contain control characters",
    ]);
  });
});

describe("B9 normalized output", () => {
  test("sorts tools by code-unit order in loaded servers and raw", () => {
    const loaded = validateMcpOperationPolicy(policyWith(server({
      tools: { b: { writeAction: "allow" }, a: { writeAction: "ask" }, B: { writeAction: "deny" } },
    })));
    expect(Object.keys(loaded.servers[0].tools)).toEqual(["B", "a", "b"]);
    expect(Object.keys(loaded.raw.servers[0].tools ?? {})).toEqual(["B", "a", "b"]);
  });

  test("generation ignores server and tool order but tracks writeAction changes", () => {
    const first = (action: WriteAction) => server({
      id: "a",
      tools: { x: { writeAction: action }, y: { writeAction: "ask" } },
    });
    const second = server({ id: "b", path: "/other", defaultToolWriteAction: "deny" });
    const reordered = server({ id: "a", tools: { y: { writeAction: "ask" }, x: { writeAction: "allow" } } });

    const base = validateMcpOperationPolicy(policyWith(first("allow"), second));
    const shuffled = validateMcpOperationPolicy(policyWith(second, reordered));
    const changed = validateMcpOperationPolicy(policyWith(first("deny"), second));

    expect(shuffled.generation).toBe(base.generation);
    expect(changed.generation).not.toBe(base.generation);
    expect(base.policyPath).toBe("<inline MCP operation policy>");
  });

  test("generation keeps input order for servers that share an id", () => {
    const loaded = validateMcpOperationPolicy(policyWith(server()));
    const first = loaded.servers[0];
    const twin: LoadedMcpOperationServer = { ...first, name: "other" };
    const entry = (name: string) => ({
      id: "a", agent: "claude", name, source: "user", host: "h.example.com", path: "/mcp",
    });
    const expected = (names: string[]) => `sha256:${createHash("sha256")
      .update(JSON.stringify({ schemaVersion: 1, servers: names.map(entry) }))
      .digest("hex")}`;
    expect(mcpOperationPolicyGeneration([first, twin])).toBe(expected(["n", "other"]));
    expect(mcpOperationPolicyGeneration([twin, first])).toBe(expected(["other", "n"]));
  });

  test("sorts overlaps by host then path and sorts serverIds", () => {
    const loaded = validateMcpOperationPolicy(policyWith(
      server({ id: "c", host: "z.example.com" }),
      server({ id: "a", host: "z.example.com" }),
      server({ id: "b", host: "z.example.com" }),
      server({ id: "e", host: "y.example.com", path: "/x" }),
      server({ id: "d", host: "y.example.com", path: "/x" }),
      server({ id: "g", host: "y.example.com", path: "/a" }),
      server({ id: "f", host: "y.example.com", path: "/a" }),
    ));
    expect(loaded.overlaps).toEqual([
      { host: "y.example.com", path: "/a", serverIds: ["f", "g"] },
      { host: "y.example.com", path: "/x", serverIds: ["d", "e"] },
      { host: "z.example.com", path: "/mcp", serverIds: ["a", "b", "c"] },
    ]);
  });
});

describe("B10 helpers", () => {
  test.each<[WriteAction[], WriteAction]>([
    [[], "allow"],
    [["allow", "ask"], "ask"],
    [["ask", "deny", "allow"], "deny"],
    [["allow"], "allow"],
  ])("mcpMostRestrictiveWriteAction(%j) is %s", (actions, expected) => {
    expect(mcpMostRestrictiveWriteAction(actions)).toBe(expected);
  });

  test("effectiveMcpToolAction prefers tool rule, then server default, then fallback", () => {
    const withDefault = { defaultToolWriteAction: "deny" as const, tools: { t: { writeAction: "allow" as const } } };
    const withoutDefault = { tools: { t: { writeAction: "allow" as const } } };
    expect(effectiveMcpToolAction(withDefault, "t", "ask")).toBe("allow");
    expect(effectiveMcpToolAction(withDefault, "other", "ask")).toBe("deny");
    expect(effectiveMcpToolAction(withoutDefault, "other", "allow")).toBe("allow");
    expect(effectiveMcpToolAction(withoutDefault, "other")).toBe(DEFAULT_WRITE_ACTION);
  });

  test("mcpEndpointKey joins host and path with NUL", () => {
    expect(mcpEndpointKey("h", "/p")).toBe("h\0/p");
  });
});
