import { describe, expect, test } from "vitest";

import {
  effectiveMcpToolAction,
  McpOperationPolicyValidationError,
  mcpOperationPolicyGeneration,
  validateMcpOperationPolicy,
} from "./mcp-operation-policy.ts";

describe("MCP operation policy contract", () => {
  test("validates exact MCP endpoints, tool rules, generation, and endpoint overlaps", () => {
    const loaded = validateMcpOperationPolicy({
      schemaVersion: 1,
      servers: [
        {
          id: "codex:posthog",
          agent: "codex",
          name: "posthog",
          source: "user",
          host: "mcp.posthog.com",
          path: "/mcp",
          defaultToolWriteAction: "ask",
          tools: {
            query: { writeAction: "allow" },
            deleteFeatureFlag: { writeAction: "deny" },
          },
        },
        {
          id: "claude:posthog",
          agent: "claude",
          name: "posthog",
          source: "local",
          host: "mcp.posthog.com",
          path: "/mcp",
          defaultToolWriteAction: "deny",
        },
      ],
    }, "/runtime/mcp-operation-policy.json");

    expect(loaded.generation).toMatch(/^sha256:[a-f0-9]{64}$/);
    expect(loaded.generation).toBe(mcpOperationPolicyGeneration(loaded.servers));
    expect(loaded.endpointMap.get("mcp.posthog.com\0/mcp")?.map((server) => server.id)).toEqual([
      "codex:posthog",
      "claude:posthog",
    ]);
    expect(loaded.overlaps).toEqual([
      {
        host: "mcp.posthog.com",
        path: "/mcp",
        serverIds: ["claude:posthog", "codex:posthog"],
      },
    ]);
    expect(effectiveMcpToolAction(loaded.servers[0], "query", "ask")).toBe("allow");
    expect(effectiveMcpToolAction(loaded.servers[0], "deleteFeatureFlag", "ask")).toBe("deny");
    expect(effectiveMcpToolAction(loaded.servers[0], "unknown", "ask")).toBe("ask");
  });

  test("rejects malformed server entries and unsafe tool names", () => {
    expect(() => validateMcpOperationPolicy({
      schemaVersion: 1,
      servers: [
        {
          id: "codex:bad",
          agent: "codex",
          name: "bad",
          source: "user",
          host: "MCP.POSTHOG.COM",
          path: "mcp",
          defaultToolWriteAction: "forever",
          tools: {
            "": { writeAction: "allow" },
          },
        },
        {
          id: "codex:bad",
          agent: "codex",
          name: "bad2",
          source: "project",
          host: "mcp.posthog.com",
          path: "/mcp",
        },
      ],
    })).toThrow(/invalid MCP operation policy/);
  });

  describe("__proto__ tool rules", () => {
    const policy = (tools: string) => JSON.parse(
      `{"schemaVersion":1,"servers":[{"id":"codex:x","agent":"codex","name":"x","source":"user","host":"mcp.example.com","path":"/mcp","defaultToolWriteAction":"allow","tools":${tools}}]}`,
    );
    const withProto = '{"__proto__":{"writeAction":"deny"},"alpha":{"writeAction":"ask"}}';

    test("preserves an own __proto__ rule on load and raw (AC1)", () => {
      const loaded = validateMcpOperationPolicy(policy(withProto));
      const rawTools = loaded.raw.servers[0].tools as Record<string, unknown>;
      for (const tools of [loaded.servers[0].tools as Record<string, unknown>, rawTools]) {
        const descriptor = Object.getOwnPropertyDescriptor(tools, "__proto__");
        expect(descriptor?.enumerable).toBe(true);
        expect(descriptor?.value).toEqual({ writeAction: "deny" });
        expect(Object.getPrototypeOf(tools)).toBe(Object.prototype);
      }
      const keys = Object.keys(loaded.servers[0].tools);
      expect(keys).toEqual(["__proto__", "alpha"]);
    });

    test("generation covers the __proto__ rule (AC2)", () => {
      const loaded = validateMcpOperationPolicy(policy(withProto));
      expect(loaded.generation).toBe(mcpOperationPolicyGeneration(loaded.servers));
      const without = validateMcpOperationPolicy(policy('{"alpha":{"writeAction":"ask"}}'));
      const asked = validateMcpOperationPolicy(
        policy('{"__proto__":{"writeAction":"ask"},"alpha":{"writeAction":"ask"}}'),
      );
      expect(loaded.generation).not.toBe(without.generation);
      expect(loaded.generation).not.toBe(asked.generation);
    });

    test("effectiveMcpToolAction only reads own rules (AC3)", () => {
      const loaded = validateMcpOperationPolicy(policy(withProto));
      expect(effectiveMcpToolAction(loaded.servers[0], "__proto__", "allow")).toBe("deny");

      const plain = validateMcpOperationPolicy(policy('{"alpha":{"writeAction":"ask"}}')).servers[0];
      for (const name of ["__proto__", "constructor", "toString"]) {
        expect(effectiveMcpToolAction(plain, name, "ask")).toBe("allow");
      }
      const inherited = Object.create({
        inheritedTool: { writeAction: "allow" },
        constructor: { writeAction: "allow" },
      });
      const server = { defaultToolWriteAction: "deny" as const, tools: inherited };
      expect(effectiveMcpToolAction(server, "inheritedTool", "ask")).toBe("deny");
      expect(effectiveMcpToolAction(server, "constructor", "ask")).toBe("deny");
      expect(effectiveMcpToolAction({ tools: inherited }, "inheritedTool", "ask")).toBe("ask");
    });

    test("still rejects an invalid __proto__ rule (AC4)", () => {
      expect(() => validateMcpOperationPolicy(policy('{"__proto__":{"writeAction":"forever"}}')))
        .toThrow(McpOperationPolicyValidationError);
    });
  });
});
