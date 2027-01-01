import type { DesiredNetworkPolicyJson, DesiredServiceEntry } from "@runfree/runtime-contracts/desired-network-policy";
import { describe, expect, test } from "vitest";

import { planProjectPolicy } from "./project-policy-apply.ts";
import { parseProjectPolicyInput } from "./project-policy-input.ts";

const EMPTY: DesiredNetworkPolicyJson = { version: 2, hosts: [] };
const entry = (host: string, extra: Partial<DesiredServiceEntry["resolved"]> = {}): DesiredServiceEntry => ({
  revision: 1,
  definitionDigest: `sha256:${"a".repeat(64)}`,
  resolved: { hosts: [host], ...extra },
});

function plan(
  input: { hosts?: object; services?: object },
  options: { current?: DesiredNetworkPolicyJson; entries?: Record<string, DesiredServiceEntry>; local?: DesiredNetworkPolicyJson } = {},
) {
  return planProjectPolicy(
    options.current ?? EMPTY,
    options.local ?? EMPTY,
    parseProjectPolicyInput(JSON.stringify({ version: 1, hosts: {}, services: {}, ...input })),
    new Map(Object.entries(options.entries ?? {})),
  );
}

describe("policy apply input", () => {
  const parse = (value: unknown) => () => parseProjectPolicyInput(typeof value === "string" ? value : JSON.stringify(value));

  test.each([
    ["a forgotten services key", { version: 1, hosts: {} }, "services is required"],
    ["a forgotten hosts key", { version: 1, services: {} }, "hosts is required"],
    ["another version", { version: 2, hosts: {}, services: {} }, "version must be 1"],
    ["an unknown field", { version: 1, hosts: {}, services: {}, tokens: {} }, "unknown fields: tokens"],
    ["an unknown rule field", { version: 1, services: {}, hosts: { "a.example.com": { rules: { graphql: {} } } } }, "unknown fields: graphql"],
    ["an empty rule", { version: 1, services: {}, hosts: { "a.example.com": { rules: {} } } }, "sets no rule"],
    ["an empty method list", { version: 1, services: {}, hosts: { "a.example.com": { rules: { methods: [] } } } }, "at least one of"],
    ["a wildcard", { version: 1, services: {}, hosts: { "*.example.com": {} } }, "wildcard"],
    ["a reserved name", { version: 1, services: {}, hosts: { "db.runfree.internal": {} } }, "reserved"],
    ["one host in two spellings", { version: 1, services: {}, hosts: { "A.example.com": {}, "a.example.com": {} } }, "more than once"],
    ["a repeated key", '{"version":1,"hosts":{},"hosts":{},"services":{}}', "duplicate"],
  ])("refuses %s", (_name, value, message) => {
    expect(parse(value)).toThrow(message);
  });
});

describe("whole-layer policy plan", () => {
  test("removes what the file leaves out and reports it", () => {
    const current: DesiredNetworkPolicyJson = {
      version: 2,
      hosts: ["gone.example.com", "stay.example.com"],
      requests: { "gone.example.com": { methods: ["GET"] }, "stay.example.com": { methods: ["GET"] } },
      services: { github: entry("git.example.com") },
    };
    const result = plan({ hosts: { "stay.example.com": {} } }, { current });
    expect(result.policy).toEqual({ version: 2, hosts: ["stay.example.com"] });
    expect(result.services.removed).toEqual(["github"]);
    expect(result.hosts).toEqual({ added: [], removed: ["gone.example.com"], updated: ["stay.example.com"] });
  });

  test("keeps and reports what the file cannot state", () => {
    const current: DesiredNetworkPolicyJson = {
      version: 2,
      hosts: ["api.example.com"],
      requests: { "api.example.com": { methods: ["POST"], readPathPrefixes: ["/search"] } },
      tokens: { mine: { description: "mine", credentials: [{ host: "api.example.com", header: "Authorization", scheme: "bearer" }] } },
      writeApproval: "deny",
    };
    const result = plan({ hosts: { "api.example.com": { rules: { writeAction: "ask" } } } }, { current });
    expect(result.policy.requests).toEqual({ "api.example.com": { readPathPrefixes: ["/search"], writeAction: "ask" } });
    expect(result.policy.tokens).toEqual(current.tokens);
    expect(result.kept).toEqual({ hostServices: [], requestClassification: ["api.example.com"], tokens: ["mine"], writeApproval: "deny" });
    // Dropping the credential's host would strand it.
    expect(() => plan({}, { current })).toThrow("credential mine is sent to api.example.com");
  });

  test("refuses a direct rule that would replace a service's rule", () => {
    const entries = { api: entry("api.example.com", { requests: { "api.example.com": { gitPush: "write" } } }) };
    expect(() => plan({ services: { api: {} }, hosts: { "api.example.com": { rules: { writeAction: "allow" } } } }, { entries }))
      .toThrow("use services.api.hostRules.api.example.com");
    const set = plan({ services: { api: { hostRules: { "api.example.com": { gitPush: "deny" } } } } }, { entries });
    expect(set.policy.services?.api.selection?.hostRules).toEqual({ "api.example.com": { gitPush: "deny" } });
  });

  test("refuses a service host rule that the service cannot hold", () => {
    const entries = { api: entry("api.example.com", { requests: { "api.example.com": { methods: ["POST"] } } }) };
    const withRule = (host: string, rule: object) => () => plan({ services: { api: { hostRules: { [host]: rule } } } }, { entries });
    expect(withRule("other.example.com", { writeAction: "deny" })).toThrow("does not allow this host");
    expect(withRule("api.example.com", { gitPush: "deny" })).toThrow("no git handling");
    expect(withRule("api.example.com", { methods: ["GET"] })).toThrow("can only narrow");
  });

  test("warns when the checkout-local layer still allows what was removed", () => {
    const current: DesiredNetworkPolicyJson = { version: 2, hosts: ["a.example.com"], services: { api: entry("api.example.com") } };
    const local: DesiredNetworkPolicyJson = { version: 2, hosts: ["a.example.com"], services: { api: entry("api.example.com") } };
    const { warnings } = plan({}, { current, local });
    expect(warnings).toEqual([
      expect.stringContaining("service api is still enabled in the checkout-local policy"),
      expect.stringContaining("a.example.com is still allowed by the checkout-local policy"),
    ]);
  });

  test("the same file twice changes nothing", () => {
    const input = { services: { api: {} }, hosts: { "b.example.com": { rules: { methods: ["HEAD", "GET"] } }, "a.example.com": {} } };
    const entries = { api: entry("api.example.com") };
    const first = plan(input, { entries });
    const again = plan(input, { current: first.policy, entries });
    expect(first.changed).toBe(true);
    expect(again).toMatchObject({ changed: false, hosts: { added: [], removed: [], updated: [] }, services: { added: [], removed: [], updated: [] } });
  });
});
