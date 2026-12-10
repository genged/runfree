import { describe, expect, test } from "vitest";

import { PolicyValidationError, validateNetworkPolicy } from "./network-policy.ts";

// Every refusal is checked as a typed PolicyValidationError with its exact
// issue list, so a dropped or reworded check fails here instead of loading a
// malformed policy.
function refusal(raw: unknown): PolicyValidationError {
  let caught: unknown;
  try {
    validateNetworkPolicy(raw);
  } catch (error) {
    caught = error;
  }
  expect(caught).toBeInstanceOf(PolicyValidationError);
  return caught as PolicyValidationError;
}

function issuesOf(raw: unknown): string[] {
  return refusal(raw).issues;
}

const GITHUB_LEGACY_CREDENTIALS = [
  { host: "api.github.com", header: "Authorization", scheme: "bearer" },
  { host: "raw.githubusercontent.com", header: "Authorization", scheme: "bearer" },
];

function legacyGitHubPolicy(extra: Record<string, unknown> = {}): unknown {
  return {
    hosts: ["api.github.com", "raw.githubusercontent.com"],
    tokens: {
      github: {
        description: "Read-only GitHub API token for rate limit and public metadata",
        ...extra,
        credentials: GITHUB_LEGACY_CREDENTIALS,
      },
    },
  };
}

function tokenPolicy(token: unknown, hosts: string[] = ["a.com"]): unknown {
  return { hosts, tokens: { t: token } };
}

function credentialPolicy(credential: Record<string, unknown>): unknown {
  return tokenPolicy({ description: "d", credentials: [{ host: "a.com", header: "Authorization", scheme: "bearer", ...credential }] });
}

function requestPolicy(rule: unknown, host = "a.com"): unknown {
  return { hosts: ["a.com"], requests: { [host]: rule } };
}

describe("B1 top-level shape", () => {
  test.each([
    ["null", null],
    ["an array", []],
    ["a string", "hosts"],
  ])("refuses %s as not a JSON object", (_name, raw) => {
    const error = refusal(raw);
    expect(error.issues).toEqual(["policy must be a JSON object"]);
    expect(error.message).toBe("invalid proxy policy:\n- policy must be a JSON object");
  });

  test.each([
    ["hosts as a string", { hosts: "a.com" }, ["hosts must be an array of hostnames"]],
    ["neither hosts nor domains", {}, ["hosts must be an array of hostnames"]],
    ["domains as a number", { domains: 3 }, ["legacy domains must be an array of hostnames"]],
  ])("refuses %s", (_name, raw, expected) => {
    expect(issuesOf(raw)).toEqual(expected);
  });

  test("stores the given policy path on the loaded policy", () => {
    expect(validateNetworkPolicy({ hosts: ["a.com"] }, "/p/.runfree/network-policy.json").policyPath)
      .toBe("/p/.runfree/network-policy.json");
  });
});

describe("B2 legacy domains", () => {
  test.each([
    ["a non-string array entry", { domains: [1] }, ["legacy domains contains a non-string hostname"]],
    ["a duplicate array entry", { domains: ["a.com", "a.com"] }, ["a.com appears more than once in legacy domains"]],
    ["a non-string group entry", { domains: { g: [1] } }, ["legacy domains.g contains a non-string hostname"]],
    ["one host in two groups", { domains: { g: ["a.com"], h: ["a.com"] } }, ['a.com appears in both "g" and "h"']],
    ["a non-object host value", { domains: { "a.com": 3 } }, ["legacy domains.a.com must be an object"]],
  ])("refuses %s", (_name, raw, expected) => {
    expect(issuesOf(raw)).toEqual(expected);
  });

  test("refuses a blank group name", () => {
    expect(issuesOf({ domains: { "  ": ["a.com"] } })).toContain("legacy domain group names must be non-empty");
  });

  test("reports the hostname helper's issue for a wildcard array entry", () => {
    const issues = issuesOf({ domains: ["*.a.com"] });
    expect(issues).toHaveLength(1);
    expect(issues[0]).toMatch(/^\*\.a\.com: /);
    expect(issues[0]).toContain("wildcard");
  });

  test.each([
    ["a group of hosts", { domains: { g: ["a.com"] } }],
    ["a host keyed object (value ignored)", { domains: { "a.com": {} } }],
  ])("loads %s as canonical hosts", (_name, raw) => {
    const loaded = validateNetworkPolicy(raw);
    expect(loaded.raw.hosts).toEqual(["a.com"]);
    expect(loaded.allowedHosts).toEqual(["a.com"]);
  });
});

describe("B3 tokens and credentials", () => {
  test.each([
    ["tokens as an array", { hosts: [], tokens: [] }, ["tokens must be an object when present"]],
    ["a non-object token", tokenPolicy(3), ["t: token policy must be an object"]],
    ["a missing description", tokenPolicy({ credentials: [] }), ["t: description must be a non-empty string"]],
    ["a non-boolean allowAnonymous", tokenPolicy({ description: "d", allowAnonymous: "y", credentials: [] }),
      ["t: allowAnonymous must be a boolean when present"]],
    ["credentials as an object", tokenPolicy({ description: "d", credentials: {} }), ["t: credentials must be an array"]],
    ["a non-object credential", tokenPolicy({ description: "d", credentials: [1] }), ["t.credentials[0] must be an object"]],
    ["a non-string credential host", credentialPolicy({ host: 1 }), ["t.credentials[0].host must be a string"]],
    ["an uppercase credential host", credentialPolicy({ host: "A.com" }),
      ["t.credentials[0].host must be stored lowercase", "t.credentials[0].host A.com is credentialed but not allowlisted"]],
    ["an invalid header", credentialPolicy({ header: "bad header" }), ["t.credentials[0].header must be a valid HTTP field name"]],
    ["a non-string pathPrefix", credentialPolicy({ pathPrefix: 3 }), ["t.credentials[0].pathPrefix must be a string"]],
    ["a non-normalized pathPrefix", credentialPolicy({ pathPrefix: " /x" }),
      ["t.credentials[0].pathPrefix must be stored as exact normalized path prefix /x"]],
  ])("refuses %s", (_name, raw, expected) => {
    expect(issuesOf(raw)).toEqual(expected);
  });

  test("reports the hostname helper's issue for an invalid credential host", () => {
    const issues = issuesOf(credentialPolicy({ host: "a b.com" }));
    expect(issues).toHaveLength(1);
    expect(issues[0]?.startsWith("t.credentials[0].host a b.com: ")).toBe(true);
    expect(issues[0]).toContain("invalid hostname label");
  });
});

describe("B4 request rules", () => {
  test.each([
    ["pathPrefixes as a string", { pathPrefixes: "/x" }, ["requests.a.com.pathPrefixes must be an array when present"]],
    ["a non-string pathPrefixes entry", { pathPrefixes: [1] }, ["requests.a.com.pathPrefixes[0] must be a string"]],
    ["non-array read and write path prefixes", { readPathPrefixes: 1, writePathPrefixes: {} },
      ["requests.a.com.readPathPrefixes must be an array when present", "requests.a.com.writePathPrefixes must be an array when present"]],
    ["non-string read and write path prefix entries", { readPathPrefixes: [1], writePathPrefixes: [2] },
      ["requests.a.com.readPathPrefixes[0] must be a string", "requests.a.com.writePathPrefixes[0] must be a string"]],
    ["a non-object graphql rule", { graphql: 3 }, ["requests.a.com.graphql must be an object when present"]],
    ["methods as a string", { methods: "GET" }, ["requests.a.com.methods must be an array when present"]],
  ])("refuses %s", (_name, rule, expected) => {
    expect(issuesOf(requestPolicy(rule))).toEqual(expected);
  });

  test("reports the hostname helper's issue for an invalid request key", () => {
    const issues = issuesOf(requestPolicy({ methods: ["GET"] }, "a b.com"));
    expect(issues).toHaveLength(1);
    expect(issues[0]?.startsWith("requests.a b.com: ")).toBe(true);
  });
});

describe("B5 legacy generated GitHub token", () => {
  test.each([
    ["defaults allowAnonymous to true", {}, true],
    ["keeps an explicit allowAnonymous false", { allowAnonymous: false }, false],
  ])("%s", (_name, extra, expected) => {
    expect(validateNetworkPolicy(legacyGitHubPolicy(extra)).tokens.github?.allowAnonymous).toBe(expected);
  });
});

describe("B6 issue collection order", () => {
  test.each([
    [
      "blank legacy group then a bad token",
      { domains: { "  ": ["a.com"] }, tokens: { T: {} } },
      [
        "legacy domain group names must be non-empty",
        "T: token names must match ^[a-z][a-z0-9_-]{0,63}$",
        "T: description must be a non-empty string",
        "T: credentials must be an array",
      ],
    ],
    [
      "token issues before request issues",
      { hosts: ["a.com"], tokens: { t: { description: "" } }, requests: { "a.com": { methods: "GET" } } },
      [
        "t: description must be a non-empty string",
        "t: credentials must be an array",
        "requests.a.com.methods must be an array when present",
      ],
    ],
  ])("collects %s in source order", (_name, raw, expected) => {
    expect(issuesOf(raw)).toEqual(expected);
  });
});

describe("B7 prototype keys from parsed JSON", () => {
  test.each([
    [
      "a top-level __proto__",
      '{"__proto__":{"x":1},"hosts":["a.com"]}',
      ["__proto__ is not a known policy field (known: hosts, domains, tokens, requests, writeApproval, hostServices)"],
    ],
    [
      "a __proto__ token name",
      '{"hosts":["a.com"],"tokens":{"__proto__":{"description":"d","credentials":[]}}}',
      ["__proto__: token names must match ^[a-z][a-z0-9_-]{0,63}$"],
    ],
  ])("refuses %s as an own key", (_name, json, expected) => {
    expect(issuesOf(JSON.parse(json))).toEqual(expected);
  });
});
