import { describe, expect, test } from "vitest";

import {
  CREDENTIAL_PROTOCOLS,
  CREDENTIAL_SCHEMES,
  DEFAULT_WRITE_ACTION,
  HTTP_METHODS,
  PolicyValidationError,
  READ_ONLY_METHODS,
  TOKEN_NAME_PATTERN,
  assertTokenName,
  credentialProtocolList,
  credentialSchemeList,
  describeRequestRule,
  effectiveWriteAction,
  hostRulesCommand,
  httpMethodList,
  isCredentialProtocol,
  isCredentialScheme,
  isHttpMethod,
  isTokenName,
  shellQuoteToken,
  isIpLiteralHostname,
  validateNetworkPolicy,
  type HttpMethod,
} from "./network-policy.ts";

function validationIssues(raw: unknown): string[] {
  try {
    validateNetworkPolicy(raw);
  } catch (error) {
    if (error instanceof PolicyValidationError) return error.issues;
    throw error;
  }
  return [];
}

describe("network policy token and credential-scheme validation", () => {
  test("exports token-name validation helpers used across runtime boundaries", () => {
    expect(TOKEN_NAME_PATTERN.source).toBe("^[a-z][a-z0-9_-]{0,63}$");
    expect(isTokenName("github")).toBe(true);
    expect(isTokenName("github-token_1")).toBe(true);
    expect(isTokenName("GitHub")).toBe(false);
    expect(isTokenName("../github")).toBe(false);
    expect(() => assertTokenName("github")).not.toThrow();
    expect(() => assertTokenName("../github")).toThrow("invalid token name: ../github");
  });

  test("exports credential-scheme helpers used by CLI and proxy consumers", () => {
    expect(CREDENTIAL_SCHEMES).toEqual(["bearer", "raw", "basic"]);
    expect(credentialSchemeList()).toBe("bearer, raw, basic");
    expect(isCredentialScheme("bearer")).toBe(true);
    expect(isCredentialScheme("raw")).toBe(true);
    expect(isCredentialScheme("basic")).toBe(true);
    expect(isCredentialScheme("digest")).toBe(false);
    expect(CREDENTIAL_PROTOCOLS).toEqual(["git-http", "git-lfs"]);
    expect(credentialProtocolList()).toBe("git-http, git-lfs");
    expect(isCredentialProtocol("git-http")).toBe(true);
    expect(isCredentialProtocol("git-lfs")).toBe(true);
    expect(isCredentialProtocol("GIT-HTTP")).toBe(false);
  });

  test("exports HTTP method helpers mirroring the credential-scheme idiom", () => {
    expect(HTTP_METHODS).toEqual(["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]);
    expect(READ_ONLY_METHODS).toEqual(["GET", "HEAD", "OPTIONS"]);
    expect(httpMethodList()).toBe("GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE");
    expect(isHttpMethod("GET")).toBe(true);
    expect(isHttpMethod("DELETE")).toBe(true);
    expect(isHttpMethod("get")).toBe(false);
    expect(isHttpMethod("CONNECT")).toBe(false);
    expect(isHttpMethod("TRACE")).toBe(false);
    expect(isHttpMethod("FETCH")).toBe(false);
  });

  test("contract policy validation uses the shared token and scheme definitions", () => {
    expect(() => validateNetworkPolicy({
      hosts: ["api.example.com"],
      tokens: {
        "../bad": {
          description: "Bad token",
          credentials: [
            { host: "api.example.com", header: "Authorization", scheme: "digest" },
          ],
        },
      },
    })).toThrow(/token names must match \^\[a-z\]\[a-z0-9_-\]\{0,63\}\$/);
    expect(() => validateNetworkPolicy({
      hosts: ["api.example.com"],
      tokens: {
        good: {
          description: "Good token",
          credentials: [
            { host: "api.example.com", header: "Authorization", scheme: "digest" },
          ],
        },
      },
    })).toThrow(/scheme must be one of: bearer, raw, basic/);
  });
});

describe("request-shape policy validation", () => {
  test("accepts normalized request rules and exposes them on the loaded policy", () => {
    const loaded = validateNetworkPolicy({
      hosts: ["api.github.com", "github.com", "pypi.org"],
      tokens: {},
      requests: {
        "pypi.org": { methods: ["GET", "HEAD"] },
        "api.github.com": { methods: ["GET", "HEAD", "OPTIONS"], pathPrefixes: ["/repos/"] },
        "github.com": { gitPush: "deny" },
      },
    });

    expect(loaded.requests).toEqual({
      "pypi.org": { methods: ["GET", "HEAD"] },
      "api.github.com": { methods: ["GET", "HEAD", "OPTIONS"], pathPrefixes: ["/repos/"] },
      "github.com": { gitPush: "deny" },
    });
    expect(loaded.raw.requests).toEqual(loaded.requests);
  });

  test("policies without requests expose allow-all shape semantics and omit the key", () => {
    const loaded = validateNetworkPolicy({ hosts: ["api.github.com"], tokens: {} });
    expect(loaded.requests).toEqual({});
    expect(loaded.raw.requests).toBeUndefined();
  });

  test("migrates legacy domains input to canonical hosts output", () => {
    const loaded = validateNetworkPolicy({ domains: ["api.github.com"], tokens: {} });

    expect(loaded.raw).toEqual({ hosts: ["api.github.com"], tokens: {} });
    expect(loaded.allowedHosts).toEqual(["api.github.com"]);
  });

  test("rejects ambiguous hosts plus legacy domains input", () => {
    expect(validationIssues({ hosts: ["api.github.com"], domains: ["raw.githubusercontent.com"], tokens: {} }))
      .toContain("policy must not define both hosts and legacy domains");
  });

  test("names a duplicate host inside one legacy domain group as a repeat, not a group collision", () => {
    const issues = validationIssues({ domains: { g: ["a.com", "a.com"] } });
    expect(issues).toEqual(["a.com appears more than once in legacy domains.g"]);
    expect(issues.some((issue) => /appears in both/.test(issue))).toBe(false);
  });

  test("names a normalized duplicate host inside one legacy domain group as a repeat", () => {
    expect(validationIssues({ domains: { g: ["a.com", "A.com"] } })).toEqual([
      "A.com must be stored lowercase",
      "A.com must be stored as exact normalized hostname a.com",
      "a.com appears more than once in legacy domains.g",
    ]);
  });

  test("refuses a trailing-dot host in a legacy domain group before any duplicate check", () => {
    expect(validationIssues({ domains: { g: ["a.com", "A.com."] } })).toEqual([
      "A.com. must be stored lowercase",
      "A.com.: hostnames must not end with a dot",
    ]);
  });

  test("keeps the cross-group message for a host in two legacy domain groups", () => {
    expect(validationIssues({ domains: { g: ["a.com"], h: ["a.com"] } }))
      .toEqual(['a.com appears in both "g" and "h"']);
  });

  test("accepts distinct hosts across legacy domain groups", () => {
    const loaded = validateNetworkPolicy({ domains: { g: ["a.com"], h: ["b.com"] } });
    expect(loaded.allowedHosts).toEqual(["a.com", "b.com"]);
    expect(loaded.raw.hosts).toEqual(["a.com", "b.com"]);
  });

  test("the effective policy loader still accepts an IP-literal host; desired validation refuses it (R20)", () => {
    expect(validationIssues({ hosts: ["127.0.0.1"], tokens: {} })).toEqual([]);
    expect(isIpLiteralHostname("::1")).toBe(true);
    expect(isIpLiteralHostname("192.168.65.254")).toBe(true);
    expect(isIpLiteralHostname("1.2.3.0x7f")).toBe(true);
    expect(isIpLiteralHostname("api.github.com")).toBe(false);
  });

  test("rejects rules for non-allowlisted or non-normalized hosts", () => {
    expect(validationIssues({
      hosts: ["api.github.com"],
      requests: { "unlisted.example.com": { methods: ["GET"] } },
    })).toContain("requests.unlisted.example.com has request rules but is not allowlisted");
    expect(validationIssues({
      hosts: ["api.github.com"],
      requests: { "API.GITHUB.COM": { methods: ["GET"] } },
    })).toContain("requests.API.GITHUB.COM must be stored lowercase");
  });

  test("rejects malformed methods with one issue per problem", () => {
    const issues = validationIssues({
      hosts: ["api.example.com"],
      requests: {
        "api.example.com": { methods: ["get", "CONNECT", "TRACE", "GET", "GET"] },
      },
    });
    expect(issues).toContain(`requests.api.example.com.methods[0] must be one of: ${httpMethodList()}`);
    expect(issues).toContain(`requests.api.example.com.methods[1] must be one of: ${httpMethodList()}`);
    expect(issues).toContain(`requests.api.example.com.methods[2] must be one of: ${httpMethodList()}`);
    expect(issues).toContain("requests.api.example.com.methods contains duplicate GET");
    expect(issues).toHaveLength(4);
  });

  test("rejects empty method and path arrays as fail-closed validation errors", () => {
    expect(validationIssues({
      hosts: ["api.example.com"],
      requests: { "api.example.com": { methods: [] } },
    })).toContain("requests.api.example.com.methods must be non-empty; remove api.example.com from hosts instead");
    expect(validationIssues({
      hosts: ["api.example.com"],
      requests: { "api.example.com": { pathPrefixes: [] } },
    })).toContain("requests.api.example.com.pathPrefixes must be non-empty when present");
  });

  test("rejects non-normalized, duplicate, and malformed path prefixes", () => {
    const issues = validationIssues({
      hosts: ["api.example.com"],
      requests: {
        "api.example.com": { pathPrefixes: ["v1/", "/v2/?x=1", "/v3/", "/v3/"] },
      },
    });
    expect(issues.some((issue) => issue.includes("pathPrefixes[0]") && issue.includes("must start with /"))).toBe(true);
    expect(issues.some((issue) => issue.includes("pathPrefixes[1]") && issue.includes("query or fragment"))).toBe(true);
    expect(issues).toContain("requests.api.example.com.pathPrefixes contains duplicate /v3/");
  });

  test("rejects unknown gitPush values, non-object rules, and empty rule objects", () => {
    expect(validationIssues({
      hosts: ["api.example.com"],
      requests: { "api.example.com": { gitPush: "allow" } },
    })).toContain('requests.api.example.com.gitPush must be "deny" or "write" when present');
    expect(validationIssues({
      hosts: ["api.example.com"],
      requests: { "api.example.com": "deny" },
    })).toContain("requests.api.example.com must be an object");
    expect(validationIssues({
      hosts: ["api.example.com"],
      requests: { "api.example.com": {} },
    })).toContain("requests.api.example.com must define at least one of: methods, pathPrefixes, gitPush, writeAction, readPathPrefixes, writePathPrefixes, graphql");
    expect(validationIssues({
      hosts: ["api.example.com"],
      requests: [],
    })).toContain("requests must be an object when present");
  });

  test("accepts writeAction-only and graphql-only request entries as valid known fields", () => {
    const loaded = validateNetworkPolicy({
      hosts: ["api.example.com", "gql.example.com", "git.example.com"],
      tokens: {},
      requests: {
        "api.example.com": { writeAction: "ask" },
        "gql.example.com": { graphql: { endpoints: ["/graphql"], writeOps: "mutation" } },
        "git.example.com": { gitPush: "write", readPathPrefixes: ["/search/"], writePathPrefixes: ["/admin/"] },
      },
    });
    expect(loaded.requests["api.example.com"]).toEqual({ writeAction: "ask" });
    expect(loaded.requests["gql.example.com"]).toEqual({ graphql: { endpoints: ["/graphql"], writeOps: "mutation" } });
    expect(loaded.requests["git.example.com"]).toEqual({
      gitPush: "write",
      readPathPrefixes: ["/search/"],
      writePathPrefixes: ["/admin/"],
    });
  });

  test("rejects unknown request rule keys instead of ignoring them", () => {
    expect(validationIssues({
      hosts: ["api.example.com"],
      requests: { "api.example.com": { writeAction: "ask", writeactions: "deny" } },
    })).toContain("requests.api.example.com.writeactions is not a known request rule field (known: methods, pathPrefixes, gitPush, writeAction, readPathPrefixes, writePathPrefixes, graphql)");
  });

  test("rejects malformed writeAction, graphql, and read/write path prefix values", () => {
    expect(validationIssues({
      hosts: ["api.example.com"],
      requests: { "api.example.com": { writeAction: "block" } },
    })).toContain("requests.api.example.com.writeAction must be one of: allow, ask, deny");
    expect(validationIssues({
      hosts: ["api.example.com"],
      writeApproval: "block",
    })).toContain("writeApproval must be one of: allow, ask, deny");
    expect(validationIssues({
      hosts: ["api.example.com"],
      requests: { "api.example.com": { graphql: { endpoints: ["/graphql"], writeOps: "all" } } },
    })).toContain('requests.api.example.com.graphql.writeOps must be "mutation"');
    expect(validationIssues({
      hosts: ["api.example.com"],
      requests: { "api.example.com": { graphql: { endpoints: ["/graphql?x=1"], writeOps: "mutation" } } },
    }).some((issue) => issue.includes("graphql.endpoints[0]") && issue.includes("query or fragment"))).toBe(true);
    expect(validationIssues({
      hosts: ["api.example.com"],
      requests: { "api.example.com": { graphql: { endpoints: ["/graph*"], writeOps: "mutation" } } },
    })).toContain("requests.api.example.com.graphql.endpoints must be exact paths without wildcards: /graph*");
    expect(validationIssues({
      hosts: ["api.example.com"],
      requests: { "api.example.com": { graphql: { endpoints: [], writeOps: "mutation" } } },
    })).toContain("requests.api.example.com.graphql.endpoints must be non-empty when present");
    expect(validationIssues({
      hosts: ["api.example.com"],
      requests: { "api.example.com": { graphql: { endpoints: ["/graphql"], writeOps: "mutation", parse: true } } },
    })).toContain("requests.api.example.com.graphql.parse is not a known graphql field (known: endpoints, writeOps)");
    expect(validationIssues({
      hosts: ["api.example.com"],
      requests: { "api.example.com": { readPathPrefixes: ["v1/"] } },
    }).some((issue) => issue.includes("readPathPrefixes[0]") && issue.includes("must start with /"))).toBe(true);
  });

  test("resolves effective write actions by precedence and folds the fields into the generation", () => {
    const base = { hosts: ["api.example.com", "other.example.com"], tokens: {} };
    const withoutWrite = validateNetworkPolicy(base);
    const hostRuled = validateNetworkPolicy({
      ...base,
      requests: { "api.example.com": { writeAction: "deny" } },
    });
    const defaulted = validateNetworkPolicy({ ...base, writeApproval: "ask" });
    const both = validateNetworkPolicy({
      ...base,
      writeApproval: "ask",
      requests: { "api.example.com": { writeAction: "allow" } },
    });

    expect(effectiveWriteAction(withoutWrite, "api.example.com")).toBe(DEFAULT_WRITE_ACTION);
    expect(effectiveWriteAction(hostRuled, "api.example.com")).toBe("deny");
    expect(effectiveWriteAction(hostRuled, "other.example.com")).toBe(DEFAULT_WRITE_ACTION);
    expect(effectiveWriteAction(defaulted, "api.example.com")).toBe("ask");
    expect(effectiveWriteAction(both, "api.example.com")).toBe("allow");
    expect(effectiveWriteAction(both, "other.example.com")).toBe("ask");

    // writeAction/writeApproval/graphql changes bump the generation; absent
    // fields keep the pre-tri-state generation for unchanged inputs.
    expect(hostRuled.generation).not.toBe(withoutWrite.generation);
    expect(defaulted.generation).not.toBe(withoutWrite.generation);
    expect(both.generation).not.toBe(defaulted.generation);
    const graphqlRuled = validateNetworkPolicy({
      ...base,
      requests: { "api.example.com": { graphql: { endpoints: ["/graphql"], writeOps: "mutation" } } },
    });
    expect(graphqlRuled.generation).not.toBe(withoutWrite.generation);
    // The firewall consumes allowedHosts only; the new fields never touch it.
    expect(graphqlRuled.allowedHosts).toEqual(withoutWrite.allowedHosts);
  });

  test("incorporates request rules into the policy generation deterministically", () => {
    const base = { hosts: ["api.example.com", "git.example.com"], tokens: {} };
    const withoutRequests = validateNetworkPolicy(base);
    const emptyRequests = validateNetworkPolicy({ ...base, requests: {} });
    const ruled = validateNetworkPolicy({
      ...base,
      requests: { "api.example.com": { methods: ["GET", "POST"] } },
    });
    const reordered = validateNetworkPolicy({
      ...base,
      requests: { "api.example.com": { methods: ["POST", "GET"] } },
    });
    const edited = validateNetworkPolicy({
      ...base,
      requests: { "api.example.com": { methods: ["GET"] } },
    });
    const moreRules = validateNetworkPolicy({
      ...base,
      requests: {
        "api.example.com": { methods: ["GET", "POST"] },
        "git.example.com": { gitPush: "deny" },
      },
    });

    // Absent (or empty) requests reproduce the pre-request-shape generation.
    expect(emptyRequests.generation).toBe(withoutRequests.generation);
    // Any rule change produces a new generation; rule-set-equal policies
    // converge regardless of stored ordering.
    expect(ruled.generation).not.toBe(withoutRequests.generation);
    expect(reordered.generation).toBe(ruled.generation);
    expect(edited.generation).not.toBe(ruled.generation);
    expect(moreRules.generation).not.toBe(ruled.generation);
    // The firewall consumes allowedHosts only, which request rules never touch.
    expect(ruled.allowedHosts).toEqual(withoutRequests.allowedHosts);
  });
});


describe("hostRulesCommand (rule-preserving remedies)", () => {
  test("reproduces the full current rule plus the widened method", () => {
    const command = hostRulesCommand(
      "api.github.com",
      { methods: ["GET", "HEAD"], pathPrefixes: ["/repos/"], gitPush: "deny", writeAction: "ask" },
      { method: "POST" },
    );
    expect(command.command).toBe(
      "runfree host rules api.github.com --method GET --method HEAD --method POST --request-path-prefix /repos/ --deny-git-push --write ask",
    );
    expect(command.resultingRule).toEqual({
      methods: ["GET", "HEAD", "POST"],
      pathPrefixes: ["/repos/"],
      gitPush: "deny",
      writeAction: "ask",
    });
  });

  test("round-trips a rule unchanged when nothing is widened", () => {
    const rule = { methods: ["GET"] as HttpMethod[], pathPrefixes: ["/a/", "/b/"], writeAction: "deny" as const };
    const command = hostRulesCommand("h.example", rule);
    expect(command.resultingRule).toEqual(rule);
    expect(command.argv).toEqual([
      "host", "rules", "h.example", "--method", "GET", "--request-path-prefix", "/a/", "--request-path-prefix", "/b/", "--write", "deny",
    ]);
  });

  test("does not duplicate an element that is already allowed", () => {
    const command = hostRulesCommand("h.example", { methods: ["GET", "POST"] }, { method: "POST" });
    expect(command.resultingRule).toEqual({ methods: ["GET", "POST"] });
  });

  test("widens the path prefix with a placeholder and keeps existing prefixes", () => {
    const command = hostRulesCommand("h.example", { pathPrefixes: ["/api/v2/"] }, { pathPrefix: "<prefix>" });
    expect(command.command).toBe("runfree host rules h.example --request-path-prefix /api/v2/ --request-path-prefix <prefix>");
  });

  test("renders only the flag fields; classification fields have no flag", () => {
    const command = hostRulesCommand(
      "h.example",
      { methods: ["GET"], gitPush: "write", readPathPrefixes: ["/r/"], writePathPrefixes: ["/w/"], graphql: { endpoints: ["/graphql"], writeOps: "mutation" } },
      { method: "POST" },
    );
    expect(command.command).toBe("runfree host rules h.example --method GET --method POST");
  });

  test("shell-quotes adversarial tokens instead of emitting them raw", () => {
    const command = hostRulesCommand("h.example", { pathPrefixes: ["/a b/", "/it's/", "/$(id)/", "/x;rm -rf/"] });
    expect(command.command).toBe(
      "runfree host rules h.example --request-path-prefix '/a b/' --request-path-prefix '/it'\\''s/' --request-path-prefix '/$(id)/' --request-path-prefix '/x;rm -rf/'",
    );
    expect(shellQuoteToken("plain-token.v1")).toBe("plain-token.v1");
    expect(shellQuoteToken("")).toBe("''");
    expect(shellQuoteToken("a\nb")).toBe("'a\nb'");
  });

  test("describeRequestRule renders the same line the CLI shows for a rule", () => {
    expect(describeRequestRule(undefined)).toBe("none (all methods, all paths, git push allowed)");
    expect(describeRequestRule({ methods: ["GET"], gitPush: "deny", writeAction: "ask" })).toBe(
      "methods=GET pathPrefixes=all gitPush=deny writeAction=ask",
    );
  });
});

describe("hostServices", () => {
  test("hostServices survive raw and change the generation only when present", () => {
    const base = { hosts: ["api.example.com"], tokens: {} };
    const without = validateNetworkPolicy(base);
    const withEmpty = validateNetworkPolicy({ ...base, hostServices: {} });
    const withIdb = validateNetworkPolicy({ ...base, hostServices: { idb: { target: "host-loopback", port: 10882 } } });
    expect(withEmpty.generation).toBe(without.generation);
    expect(withIdb.generation).not.toBe(without.generation);
    expect(withIdb.raw.hostServices).toEqual({ idb: { target: "host-loopback", port: 10882 } });
    expect(withIdb.hostServices).toEqual({ idb: { target: "host-loopback", port: 10882 } });
    expect(without.hostServices).toEqual({});
    expect(withEmpty.raw).not.toHaveProperty("hostServices");
    expect(withIdb.allowedHosts).toEqual(without.allowedHosts);
  });

  test("the reserved suffix is refused in stored hosts, credential hosts and request keys", () => {
    expect(validationIssues({ hosts: ["x.runfree.internal"], tokens: {} }).join("\n")).toContain("reserved");
    expect(validationIssues({
      hosts: ["api.example.com"],
      tokens: { t: { description: "d", credentials: [{ host: "x.runfree.internal", header: "Authorization", scheme: "bearer" }] } },
    }).join("\n")).toContain("reserved");
    expect(validationIssues({ hosts: ["api.example.com"], tokens: {}, requests: { "x.runfree.internal": { methods: ["GET"] } } }).join("\n")).toContain("reserved");
  });
});

function credentialPolicy(credentials: unknown[], hosts = ["gitlab.com"]): unknown {
  return { hosts, tokens: { gitlab: { description: "GitLab token", credentials } } };
}

const GITLAB_API_BEARER = { host: "gitlab.com", header: "Authorization", scheme: "bearer", pathPrefix: "/api/" };
const GITLAB_GIT_BASIC = { host: "gitlab.com", header: "Authorization", scheme: "basic", username: "oauth2", protocol: "git-http" };

describe("basic scheme, username and protocol (T2, T12 validation half)", () => {
  test("a basic git-http mapping validates and keeps its fields in canonical key order", () => {
    const loaded = validateNetworkPolicy(credentialPolicy([
      { protocol: "git-http", username: "oauth2", scheme: "basic", header: "Authorization", host: "gitlab.com" },
    ]));
    const [credential] = loaded.raw.tokens?.gitlab.credentials ?? [];
    expect(Object.keys(credential)).toEqual(["host", "header", "scheme", "username", "protocol"]);
    expect(loaded.credentialMappings[0]).toMatchObject({ scheme: "basic", username: "oauth2", protocol: "git-http" });
  });

  test.each([
    ["basic without username", { host: "gitlab.com", header: "Authorization", scheme: "basic" }, "username is required with scheme basic"],
    ["username with bearer", { host: "gitlab.com", header: "Authorization", scheme: "bearer", username: "oauth2" }, "username is valid only with scheme basic"],
    ["username with raw", { host: "gitlab.com", header: "Authorization", scheme: "raw", username: "oauth2" }, "username is valid only with scheme basic"],
    ["username with a colon", { ...GITLAB_GIT_BASIC, username: "a:b" }, "must not contain ':'"],
    ["username with a control character", { ...GITLAB_GIT_BASIC, username: "a\u0001b" }, "printable ASCII"],
    ["username with CR/LF", { ...GITLAB_GIT_BASIC, username: "a\r\nX-Injected: 1" }, "username"],
    ["username with DEL", { ...GITLAB_GIT_BASIC, username: "a\u007f" }, "printable ASCII"],
    ["username with a space", { ...GITLAB_GIT_BASIC, username: "a b" }, "printable ASCII"],
    ["non-ASCII username", { ...GITLAB_GIT_BASIC, username: "é" }, "printable ASCII"],
    ["empty username", { ...GITLAB_GIT_BASIC, username: "" }, "must be non-empty"],
    ["65-byte username", { ...GITLAB_GIT_BASIC, username: "u".repeat(65) }, "at most 64 bytes"],
    ["non-string username", { ...GITLAB_GIT_BASIC, username: 7 }, "must be a string"],
    ["unknown protocol", { ...GITLAB_GIT_BASIC, protocol: "hg-http" }, "protocol must be one of: git-http, git-lfs"],
    ["non-string protocol", { ...GITLAB_GIT_BASIC, protocol: ["git-http"] }, "protocol must be one of: git-http, git-lfs"],
    ["unknown credential key", { ...GITLAB_API_BEARER, route: "git" }, "route is not a known credential field"],
  ])("refuses %s", (_name, credential, message) => {
    const issues = validationIssues(credentialPolicy([credential]));
    expect(issues.join("\n")).toContain(message);
  });

  test("accepts the username boundaries: 1 and 64 visible ASCII bytes", () => {
    for (const username of ["u", "u".repeat(64), "!~x-access-token"]) {
      expect(validationIssues(credentialPolicy([{ ...GITLAB_GIT_BASIC, username }])), username).toEqual([]);
    }
  });

  test("refuses two mappings with one protocol for one host and header, across tokens and header case", () => {
    expect(validationIssues(credentialPolicy([
      GITLAB_GIT_BASIC,
      { ...GITLAB_GIT_BASIC, pathPrefix: "/group/" },
    ])).join("\n")).toContain("second git-http mapping for (gitlab.com, Authorization)");
    expect(validationIssues({
      hosts: ["gitlab.com"],
      tokens: {
        first: { description: "first", credentials: [GITLAB_GIT_BASIC] },
        second: {
          description: "second",
          credentials: [{ host: "gitlab.com", header: "authorization", scheme: "bearer", pathPrefix: "/x/", protocol: "git-http" }],
        },
      },
    }).join("\n")).toContain("second git-http mapping");
    expect(validationIssues(credentialPolicy([
      { ...GITLAB_GIT_BASIC, protocol: "git-lfs" },
      { ...GITLAB_GIT_BASIC, protocol: "git-lfs", username: "other", pathPrefix: "/group/" },
    ])).join("\n")).toContain("second git-lfs mapping for (gitlab.com, Authorization)");
  });

  // git-http and git-lfs recognize disjoint request sets (the proxy maps each
  // git request kind to exactly one protocol), so one mapping of each on one
  // header can never both be eligible for a request.
  test("one git-http and one git-lfs mapping share one host and header", () => {
    const loaded = validateNetworkPolicy(credentialPolicy([
      GITLAB_API_BEARER,
      GITLAB_GIT_BASIC,
      { ...GITLAB_GIT_BASIC, protocol: "git-lfs" },
    ]));
    expect(loaded.credentials["gitlab.com"]?.map((mapping) => mapping.protocol)).toEqual([undefined, "git-http", "git-lfs"]);
  });

  test("refuses mappings that tie on (protocol, pathPrefix) for one host and header", () => {
    // Two unscoped mappings, two equal prefixes, and two equal protocol scopes
    // would leave the proxy two equally ranked candidates for one request.
    expect(validationIssues(credentialPolicy([
      { host: "gitlab.com", header: "Authorization", scheme: "bearer" },
      { host: "gitlab.com", header: "authorization", scheme: "raw" },
    ])).join("\n")).toContain("conflicts with gitlab.gitlab.com.Authorization");
    expect(validationIssues({
      hosts: ["gitlab.com"],
      tokens: {
        first: { description: "first", credentials: [GITLAB_API_BEARER] },
        second: { description: "second", credentials: [GITLAB_API_BEARER] },
      },
    }).join("\n")).toContain("conflicts with first.gitlab.com.Authorization");
  });

  test("distinct path prefixes and different headers on one host stay valid", () => {
    expect(validationIssues(credentialPolicy([
      GITLAB_API_BEARER,
      { host: "gitlab.com", header: "Authorization", scheme: "bearer", pathPrefix: "/api/v4/" },
      { host: "gitlab.com", header: "Authorization", scheme: "bearer" },
      { host: "gitlab.com", header: "PRIVATE-TOKEN", scheme: "raw", protocol: "git-http" },
      GITLAB_GIT_BASIC,
    ]))).toEqual([]);
  });

  test("the generation hashes username and protocol, and is unchanged without them", () => {
    const bearer = { host: "gitlab.com", header: "Authorization", scheme: "bearer" };
    const plain = validateNetworkPolicy(credentialPolicy([bearer])).generation;
    const scoped = validateNetworkPolicy(credentialPolicy([{ ...bearer, protocol: "git-http" }])).generation;
    const basicA = validateNetworkPolicy(credentialPolicy([{ ...GITLAB_GIT_BASIC, username: "a" }])).generation;
    const basicB = validateNetworkPolicy(credentialPolicy([{ ...GITLAB_GIT_BASIC, username: "b" }])).generation;
    expect(new Set([plain, scoped, basicA, basicB]).size).toBe(4);
    // Key order in the input does not change the generation.
    expect(validateNetworkPolicy(credentialPolicy([{ scheme: "bearer", header: "Authorization", host: "gitlab.com" }])).generation)
      .toBe(plain);
  });
});

describe("strict effective policy objects (T14 seed)", () => {
  test("refuses an unknown top-level field and an unknown token field", () => {
    expect(validationIssues({ hosts: [], version: 2 }).join("\n")).toContain("version is not a known policy field");
    expect(validationIssues({ hosts: ["gitlab.com"], tokens: { gitlab: { description: "d", credentials: [], scope: "x" } } }).join("\n"))
      .toContain("gitlab.scope is not a known token field");
  });
});
