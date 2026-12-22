import { describe, expect, test } from "vitest";

import {
  OAuthMediationPolicyValidationError,
  oauthMediationPolicyJson,
  oauthMediationPolicyTopLevelJson,
  oauthProviderPolicyJson,
  validateOAuthMediationPolicy,
} from "./oauth-mediation-policy.ts";

const REFRESH = `runfree_oauth_refresh_${"a".repeat(32)}`;
const REFRESH_B = `runfree_oauth_refresh_${"b".repeat(32)}`;
const SECRET = `runfree_oauth_secret_${"c".repeat(32)}`;
const ACCESS = `runfree_oauth_access_${"d".repeat(32)}`;

function base(): Record<string, unknown> {
  return {
    kind: "service",
    resourceHost: "api.example.com",
    tokenEndpoints: [{ host: "auth.example.com", path: "/token" }],
  };
}

function goodSeed(): Record<string, unknown> {
  return { field: "refresh_token", handle: REFRESH, secretRef: "oauth-a" };
}

function issuesOf(raw: unknown): string[] {
  try {
    validateOAuthMediationPolicy(raw);
  } catch (error) {
    expect(error).toBeInstanceOf(OAuthMediationPolicyValidationError);
    return (error as OAuthMediationPolicyValidationError).issues;
  }
  throw new Error("expected validateOAuthMediationPolicy to throw");
}

function svc(overrides: Record<string, unknown>): unknown {
  return { providers: { "svc:x": { ...base(), ...overrides } } };
}

describe("OAuth mediation policy refusals: top level (B1)", () => {
  test.each([
    ["null", null],
    ["array", []],
    ["string", "policy"],
  ])("refuses a non-object policy (%s)", (_name, raw) => {
    expect(issuesOf(raw)).toEqual(["policy must be a JSON object"]);
  });

  test.each([
    ["missing", {}],
    ["null", { providers: null }],
    ["array", { providers: [] }],
  ])("refuses providers that are not an object (%s)", (_name, raw) => {
    expect(issuesOf(raw)).toEqual(["providers must be an object"]);
  });

  test("error message lists each issue on its own line", () => {
    let caught: unknown;
    try {
      validateOAuthMediationPolicy({ providers: { "": base(), bad: { ...base(), kind: "other" } } });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(OAuthMediationPolicyValidationError);
    expect((caught as Error).name).toBe("OAuthMediationPolicyValidationError");
    expect((caught as Error).message).toBe(
      "invalid OAuth mediation policy:\n- provider ids must be non-empty\n- providers.bad.kind must be mcp or service",
    );
  });

  test("empty providers loads without policyPath; a passed policyPath is stored", () => {
    const loaded = validateOAuthMediationPolicy({ providers: {} });
    expect(loaded).toEqual({
      blockedEndpoints: [],
      providers: [],
      recordEndpointHosts: [],
      recordOnlyHosts: [],
      refusedHosts: [],
    });
    expect(Object.hasOwn(loaded, "policyPath")).toBe(false);
    expect(validateOAuthMediationPolicy({ providers: {} }, "p/oauth.json").policyPath).toBe("p/oauth.json");
  });
});

describe("OAuth mediation policy refusals: provider ids and shape (B2)", () => {
  test.each([
    ["empty", ""],
    ["whitespace", "  \t"],
  ])("refuses a blank provider id (%s)", (_name, id) => {
    expect(issuesOf({ providers: { [id]: base() } })).toEqual(["provider ids must be non-empty"]);
  });

  test.each<[string, unknown, string[]]>([
    ["non-object provider", 3, ["providers.p must be an object"]],
    ["bad kind", { ...base(), kind: "other" }, ["providers.p.kind must be mcp or service"]],
    ["non-string resourceHost", { ...base(), resourceHost: 1 }, ["providers.p.resourceHost must be a string"]],
    ["empty resourceHost", { ...base(), resourceHost: "" }, ["providers.p: expected hostname, got empty value"]],
    ["wildcard resourceHost", { ...base(), resourceHost: "*.example.com" }, ["providers.p: wildcard hostnames are not supported"]],
    ["relative resourcePathPrefix", { ...base(), resourcePathPrefix: "nope" }, ["providers.p: pathPrefix must start with /"]],
  ])("refuses %s", (_name, provider, expected) => {
    expect(issuesOf({ providers: { p: provider } })).toEqual(expected);
  });

  test("omitted kind loads as mcp", () => {
    const { kind: _kind, ...rest } = base();
    const loaded = validateOAuthMediationPolicy({ providers: { p: rest } });
    expect(loaded.providers[0]?.kind).toBe("mcp");
  });

  test("collects issues across providers in order", () => {
    expect(issuesOf({ providers: { " ": base(), bad: { ...base(), kind: "other" } } })).toEqual([
      "provider ids must be non-empty",
      "providers.bad.kind must be mcp or service",
    ]);
  });
});

describe("OAuth mediation policy refusals: endpoint forms (B3)", () => {
  const p = "providers.svc:x";
  test.each<[string, Record<string, unknown>, string[]]>([
    ["tokenEndpoints not an array", { tokenEndpoints: "x" }, [`${p}.tokenEndpoints must be an array`]],
    ["numeric entry", { tokenEndpoints: [7] }, [`${p}.tokenEndpoints[0] must be an HTTPS URL string or {host,path}`]],
    ["http URL", { tokenEndpoints: ["http://auth.example.com/token"] }, [`${p}.tokenEndpoints[0] must be an HTTPS URL`]],
    ["unparseable URL", { tokenEndpoints: ["not a url"] }, [`${p}.tokenEndpoints[0] must be an HTTPS URL`]],
    ["hostless https URL", { tokenEndpoints: ["https://"] }, [`${p}.tokenEndpoints[0] must be an HTTPS URL`]],
    ["URL host not fully qualified", { tokenEndpoints: ["https://localhost/token"] }, [`${p}.tokenEndpoints[0]: expected fully-qualified hostname`]],
    ["object with only host", { tokenEndpoints: [{ host: "auth.example.com" }] }, [`${p}.tokenEndpoints[0] host and path must both be strings`]],
    ["object with only path", { tokenEndpoints: [{ path: "/token" }] }, [`${p}.tokenEndpoints[0] host and path must both be strings`]],
    ["wildcard object host", { tokenEndpoints: [{ host: "*.example.com", path: "/token" }] }, [`${p}.tokenEndpoints[0]: wildcard hostnames are not supported`]],
    ["object path with query", { tokenEndpoints: [{ host: "auth.example.com", path: "/token?x=1" }] }, [`${p}.tokenEndpoints[0]: pathPrefix must not contain query or fragment`]],
    ["registrationEndpoints not an array", { registrationEndpoints: "x" }, [`${p}.registrationEndpoints must be an array`]],
    ["inline tokenHost without tokenPath", { tokenHost: "auth.example.com" }, [`${p}.token host and path must both be strings`]],
    ["inline registrationHost without registrationPath", { registrationHost: "auth.example.com" }, [`${p}.registration host and path must both be strings`]],
    ["http authServerMetadataUrl", { oauth: { authServerMetadataUrl: "http://auth.example.com/.well-known/oauth-authorization-server" } }, [`${p}.oauth.authServerMetadataUrl must be an HTTPS URL`]],
    ["non-string authServerMetadataUrl", { oauth: { authServerMetadataUrl: 5 } }, [`${p}.oauth.authServerMetadataUrl must be an HTTPS URL string or {host,path}`]],
  ])("refuses %s", (_name, overrides, expected) => {
    expect(issuesOf(svc(overrides))).toEqual(expected);
  });

  test("inline registrationHost and registrationPath load as a registration endpoint", () => {
    const loaded = validateOAuthMediationPolicy(svc({ registrationHost: "auth.example.com", registrationPath: "/register" }));
    expect(loaded.providers[0]?.registrationEndpoints).toEqual([{ host: "auth.example.com", path: "/register" }]);
  });

  test.each([
    ["camelCase", { registrationEndpoint: "https://auth.example.com/reg" }, "/reg"],
    ["snake_case", { registration_endpoint: "https://auth.example.com/reg" }, "/reg"],
    ["both set (camelCase wins)", { registrationEndpoint: "https://auth.example.com/camel", registration_endpoint: "https://auth.example.com/snake" }, "/camel"],
  ])("oauth registration endpoint loads (%s)", (_name, oauth, path) => {
    const loaded = validateOAuthMediationPolicy(svc({ oauth }));
    expect(loaded.providers[0]?.registrationEndpoints).toEqual([{ host: "auth.example.com", path }]);
  });
});

describe("OAuth mediation policy refusals: seeds (B4)", () => {
  const s = "providers.svc:x.seeds";
  test.each<[string, unknown, string[]]>([
    ["seeds not an array", {}, [`${s} must be an array`]],
    ["seed not an object", [1], [`${s}[0] must be an object`]],
    ["unsupported field", [{ ...goodSeed(), field: "access_token" }], [`${s}[0].field must be refresh_token or client_secret`]],
    ["short refresh handle", [{ ...goodSeed(), handle: "runfree_oauth_refresh_aa" }], [`${s}[0].handle must be a runfree_oauth_refresh handle`]],
    ["non-string client_secret handle", [{ ...goodSeed(), field: "client_secret", handle: 1 }], [`${s}[0].handle must be a runfree_oauth_secret handle`]],
    ["refresh field with secret handle", [{ ...goodSeed(), handle: SECRET }], [`${s}[0].handle must use the runfree_oauth_refresh_ prefix`]],
    ["refresh field with access handle", [{ ...goodSeed(), handle: ACCESS }], [`${s}[0].handle must use the runfree_oauth_refresh_ prefix`]],
    ["client_secret field with refresh handle", [{ ...goodSeed(), field: "client_secret", handle: REFRESH }], [`${s}[0].handle must use the runfree_oauth_secret_ prefix`]],
    ["client_secret field with access handle", [{ ...goodSeed(), field: "client_secret", handle: ACCESS }], [`${s}[0].handle must use the runfree_oauth_secret_ prefix`]],
    ["non-string secretRef", [{ ...goodSeed(), secretRef: 1 }], [`${s}[0].secretRef must be a token-name-compatible string`]],
    ["path-like secretRef", [{ ...goodSeed(), secretRef: "../x" }], [`${s}[0].secretRef must match ^[a-z][a-z0-9_-]{0,63}$`]],
    ["duplicate seed", [goodSeed(), { ...goodSeed(), secretRef: "oauth-b" }], [`${s}[1] duplicates a seed for refresh_token`]],
  ])("refuses %s", (_name, seeds, expected) => {
    expect(issuesOf(svc({ seeds }))).toEqual(expected);
  });

  test("an MCP provider refuses a non-empty seeds array", () => {
    expect(issuesOf({ providers: { "mcp:x": { resourceHost: "api.example.com", seeds: [goodSeed()] } } })).toEqual([
      "providers.mcp:x.seeds are only supported for service providers",
    ]);
  });

  test("an MCP provider accepts an empty seeds array", () => {
    const loaded = validateOAuthMediationPolicy({ providers: { "mcp:x": { resourceHost: "api.example.com", seeds: [] } } });
    expect(loaded.providers[0]?.seeds).toEqual([]);
  });

  test("two refresh seeds with different handles are accepted", () => {
    const seeds = [goodSeed(), { field: "refresh_token", handle: REFRESH_B, secretRef: "oauth-b" }];
    expect(validateOAuthMediationPolicy(svc({ seeds })).providers[0]?.seeds).toEqual(seeds);
  });
});

describe("OAuth mediation policy normalized output (B5)", () => {
  test("dedupes the object and URL forms of one token endpoint", () => {
    const loaded = validateOAuthMediationPolicy(svc({
      tokenEndpoints: [{ host: "auth.example.com", path: "/token" }, "https://auth.example.com/token"],
    }));
    expect(loaded.providers[0]?.tokenEndpoints).toEqual([{ host: "auth.example.com", path: "/token" }]);
  });

  test("provider JSON includes seeds as copies, and the policy round-trips", () => {
    const seeds = [goodSeed(), { field: "client_secret", handle: SECRET, secretRef: "oauth-s" }];
    const loaded = validateOAuthMediationPolicy(svc({ seeds }));
    const provider = loaded.providers[0];
    if (provider === undefined) throw new Error("expected one provider");

    const json = oauthProviderPolicyJson(provider);
    expect(json).toEqual({
      kind: "service",
      resourceHost: "api.example.com",
      resourcePathPrefix: "/",
      tokenEndpoints: [{ host: "auth.example.com", path: "/token" }],
      registrationEndpoints: [],
      metadataEndpoints: [],
      seeds,
    });
    expect(json.seeds?.[0]).not.toBe(provider.seeds[0]);

    const policyJson = oauthMediationPolicyJson(loaded);
    expect(oauthMediationPolicyTopLevelJson(loaded)).toEqual({});
    expect(validateOAuthMediationPolicy(policyJson)).toEqual(loaded);
  });

  test("policyPath round-trips only when passed", () => {
    const withPath = validateOAuthMediationPolicy(svc({}), "oauth.json");
    expect(withPath.policyPath).toBe("oauth.json");
    const reloaded = validateOAuthMediationPolicy(oauthMediationPolicyJson(withPath));
    expect(Object.hasOwn(reloaded, "policyPath")).toBe(false);
    expect(validateOAuthMediationPolicy(oauthMediationPolicyJson(withPath), "oauth.json")).toEqual(withPath);
  });
});
