// The proxy holds real OAuth secrets and gives the agent only
// `runfree_oauth_*` handles. On the way out a handle is swapped back for the
// real value only when it is bound to this project, this provider, this
// field, and this endpoint; otherwise the request is refused with a 403 and
// the real value is never forwarded. These tests pin that binding for the
// registration access token (Bearer), client-secret and refresh handles in a
// JSON token request, the client_secret_basic Authorization header, and the
// header check that keeps a handle from being stripped before mediation.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, test } from "vitest";

import { validateOAuthMediationPolicy } from "@runfree/runtime-contracts/oauth-mediation-policy";
import { hasOAuthAuthorizationHandle, OAuthMediator, type OAuthRequestResult } from "./oauth-mediation.ts";

const PROVIDER = "mcp:example";
const OTHER_PROVIDER = "mcp:other";
const EPOCH_B = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const AUTH = "https://auth.example.test";
const TOKEN_URL = `${AUTH}/oauth/token`;
const ALT_TOKEN_URL = `${AUTH}/oauth/token-alt`;
const REGISTER_URL = `${AUTH}/register`;
const CLIENT_URI = `${AUTH}/register/client-1`;

const REAL_CLIENT_SECRET = "real-registered-client-secret";
const REAL_REGISTRATION_TOKEN = "real-registration-access-token";
const REAL_SEED_SECRET = "real-seed-client-secret";
const REAL_SEED_REFRESH = "real-seed-refresh-token";
const REAL_OTHER_SECRET = "real-other-client-secret";

const SEED_REFRESH_HANDLE = `runfree_oauth_refresh_${"a".repeat(32)}`;
const SEED_SECRET_HANDLE = `runfree_oauth_secret_${"b".repeat(32)}`;
const OTHER_SECRET_HANDLE = `runfree_oauth_secret_${"c".repeat(32)}`;
const MISSING_SECRET_HANDLE = `runfree_oauth_secret_${"d".repeat(32)}`;
const UNKNOWN_SECRET_HANDLE = `runfree_oauth_secret_${"e".repeat(32)}`;

let tmp: string;
let stateDir: string;
let tokenDir: string;

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-oauth-binding-tests-")));
  stateDir = path.join(tmp, "state");
  tokenDir = path.join(tmp, "secrets");
});

afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

function mcpPolicy(extra: Record<string, unknown> = {}) {
  return validateOAuthMediationPolicy({
    providers: {
      [PROVIDER]: {
        kind: "mcp",
        resourceHost: "mcp.example.test",
        resourcePathPrefix: "/mcp",
        tokenEndpoints: [
          { host: "auth.example.test", path: "/oauth/token" },
          { host: "auth.example.test", path: "/oauth/token-alt" },
        ],
        registrationEndpoints: [{ host: "auth.example.test", path: "/register" }],
        ...extra,
      },
      [OTHER_PROVIDER]: {
        kind: "mcp",
        resourceHost: "other.example.test",
        tokenEndpoints: [{ host: "other.example.test", path: "/token" }],
      },
    },
  });
}

function mcpMediator(options: { projectId?: string; now?: () => Date; extra?: Record<string, unknown> } = {}): OAuthMediator {
  return new OAuthMediator({
    log: () => {},
    ...(options.now ? { now: options.now } : {}),
    pairedPolicy: mcpPolicy(options.extra),
    projectId: options.projectId ?? "project-under-test",
    stateDir,
  });
}

// Two service providers with seeded handles read from proxy-only tmpfs.
function seededMediator(): OAuthMediator {
  fs.mkdirSync(tokenDir, { recursive: true });
  fs.writeFileSync(path.join(tokenDir, "oauth-example-refresh"), `${REAL_SEED_REFRESH}\n`);
  fs.writeFileSync(path.join(tokenDir, "oauth-example-secret"), `${REAL_SEED_SECRET}\n`);
  fs.writeFileSync(path.join(tokenDir, "oauth-other-secret"), `${REAL_OTHER_SECRET}\n`);
  return new OAuthMediator({
    log: () => {},
    pairedPolicy: validateOAuthMediationPolicy({
      providers: {
        "service:example": {
          kind: "service",
          resourceHost: "api.example.test",
          tokenEndpoints: ["https://auth.example.test/oauth/token"],
          seeds: [
            { field: "refresh_token", handle: SEED_REFRESH_HANDLE, secretRef: "oauth-example-refresh" },
            { field: "client_secret", handle: SEED_SECRET_HANDLE, secretRef: "oauth-example-secret" },
            { field: "client_secret", handle: MISSING_SECRET_HANDLE, secretRef: "oauth-example-missing" },
          ],
        },
        "service:other": {
          kind: "service",
          resourceHost: "api.other.test",
          tokenEndpoints: ["https://login.other.test/token"],
          seeds: [{ field: "client_secret", handle: OTHER_SECRET_HANDLE, secretRef: "oauth-other-secret" }],
        },
      },
    }),
    projectId: "project-under-test",
    stateDir,
    tokenDir,
  });
}

function jsonBody(value: unknown): { getText(): Promise<string> } {
  return { getText: async () => JSON.stringify(value) };
}

function textBody(text: string): { getText(): Promise<string> } {
  return { getText: async () => text };
}

function basic(clientId: string, secret: string): string {
  return `Basic ${Buffer.from(`${clientId}:${secret}`, "utf8").toString("base64")}`;
}

function decodeBasic(header: unknown): string {
  expect(typeof header).toBe("string");
  const match = /^Basic (\S+)$/.exec(header as string);
  expect(match).not.toBeNull();
  return Buffer.from(match?.[1] ?? "", "base64").toString("utf8");
}

// A refusal: 403, the reason, nothing forwarded, and no real secret anywhere
// in the returned result.
function expectRefused(result: OAuthRequestResult | undefined, reason: string, secrets: string[]): void {
  expect(result?.response?.statusCode).toBe(403);
  expect(result?.response?.body).toContain(`reason: ${reason}`);
  expect(result).not.toHaveProperty("headers");
  expect(result).not.toHaveProperty("body");
  const whole = JSON.stringify(result);
  for (const secret of secrets) expect(whole).not.toContain(secret);
}

const ALL_REAL = [REAL_CLIENT_SECRET, REAL_REGISTRATION_TOKEN, REAL_SEED_SECRET, REAL_SEED_REFRESH, REAL_OTHER_SECRET];

// Dynamic client registration at the mediated registration endpoint.
async function register(target: OAuthMediator): Promise<{ clientSecret: string; registrationToken: string; text: string }> {
  const req = { id: "register", method: "POST", url: REGISTER_URL };
  const before = await target.beforeRequest({
    ...req,
    body: jsonBody({ redirect_uris: ["http://localhost:1/cb"] }),
    headers: { "content-type": "application/json" },
  });
  expect(before).toBeUndefined();
  const res = await target.beforeResponse({
    body: jsonBody({
      client_id: "client-1",
      client_secret: REAL_CLIENT_SECRET,
      registration_access_token: REAL_REGISTRATION_TOKEN,
      registration_client_uri: CLIENT_URI,
    }),
    statusCode: 201,
  }, req);
  const text = res?.body ?? "";
  const parsed = JSON.parse(text) as Record<string, string>;
  return { clientSecret: parsed.client_secret, registrationToken: parsed.registration_access_token, text };
}

async function login(target: OAuthMediator, id: string): Promise<{ access: string; refresh: string }> {
  const req = { id, method: "POST", url: TOKEN_URL };
  await target.beforeRequest(req);
  const res = await target.beforeResponse({
    body: jsonBody({ access_token: `${id}-real-access`, refresh_token: `${id}-real-refresh`, token_type: "Bearer" }),
    statusCode: 200,
  }, req);
  const parsed = JSON.parse(res?.body ?? "{}") as { access_token: string; refresh_token: string };
  return { access: parsed.access_token, refresh: parsed.refresh_token };
}

function bearerAt(target: OAuthMediator, handle: string, url: string) {
  return target.beforeRequest({ headers: { authorization: `Bearer ${handle}` }, method: "GET", url });
}

// Rewrites one stored handle in place. Used only where no public-API path
// can produce the stored shape (see each caller).
function editStoredHandle(handle: string, edit: (token: Record<string, unknown>) => void): void {
  const file = path.join(stateDir, "handles.json");
  const state = JSON.parse(fs.readFileSync(file, "utf8")) as { handles: Record<string, Record<string, unknown>> };
  edit(state.handles[handle]);
  fs.writeFileSync(file, JSON.stringify(state));
}

describe("B1 registration access token handle", () => {
  test("a registration response returns handles, and the Bearer handle swaps only at its registration_client_uri", async () => {
    const target = mcpMediator();
    const { clientSecret, registrationToken, text } = await register(target);
    expect(clientSecret).toMatch(/^runfree_oauth_secret_/);
    expect(registrationToken).toMatch(/^runfree_oauth_secret_/);
    expect(text).not.toContain(REAL_CLIENT_SECRET);
    expect(text).not.toContain(REAL_REGISTRATION_TOKEN);
    expect(JSON.parse(text)).toMatchObject({ client_id: "client-1", registration_client_uri: CLIENT_URI });

    const ok = await bearerAt(target, registrationToken, CLIENT_URI);
    expect(ok?.headers?.authorization).toBe(`Bearer ${REAL_REGISTRATION_TOKEN}`);
    expect(ok?.response).toBeUndefined();

    for (const url of [`${AUTH}/register/client-2`, REGISTER_URL, "https://other.example.test/register/client-1"]) {
      expectRefused(await bearerAt(target, registrationToken, url), "OAuth token handle used for the wrong registration endpoint", ALL_REAL);
    }
  });

  test("a registration handle minted under another project is refused (shared state dir)", async () => {
    const owner = mcpMediator({ projectId: "project-a" });
    const intruder = mcpMediator({ projectId: "project-b" });
    const { registrationToken } = await register(owner);
    expectRefused(await bearerAt(intruder, registrationToken, CLIENT_URI), "OAuth token handle belongs to another project", ALL_REAL);
    expect((await bearerAt(owner, registrationToken, CLIENT_URI))?.headers?.authorization).toBe(`Bearer ${REAL_REGISTRATION_TOKEN}`);
  });

  test("a registration handle from another state epoch is refused even before a prune", async () => {
    // Activated before the handle is minted, so its prune never saw it.
    const revoked = mcpMediator({ extra: { stateEpoch: EPOCH_B } });
    const { registrationToken } = await register(mcpMediator());
    expectRefused(await bearerAt(revoked, registrationToken, CLIENT_URI), "OAuth token handle used for the wrong registration endpoint", ALL_REAL);
  });

  test("an expired registration handle is refused (expiry written into state)", async () => {
    // Registration handles are stored without expiresAt; no public-API path
    // sets one, so the expiry is written into the stored handle.
    let now = new Date("2026-12-03T00:00:00.000Z");
    const target = mcpMediator({ now: () => now });
    const { registrationToken } = await register(target);
    editStoredHandle(registrationToken, (token) => {
      token.expiresAt = "2026-12-03T01:00:00.000Z";
    });
    expect((await bearerAt(target, registrationToken, CLIENT_URI))?.headers?.authorization).toBe(`Bearer ${REAL_REGISTRATION_TOKEN}`);
    now = new Date("2026-12-03T01:00:00.000Z");
    expectRefused(await bearerAt(target, registrationToken, CLIENT_URI), "expired OAuth token handle", ALL_REAL);
  });

  test("a registration handle with no stored value is refused (value removed from state)", async () => {
    // A registration handle always stores a non-empty value; no public-API
    // path stores one without it, so the value is removed from state.
    const target = mcpMediator();
    const { registrationToken } = await register(target);
    editStoredHandle(registrationToken, (token) => {
      delete token.token;
    });
    expectRefused(await bearerAt(target, registrationToken, CLIENT_URI), "OAuth seed secret unavailable", ALL_REAL);
  });

  test("a registered client_secret handle swaps at the provider's token endpoint, not another provider's", async () => {
    const target = mcpMediator();
    const { clientSecret, registrationToken } = await register(target);
    const ok = await target.beforeRequest({
      body: jsonBody({ grant_type: "authorization_code", code: "abc", client_id: "client-1", client_secret: clientSecret }),
      headers: { "content-type": "application/json" },
      method: "POST",
      url: TOKEN_URL,
    });
    expect(JSON.parse(ok?.body ?? "{}")).toEqual({ grant_type: "authorization_code", code: "abc", client_id: "client-1", client_secret: REAL_CLIENT_SECRET });

    expectRefused(await target.beforeRequest({
      body: jsonBody({ grant_type: "authorization_code", code: "abc", client_secret: clientSecret }),
      headers: { "content-type": "application/json" },
      method: "POST",
      url: "https://other.example.test/token",
    }), "OAuth secret handle used for the wrong token endpoint", ALL_REAL);

    // A registration access token is not a client secret.
    expectRefused(await target.beforeRequest({
      body: jsonBody({ grant_type: "authorization_code", code: "abc", client_secret: registrationToken }),
      headers: { "content-type": "application/json" },
      method: "POST",
      url: TOKEN_URL,
    }), "unknown OAuth secret handle", ALL_REAL);
  });
});

describe("B2 client-secret handle in a JSON token request", () => {
  test("seeded refresh and client-secret handles swap; other fields kept; content-length stripped", async () => {
    const target = seededMediator();
    const result = await target.beforeRequest({
      body: jsonBody({ grant_type: "refresh_token", refresh_token: SEED_REFRESH_HANDLE, client_id: "cid", client_secret: SEED_SECRET_HANDLE, scope: "a b", n: 3 }),
      headers: { "content-type": "application/json", "Content-Length": "999", "x-keep": "1" },
      method: "POST",
      url: TOKEN_URL,
    });
    expect(JSON.parse(result?.body ?? "{}")).toEqual({
      grant_type: "refresh_token",
      refresh_token: REAL_SEED_REFRESH,
      client_id: "cid",
      client_secret: REAL_SEED_SECRET,
      scope: "a b",
      n: 3,
    });
    expect(result?.headers).toEqual({ "content-type": "application/json", "x-keep": "1" });
    expect(result?.body).not.toContain("runfree_oauth_");
  });

  test("a client_credentials JSON request swaps only the secret", async () => {
    const target = seededMediator();
    const result = await target.beforeRequest({
      body: jsonBody({ grant_type: "client_credentials", client_id: "cid", client_secret: SEED_SECRET_HANDLE }),
      headers: { "content-type": "application/json; charset=utf-8", "content-length": "80" },
      method: "POST",
      url: TOKEN_URL,
    });
    expect(JSON.parse(result?.body ?? "{}")).toEqual({ grant_type: "client_credentials", client_id: "cid", client_secret: REAL_SEED_SECRET });
    expect(result?.headers).not.toHaveProperty("content-length");
  });

  test("a JSON body without handles, or that does not parse, passes through unchanged", async () => {
    const target = seededMediator();
    for (const text of [JSON.stringify({ grant_type: "client_credentials", client_id: "cid", client_secret: "plain" }), "{not json"]) {
      expect(await target.beforeRequest({
        body: textBody(text),
        headers: { "content-type": "application/json" },
        method: "POST",
        url: TOKEN_URL,
      })).toBeUndefined();
    }
  });

  test.each([
    ["an unknown handle", { client_secret: UNKNOWN_SECRET_HANDLE }, TOKEN_URL, "unknown OAuth secret handle"],
    ["a client_secret handle sent as client_assertion", { client_assertion: SEED_SECRET_HANDLE }, TOKEN_URL, "unknown OAuth secret handle"],
    ["a refresh handle sent as client_secret", { client_secret: SEED_REFRESH_HANDLE }, TOKEN_URL, "unknown OAuth secret handle"],
    ["a handle used at another provider's token endpoint", { client_secret: SEED_SECRET_HANDLE }, "https://login.other.test/token", "OAuth secret handle used for the wrong token endpoint"],
    ["a seeded handle whose secret file is missing", { client_secret: MISSING_SECRET_HANDLE }, TOKEN_URL, "OAuth seed secret unavailable"],
  ])("refuses %s", async (_name, fields, url, reason) => {
    const target = seededMediator();
    expectRefused(await target.beforeRequest({
      body: jsonBody({ grant_type: "client_credentials", client_id: "cid", ...fields }),
      headers: { "content-type": "application/json" },
      method: "POST",
      url,
    }), reason, ALL_REAL);
  });
});

describe("B3 refresh handle in a JSON body", () => {
  function refreshAt(target: OAuthMediator, refreshToken: string, url: string) {
    return target.beforeRequest({
      body: jsonBody({ grant_type: "refresh_token", refresh_token: refreshToken, client_id: "client-1" }),
      headers: { "content-type": "application/json", "content-length": "120" },
      method: "POST",
      url,
    });
  }

  test("swaps at the token endpoint it was minted for", async () => {
    const target = mcpMediator();
    const { refresh } = await login(target, "l1");
    const result = await refreshAt(target, refresh, TOKEN_URL);
    expect(JSON.parse(result?.body ?? "{}")).toEqual({ grant_type: "refresh_token", refresh_token: "l1-real-refresh", client_id: "client-1" });
    expect(result?.headers).toEqual({ "content-type": "application/json" });
  });

  test("refuses the handle at another token endpoint of the same provider", async () => {
    const target = mcpMediator();
    const { refresh } = await login(target, "l1");
    expectRefused(await refreshAt(target, refresh, ALT_TOKEN_URL), "OAuth refresh handle used for the wrong token endpoint", ["l1-real-refresh", "l1-real-access"]);
  });

  test("refuses the handle at another provider's token endpoint", async () => {
    const target = mcpMediator();
    const { refresh } = await login(target, "l1");
    expectRefused(await refreshAt(target, refresh, "https://other.example.test/token"), "OAuth refresh handle used for the wrong token endpoint", ["l1-real-refresh", "l1-real-access"]);
  });

  test("refuses an access handle sent as refresh_token", async () => {
    const target = mcpMediator();
    const { access } = await login(target, "l1");
    expectRefused(await refreshAt(target, access, TOKEN_URL), "unknown OAuth refresh handle", ["l1-real-refresh", "l1-real-access"]);
  });
});

describe("B4 Authorization: Basic client-secret handle", () => {
  function tokenRequest(target: OAuthMediator, authorization: string, body?: string) {
    return target.beforeRequest({
      ...(body !== undefined ? { body: textBody(body) } : {}),
      headers: { authorization, "content-type": "application/x-www-form-urlencoded" },
      method: "POST",
      url: TOKEN_URL,
    });
  }

  test("swaps the handle and keeps client_id byte-for-byte", async () => {
    const target = mcpMediator();
    const { clientSecret } = await register(target);
    const clientId = "cl ient%3A+/é id";
    const result = await tokenRequest(target, basic(clientId, clientSecret), "grant_type=authorization_code&code=xyz");
    const decoded = decodeBasic(result?.headers?.authorization);
    expect(decoded).toBe(`${clientId}:${REAL_CLIENT_SECRET}`);
    expect(Buffer.from(decoded, "utf8").subarray(0, Buffer.byteLength(clientId)).equals(Buffer.from(clientId, "utf8"))).toBe(true);
    expect(result).not.toHaveProperty("body");
    expect(JSON.stringify(result)).not.toContain("runfree_oauth_");
  });

  test("swaps a percent-encoded handle", async () => {
    const target = mcpMediator();
    const { clientSecret } = await register(target);
    const encoded = clientSecret.replace("runfree_oauth_secret_", "runfree%5Foauth%5Fsecret%5F");
    const result = await tokenRequest(target, basic("client-1", encoded), "grant_type=authorization_code&code=xyz");
    expect(decodeBasic(result?.headers?.authorization)).toBe(`client-1:${REAL_CLIENT_SECRET}`);
  });

  test("forwards the swapped header when the body is empty or absent", async () => {
    const target = mcpMediator();
    const { clientSecret } = await register(target);
    for (const body of ["", undefined]) {
      const result = await tokenRequest(target, basic("client-1", clientSecret), body);
      expect(result).toEqual({ headers: { authorization: basic("client-1", REAL_CLIENT_SECRET), "content-type": "application/x-www-form-urlencoded" } });
    }
  });

  test("swaps the Basic header and body handles together", async () => {
    const target = mcpMediator();
    const { clientSecret } = await register(target);
    const { refresh } = await login(target, "l1");
    const result = await tokenRequest(target, basic("client-1", clientSecret), `grant_type=refresh_token&refresh_token=${refresh}`);
    expect(decodeBasic(result?.headers?.authorization)).toBe(`client-1:${REAL_CLIENT_SECRET}`);
    expect(result?.body).toBe("grant_type=refresh_token&refresh_token=l1-real-refresh");
  });

  test("a Basic secret that is not a handle passes through untouched", async () => {
    const target = mcpMediator();
    await register(target);
    for (const secret of ["plain-secret", "%E0%A4%A", "runfree_oauth_secret_short"]) {
      expect(await tokenRequest(target, basic("client-1", secret), "grant_type=authorization_code&code=xyz")).toBeUndefined();
    }
    expect(await tokenRequest(target, `Basic ${Buffer.from("no-colon").toString("base64")}`, "grant_type=client_credentials")).toBeUndefined();
  });

  test("refuses an unknown handle and a handle minted for another field", async () => {
    const target = mcpMediator();
    const { registrationToken } = await register(target);
    for (const handle of [UNKNOWN_SECRET_HANDLE, registrationToken, registrationToken.replace("runfree_oauth_secret_", "runfree%5Foauth%5Fsecret%5F")]) {
      expectRefused(await tokenRequest(target, basic("client-1", handle), "grant_type=authorization_code&code=xyz"), "unknown OAuth secret handle", ALL_REAL);
    }
  });

  test("refuses a registered client secret at another provider's token endpoint", async () => {
    const target = mcpMediator();
    const { clientSecret } = await register(target);
    expectRefused(await target.beforeRequest({
      body: textBody("grant_type=client_credentials"),
      headers: { authorization: basic("client-1", clientSecret), "content-type": "application/x-www-form-urlencoded" },
      method: "POST",
      url: "https://other.example.test/token",
    }), "OAuth secret handle used for the wrong token endpoint", ALL_REAL);
  });

  test("refuses a registered client secret from another project", async () => {
    const owner = mcpMediator({ projectId: "project-a" });
    const intruder = mcpMediator({ projectId: "project-b" });
    const { clientSecret } = await register(owner);
    expectRefused(await tokenRequest(intruder, basic("client-1", clientSecret), "grant_type=client_credentials"), "OAuth secret handle used for the wrong token endpoint", ALL_REAL);
  });
});

describe("B5 hasOAuthAuthorizationHandle", () => {
  const handle = SEED_SECRET_HANDLE;

  test.each([
    ["a Bearer handle", { authorization: `Bearer ${`runfree_oauth_access_${"x".repeat(32)}`}` }],
    ["a Bearer handle under a mixed-case header name", { Authorization: `bearer ${handle}` }],
    ["a Basic header with a handle secret", { authorization: basic("client", handle) }],
    ["a Basic header with a percent-encoded handle secret", { authorization: basic("client", handle.replace(/_/g, "%5F")) }],
  ])("true for %s", (_name, headers) => {
    expect(hasOAuthAuthorizationHandle(headers)).toBe(true);
  });

  test.each([
    ["no headers", undefined],
    ["no authorization header", { "content-type": "application/json" }],
    ["a Basic header with a non-handle secret", { authorization: basic("client", "plain-secret") }],
    ["a Basic value with no ':'", { authorization: `Basic ${Buffer.from(handle).toString("base64")}` }],
    ["malformed percent-encoding of a non-handle", { authorization: basic("client", "%E0%A4%A") }],
    ["a non-Basic, non-Bearer scheme", { authorization: `Token ${handle}` }],
  ])("false for %s", (_name, headers) => {
    expect(hasOAuthAuthorizationHandle(headers)).toBe(false);
  });
});
