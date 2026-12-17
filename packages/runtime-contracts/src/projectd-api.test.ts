import { describe, expect, test } from "vitest";

import {
  parseLiveSessions,
  PROJECTD_MAX_REQUEST_BYTES,
  PROJECTD_PROTOCOL_VERSION,
  parseHelloReply,
  parseProjectdReply,
  parseProjectdRequest,
} from "./projectd-api.ts";

const v = PROJECTD_PROTOCOL_VERSION;

describe("parseProjectdRequest", () => {
  test.each([
    ["not JSON", "{", "bad-request"],
    ["an array", "[]", "bad-request"],
    ["a string", '"hello"', "bad-request"],
    ["null", "null", "bad-request"],
    ["no version", '{"op":"hello","build":"x"}', "bad-request"],
    ["version 0", '{"v":0,"op":"hello","build":"x"}', "bad-request"],
    ["fractional version", '{"v":1.5,"op":"hello","build":"x"}', "bad-request"],
    ["unknown op", '{"v":1,"op":"rm -rf"}', "unknown-op"],
    ["inherited op name", '{"v":1,"op":"constructor"}', "unknown-op"],
    ["hello without build", '{"v":1,"op":"hello"}', "bad-request"],
    ["hello with a spaced build", '{"v":1,"op":"hello","build":"a b"}', "bad-request"],
    ["stop with a string force", '{"v":1,"op":"stop","force":"yes"}', "bad-request"],
  ])("%s is refused (%s)", (_name, line, code) => {
    expect(parseProjectdRequest(line)).toMatchObject({ ok: false, code });
  });

  test("a line over the request limit is refused before JSON parsing", () => {
    const line = `{"v":1,"op":"status","pad":"${"x".repeat(PROJECTD_MAX_REQUEST_BYTES)}"}`;
    expect(parseProjectdRequest(line)).toMatchObject({ ok: false, code: "too-large" });
  });

  test("hello, stop and other ops parse; other ops keep their fields as body", () => {
    expect(parseProjectdRequest(`{"v":${v},"op":"hello","build":"0.7.0"}`)).toEqual({ v, op: "hello", build: "0.7.0" });
    expect(parseProjectdRequest(`{"v":9,"op":"stop"}`)).toEqual({ v: 9, op: "stop", force: false });
    expect(parseProjectdRequest(`{"v":${v},"op":"addSession","agent":"claude"}`)).toEqual({ v, op: "addSession", body: { agent: "claude" } });
  });
});

describe("replies", () => {
  test("a reply must be an object with ok; a refusal needs code and message", () => {
    expect(parseProjectdReply("nope")).toMatchObject({ ok: false, code: "bad-request" });
    expect(parseProjectdReply("{}")).toMatchObject({ ok: false, code: "bad-request" });
    expect(parseProjectdReply('{"ok":false}')).toMatchObject({ ok: false, code: "bad-request" });
    expect(parseProjectdReply('{"ok":false,"code":"x","message":"y"}')).toEqual({ ok: false, code: "x", message: "y" });
  });

  test("hello replies are shape-checked before use", () => {
    const good = { ok: true, protocol: 1, build: "0.7.0", proxyBuild: null, pid: 10, sessions: 0, clients: 1 };
    // A daemon that predates partsProxyBuild reads as null (another install's parts, F4).
    expect(parseHelloReply(good)).toEqual({ ...good, partsProxyBuild: null });
    expect(parseHelloReply({ ...good, proxyBuild: "b-1" })).toMatchObject({ proxyBuild: "b-1" });
    expect(parseHelloReply({ ...good, partsProxyBuild: "p-1" })).toMatchObject({ partsProxyBuild: "p-1" });
    for (const bad of [{ ...good, ok: false }, { ...good, protocol: "1" }, { ...good, build: "" }, { ...good, proxyBuild: 3 }, { ...good, partsProxyBuild: "" }, { ...good, partsProxyBuild: 7 }, { ...good, sessions: -1 }, { ...good, pid: 1.5 }]) {
      expect(parseHelloReply(bad)).toBeUndefined();
    }
  });
});

describe("parseLiveSessions (plan WP5.1)", () => {
  const one = { key: "a".repeat(64), sessionId: "rf-20261124-abcdef", agent: "claude", name: "live" };
  test("accepts exact entries", () => {
    expect(parseLiveSessions({ ok: true, liveSessions: [one] })).toEqual([one]);
    expect(parseLiveSessions({ ok: true, liveSessions: [] })).toEqual([]);
  });
  test("anything malformed is no list at all, so no caller picks a session from a partial view", () => {
    for (const reply of [
      { ok: false, liveSessions: [one] },
      { ok: true },
      { ok: true, liveSessions: {} },
      { ok: true, liveSessions: [{ ...one, key: "A".repeat(64) }] },
      { ok: true, liveSessions: [{ ...one, sessionId: "x" }] },
      { ok: true, liveSessions: [{ ...one, agent: "" }] },
      { ok: true, liveSessions: [{ ...one, name: 7 }] },
      { ok: true, liveSessions: [one, { ...one }] },
      { ok: true, liveSessions: [one, null] },
    ]) {
      expect(parseLiveSessions(reply), JSON.stringify(reply)).toBeUndefined();
    }
  });
});
