import { afterEach, describe, expect, test, vi } from "vitest";

// Only the server class is replaced, so the adapter's calls into mockttp's
// rule builders can be recorded; the internals it patches stay real. The
// module object (the adapter's one-copy check) names the same stand-in.
const fakeMockttp = vi.hoisted(() => ({ calls: [] as Array<{ rule: string; args: unknown[] }> }));
vi.mock("mockttp/dist/server/mockttp-server", async (importOriginal) => {
  const actual = await importOriginal<typeof import("mockttp/dist/server/mockttp-server")>();
  const builder = (rule: string) => {
    const self: Record<string, unknown> = {
      matching: () => self,
      always: () => self,
      thenPassThrough: async (...args: unknown[]) => {
        fakeMockttp.calls.push({ rule, args });
      },
      thenRejectConnection: async () => {},
    };
    return self;
  };
  class FakeMockttpServer {
    forAnyRequest() { return builder("request"); }
    forAnyWebSocket() { return builder("websocket"); }
  }
  return { ...actual, MockttpServer: FakeMockttpServer, default: { ...actual, MockttpServer: FakeMockttpServer } };
});

import { AdmissionRegistry } from "./admission.ts";
import { createMockttpAdapter, upstreamPassThroughOptions } from "./mockttp-adapter.ts";
import { PROXY_UPSTREAM_ENV, proxyUpstreamFromEnv, type ProxyUpstream } from "./proxy-upstream.ts";

afterEach(() => {
  fakeMockttp.calls.length = 0;
});

describe("the upstream seam value (VM-PX-2)", () => {
  test("absent → no upstream (the Docker runtime)", () => {
    expect(proxyUpstreamFromEnv({})).toBeUndefined();
  });

  test("exactly http://127.0.0.1:<port> → that upstream", () => {
    expect(proxyUpstreamFromEnv({ [PROXY_UPSTREAM_ENV]: "http://127.0.0.1:9201" })).toEqual({ proxyUrl: "http://127.0.0.1:9201" });
  });

  test.each([
    "",
    " http://127.0.0.1:9201",
    "http://127.0.0.1:9201/",
    "http://127.0.0.1",
    "http://127.0.0.1:0",
    "http://127.0.0.1:65536",
    "http://127.0.0.1:09201",
    "https://127.0.0.1:9201",
    "http://localhost:9201",
    "http://10.0.0.1:9201",
    "http://user:pass@127.0.0.1:9201",
    "socks5://127.0.0.1:9201",
  ])("anything else refuses the start: %j", (value) => {
    expect(() => proxyUpstreamFromEnv({ [PROXY_UPSTREAM_ENV]: value })).toThrow(/refusing to start/);
  });
});

async function passThroughCalls(upstream: ProxyUpstream | undefined): Promise<Array<{ rule: string; args: unknown[] }>> {
  const adapter = await createMockttpAdapter({
    admissions: new AdmissionRegistry(),
    cert: "",
    key: "",
    missingAdmissionResponse: () => ({ response: { statusCode: 403 } }),
    onMissingWebSocket: () => {},
    onProxyAuthRefused: () => {},
    onSniObservation: () => {},
    requestBodyLimitBytes: 1024,
    requestBodyTooLargeResponse: () => ({ response: { statusCode: 413 } }),
    ...(upstream === undefined ? {} : { upstream }),
  });
  await adapter.forAnyRequest().always().thenPassThrough({ beforeRequest: () => undefined, beforeResponse: () => undefined });
  await adapter.forAnyRequest().always().thenPassThrough({ beforeRequest: () => undefined });
  await adapter.forAnyWebSocket().always().thenPassThrough();
  return fakeMockttp.calls;
}

describe("the adapter passes the seam to mockttp only when set", () => {
  test("Docker runtime: mockttp is called exactly as before, with no proxyConfig key anywhere", async () => {
    expect(upstreamPassThroughOptions(undefined)).toEqual({});
    const calls = await passThroughCalls(undefined);
    expect(calls.map((call) => call.rule)).toEqual(["request", "request", "websocket"]);
    expect(Object.keys(calls[0]?.args[0] as object).sort()).toEqual(["beforeRequest", "beforeResponse"]);
    expect(Object.keys(calls[1]?.args[0] as object)).toEqual(["beforeRequest"]);
    expect(calls[0]?.args).toHaveLength(1);
    expect(calls[2]?.args).toEqual([]);
  });

  test("proxy VM: both request rules and the WebSocket rule go through the dialer", async () => {
    const proxyConfig = { proxyUrl: "http://127.0.0.1:9201" };
    const calls = await passThroughCalls({ proxyUrl: "http://127.0.0.1:9201" });
    expect(calls).toHaveLength(3);
    expect(calls[0]?.args[0]).toMatchObject({ proxyConfig });
    expect(calls[1]?.args[0]).toMatchObject({ proxyConfig });
    expect(calls[2]?.args).toEqual([{ proxyConfig }]);
  });
});
