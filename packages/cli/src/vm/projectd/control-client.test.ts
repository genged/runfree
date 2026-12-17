import { Duplex } from "node:stream";

import { describe, expect, test } from "vitest";

import { PROXY_VM_PATHS, VM_CONTROL_PROTOCOL_VERSION } from "@runfree/runtime-contracts/vm-control";

import { CONTROL_MAX_REPLY_BYTES, ProxyControlClient, ProxyControlError } from "./control-client.ts";

const BOOT = "0f0e0d0c-0b0a-4908-8706-050403020100";
const GEN = `sha256:${"a".repeat(64)}`;
const BUILD = `sha256:${"b".repeat(64)}`;

/** A fake receiver: each opened stream answers its one request line with `answer(request)`. */
function fakeProxy(answer: (request: Record<string, unknown>) => string | undefined) {
  const requests: Record<string, unknown>[] = [];
  let opens = 0;
  const open = (): Duplex => {
    opens += 1;
    let text = "";
    const stream: Duplex = new Duplex({
      read() {},
      write(chunk: Buffer, _encoding, cb) {
        text += chunk.toString("utf8");
        const nl = text.indexOf("\n");
        if (nl >= 0) {
          const request = JSON.parse(text.slice(0, nl)) as Record<string, unknown>;
          requests.push(request);
          const reply = answer(request);
          if (reply !== undefined) setImmediate(() => stream.push(reply));
        }
        cb();
      },
    });
    return stream;
  };
  return { open, requests, opens: () => opens };
}

const ok = () => `${JSON.stringify({ ok: true })}\n`;

describe("refused before any stream is opened (SEC-4 on the host side)", () => {
  test.each([
    ["put", (c: ProxyControlClient) => c.put("/etc/passwd", "x")],
    ["put ../", (c: ProxyControlClient) => c.put(`${PROXY_VM_PATHS.secretsDir}/../passwd`, "x")],
    ["put overlong name", (c: ProxyControlClient) => c.put(`${PROXY_VM_PATHS.secretsDir}/${"a".repeat(129)}`, "x")],
    ["delete the CA key", (c: ProxyControlClient) => c.remove(PROXY_VM_PATHS.caKey)],
    ["get a secret", (c: ProxyControlClient) => c.get(`${PROXY_VM_PATHS.secretsDir}/github`)],
    ["list the OAuth store", (c: ProxyControlClient) => c.list(PROXY_VM_PATHS.oauthDir)],
    ["hostsvc unsorted", (c: ProxyControlClient) => c.hostsvc([9, 1])],
  ])("%s", async (_name, call) => {
    const proxy = fakeProxy(ok);
    await expect(call(new ProxyControlClient(proxy.open))).rejects.toMatchObject({ code: "refused-locally" });
    expect(proxy.opens()).toBe(0);
  });
});

describe("replies are parsed strictly", () => {
  test("hello: a good reply is returned; a malformed boot id, build or extra field is bad-reply", async () => {
    const good = { ok: true, v: VM_CONTROL_PROTOCOL_VERSION, build: BUILD, bootId: BOOT, started: false, controlGeneration: null };
    expect(await new ProxyControlClient(fakeProxy(() => `${JSON.stringify(good)}\n`).open).hello()).toEqual({ build: BUILD, bootId: BOOT, started: false, controlGeneration: null });
    for (const bad of [{ ...good, bootId: "x" }, { ...good, build: "sha256:zz" }, { ...good, extra: 1 }, { ...good, controlGeneration: "g" }, { ...good, v: 2 }]) {
      await expect(new ProxyControlClient(fakeProxy(() => `${JSON.stringify(bad)}\n`).open).hello()).rejects.toMatchObject({ code: "bad-reply" });
    }
  });

  test("a refusal throws its receiver code; get of a missing file is undefined", async () => {
    const proxy = fakeProxy((r) => `${JSON.stringify(r.op === "get" ? { ok: false, code: "not-found", message: "file does not exist" } : { ok: false, code: "binding-stale", message: "restarted" })}\n`);
    const client = new ProxyControlClient(proxy.open);
    await expect(client.put(`${PROXY_VM_PATHS.secretsDir}/github`, "tok", { bootId: BOOT, controlGeneration: GEN })).rejects.toMatchObject({ code: "binding-stale" });
    expect(await client.get("/run/runfree-proxy-status/request-proxy/request-proxy.json")).toBeUndefined();
  });

  test("a refused token put never carries the token in its message", async () => {
    const secret = "ghp_SECRETSECRETSECRET";
    const proxy = fakeProxy(() => `${JSON.stringify({ ok: false, code: "io-error", message: "disk full" })}\n`);
    const error = await new ProxyControlClient(proxy.open).put(`${PROXY_VM_PATHS.secretsDir}/github`, secret).catch((e: unknown) => e as Error);
    expect(error).toBeInstanceOf(ProxyControlError);
    expect(String((error as Error).message)).not.toContain(secret);
    expect(proxy.requests[0]?.data).toBe(Buffer.from(secret).toString("base64"));
  });

  test("not JSON, an oversized reply, a closed stream and silence are errors", async () => {
    await expect(new ProxyControlClient(fakeProxy(() => "nope\n").open).put("/run/runfree-proxy-audit/active.json", "{}")).rejects.toMatchObject({ code: "bad-reply" });
    await expect(new ProxyControlClient(fakeProxy(() => `${"x".repeat(CONTROL_MAX_REPLY_BYTES + 10)}\n`).open).list("/run/runfree-approvals/pending")).rejects.toMatchObject({ code: "bad-reply" });
    const closing = (): Duplex => {
      const d = new Duplex({ read() {}, write(_c, _e, cb) { cb(); setImmediate(() => d.destroy()); } });
      return d;
    };
    await expect(new ProxyControlClient(closing).hello()).rejects.toMatchObject({ code: "transport" });
    await expect(new ProxyControlClient(fakeProxy(() => undefined).open, { timeoutMs: 20 }).hello()).rejects.toThrow("did not answer hello");
  });

  test("a list with a malformed name or a get with bad base64 is bad-reply", async () => {
    await expect(new ProxyControlClient(fakeProxy(() => `${JSON.stringify({ ok: true, names: ["../x"] })}\n`).open).list("/run/runfree-approvals/pending")).rejects.toMatchObject({ code: "bad-reply" });
    await expect(new ProxyControlClient(fakeProxy(() => `${JSON.stringify({ ok: true, data: "!!" })}\n`).open).get("/run/runfree-approvals/pending/x.json")).rejects.toMatchObject({ code: "bad-reply" });
  });
});

test("requests run one at a time, in order, each on its own stream", async () => {
  const proxy = fakeProxy(ok);
  const client = new ProxyControlClient(proxy.open);
  await Promise.all([
    client.put("/run/runfree-proxy-audit/active.json", "a"),
    client.remove("/run/runfree-proxy-audit/active.json"),
    client.hostsvc([80, 443]),
  ]);
  expect(proxy.requests.map((r) => r.op)).toEqual(["put", "delete", "hostsvc"]);
  expect(proxy.opens()).toBe(3);
});
