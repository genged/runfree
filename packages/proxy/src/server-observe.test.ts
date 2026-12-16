// The read observer guard (spec VM-T-7): a test that asks for the observer
// must fail when the proxy under test does not run it, so "no secret read"
// assertions can never pass vacuously. Also proves the suite's proxy is the
// compiled Bun build and that it passes its startup self-test (socket
// adoption and the trusted admission serial) under that runtime.
import fs from "node:fs";
import path from "node:path";
import { describe, expect, test } from "vitest";

import { resolveDeclaredBun } from "../../../tests/support/build-test-bundles.ts";
import { PROXY_TEST_BINARY_PATH, proxyServerCommand, repoRoot } from "../../../tests/support/prebuilt-entry.ts";
import {
  assertObserverActive,
  OBSERVER_ACTIVE_MARKER,
  readObservedReads,
} from "./server-observe.test-harness.ts";
import { startProxy, tmp, installProxyServerTestFixture } from "./server.test-harness.ts";

installProxyServerTestFixture();

const policy = { hosts: ["api.github.com"], tokens: {} };

describe("observe log", () => {
  test("is active only when its first line is the marker", () => {
    const log = path.join(tmp, "observed.jsonl");
    expect(() => assertObserverActive(log)).toThrow(/read observer is not active/);
    fs.writeFileSync(log, `${JSON.stringify({ kind: "secret", op: "fs.readFileSync", path: "/s/github" })}\n`);
    expect(() => assertObserverActive(log)).toThrow(/read observer is not active/);
    fs.writeFileSync(log, `${OBSERVER_ACTIVE_MARKER}\n${JSON.stringify({ kind: "secret", op: "fs.readFileSync", path: "/s/github" })}\n`);
    expect(() => assertObserverActive(log)).not.toThrow();
    expect(readObservedReads(log)).toEqual([{ kind: "secret", op: "fs.readFileSync", path: "/s/github" }]);
  });
});

describe("proxy under test", () => {
  test("is the compiled Bun test build whenever the declared Bun is available", () => {
    if ("unavailable" in resolveDeclaredBun()) {
      // Offline without a cached Bun: the harness falls back to Node + tsx.
      expect(proxyServerCommand().command).toBe(process.execPath);
      return;
    }
    expect(proxyServerCommand()).toEqual({ command: PROXY_TEST_BINARY_PATH, args: ["server"] });
  });

  test("starts with the observer active and passes its startup self-test", async () => {
    // The server runs `runMockttpAdapterSelfTest` before it listens: reaching
    // "listening" on the compiled build is the self-test passing on Bun.
    const proxy = await startProxy({ observe: true, policy });
    expect(proxy.output()).toMatch(/proxy: listening on :\d+/);
    expect(proxy.observedReads?.()).toEqual([]);
    await proxy.stop();
  });

  test("an observing start fails before any assertion when the build has no observer", async () => {
    // A build without the observer: the plain proxy main, no test preloads.
    const withoutObserver = {
      command: process.execPath,
      args: ["--import", "tsx", path.join(repoRoot, "packages", "proxy", "src", "main.ts"), "server"],
    };
    await expect(startProxy({ observe: true, policy, serverCommand: withoutObserver }))
      .rejects.toThrow(/read observer is not active/);
  });
});
