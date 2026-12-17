import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, test } from "vitest";

import { resolveDeclaredBun } from "../../../tests/support/build-test-bundles.ts";
import { installHttp2OriginSetShim, normalizeOriginSet } from "./bun-compat.ts";
import { createUpstreamCertificate } from "./server.test-harness.ts";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-bun-compat-"));
afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));

describe("originSet normalization", () => {
  test("drops the scheme's default port and keeps any other", () => {
    expect(normalizeOriginSet(["https://h:443", "https://h:8443", "https://h", "http://h:80"]))
      .toEqual(["https://h", "https://h:8443", "https://h", "http://h"]);
    expect(normalizeOriginSet(undefined)).toBeUndefined();
  });

  test("wraps only the originSet getter of each session, once", () => {
    class FakeSession {
      readonly marker = "session";
      get originSet(): string[] {
        return ["https://h:443", "https://h:8443"];
      }
    }
    const connected: unknown[][] = [];
    const fake = {
      connect: ((...args: unknown[]) => {
        connected.push(args);
        return new FakeSession();
      }) as unknown as typeof import("node:http2").connect,
    };
    installHttp2OriginSetShim(fake);
    const wrapped = fake.connect;
    installHttp2OriginSetShim(fake);
    expect(fake.connect).toBe(wrapped);

    const session = fake.connect("https://h") as unknown as FakeSession;
    expect(connected).toEqual([["https://h"]]);
    expect(session.marker).toBe("session");
    expect(session.originSet).toEqual(["https://h", "https://h:8443"]);
  });
});

// The canary: runs the same h2 probe on Node and on the declared Bun. When
// Bun stops reporting `:443` in `originSet`, the "Bun still keeps" test fails:
// delete the shim in `bun-compat.ts` and this canary then.
describe("Bun originSet canary", () => {
  const { certPath, keyPath } = createUpstreamCertificate(tmp);
  const probe = path.join(import.meta.dirname, "bun-compat-canary.test-harness.ts");
  const bun = resolveDeclaredBun();
  const run = (command: string, args: readonly string[], mode: "raw" | "shim") => {
    const result = childProcess.spawnSync(command, [...args, probe, certPath, keyPath, mode], {
      encoding: "utf8",
      timeout: 20_000,
    });
    expect(result.status, result.stderr).toBe(0);
    return JSON.parse(result.stdout) as { defaultPort: string[]; otherPort: string[] };
  };

  test("Node drops the default port (the reference behaviour)", () => {
    expect(run(process.execPath, ["--import", "tsx"], "raw")).toEqual({
      defaultPort: ["https://localhost"],
      otherPort: ["https://localhost:8443"],
    });
  });

  test.skipIf("unavailable" in bun)("Bun still keeps :443, so the shim is still needed", () => {
    if ("unavailable" in bun) return;
    expect(run(bun.bun, [], "raw")).toEqual({
      defaultPort: ["https://localhost:443"],
      otherPort: ["https://localhost:8443"],
    });
  });

  test.skipIf("unavailable" in bun)("the shim gives Bun Node's originSet", () => {
    if ("unavailable" in bun) return;
    expect(run(bun.bun, [], "shim")).toEqual({
      defaultPort: ["https://localhost"],
      otherPort: ["https://localhost:8443"],
    });
  });
});
