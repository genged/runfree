import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, test } from "vitest";

import {
  generateProxyCA,
  runMockttpAdapterSelfTest,
  type MockttpAdapterSelfTestMutations,
} from "./mockttp-adapter.ts";

let ca: { cert: string; key: string };

beforeAll(async () => {
  ca = await generateProxyCA();
});

describe("mockttp adapter boot contract", () => {
  test("is the sole source module that imports mockttp or its internals", () => {
    const sourceDir = path.dirname(fileURLToPath(import.meta.url));
    const sourceFiles = fs.readdirSync(sourceDir);
    // The scan read this package's sources, not an unrelated directory that
    // merely exists: the adapter itself is there and does import mockttp.
    expect(sourceFiles).toContain("mockttp-adapter.ts");
    expect(fs.readFileSync(path.join(sourceDir, "mockttp-adapter.ts"), "utf8")).toMatch(/from\s+["']mockttp/);
    const offenders = sourceFiles
      .filter((name) => name.endsWith(".ts") && name !== "mockttp-adapter.ts")
      .filter((name) => {
        const source = fs.readFileSync(path.join(sourceDir, name), "utf8");
        return /(?:from\s+["']mockttp|require\(["']mockttp)/.test(source);
      });
    expect(offenders).toEqual([]);
  });

  // mockttp turns `ignoreHostHttpsErrors` into an OpenSSL `@SECLEVEL=0`
  // cipher string, which Bun's BoringSSL rejects: every upstream TLS dial
  // would then fail on the compiled proxy. It would also drop upstream
  // certificate checks. No proxy source may name it.
  test("no proxy source sets ignoreHostHttpsErrors", () => {
    const sourceDir = path.resolve("packages/proxy/src");
    const offenders = fs.readdirSync(sourceDir, { recursive: true, encoding: "utf8" })
      .filter((name) => name.endsWith(".ts") && !name.endsWith("mockttp-adapter.test.ts"))
      .filter((name) => fs.readFileSync(path.join(sourceDir, name), "utf8").includes("ignoreHostHttpsErrors"));
    expect(offenders).toEqual([]);
  });

  test("passes against the pinned dependency's live TLS and request behavior", async () => {
    await expect(runMockttpAdapterSelfTest(ca)).resolves.toBeUndefined();
  });

  const mutations: Array<{ label: string; mutate: MockttpAdapterSelfTestMutations; message: RegExp }> = [
    {
      label: "remote-port propagation",
      mutate: { remotePort: (port) => (port ?? 0) + 1 },
      message: /remotePort propagation failed/,
    },
    {
      label: "tunnel destination propagation",
      mutate: { destinationHost: () => "mutated.invalid" },
      message: /tunnel destination propagation failed/,
    },
    {
      label: "socket metadata seal target",
      mutate: { sealTargetExists: () => false },
      message: /socket metadata seal failed/,
    },
    {
      label: "single-name leaf certificate",
      mutate: { leafSubjectAltName: (value) => `${value}, DNS:mutated.invalid` },
      message: /leaf SAN contract failed/,
    },
    {
      label: "private connection serial mapping",
      mutate: { trustedSerial: (serial) => (serial ?? 0) + 1 },
      message: /trusted socket admission serial did not survive/,
    },
    {
      label: "request body truncation signal wiring (the completion backstop still refuses)",
      mutate: { unwireBodyTruncationSignal: true },
      message: /request body truncation signal is not wired: the refusal came from the incomplete backstop/,
    },
    {
      // F2: one read both crosses the limit and completes the message, so the
      // body is complete when the refusal is decided; the byte count catches it.
      label: "request body truncation signal wiring, with the over-limit body complete in one write (the byte-count backstop still refuses)",
      mutate: { unwireBodyTruncationSignal: true, completeOverLimitBody: true },
      message: /request body truncation signal is not wired: the refusal came from the counted backstop/,
    },
    {
      // F3: a mockttp that ignores maxBodySize waits for the rest of the body
      // forever; the self-test must fail with a diagnosis, not hang startup.
      label: "the server's body limit (mockttp ignores maxBodySize)",
      mutate: { serverBodyLimitBytes: () => 1024 * 1024 * 1024 },
      message: /no response to the over-limit body within 5 s/,
    },
    {
      // VM-PX-13: mockttp copies every response byte into a tracking stream
      // nothing in the proxy reads, so a download held its whole body.
      label: "the response tracking patch (mockttp keeps a copy of every response body)",
      mutate: { keepResponseTrackingCopy: true },
      message: /response body tracking copy is kept: mockttp's tracking stream received 4194311 bytes/,
    },
    {
      // A mockttp that no longer tracks responses through `trackResponse`
      // leaves the tracking stream empty without the patch ever running; the
      // positive control catches it where the zero-byte check cannot.
      label: "the response tracking hook (mockttp no longer calls trackResponse)",
      mutate: { bypassResponseTracking: true },
      message: /response tracking patch did not run: mockttp's trackResponse was not called for a passed-through download/,
    },
  ];

  for (const mutation of mutations) {
    test(`aborts startup when ${mutation.label} changes`, async () => {
      await expect(runMockttpAdapterSelfTest({ ...ca, mutations: mutation.mutate }))
        .rejects.toThrow(mutation.message);
    });
  }
});
