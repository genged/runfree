import { describe, expect, test, vi } from "vitest";

// A server class from a second mockttp copy: the named import sees this
// stand-in, while the module object the internals come with still holds the
// real class.
vi.mock("mockttp/dist/server/mockttp-server", async (importOriginal) => {
  const actual = await importOriginal<typeof import("mockttp/dist/server/mockttp-server")>();
  return { ...actual, MockttpServer: class SecondCopyMockttpServer {}, default: { ...actual } };
});

const { MockttpAdapterContractError, runMockttpAdapterSelfTest } = await import("./mockttp-adapter.ts");

describe("mockttp adapter module identity", () => {
  test("refuses to start when the server class is not from the patched internals' copy", async () => {
    const attempt = runMockttpAdapterSelfTest({ cert: "unused", key: "unused" });
    await expect(attempt).rejects.toBeInstanceOf(MockttpAdapterContractError);
    await expect(attempt).rejects.toThrow(/not the instance the pinned internals belong to/);
  });
});
