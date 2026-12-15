import { describe, expect, test, vi } from "vitest";

// A server class from a second mockttp copy: the static import sees this
// stand-in, while the adapter's `require` still loads the real internals.
vi.mock("mockttp/dist/server/mockttp-server", () => ({
  MockttpServer: class SecondCopyMockttpServer {},
}));

const { MockttpAdapterContractError, runMockttpAdapterSelfTest } = await import("./mockttp-adapter.ts");

describe("mockttp adapter module identity", () => {
  test("refuses to start when the server class is not from the patched internals' copy", async () => {
    const attempt = runMockttpAdapterSelfTest({ cert: "unused", key: "unused" });
    await expect(attempt).rejects.toBeInstanceOf(MockttpAdapterContractError);
    await expect(attempt).rejects.toThrow(/not the instance the pinned internals belong to/);
  });
});
