// The sealed root scripts again, on Bun: the reused root runner runs them on
// the Bun in the proxy binary (`docker-link.ts`), and one-shot calls on Node.
// Every refusal must be the same on both.

import { describe, test } from "vitest";

import { resolveDeclaredBun } from "../../../../tests/support/build-test-bundles.ts";

const bun = resolveDeclaredBun();
if ("unavailable" in bun) {
  describe("sealed root scripts on Bun", () => test.skip(`needs the declared Bun: ${bun.unavailable}`, () => {}));
} else {
  process.env.RUNFREE_TEST_SEALED_SCRIPT_RUNTIME = bun.bun;
  await import("./session-file-publisher.test.ts");
  await import("./session-ip-reuse.test.ts");
  delete process.env.RUNFREE_TEST_SEALED_SCRIPT_RUNTIME;
}
