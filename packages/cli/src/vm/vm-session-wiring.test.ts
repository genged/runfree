import { describe, expect, test } from "vitest";

import type { RuntimeAdminIntent, RuntimeContext, RuntimeIO } from "../runtime/types.ts";
import type { VmLifecycleDeps } from "./vm-lifecycle.ts";
import { launchDepsFor } from "./vm-session-wiring.ts";

describe("VM session launch wiring", () => {
  test("the launch's source-truth token sync asks to wait out a busy control lock, as a Docker launch does", async () => {
    const intents: RuntimeAdminIntent[] = [];
    const io = { admin: async (intent: RuntimeAdminIntent) => { intents.push(intent); return 0; } } as unknown as RuntimeIO;
    const unused = async (): Promise<never> => { throw new Error("not used by this test"); };
    const deps = launchDepsFor({
      lifecycle: {} as VmLifecycleDeps,
      start: unused,
      connect: unused,
      setPolicy: unused,
      readCa: () => "",
    });
    expect(await deps.syncTokens({} as RuntimeContext, io, false)).toBe(0);
    expect(intents).toEqual([{ kind: "token-sync", verbose: false, controlLockWait: true }]);
  });
});
