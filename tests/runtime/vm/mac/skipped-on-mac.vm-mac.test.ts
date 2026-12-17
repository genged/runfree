// Each Linux VM live file that does not run on a Mac, as one skipped test
// naming why (coverage.ts), so a macOS run shows what it did not cover
// instead of reporting only what passed. Ported files run as their Mac
// counterparts (coverage.ts PORTED_ON_MAC), shared files run as they are
// (SAME_FILE_ON_MAC); neither is listed here.

import { describe, test } from "vitest";

import { LINUX_VM_FILES_ON_MAC, PORTED_ON_MAC, SAME_FILE_ON_MAC } from "./coverage.ts";

describe("Linux VM live files not run on macOS (plan phase M, M1)", () => {
  for (const [file, reason] of Object.entries(LINUX_VM_FILES_ON_MAC)) {
    if (file in PORTED_ON_MAC || SAME_FILE_ON_MAC.includes(file)) continue;
    test.skip(`${file}: ${reason}`, () => {});
  }
});
