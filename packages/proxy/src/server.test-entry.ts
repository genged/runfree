// Compiled test build of the proxy binary (spec VM-T-7): `main.ts` plus the
// test preloads, built into one executable by the Vitest globalSetup
// (`tests/support/build-test-bundles.ts`). The proxy suite spawns this build,
// so it runs the same runtime and bundle shape as the shipped binary.
//
// Bun ignores Node's `--import` preloads, so what the harness used to preload
// is compiled in here and runs before the proxy module graph loads:
//   - the umask, from RUNFREE_TEST_UMASK (decimal), for the mode tests;
//   - the fs-read observer (`server-observe.test-harness.ts`), active only
//     when RUNFREE_TEST_OBSERVE_LOG names a log file;
//   - exit when stdin ends, with RUNFREE_TEST_EXIT_WITH_STDIN=1, so a shared
//     test proxy dies with the Vitest worker that holds its stdin pipe.
// Test-only: excluded from the proxy tsconfig and never in the proxy image.
import { installReadObserver, TEST_EXIT_WITH_STDIN_ENV, TEST_UMASK_ENV } from "./server-observe.test-harness.js";

const umask = process.env[TEST_UMASK_ENV];
if (umask !== undefined && umask !== "") {
  if (!/^[0-9]+$/.test(umask)) throw new Error(`${TEST_UMASK_ENV} must be a decimal number, got ${umask}`);
  process.umask(Number(umask));
}
if (process.env[TEST_EXIT_WITH_STDIN_ENV] === "1") {
  process.stdin.on("end", () => process.exit(0));
  process.stdin.on("error", () => process.exit(0));
  process.stdin.resume();
}
installReadObserver();

const { startProxyMain } = await import("./main.js");
startProxyMain();
