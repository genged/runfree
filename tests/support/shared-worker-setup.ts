// Vitest setup for the `parallel` project, whose files share one module cache
// per worker (`vitest.config.ts`). It runs before each test file.
//
// Product state that lives for the whole process outlives a test file there.
// The CLI buffers warnings in one module-level list and prints them when a
// command ends; a file that calls product code which warns, and never reaches
// that end, leaves its warnings for the next file to print. A file with a
// module cache of its own started with that list empty, so each file here
// starts with it empty too.
//
// Only state a later file has been seen to read belongs here. Anything else
// that leaks shows up as a failure in a shuffled run
// (`pnpm exec vitest run --sequence.shuffle.files`) or in the isolated run
// (`make test-unit-isolated`), and is fixed where it leaks.

import { beforeAll } from "vitest";

import { flushWarnings, setOutputWriterForTest } from "../../packages/cli/src/warnings.ts";

beforeAll(() => {
  // Drop, do not print: these are an earlier file's warnings.
  setOutputWriterForTest(() => {});
  flushWarnings();
  setOutputWriterForTest(undefined);
});
