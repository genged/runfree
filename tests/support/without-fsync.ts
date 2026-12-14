// Runs synchronous test FIXTURE setup with `fs.fsyncSync` turned off.
//
// Host-side state writes are durable: every approval, generation, and pointer
// publish fsyncs its file and its directory. Against a temp dir that a test
// deletes afterwards, that is disk latency only, and most of it is spent
// building the state a test starts from, not in the action the test is about.
//
// Rules for callers:
//
// - Wrap fixture setup only. The action a test is about runs outside, with
//   real fsync. Durability itself is proven in
//   `packages/cli/src/runtime/component-state-v2.test.ts` and the other tests
//   that spy on `fs.fsyncSync`.
// - The setup must be synchronous. The files of the `parallel` project share
//   one `fs` object per worker (`vitest.config.ts`), so the stub must be gone
//   before anything else can run. It is restored before this function
//   returns or throws, and a setup that returns a promise is refused: its
//   awaited work would run after the restore, with real fsync, and a caller
//   could believe otherwise.
// - Only `fs.fsyncSync` on the default `node:fs` object is stubbed, which is
//   the one call product code uses to make a write durable.

import fs from "node:fs";

type Synchronous<T> = T extends PromiseLike<unknown> ? never : T;

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return (typeof value === "object" || typeof value === "function")
    && value !== null
    && typeof (value as { then?: unknown }).then === "function";
}

/**
 * Calls `setup` with `fs.fsyncSync` replaced by a no-op and returns its
 * result. Whatever `fs.fsyncSync` was on entry (the real function, a spy, or
 * an outer call's no-op) is put back before this returns or throws.
 */
export function withoutFsync<T>(setup: () => Synchronous<T>): T {
  const previous = fs.fsyncSync;
  let result: T;
  fs.fsyncSync = () => {};
  try {
    result = setup();
  } finally {
    fs.fsyncSync = previous;
  }
  if (isThenable(result)) {
    // The promise is dropped on purpose; keep its failure from becoming an
    // unhandled rejection that hides the error below.
    Promise.resolve(result).catch(() => {});
    throw new Error("withoutFsync: fixture setup must be synchronous; it returned a promise");
  }
  return result;
}
