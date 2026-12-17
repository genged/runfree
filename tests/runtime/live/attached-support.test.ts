// The detached-CLI hang backstop must never end a run its own case still
// holds. Held peers live for their whole case, and the peer-scaling case runs
// for up to `4 * TEST_TIMEOUT_MS`: a fixed backstop shorter than that killed
// peer owners mid-case on a loaded host, and the case then failed on the
// session residue those killed owners left instead of on anything it tests.

import { describe, expect, test } from "vitest";

import { asyncCliHangBackstopMs, currentCaseHangBackstopMs, TEST_TIMEOUT_MS } from "./attached-support.ts";

const LONG_CASE_TIMEOUT_MS = 4 * TEST_TIMEOUT_MS;

describe("asyncCliHangBackstopMs", () => {
  test("outlasts the case that holds the run", () => {
    expect(asyncCliHangBackstopMs(LONG_CASE_TIMEOUT_MS)).toBeGreaterThan(LONG_CASE_TIMEOUT_MS);
    expect(asyncCliHangBackstopMs(TEST_TIMEOUT_MS)).toBeGreaterThan(TEST_TIMEOUT_MS);
  });

  test("keeps the fixed floor outside a case and for short cases", () => {
    const floor = asyncCliHangBackstopMs(undefined);
    expect(floor).toBe(8 * 60_000);
    expect(asyncCliHangBackstopMs(5_000)).toBe(floor);
  });

  test("refuses a timeout that is not a finite non-negative number by keeping the floor", () => {
    const floor = asyncCliHangBackstopMs(undefined);
    for (const value of [Number.NaN, -1, Number.POSITIVE_INFINITY]) expect(asyncCliHangBackstopMs(value)).toBe(floor);
  });
});

describe("currentCaseHangBackstopMs", () => {
  test("reads the running case's own timeout", () => {
    expect(currentCaseHangBackstopMs()).toBeGreaterThan(LONG_CASE_TIMEOUT_MS + 60_000);
  }, LONG_CASE_TIMEOUT_MS + 60_000);
});
