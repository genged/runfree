import { describe, expect, test } from "vitest";

import { describeMemoryLimit, launchPeerStress, liveRuntimeWorkers } from "./workers.ts";

const GIB = 1024 ** 3;

function workersFor(memoryGiB: number | undefined, tierDefault = 4, configured?: string) {
  let asked = 0;
  const result = liveRuntimeWorkers({
    configured,
    tierDefault,
    dockerMemoryBytes: () => {
      asked += 1;
      return memoryGiB === undefined ? undefined : Math.round(memoryGiB * GIB);
    },
  });
  return { ...result, asked };
}

describe("live runtime workers", () => {
  test.each([
    [2, 4, 1],
    [3, 4, 3],
    [3.8, 4, 4],
    [7.7, 4, 4],
    [32, 4, 4],
    [7.7, 2, 2],
    [0.5, 4, 1],
    [3.8, 8, 4],
    [5, 8, 6],
    [13, 8, 8],
    [64, 8, 8],
  ])("%s GiB of Docker memory with tier default %s runs %s file(s) at a time", (memory, tierDefault, workers) => {
    expect(workersFor(memory, tierDefault).workers).toBe(workers);
  });

  test("unknown Docker memory runs one file at a time and says why", () => {
    const result = workersFor(undefined);
    expect(result.workers).toBe(1);
    expect(describeMemoryLimit(result)).toBe(
      "runtime-live: 1 file(s) at a time instead of 4 (Docker memory is unknown); set TEST_RUNTIME_WORKERS to override",
    );
  });

  test("a memory cap is reported; the tier default is not", () => {
    expect(describeMemoryLimit(workersFor(2))).toBe(
      "runtime-live: 1 file(s) at a time instead of 4 (Docker has 2.0 GiB); set TEST_RUNTIME_WORKERS to override",
    );
    expect(describeMemoryLimit(workersFor(32))).toBeUndefined();
  });

  test("an explicit setting wins without asking Docker", () => {
    const result = workersFor(3.8, 4, "6");
    expect(result.workers).toBe(6);
    expect(result.asked).toBe(0);
    expect(describeMemoryLimit(result)).toBeUndefined();
  });

  test.each(["0", "one", "-1", "1.5", " 2"])("refuses the malformed setting %j", (configured) => {
    expect(() => workersFor(32, 4, configured)).toThrow(/TEST_RUNTIME_WORKERS must be a positive integer/u);
  });
});

describe("launch peer stress", () => {
  const stressFor = (memoryGiB: number | undefined, configured?: string, fullScale = true) => {
    let asked = 0;
    const result = launchPeerStress({
      configured,
      fullScale,
      dockerMemoryBytes: () => {
        asked += 1;
        return memoryGiB === undefined ? undefined : Math.round(memoryGiB * GIB);
      },
    });
    return { ...result, asked };
  };

  test.each([
    [3.8, 11],
    [1, 0],
    [7.7, 24],
  ])("%s GiB of Docker memory holds %s peers", (memory, stress) => {
    expect(stressFor(memory).stress).toBe(stress);
  });

  test("a memory cap is reported; the default is not", () => {
    expect(stressFor(3.8).note).toBe(
      "launch-latency: peer stress holds 11 peers instead of 24 (Docker has 3.8 GiB); set LAUNCH_PEER_STRESS to override",
    );
    expect(stressFor(64).note).toBeUndefined();
  });

  test("the gate holds a few peers; the scale run holds the full count", () => {
    expect(stressFor(64, undefined, false)).toEqual({ stress: 4, asked: 1 });
    expect(stressFor(64, undefined, true)).toEqual({ stress: 24, asked: 1 });
    expect(stressFor(undefined, undefined, false)).toEqual({ stress: 4, asked: 1 });
    // The gate's count is capped by memory the same way.
    expect(stressFor(1.9, undefined, false).stress).toBe(2);
  });

  test("unknown Docker memory keeps the default", () => {
    expect(stressFor(undefined)).toEqual({ stress: 24, asked: 1 });
  });

  test("an explicit setting wins without asking Docker, and zero is allowed", () => {
    expect(stressFor(3.8, "40")).toEqual({ stress: 40, asked: 0 });
    expect(stressFor(3.8, "0")).toEqual({ stress: 0, asked: 0 });
  });

  test.each(["-1", "ten", "1.5", "01"])("refuses the malformed setting %j", (configured) => {
    expect(() => stressFor(32, configured)).toThrow(/LAUNCH_PEER_STRESS must be a non-negative integer/u);
  });
});
