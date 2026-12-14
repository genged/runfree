import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { withoutFsync } from "./without-fsync.ts";

let tmp: string;
let fd: number;

beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-without-fsync-"));
  fd = fs.openSync(path.join(tmp, "file"), "w");
});

afterEach(() => {
  vi.restoreAllMocks();
  fs.closeSync(fd);
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe("withoutFsync", () => {
  it("skips fsync inside the setup and returns the setup's result", () => {
    const fsync = vi.spyOn(fs, "fsyncSync");

    const result = withoutFsync(() => {
      fs.fsyncSync(fd);
      fs.fsyncSync(fd);
      return "built";
    });

    expect(result).toBe("built");
    expect(fsync).not.toHaveBeenCalled();
  });

  it("puts fsync back after a normal return", () => {
    const fsync = vi.spyOn(fs, "fsyncSync");
    const installed = fs.fsyncSync;

    withoutFsync(() => {});

    expect(fs.fsyncSync).toBe(installed);
    fs.fsyncSync(fd);
    expect(fsync).toHaveBeenCalledExactlyOnceWith(fd);
  });

  it("puts the real fsync back when no spy is installed", () => {
    const real = fs.fsyncSync;

    withoutFsync(() => {
      expect(fs.fsyncSync).not.toBe(real);
    });

    expect(fs.fsyncSync).toBe(real);
  });

  it("puts fsync back after the setup throws, and passes the error on", () => {
    const fsync = vi.spyOn(fs, "fsyncSync");
    const installed = fs.fsyncSync;

    expect(() =>
      withoutFsync(() => {
        throw new Error("setup failed");
      }),
    ).toThrow("setup failed");

    expect(fs.fsyncSync).toBe(installed);
    fs.fsyncSync(fd);
    expect(fsync).toHaveBeenCalledExactlyOnceWith(fd);
  });

  it("keeps fsync off in a nested call until the outer one ends", () => {
    const fsync = vi.spyOn(fs, "fsyncSync");
    const installed = fs.fsyncSync;

    withoutFsync(() => {
      withoutFsync(() => fs.fsyncSync(fd));
      fs.fsyncSync(fd);
    });

    expect(fsync).not.toHaveBeenCalled();
    expect(fs.fsyncSync).toBe(installed);
  });

  it("refuses an async setup, with fsync already back for its awaited work", async () => {
    const fsync = vi.spyOn(fs, "fsyncSync");
    const installed = fs.fsyncSync;
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let awaitedWork: Promise<void> | undefined;
    const asyncSetup = (): Promise<void> => {
      awaitedWork = (async () => {
        await gate;
        fs.fsyncSync(fd);
      })();
      return awaitedWork;
    };

    // The type refuses a promise-returning setup; a caller that gets past it
    // (a cast, an `any`) is refused when it runs.
    expect(() => withoutFsync(asyncSetup as unknown as () => void)).toThrow(/must be synchronous/);

    expect(fs.fsyncSync).toBe(installed);
    release();
    await awaitedWork;
    expect(fsync).toHaveBeenCalledExactlyOnceWith(fd);
  });

  it("does not leave an unhandled rejection behind for a refused async setup", async () => {
    const unhandled: unknown[] = [];
    const record = (reason: unknown): void => {
      unhandled.push(reason);
    };
    process.on("unhandledRejection", record);
    try {
      const failing = (): Promise<void> => Promise.reject(new Error("async setup failed"));
      expect(() => withoutFsync(failing as unknown as () => void)).toThrow(/must be synchronous/);
      // Node reports an unhandled rejection after the microtask queue drains.
      await new Promise((resolve) => setImmediate(resolve));
      await new Promise((resolve) => setImmediate(resolve));
    } finally {
      process.off("unhandledRejection", record);
    }
    expect(unhandled).toEqual([]);
  });
});
