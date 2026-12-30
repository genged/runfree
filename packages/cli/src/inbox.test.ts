import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import { CliError } from "./errors.ts";
import {
  CONTAINER_INBOX_DIR,
  MAX_IMPORTED_IMAGE_BYTES,
  cleanupInbox,
  containerInboxPath,
  ensureInbox,
  inboxMount,
  importedImageName,
  importImageFromClipboard,
} from "./inbox.ts";

let tmp: string;

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-inbox-")));
});

afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(tmp, { recursive: true, force: true });
});

// Runs fn and returns the error it threw, so tests can check the exact class
// (a CliError from die(), not a raw Node errno error) and the full message.
function thrownBy(fn: () => unknown): unknown {
  try {
    fn();
  } catch (error) {
    return error;
  }
  throw new Error("expected function to throw");
}

function expectUnsafeInboxRefusal(fn: () => unknown, hostInbox: string): void {
  const error = thrownBy(fn);
  expect(error).toBeInstanceOf(CliError);
  expect(error).not.toHaveProperty("code");
  expect((error as CliError).message).toBe(`Runfree inbox must be a normal directory: ${hostInbox}`);
}

type UnsafeInbox = {
  name: string;
  // Creates the unsafe entry at hostInbox and returns paths that must survive.
  make: (hostInbox: string) => { target?: string };
};

const UNSAFE_INBOXES: UnsafeInbox[] = [
  {
    name: "a regular file",
    make: (hostInbox) => {
      fs.writeFileSync(hostInbox, "not a dir");
      return {};
    },
  },
  {
    name: "a symlink to a regular file",
    make: (hostInbox) => {
      const target = path.join(tmp, "target-file");
      fs.writeFileSync(target, "target");
      fs.symlinkSync(target, hostInbox);
      return { target };
    },
  },
  {
    name: "a dangling symlink",
    make: (hostInbox) => {
      fs.symlinkSync(path.join(tmp, "missing-target"), hostInbox);
      return {};
    },
  },
  {
    name: "a symlink to a directory",
    make: (hostInbox) => {
      const target = path.join(tmp, "target-dir");
      fs.mkdirSync(target);
      fs.symlinkSync(target, hostInbox, "dir");
      return { target };
    },
  },
];

describe("ensureInbox refuses an unsafe existing inbox before mkdir and legacy handling", () => {
  for (const unsafe of UNSAFE_INBOXES) {
    test(`refuses ${unsafe.name} without chmod, legacy changes, or warnings`, () => {
      const stateDir = path.join(tmp, "state");
      fs.mkdirSync(stateDir);
      const hostInbox = path.join(stateDir, "inbox");
      const legacy = path.join(stateDir, "images");
      fs.mkdirSync(legacy);
      fs.writeFileSync(path.join(legacy, "legacy.png"), "legacy");
      const { target } = unsafe.make(hostInbox);
      const targetMode = target ? fs.statSync(target).mode : undefined;
      const mkdirSpy = vi.spyOn(fs, "mkdirSync");
      const chmodSpy = vi.spyOn(fs, "chmodSync");
      const warnings: string[] = [];

      expectUnsafeInboxRefusal(() => ensureInbox(hostInbox, (message) => warnings.push(message)), hostInbox);

      expect(mkdirSpy).not.toHaveBeenCalled();
      expect(chmodSpy).not.toHaveBeenCalled();
      expect(warnings).toEqual([]);
      expect(fs.readdirSync(legacy)).toEqual(["legacy.png"]);
      expect(fs.readFileSync(path.join(legacy, "legacy.png"), "utf8")).toBe("legacy");
      if (target) expect(fs.statSync(target).mode).toBe(targetMode);
    });
  }

  test("keeps the post-mkdir check: an inbox swapped for a symlink after mkdir is refused before chmod", () => {
    const hostInbox = path.join(tmp, "state", "inbox");
    const outside = path.join(tmp, "outside");
    fs.mkdirSync(outside);
    // chmod is not subject to the process umask, so the baseline is fixed.
    fs.chmodSync(outside, 0o755);
    const outsideModeBefore = fs.statSync(outside).mode & 0o777;
    expect(outsideModeBefore).toBe(0o755);
    const realMkdir = fs.mkdirSync;
    vi.spyOn(fs, "mkdirSync").mockImplementation(((target: fs.PathLike, options?: fs.MakeDirectoryOptions) => {
      const result = realMkdir(target, options);
      fs.rmdirSync(hostInbox);
      fs.symlinkSync(outside, hostInbox, "dir");
      return result;
    }) as typeof fs.mkdirSync);
    const chmodSpy = vi.spyOn(fs, "chmodSync");

    expectUnsafeInboxRefusal(() => ensureInbox(hostInbox), hostInbox);

    expect(chmodSpy).not.toHaveBeenCalled();
    expect(fs.statSync(outside).mode & 0o777).toBe(outsideModeBefore);
  });

  test("creates a missing inbox with mode 0700 and re-tightens an existing normal inbox", () => {
    const hostInbox = path.join(tmp, "state", "inbox");
    ensureInbox(hostInbox);
    expect(fs.lstatSync(hostInbox).isDirectory()).toBe(true);
    expect(fs.statSync(hostInbox).mode & 0o777).toBe(0o700);

    fs.chmodSync(hostInbox, 0o755);
    const warnings: string[] = [];
    ensureInbox(hostInbox, (message) => warnings.push(message));
    expect(warnings).toEqual([]);
    expect(fs.statSync(hostInbox).mode & 0o777).toBe(0o700);
  });

  test("warns and keeps an unsafe legacy entry that is a regular file when the inbox is missing", () => {
    const stateDir = path.join(tmp, "state");
    fs.mkdirSync(stateDir);
    const legacy = path.join(stateDir, "images");
    const hostInbox = path.join(stateDir, "inbox");
    fs.writeFileSync(legacy, "legacy file");
    const warnings: string[] = [];

    ensureInbox(hostInbox, (message) => warnings.push(message));

    expect(warnings).toEqual([`legacy Runfree image inbox is not a normal directory; kept at ${legacy}`]);
    expect(fs.readFileSync(legacy, "utf8")).toBe("legacy file");
    expect(fs.lstatSync(hostInbox).isDirectory()).toBe(true);
    expect(fs.statSync(hostInbox).mode & 0o777).toBe(0o700);
  });
});

describe("cleanupInbox refuses an unsafe inbox without following it", () => {
  const OLD = new Date("2026-05-14T15:30:12.000Z");
  const LATER = new Date("2026-05-20T00:00:00.000Z");

  for (const options of [{}, { all: true }]) {
    test(`refuses a symlink to a directory of matching images and deletes nothing (${JSON.stringify(options)})`, () => {
      const target = path.join(tmp, "target-dir");
      fs.mkdirSync(target);
      const image = path.join(target, "clip-2026-05-14-153012-a8f3.png");
      fs.writeFileSync(image, "victim");
      fs.utimesSync(image, OLD, OLD);
      const hostInbox = path.join(tmp, "inbox");
      fs.symlinkSync(target, hostInbox, "dir");
      const rmSpy = vi.spyOn(fs, "rmSync");
      const readdirSpy = vi.spyOn(fs, "readdirSync");

      expectUnsafeInboxRefusal(() => cleanupInbox(hostInbox, LATER, options), hostInbox);

      expect(readdirSpy).not.toHaveBeenCalled();
      expect(rmSpy).not.toHaveBeenCalled();
      expect(fs.readFileSync(image, "utf8")).toBe("victim");
    });
  }

  for (const unsafe of UNSAFE_INBOXES.filter((entry) => entry.name !== "a symlink to a directory")) {
    test(`refuses ${unsafe.name}`, () => {
      const hostInbox = path.join(tmp, "inbox");
      const { target } = unsafe.make(hostInbox);
      const readdirSpy = vi.spyOn(fs, "readdirSync");

      expectUnsafeInboxRefusal(() => cleanupInbox(hostInbox, LATER, { all: true }), hostInbox);

      expect(readdirSpy).not.toHaveBeenCalled();
      if (target) expect(fs.readFileSync(target, "utf8")).toBe("target");
    });
  }

  test("returns no removals for a missing inbox", () => {
    const hostInbox = path.join(tmp, "missing", "inbox");
    expect(cleanupInbox(hostInbox)).toEqual([]);
    expect(cleanupInbox(hostInbox, new Date(), { all: true })).toEqual([]);
    expect(fs.existsSync(hostInbox)).toBe(false);
  });
});

describe("Runfree inbox Phase 1", () => {
  test("uses one fixed read-only container path outside every project layout", () => {
    const hostInbox = path.join(tmp, "state", "inbox");
    ensureInbox(hostInbox);

    expect(inboxMount()).toEqual({
      type: "bind",
      source: "${RUNFREE_INBOX_DIR:?RUNFREE_INBOX_DIR is required}",
      target: CONTAINER_INBOX_DIR,
      readOnly: true,
    });
    expect(fs.statSync(hostInbox).isDirectory()).toBe(true);
    expect(containerInboxPath("clip-2026-05-14-153012-a8f3.png")).toBe(
      `${CONTAINER_INBOX_DIR}/clip-2026-05-14-153012-a8f3.png`,
    );
  });

  test("generates stable safe image names and rejects unsafe names for container paths", () => {
    expect(importedImageName(new Date("2026-05-14T15:30:12.000Z"), Buffer.from("a8f3", "hex"))).toBe(
      "clip-2026-05-14-153012-a8f3.png",
    );
    expect(() => containerInboxPath("../secret.png")).toThrow("invalid imported image filename");
    expect(() => containerInboxPath("clip-2026-05-14-153012-a8f3.jpg")).toThrow("invalid imported image filename");
  });

  test("imports only bounded PNG clipboard data into the fixed inbox", () => {
    const source = path.join(tmp, "source.png");
    const hostInbox = path.join(tmp, "state", "inbox");
    fs.writeFileSync(source, Buffer.from([0x89, 0x50, 0x4e, 0x47, 1, 2, 3]));

    const result = importImageFromClipboard({
      env: {
        RUNFREE_TEST_CLIPBOARD_IMAGE_PATH: source,
        RUNFREE_TEST_INBOX_RANDOM: "a8f3",
      },
      hostInbox,
      now: new Date("2026-05-14T15:30:12.000Z"),
    });

    expect(result.containerPath).toBe(`${CONTAINER_INBOX_DIR}/clip-2026-05-14-153012-a8f3.png`);
    expect(fs.readFileSync(result.hostPath)).toEqual(fs.readFileSync(source));
  });

  test("rejects invalid and oversized clipboard bytes before creating an inbox file", () => {
    const hostInbox = path.join(tmp, "state", "inbox");
    const source = path.join(tmp, "source.png");
    fs.writeFileSync(source, "not png");
    expect(() => importImageFromClipboard({
      env: { RUNFREE_TEST_CLIPBOARD_IMAGE_PATH: source },
      hostInbox,
    })).toThrow("did not contain PNG image data");
    expect(fs.readdirSync(hostInbox)).toEqual([]);

    fs.writeFileSync(source, Buffer.concat([
      Buffer.from([0x89, 0x50, 0x4e, 0x47]),
      Buffer.alloc(MAX_IMPORTED_IMAGE_BYTES - 3),
    ]));
    expect(() => importImageFromClipboard({
      env: { RUNFREE_TEST_CLIPBOARD_IMAGE_PATH: source },
      hostInbox,
    })).toThrow("clipboard image exceeds");
    expect(fs.readdirSync(hostInbox)).toEqual([]);
  });

  test("cleans only minted files and supports an explicit all-files cleanup", () => {
    const hostInbox = path.join(tmp, "state", "inbox");
    ensureInbox(hostInbox);
    const oldImage = path.join(hostInbox, "clip-2026-05-14-153012-a8f3.png");
    const freshImage = path.join(hostInbox, "clip-2026-05-14-153013-a8f4.png");
    const unrelated = path.join(hostInbox, "notes.txt");
    const matchingSymlink = path.join(hostInbox, "clip-2026-05-14-153014-a8f5.png");
    const matchingHardLink = path.join(hostInbox, "clip-2026-05-14-153015-a8f6.png");
    fs.writeFileSync(oldImage, "old");
    fs.writeFileSync(freshImage, "fresh");
    fs.writeFileSync(unrelated, "keep");
    fs.symlinkSync(unrelated, matchingSymlink);
    fs.linkSync(unrelated, matchingHardLink);
    const oldTime = new Date("2026-05-14T15:30:12.000Z");
    const freshTime = new Date("2026-05-15T15:29:13.000Z");
    fs.utimesSync(oldImage, oldTime, oldTime);
    fs.utimesSync(freshImage, freshTime, freshTime);

    expect(cleanupInbox(hostInbox, new Date("2026-05-15T15:30:13.000Z"))).toEqual([oldImage]);
    expect(fs.existsSync(freshImage)).toBe(true);
    expect(fs.lstatSync(matchingSymlink).isSymbolicLink()).toBe(true);
    expect(fs.existsSync(matchingHardLink)).toBe(true);
    expect(cleanupInbox(hostInbox, new Date(), { all: true })).toEqual([freshImage]);
    expect(fs.existsSync(unrelated)).toBe(true);
    expect(fs.lstatSync(matchingSymlink).isSymbolicLink()).toBe(true);
    expect(fs.existsSync(matchingHardLink)).toBe(true);
  });

  test("atomically migrates the legacy host-state directory with files intact", () => {
    const stateDir = path.join(tmp, "state");
    const legacy = path.join(stateDir, "images");
    const inbox = path.join(stateDir, "inbox");
    fs.mkdirSync(legacy, { recursive: true });
    fs.writeFileSync(path.join(legacy, "clip-2026-05-14-153012-a8f3.png"), "legacy");

    ensureInbox(inbox);

    expect(fs.existsSync(legacy)).toBe(false);
    expect(fs.readFileSync(path.join(inbox, "clip-2026-05-14-153012-a8f3.png"), "utf8")).toBe("legacy");
  });

  test("does not merge or follow unsafe legacy state", () => {
    const stateDir = path.join(tmp, "state");
    const legacy = path.join(stateDir, "images");
    const inbox = path.join(stateDir, "inbox");
    fs.mkdirSync(legacy, { recursive: true });
    fs.mkdirSync(inbox, { recursive: true });
    fs.writeFileSync(path.join(legacy, "legacy.png"), "legacy");
    const warnings: string[] = [];

    ensureInbox(inbox, (message) => warnings.push(message));

    expect(warnings).toEqual([expect.stringContaining("new inbox already exists")]);
    expect(fs.readFileSync(path.join(legacy, "legacy.png"), "utf8")).toBe("legacy");

    fs.rmSync(inbox, { recursive: true });
    fs.rmSync(legacy, { recursive: true });
    const outside = path.join(tmp, "outside");
    fs.mkdirSync(outside);
    fs.symlinkSync(outside, legacy, "dir");
    warnings.length = 0;
    ensureInbox(inbox, (message) => warnings.push(message));
    expect(warnings).toEqual([expect.stringContaining("not a normal directory")]);
    expect(fs.lstatSync(legacy).isSymbolicLink()).toBe(true);
    expect(fs.readdirSync(outside)).toEqual([]);
  });
});
