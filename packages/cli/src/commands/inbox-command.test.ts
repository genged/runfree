// `runfree inbox paste|clean`, the deprecated `runfree paste-image` leaf, and
// the host-inbox boundary in `../inbox.ts`. The inbox is bind-mounted
// read-only into the untrusted agent container, so these tests pin the
// host-side refusals (unsafe inbox dir, unsafe clipboard source, collisions,
// cleanup guards) by their observable effect on disk and on stdout/stderr.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, type MockInstance, test, vi } from "vitest";

import { CliError } from "../errors.ts";
import {
  CONTAINER_INBOX_DIR,
  INBOX_CLEANUP_AGE_MS,
  MAX_IMPORTED_IMAGE_BYTES,
  cleanupInbox,
  containerInboxPath,
  copyTextToHostClipboard,
  ensureInbox,
  importImageFromClipboard,
  importedImageName,
  inboxContainerDir,
  tryCopyTextToHostClipboard,
} from "../inbox.ts";
import { runCommandApp } from "./app.ts";
import { createCommandContext, type RunfreeCommandContext } from "./context.ts";

const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x01, 0x02, 0x03]);
const MINTED_RE = /^\/runfree\/inbox\/clip-\d{4}-\d{2}-\d{2}-\d{6}-[a-f0-9]{4,16}\.png$/;
const DEPRECATION = "warning: `runfree paste-image` is deprecated; use `runfree inbox paste`";
const DAY_MS = 24 * 60 * 60 * 1000;
const REAL_PLATFORM = Object.getOwnPropertyDescriptor(process, "platform") as PropertyDescriptor;
const isRoot = process.getuid?.() === 0;

let tmp: string;
let logSpy: MockInstance<typeof console.log>;
let errorSpy: MockInstance<typeof console.error>;

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-inbox-cmd-")));
  logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
  errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  Object.defineProperty(process, "platform", REAL_PLATFORM);
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  fs.rmSync(tmp, { recursive: true, force: true });
});

// The macOS and non-macOS clipboard branches are selected by
// process.platform. Pinning it per test runs both sides on every host; the
// macOS side then spawns fake `osascript`/`pbcopy` scripts from a temp PATH.
function setPlatform(platform: NodeJS.Platform): void {
  Object.defineProperty(process, "platform", { ...REAL_PLATFORM, value: platform });
}

function fakeBin(scripts: Record<string, string>): string {
  const bin = path.join(tmp, "bin");
  fs.mkdirSync(bin, { recursive: true });
  for (const [name, body] of Object.entries(scripts)) {
    fs.writeFileSync(path.join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o700 });
  }
  return `${bin}:/usr/bin:/bin`;
}

function stdout(): string[] {
  return logSpy.mock.calls.map((call) => call.map(String).join(" "));
}

function stderr(): string[] {
  return errorSpy.mock.calls.map((call) => call.map(String).join(" "));
}

function writeClipboardPng(bytes: Buffer = PNG): string {
  const source = path.join(tmp, "clipboard.png");
  fs.writeFileSync(source, bytes);
  return source;
}

function commandContext(extraEnv: NodeJS.ProcessEnv = {}): RunfreeCommandContext {
  const projectRoot = path.join(tmp, "project");
  fs.mkdirSync(projectRoot, { recursive: true });
  const home = path.join(tmp, "home");
  return createCommandContext({
    projectRoot,
    invocationCwd: projectRoot,
    commandName: "inbox",
    env: {
      HOME: home,
      XDG_CONFIG_HOME: path.join(home, ".config"),
      XDG_DATA_HOME: path.join(home, ".local", "share"),
      XDG_STATE_HOME: path.join(home, ".local", "state"),
      XDG_CACHE_HOME: path.join(home, ".cache"),
      ...extraEnv,
    },
  });
}

const runDefault = async (): Promise<number> => {
  throw new Error("runDefault must not be called by inbox commands");
};

function inboxDirOf(context: RunfreeCommandContext): string {
  const inboxDir = context.projectInfo().paths.inboxDir;
  expect(inboxDir.startsWith(`${tmp}${path.sep}`)).toBe(true);
  return inboxDir;
}

function listInbox(inboxDir: string): string[] {
  return fs.existsSync(inboxDir) ? fs.readdirSync(inboxDir).sort() : [];
}

function mode(target: string): number {
  return fs.statSync(target).mode & 0o777;
}

function setAge(target: string, ageMs: number): void {
  const at = new Date(Date.now() - ageMs);
  fs.utimesSync(target, at, at);
}

// A clean fixture: two old and two fresh minted files plus files the cleanup
// must never touch (unrelated name, symlink and hardlink with minted names).
function seedCleanFixture(inboxDir: string) {
  fs.mkdirSync(inboxDir, { recursive: true, mode: 0o700 });
  const oldA = path.join(inboxDir, "clip-2026-01-01-000000-aaaa.png");
  const oldB = path.join(inboxDir, "clip-2026-01-02-000000-bbbb.png");
  const fresh = path.join(inboxDir, "clip-2026-12-18-000000-cccc.png");
  const unrelated = path.join(inboxDir, "notes.txt");
  const outsideTarget = path.join(tmp, "outside-target.png");
  const symlink = path.join(inboxDir, "clip-2026-01-03-000000-dddd.png");
  const hardlink = path.join(inboxDir, "clip-2026-01-04-000000-eeee.png");
  const hardlinkTwin = path.join(tmp, "hardlink-twin.png");
  for (const file of [oldA, oldB, fresh, unrelated, outsideTarget, hardlinkTwin]) fs.writeFileSync(file, "x");
  fs.symlinkSync(outsideTarget, symlink);
  fs.linkSync(hardlinkTwin, hardlink);
  for (const file of [oldA, oldB, unrelated, outsideTarget, hardlinkTwin]) setAge(file, 2 * DAY_MS);
  return { oldA, oldB, fresh, unrelated, outsideTarget, symlink, hardlink, hardlinkTwin };
}

describe("runfree inbox paste (B1, B2)", () => {
  test("B1 imports the exact PNG bytes into a 0700 inbox as a 0600 file and prints its container path", async () => {
    const context = commandContext({
      RUNFREE_TEST_CLIPBOARD_IMAGE_PATH: writeClipboardPng(),
      RUNFREE_TEST_INBOX_RANDOM: "a8f3",
    });

    await expect(runCommandApp(context, ["inbox", "paste"], runDefault)).resolves.toBe(0);

    const inboxDir = inboxDirOf(context);
    const files = listInbox(inboxDir);
    expect(files).toHaveLength(1);
    expect(files[0]).toMatch(/^clip-\d{4}-\d{2}-\d{2}-\d{6}-a8f3\.png$/);
    expect(stdout()).toEqual([`/runfree/inbox/${files[0]}`]);
    expect(stdout()[0]).toMatch(MINTED_RE);
    expect(stderr()).toEqual([]);
    const hostPath = path.join(inboxDir, files[0] as string);
    expect(fs.readFileSync(hostPath).equals(PNG)).toBe(true);
    expect(mode(hostPath)).toBe(0o600);
    expect(mode(inboxDir)).toBe(0o700);
  });

  test("B2 --copy with an injected copy error still imports and warns on stderr", async () => {
    const context = commandContext({
      RUNFREE_TEST_CLIPBOARD_IMAGE_PATH: writeClipboardPng(),
      RUNFREE_TEST_INBOX_RANDOM: "b00c",
      RUNFREE_TEST_CLIPBOARD_COPY_ERROR: "pbcopy exploded",
    });

    await expect(runCommandApp(context, ["inbox", "paste", "--copy"], runDefault)).resolves.toBe(0);

    const files = listInbox(inboxDirOf(context));
    expect(files).toHaveLength(1);
    const containerPath = `/runfree/inbox/${files[0]}`;
    expect(stdout()).toEqual([containerPath]);
    expect(stderr()).toEqual([`warning: image imported at ${containerPath}; copy failed: pbcopy exploded`]);
  });

  test("B2 --copy on macOS copies the container path with pbcopy and prints no warning", async () => {
    setPlatform("darwin");
    const copied = path.join(tmp, "pbcopy.out");
    const context = commandContext({
      RUNFREE_TEST_CLIPBOARD_IMAGE_PATH: writeClipboardPng(),
      RUNFREE_TEST_INBOX_RANDOM: "c0fe",
      PATH: fakeBin({ pbcopy: `cat > "${copied}"` }),
    });

    await expect(runCommandApp(context, ["inbox", "paste", "--copy"], runDefault)).resolves.toBe(0);

    const files = listInbox(inboxDirOf(context));
    expect(files).toHaveLength(1);
    expect(stdout()).toEqual([`/runfree/inbox/${files[0]}`]);
    expect(fs.readFileSync(copied, "utf8")).toBe(`/runfree/inbox/${files[0]}`);
    expect(stderr()).toEqual([]);
  });

  test("B2 --copy off macOS warns that pbcopy is required and still imports", async () => {
    setPlatform("linux");
    const context = commandContext({
      RUNFREE_TEST_CLIPBOARD_IMAGE_PATH: writeClipboardPng(),
      RUNFREE_TEST_INBOX_RANDOM: "c0de",
    });

    await expect(runCommandApp(context, ["inbox", "paste", "--copy"], runDefault)).resolves.toBe(0);

    const files = listInbox(inboxDirOf(context));
    expect(files).toHaveLength(1);
    const containerPath = `/runfree/inbox/${files[0]}`;
    expect(stdout()).toEqual([containerPath]);
    expect(stderr()).toEqual([
      `warning: image imported at ${containerPath}; copy failed: --copy currently requires macOS pbcopy`,
    ]);
  });
});

describe("runfree inbox clean (B3)", () => {
  test("creates a missing inbox as 0700 and reports zero removals", async () => {
    const context = commandContext();
    const inboxDir = inboxDirOf(context);
    expect(fs.existsSync(inboxDir)).toBe(false);

    await expect(runCommandApp(context, ["inbox", "clean"], runDefault)).resolves.toBe(0);

    expect(fs.lstatSync(inboxDir).isDirectory()).toBe(true);
    expect(mode(inboxDir)).toBe(0o700);
    expect(stdout()).toEqual(["removed 0 inbox file(s)"]);
  });

  test("removes only minted files older than 24 hours by default", async () => {
    const context = commandContext();
    const fixture = seedCleanFixture(inboxDirOf(context));

    await expect(runCommandApp(context, ["inbox", "clean"], runDefault)).resolves.toBe(0);

    expect(stdout()).toEqual(["removed 2 inbox file(s)"]);
    expect(fs.existsSync(fixture.oldA)).toBe(false);
    expect(fs.existsSync(fixture.oldB)).toBe(false);
    for (const kept of [fixture.fresh, fixture.unrelated, fixture.hardlink, fixture.hardlinkTwin, fixture.outsideTarget]) {
      expect(fs.existsSync(kept)).toBe(true);
    }
    expect(fs.lstatSync(fixture.symlink).isSymbolicLink()).toBe(true);
  });

  test("--all also removes fresh minted files but keeps unrelated files, symlinks, and hardlinks", async () => {
    const context = commandContext();
    const fixture = seedCleanFixture(inboxDirOf(context));

    await expect(runCommandApp(context, ["inbox", "clean", "--all"], runDefault)).resolves.toBe(0);

    expect(stdout()).toEqual(["removed 3 inbox file(s)"]);
    for (const gone of [fixture.oldA, fixture.oldB, fixture.fresh]) expect(fs.existsSync(gone)).toBe(false);
    for (const kept of [fixture.unrelated, fixture.hardlink, fixture.hardlinkTwin, fixture.outsideTarget]) {
      expect(fs.existsSync(kept)).toBe(true);
    }
    expect(fs.readFileSync(fixture.outsideTarget, "utf8")).toBe("x");
    expect(fs.lstatSync(fixture.symlink).isSymbolicLink()).toBe(true);
  });
});

describe("deprecated runfree paste-image (B4)", () => {
  test("bare paste-image warns about deprecation and imports the image", async () => {
    const context = commandContext({
      RUNFREE_TEST_CLIPBOARD_IMAGE_PATH: writeClipboardPng(),
      RUNFREE_TEST_INBOX_RANDOM: "d00d",
    });

    await expect(runCommandApp(context, ["paste-image"], runDefault)).resolves.toBe(0);

    const files = listInbox(inboxDirOf(context));
    expect(files).toHaveLength(1);
    expect(files[0]).toMatch(/-d00d\.png$/);
    expect(stdout()).toEqual([`/runfree/inbox/${files[0]}`]);
    expect(stderr()).toEqual([DEPRECATION]);
  });

  test("paste-image --copy warns twice and still imports", async () => {
    const context = commandContext({
      RUNFREE_TEST_CLIPBOARD_IMAGE_PATH: writeClipboardPng(),
      RUNFREE_TEST_INBOX_RANDOM: "e00e",
      RUNFREE_TEST_CLIPBOARD_COPY_ERROR: "no pasteboard",
    });

    await expect(runCommandApp(context, ["paste-image", "--copy"], runDefault)).resolves.toBe(0);

    const files = listInbox(inboxDirOf(context));
    expect(files).toHaveLength(1);
    const containerPath = `/runfree/inbox/${files[0]}`;
    expect(stdout()).toEqual([containerPath]);
    expect(stderr()).toEqual([
      DEPRECATION,
      `warning: image imported at ${containerPath}; copy failed: no pasteboard`,
    ]);
  });

  test("paste-image --clean warns and removes only minted files older than 24 hours", async () => {
    const context = commandContext();
    const fixture = seedCleanFixture(inboxDirOf(context));

    await expect(runCommandApp(context, ["paste-image", "--clean"], runDefault)).resolves.toBe(0);

    expect(stderr()).toEqual([DEPRECATION]);
    expect(stdout()).toEqual(["removed 2 inbox file(s)"]);
    expect(fs.existsSync(fixture.oldA)).toBe(false);
    expect(fs.existsSync(fixture.oldB)).toBe(false);
    expect(fs.existsSync(fixture.fresh)).toBe(true);
  });

  test("paste-image --copy --clean is refused before importing or deleting anything", async () => {
    const context = commandContext({
      RUNFREE_TEST_CLIPBOARD_IMAGE_PATH: writeClipboardPng(),
      RUNFREE_TEST_INBOX_RANDOM: "f00f",
    });
    const inboxDir = inboxDirOf(context);
    const fixture = seedCleanFixture(inboxDir);
    const before = listInbox(inboxDir);

    const refusal = runCommandApp(context, ["paste-image", "--copy", "--clean"], runDefault);
    await expect(refusal).rejects.toBeInstanceOf(CliError);
    await expect(refusal).rejects.toMatchObject({ status: 1, message: expect.stringMatching(/mutually exclusive/) });

    expect(listInbox(inboxDir)).toEqual(before);
    expect(fs.existsSync(fixture.oldA)).toBe(true);
    expect(stdout()).toEqual([]);
    expect(stderr()).not.toContain(DEPRECATION);
  });
});

describe("runfree inbox without a subcommand (B5)", () => {
  test.each([
    { args: ["inbox"], message: /^runfree inbox needs a subcommand$/ },
    // An unknown word is not a subcommand, so yargs' demandCommand(1) refuses.
    { args: ["inbox", "bogus"], message: /^Not enough non-option arguments/ },
  ])("$args is refused with a nonzero status and creates no inbox", async ({ args, message }) => {
    const context = commandContext({ RUNFREE_TEST_CLIPBOARD_IMAGE_PATH: writeClipboardPng() });

    const refusal = runCommandApp(context, args, runDefault);
    await expect(refusal).rejects.toBeInstanceOf(CliError);
    await expect(refusal).rejects.toMatchObject({ status: 1, message: expect.stringMatching(message) });

    expect(fs.existsSync(inboxDirOf(context))).toBe(false);
    expect(stdout()).toEqual([]);
  });
});

describe("ensureInbox and container paths (B6)", () => {
  test("refuses an inbox that is a symlink to a directory and leaves the target untouched", () => {
    const real = path.join(tmp, "real-dir");
    fs.mkdirSync(real, { mode: 0o755 });
    fs.chmodSync(real, 0o755);
    const inbox = path.join(tmp, "inbox");
    fs.symlinkSync(real, inbox);

    expect(() => ensureInbox(inbox, () => {})).toThrow(new CliError(`Runfree inbox must be a normal directory: ${inbox}`));
    expect(fs.lstatSync(inbox).isSymbolicLink()).toBe(true);
    expect(mode(real)).toBe(0o755);
  });

  // Observation (see EVIDENCE.md): for these two shapes mkdirSync's raw EEXIST
  // fires before assertSafeInboxDir, so the refusal is not the CliError above.
  // Only the fail-closed outcome is pinned here, not the message.
  test.each([
    {
      name: "symlink to a file",
      make: (inbox: string) => {
        const real = path.join(tmp, "real-file");
        fs.writeFileSync(real, "x");
        fs.symlinkSync(real, inbox);
        return real;
      },
    },
    {
      name: "regular file",
      make: (inbox: string) => {
        fs.writeFileSync(inbox, "x");
        return inbox;
      },
    },
  ])("refuses an inbox that is a $name without changing it", ({ make }) => {
    const inbox = path.join(tmp, "inbox");
    const file = make(inbox);
    const before = mode(file);

    expect(() => ensureInbox(inbox, () => {})).toThrow();
    expect(fs.readFileSync(file, "utf8")).toBe("x");
    expect(mode(file)).toBe(before);
  });

  test("refuses a symlinked inbox before writing any clipboard image through it", () => {
    const real = path.join(tmp, "attacker-dir");
    fs.mkdirSync(real);
    const inbox = path.join(tmp, "inbox");
    fs.symlinkSync(real, inbox);

    expect(() => importImageFromClipboard({
      env: { RUNFREE_TEST_CLIPBOARD_IMAGE_PATH: writeClipboardPng() },
      hostInbox: inbox,
    })).toThrow(/Runfree inbox must be a normal directory/);
    expect(fs.readdirSync(real)).toEqual([]);
  });

  test("rethrows a non-ENOENT lstat error instead of creating the inbox", () => {
    const file = path.join(tmp, "not-a-dir");
    fs.writeFileSync(file, "x");

    expect(() => ensureInbox(path.join(file, "inbox"), () => {})).toThrow(/ENOTDIR/);
    expect(fs.readFileSync(file, "utf8")).toBe("x");
  });

  test.skipIf(isRoot)("warns and keeps the legacy inbox when migrating it fails", () => {
    const state = path.join(tmp, "state");
    const legacy = path.join(state, "images");
    fs.mkdirSync(legacy, { recursive: true });
    fs.writeFileSync(path.join(legacy, "clip-2026-05-14-153012-a8f3.png"), "legacy");
    fs.chmodSync(state, 0o500);
    const warnings: string[] = [];
    try {
      expect(() => ensureInbox(path.join(state, "inbox"), (message) => warnings.push(message))).toThrow(/EACCES/);
    } finally {
      fs.chmodSync(state, 0o700);
    }

    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toMatch(new RegExp(`^could not migrate legacy Runfree image inbox ${legacy} to ${path.join(state, "inbox")}: EACCES`));
    expect(fs.readFileSync(path.join(legacy, "clip-2026-05-14-153012-a8f3.png"), "utf8")).toBe("legacy");
    expect(fs.existsSync(path.join(state, "inbox"))).toBe(false);
  });

  test("exposes the fixed container dir and rejects an empty imported filename", () => {
    expect(inboxContainerDir()).toBe(CONTAINER_INBOX_DIR);
    expect(() => containerInboxPath("")).toThrow("invalid imported image filename: <empty>");
  });
});

describe("importImageFromClipboard source validation and collisions (B7)", () => {
  function inbox(): string {
    return path.join(tmp, "state", "inbox");
  }

  test.each([
    {
      name: "symlink",
      make: () => {
        const target = writeClipboardPng();
        const link = path.join(tmp, "clipboard-link.png");
        fs.symlinkSync(target, link);
        return link;
      },
      message: "test clipboard image must be a normal file",
    },
    {
      name: "directory",
      make: () => {
        const dir = path.join(tmp, "clipboard-dir");
        fs.mkdirSync(dir);
        return dir;
      },
      message: "test clipboard image must be a normal file",
    },
    { name: "empty file", make: () => writeClipboardPng(Buffer.alloc(0)), message: "test clipboard image did not contain image data" },
  ])("rejects a $name clipboard source without writing an inbox file", ({ make, message }) => {
    const source = make();
    expect(() => importImageFromClipboard({
      env: { RUNFREE_TEST_CLIPBOARD_IMAGE_PATH: source },
      hostInbox: inbox(),
    })).toThrow(message);
    expect(fs.readdirSync(inbox())).toEqual([]);
  });

  test("accepts a PNG of exactly MAX_IMPORTED_IMAGE_BYTES", () => {
    const bytes = Buffer.alloc(MAX_IMPORTED_IMAGE_BYTES);
    PNG.copy(bytes);
    const imported = importImageFromClipboard({
      env: { RUNFREE_TEST_CLIPBOARD_IMAGE_PATH: writeClipboardPng(bytes), RUNFREE_TEST_INBOX_RANDOM: "1234" },
      hostInbox: inbox(),
    });
    expect(fs.statSync(imported.hostPath).size).toBe(MAX_IMPORTED_IMAGE_BYTES);
    expect(imported.containerPath).toMatch(MINTED_RE);
  });

  test("uses a random 4-hex suffix and process.env when no test suffix or env is given", () => {
    vi.stubEnv("RUNFREE_TEST_CLIPBOARD_IMAGE_PATH", writeClipboardPng());
    vi.stubEnv("RUNFREE_TEST_INBOX_RANDOM", "");

    const imported = importImageFromClipboard({ hostInbox: inbox(), now: new Date("2026-12-18T10:20:30.000Z") });

    expect(path.basename(imported.hostPath)).toMatch(/^clip-2026-12-18-102030-[a-f0-9]{4}\.png$/);
    expect(fs.readFileSync(imported.hostPath).equals(PNG)).toBe(true);
  });

  describe("macOS clipboard via osascript", () => {
    function macEnv(osascript: string): NodeJS.ProcessEnv {
      // os.tmpdir() honors TMPDIR, so the scratch dir lands inside this test's tmp.
      vi.stubEnv("TMPDIR", tmp);
      setPlatform("darwin");
      return { PATH: fakeBin({ osascript }), RUNFREE_FAKE_PNG: writeClipboardPng() };
    }

    function scratchDirs(): string[] {
      return fs.readdirSync(tmp).filter((name) => name.startsWith("runfree-clipboard-"));
    }

    test("imports the PNG osascript writes and removes its scratch dir", () => {
      const env = macEnv(`test -f "$1" || exit 9\ncp "$RUNFREE_FAKE_PNG" "$2"`);

      const imported = importImageFromClipboard({ env, hostInbox: inbox() });

      expect(fs.readFileSync(imported.hostPath).equals(PNG)).toBe(true);
      expect(imported.containerPath).toMatch(MINTED_RE);
      expect(scratchDirs()).toEqual([]);
    });

    test.each([
      { name: "osascript stderr", script: "echo 'no image on clipboard' >&2\nexit 1", message: "no image on clipboard" },
      { name: "default message", script: "exit 1", message: "clipboard does not contain an image" },
      { name: "non-PNG output", script: "printf 'GIF89a' > \"$2\"", message: "clipboard did not contain PNG image data" },
    ])("refuses with the $name and writes no inbox file", ({ script, message }) => {
      const env = macEnv(script);

      expect(() => importImageFromClipboard({ env, hostInbox: inbox() })).toThrow(new CliError(message));
      expect(fs.readdirSync(inbox())).toEqual([]);
      expect(scratchDirs()).toEqual([]);
    });
  });

  test("refuses off macOS when no test clipboard image is configured", () => {
    setPlatform("linux");
    expect(() => importImageFromClipboard({ env: {}, hostInbox: inbox() })).toThrow(
      new CliError("inbox paste is currently supported on macOS, or in tests with RUNFREE_TEST_CLIPBOARD_IMAGE_PATH"),
    );
    expect(fs.readdirSync(inbox())).toEqual([]);
  });

  test("does not overwrite an existing file on a name collision and writes a distinct file", () => {
    const now = new Date("2026-12-18T10:20:30.000Z");
    const taken = importedImageName(now, Buffer.from("abcd", "hex"));
    fs.mkdirSync(inbox(), { recursive: true, mode: 0o700 });
    const takenPath = path.join(inbox(), taken);
    fs.writeFileSync(takenPath, "pre-existing", { mode: 0o600 });

    const imported = importImageFromClipboard({
      env: { RUNFREE_TEST_CLIPBOARD_IMAGE_PATH: writeClipboardPng(), RUNFREE_TEST_INBOX_RANDOM: "abcd" },
      hostInbox: inbox(),
      now,
    });

    expect(fs.readFileSync(takenPath, "utf8")).toBe("pre-existing");
    expect(imported.hostPath).not.toBe(takenPath);
    expect(path.basename(imported.hostPath)).toMatch(/^clip-2026-12-18-102030-[a-f0-9]{4}\.png$/);
    expect(fs.readFileSync(imported.hostPath).equals(PNG)).toBe(true);
    expect(fs.readdirSync(inbox()).sort()).toEqual([taken, path.basename(imported.hostPath)].sort());
  });
});

describe("cleanupInbox edge cases (B8)", () => {
  test("returns [] for a missing inbox", () => {
    expect(cleanupInbox(path.join(tmp, "missing-inbox"), new Date(), { all: true })).toEqual([]);
  });

  test("rethrows a non-ENOENT readdir error", () => {
    const file = path.join(tmp, "clip-2026-01-01-000000-aaaa.png");
    fs.writeFileSync(file, "x");
    expect(() => cleanupInbox(file, new Date(), { all: true })).toThrow(/ENOTDIR/);
    expect(fs.existsSync(file)).toBe(true);
  });

  test.each([{ all: false }, { all: true }])("never removes a directory with a minted name (all=$all)", ({ all }) => {
    const hostInbox = path.join(tmp, "inbox");
    const dir = path.join(hostInbox, "clip-2026-01-01-000000-aaaa.png");
    fs.mkdirSync(dir, { recursive: true });
    const old = new Date(Date.now() - 2 * DAY_MS);
    fs.utimesSync(dir, old, old);

    expect(cleanupInbox(hostInbox, new Date(), { all })).toEqual([]);
    expect(fs.lstatSync(dir).isDirectory()).toBe(true);
  });

  test.each([
    { label: "exactly INBOX_CLEANUP_AGE_MS is kept", ageOffsetMs: 0, removed: false },
    { label: "INBOX_CLEANUP_AGE_MS + 1 ms is removed", ageOffsetMs: 1, removed: true },
  ])("a minted file aged $label", ({ ageOffsetMs, removed }) => {
    const hostInbox = path.join(tmp, "inbox");
    fs.mkdirSync(hostInbox);
    const file = path.join(hostInbox, "clip-2026-12-17-000000-abcd.png");
    fs.writeFileSync(file, "x");
    const mtime = new Date("2026-12-17T00:00:00.000Z");
    fs.utimesSync(file, mtime, mtime);
    const mtimeMs = fs.lstatSync(file).mtimeMs;
    const now = new Date(mtimeMs + INBOX_CLEANUP_AGE_MS + ageOffsetMs);

    expect(cleanupInbox(hostInbox, now)).toEqual(removed ? [file] : []);
    expect(fs.existsSync(file)).toBe(!removed);
  });
});

describe("host clipboard copy helpers (B9)", () => {
  test("an injected copy error is returned by try* and thrown by copy*", () => {
    const env = { RUNFREE_TEST_CLIPBOARD_COPY_ERROR: "clipboard locked" };
    expect(tryCopyTextToHostClipboard("/runfree/inbox/x", env)).toBe("clipboard locked");
    expect(() => copyTextToHostClipboard("/runfree/inbox/x", env)).toThrow(new CliError("clipboard locked"));
  });

  test("both helpers default to process.env", () => {
    vi.stubEnv("RUNFREE_TEST_CLIPBOARD_COPY_ERROR", "from process env");
    expect(tryCopyTextToHostClipboard("/runfree/inbox/x")).toBe("from process env");
    expect(() => copyTextToHostClipboard("/runfree/inbox/x")).toThrow(new CliError("from process env"));
  });

  test.each([
    { name: "succeeds", script: `cat > "$PBCOPY_OUT"`, result: undefined },
    { name: "fails with stderr", script: "echo 'pasteboard busy' >&2\nexit 1", result: "could not copy image path to clipboard: pasteboard busy" },
    { name: "fails silently", script: "exit 1", result: "could not copy image path to clipboard" },
  ])("on macOS, when pbcopy $name", ({ script, result }) => {
    setPlatform("darwin");
    const out = path.join(tmp, "pbcopy.out");
    const env = { PATH: fakeBin({ pbcopy: script }), PBCOPY_OUT: out };

    expect(tryCopyTextToHostClipboard("/runfree/inbox/x", env)).toBe(result);
    if (result === undefined) {
      expect(fs.readFileSync(out, "utf8")).toBe("/runfree/inbox/x");
      expect(() => copyTextToHostClipboard("/runfree/inbox/x", env)).not.toThrow();
    } else {
      expect(() => copyTextToHostClipboard("/runfree/inbox/x", env)).toThrow(new CliError(result));
    }
  });

  test("off macOS both helpers report that pbcopy is required", () => {
    setPlatform("linux");
    expect(tryCopyTextToHostClipboard("/runfree/inbox/x", {})).toBe("--copy currently requires macOS pbcopy");
    expect(() => copyTextToHostClipboard("/runfree/inbox/x", {})).toThrow(
      new CliError("--copy currently requires macOS pbcopy"),
    );
  });
});
