import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test } from "vitest";

import type { VmFolders } from "./confine.ts";
import { DEFAULT_DISK_CACHE_DEPS, type DiskCacheDeps, gcImageDisks, removeProjectImageDisks } from "./disk-cache.ts";
import { imagesDir } from "./image-convert.ts";

const A = "a".repeat(64);
const B = "b".repeat(64);
const C = "c".repeat(64);
const MY_START = "4242";

let root: string;
let folders: VmFolders;
let other: VmFolders;
let unlinks: string[];
let readdirs: string[];

function projectFolders(name: string): VmFolders {
  const stateDir = path.join(root, "projects", name);
  const vmDir = path.join(stateDir, "vm");
  fs.mkdirSync(vmDir, { recursive: true, mode: 0o700 });
  return { stateDir, vmDir, proxyDir: path.join(vmDir, "proxy") };
}

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "rf-disk-cache-"));
  folders = projectFolders("0123456789ab");
  other = projectFolders("ba9876543210");
  unlinks = [];
  readdirs = [];
});
afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

/** The real file system, with every listing and unlink recorded; `over` replaces parts. */
function deps(over: Partial<DiskCacheDeps["fs"]> & { uid?: number } = {}): DiskCacheDeps {
  const { uid, ...fsOver } = over;
  return {
    fs: {
      lstat: fsOver.lstat ?? DEFAULT_DISK_CACHE_DEPS.fs.lstat,
      readdir: (dir) => {
        readdirs.push(dir);
        return (fsOver.readdir ?? DEFAULT_DISK_CACHE_DEPS.fs.readdir)(dir);
      },
      unlink: (file) => {
        unlinks.push(path.basename(file));
        (fsOver.unlink ?? DEFAULT_DISK_CACHE_DEPS.fs.unlink)(file);
      },
    },
    uid: uid ?? DEFAULT_DISK_CACHE_DEPS.uid,
    procStartTime: (pid) => (pid === 777 ? MY_START : undefined),
  };
}

function seedEntry(f: VmFolders, hex: string): void {
  const dir = imagesDir(f.stateDir);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(dir, `${hex}.ext4`), `disk ${hex}`);
  fs.writeFileSync(path.join(dir, `${hex}.config.json`), "{}");
}

const entries = (f: VmFolders) => fs.readdirSync(imagesDir(f.stateDir)).sort();

/**
 * Names that are not cache entries: never touched. The upper-case name uses a
 * hash no fixture seeds, so it stays its own file on a case-insensitive file
 * system (APFS by default).
 */
const NOT_ENTRIES = ["README", "notes.ext4", `${"a".repeat(63)}.ext4`, `${"d".repeat(64).toUpperCase()}.ext4`, `${A}.ext4.bak`, `${A}.config`, `x${A}.ext4`, `${A}.qcow2`];

describe("removeProjectImageDisks (rebuild, destroy)", () => {
  test("removes every entry of this project; other names and another project's cache are untouched", () => {
    seedEntry(folders, A);
    seedEntry(folders, B);
    seedEntry(other, A);
    for (const name of NOT_ENTRIES) fs.writeFileSync(path.join(imagesDir(folders.stateDir), name), "keep");
    const r = removeProjectImageDisks(folders, deps());
    expect(r.removed).toEqual([`${A}.config.json`, `${A}.ext4`, `${B}.config.json`, `${B}.ext4`]);
    expect(r.kept).toEqual([]);
    expect(entries(folders)).toEqual([...NOT_ENTRIES].sort());
    expect(entries(other)).toEqual([`${A}.config.json`, `${A}.ext4`]);
    expect(readdirs.every((d) => d.startsWith(folders.stateDir))).toBe(true);
  });

  test("a link in an entry's place is removed as itself; its target is untouched", () => {
    seedEntry(folders, A);
    const target = path.join(root, "outside.ext4");
    fs.writeFileSync(target, "host file");
    const dir = imagesDir(folders.stateDir);
    fs.rmSync(path.join(dir, `${A}.ext4`));
    fs.symlinkSync(target, path.join(dir, `${A}.ext4`));
    const targetDir = path.join(root, "outside-dir");
    fs.mkdirSync(targetDir);
    fs.writeFileSync(path.join(targetDir, "keep"), "x");
    fs.symlinkSync(targetDir, path.join(dir, `${B}.ext4`));
    const r = removeProjectImageDisks(folders, deps());
    expect(r.removed).toEqual([`${A}.config.json`, `${A}.ext4`, `${B}.ext4`]);
    expect(entries(folders)).toEqual([]);
    expect(fs.readFileSync(target, "utf8")).toBe("host file");
    expect(fs.readdirSync(targetDir)).toEqual(["keep"]);
  });

  test("a hard-linked entry: only the cache's name goes", () => {
    seedEntry(folders, A);
    const twin = path.join(root, "twin");
    fs.linkSync(path.join(imagesDir(folders.stateDir), `${A}.ext4`), twin);
    removeProjectImageDisks(folders, deps());
    expect(fs.readFileSync(twin, "utf8")).toBe(`disk ${A}`);
  });

  test("a folder in an entry's place is kept and reported, its content untouched", () => {
    seedEntry(folders, A);
    const dir = path.join(imagesDir(folders.stateDir), `${B}.ext4`);
    fs.mkdirSync(dir);
    fs.writeFileSync(path.join(dir, "inside"), "x");
    const r = removeProjectImageDisks(folders, deps());
    expect(r.kept).toEqual([`${B}.ext4`]);
    expect(unlinks).not.toContain(`${B}.ext4`);
    expect(fs.readdirSync(dir)).toEqual(["inside"]);
  });

  test("a dead conversion's temp files go; a live one's stay", () => {
    const dir = imagesDir(folders.stateDir);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    for (const [id, owner] of [["aaaaaa", "999 1\n"], ["cccccc", `777 ${MY_START}\n`]] as const) {
      fs.writeFileSync(path.join(dir, `.convert-${id}.pid`), owner);
      fs.writeFileSync(path.join(dir, `.convert-${id}.ext4`), "partial");
      fs.mkdirSync(path.join(folders.vmDir, `c-${id}`));
    }
    removeProjectImageDisks(folders, deps());
    expect(entries(folders)).toEqual([".convert-cccccc.ext4", ".convert-cccccc.pid"]);
    expect(fs.readdirSync(folders.vmDir)).toEqual(["c-cccccc"]);
  });

  test("no cache folder: nothing to do", () => {
    expect(removeProjectImageDisks(folders, deps())).toEqual({ removed: [], kept: [] });
    expect(readdirs).toEqual([]);
  });

  test("an entry removed by someone else meanwhile is not an error", () => {
    seedEntry(folders, A);
    const r = removeProjectImageDisks(folders, deps({
      unlink: (file) => {
        fs.unlinkSync(file);
        if (file.endsWith(".config.json")) throw Object.assign(new Error("gone"), { code: "ENOENT" });
      },
    }));
    expect(r.removed).toEqual([`${A}.ext4`]);
    expect(entries(folders)).toEqual([]);
  });

  describe("an unsafe cache folder is refused before any listing or unlink; reclaim: remove it", () => {
    test("a link to another folder", () => {
      const elsewhere = path.join(root, "elsewhere");
      fs.mkdirSync(elsewhere, { mode: 0o700 });
      fs.writeFileSync(path.join(elsewhere, `${A}.ext4`), "not ours");
      fs.symlinkSync(elsewhere, imagesDir(folders.stateDir));
      expect(() => removeProjectImageDisks(folders, deps())).toThrow(/refusing to clean the converted image cache: .*images is a link\. Remove it yourself/);
      expect(readdirs).toEqual([]);
      expect(unlinks).toEqual([]);
      expect(fs.readdirSync(elsewhere)).toEqual([`${A}.ext4`]);
      // Reclaim.
      fs.unlinkSync(imagesDir(folders.stateDir));
      expect(removeProjectImageDisks(folders, deps())).toEqual({ removed: [], kept: [] });
      expect(fs.readdirSync(elsewhere)).toEqual([`${A}.ext4`]);
    });

    test("a file", () => {
      fs.writeFileSync(imagesDir(folders.stateDir), "x");
      expect(() => removeProjectImageDisks(folders, deps())).toThrow(/is not a folder/);
      expect(unlinks).toEqual([]);
      fs.rmSync(imagesDir(folders.stateDir));
      expect(removeProjectImageDisks(folders, deps()).removed).toEqual([]);
    });

    test("another owner", () => {
      seedEntry(folders, A);
      expect(() => removeProjectImageDisks(folders, deps({ uid: DEFAULT_DISK_CACHE_DEPS.uid + 1 }))).toThrow(/is owned by uid \d+, not by this user/);
      expect(readdirs).toEqual([]);
      expect(unlinks).toEqual([]);
      expect(entries(folders)).toEqual([`${A}.config.json`, `${A}.ext4`]);
      // Reclaim: the folder is this user's again.
      expect(removeProjectImageDisks(folders, deps()).removed).toEqual([`${A}.config.json`, `${A}.ext4`]);
    });

    test("open to other users", () => {
      seedEntry(folders, A);
      fs.chmodSync(imagesDir(folders.stateDir), 0o755);
      expect(() => removeProjectImageDisks(folders, deps())).toThrow(/is open to other users/);
      expect(readdirs).toEqual([]);
      expect(unlinks).toEqual([]);
      fs.chmodSync(imagesDir(folders.stateDir), 0o700);
      expect(removeProjectImageDisks(folders, deps()).removed).toEqual([`${A}.config.json`, `${A}.ext4`]);
    });
  });
});

describe("gcImageDisks (asset gc after a new build converts)", () => {
  test("keeps the new image's entry; removes every other entry of this project only", () => {
    seedEntry(folders, A);
    seedEntry(folders, B);
    fs.writeFileSync(path.join(imagesDir(folders.stateDir), `${C}.config.json`), "{}");
    fs.writeFileSync(path.join(imagesDir(folders.stateDir), ".convert-abcdef.ext4"), "a live run's");
    for (const name of NOT_ENTRIES) fs.writeFileSync(path.join(imagesDir(folders.stateDir), name), "keep");
    seedEntry(other, A);
    const r = gcImageDisks(folders.stateDir, `sha256:${B}`, deps());
    expect(r.removed).toEqual([`${A}.config.json`, `${A}.ext4`, `${C}.config.json`]);
    expect(entries(folders)).toEqual([".convert-abcdef.ext4", ...NOT_ENTRIES, `${B}.config.json`, `${B}.ext4`].sort());
    expect(entries(other)).toEqual([`${A}.config.json`, `${A}.ext4`]);
  });

  test.each(["busybox", B, `sha256:${B.slice(1)}`, ""])("a bad keep ID %j is refused before any file is read", (id) => {
    seedEntry(folders, A);
    expect(() => gcImageDisks(folders.stateDir, id, deps({ lstat: () => {
      throw new Error("lstat called");
    } }))).toThrow(/not a full image ID/);
    expect(readdirs).toEqual([]);
    expect(unlinks).toEqual([]);
  });

  test("a link as the cache folder is refused, never listed", () => {
    const elsewhere = path.join(root, "elsewhere");
    fs.mkdirSync(elsewhere, { mode: 0o700 });
    fs.writeFileSync(path.join(elsewhere, `${A}.ext4`), "not ours");
    fs.symlinkSync(elsewhere, imagesDir(folders.stateDir));
    expect(() => gcImageDisks(folders.stateDir, `sha256:${B}`, deps())).toThrow(/is a link/);
    expect(readdirs).toEqual([]);
    expect(fs.readdirSync(elsewhere)).toEqual([`${A}.ext4`]);
  });
});
