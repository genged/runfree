import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import { DEFAULT_TREE_FS, measureTree, removeTree, type TreeWalkDeps } from "./overlay-walk.ts";

let root: string;
let outside: string;
let tree: string;

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "rf-overlay-walk-"));
  outside = path.join(root, "host");
  tree = path.join(root, "vm-volumes", "runfree-x-node-modules");
  fs.mkdirSync(outside, { recursive: true });
  fs.writeFileSync(path.join(outside, "secret"), "host file");
  fs.mkdirSync(path.join(outside, "dir"));
  fs.writeFileSync(path.join(outside, "dir", "inner"), "host inner");
  fs.mkdirSync(path.join(tree, "a", "b"), { recursive: true });
  fs.writeFileSync(path.join(tree, "a", "one"), "12345");
  fs.writeFileSync(path.join(tree, "a", "b", "two"), "123");
});
afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

/** The real file system; every listing is recorded, so a test can prove a link was never entered. */
function deps(over: Partial<TreeWalkDeps> = {}): TreeWalkDeps & { listed: string[] } {
  const listed: string[] = [];
  return {
    listed,
    now: over.now ?? (() => Date.now()),
    fs: {
      ...DEFAULT_TREE_FS,
      opendir: (dir) => {
        listed.push(dir);
        return DEFAULT_TREE_FS.opendir(dir);
      },
      ...over.fs,
    },
  };
}

describe("measureTree (resources, VM-AG-5b)", () => {
  test("sums file sizes and counts entries", () => {
    expect(measureTree(tree, undefined, deps())).toEqual({ kind: "measured", bytes: 8, entries: 4 });
  });

  test("a link to a host folder or file is counted, never entered or read", () => {
    fs.symlinkSync(outside, path.join(tree, "a", "to-host"));
    fs.symlinkSync(path.join(outside, "secret"), path.join(tree, "file-link"));
    const d = deps();
    expect(measureTree(tree, undefined, d)).toEqual({ kind: "measured", bytes: 8, entries: 6 });
    expect(d.listed.some((dir) => dir.includes("to-host") || dir.startsWith(outside))).toBe(false);
  });

  test("a fifo refuses the measurement, before it is opened (a reader would block)", () => {
    childProcess.execFileSync("mkfifo", [path.join(tree, "a", "pipe")]);
    const r = measureTree(tree, undefined, deps());
    expect(r).toMatchObject({ kind: "refused", reason: expect.stringMatching(/special file "a\/pipe"/) });
  });

  test("entry budget: refused once spent, without listing the rest", () => {
    for (let i = 0; i < 20; i += 1) fs.writeFileSync(path.join(tree, `f${i}`), "");
    const d = deps();
    const r = measureTree(tree, { maxEntries: 5, maxMs: 60_000 }, d);
    expect(r).toMatchObject({ kind: "refused", reason: "it holds over 5 entries", entries: 6 });
    expect(d.listed).toEqual([tree]);
  });

  test("time budget: refused once spent", () => {
    let t = 0;
    const r = measureTree(tree, { maxEntries: 1000, maxMs: 10 }, deps({ now: () => (t += 6) }));
    expect(r).toMatchObject({ kind: "refused", reason: expect.stringMatching(/took over 0.01 s/) });
  });

  test("a root that is a link is refused, not followed", () => {
    const link = path.join(root, "vm-volumes", "linked");
    fs.symlinkSync(outside, link);
    const d = deps();
    expect(measureTree(link, undefined, d)).toMatchObject({ kind: "refused", reason: "it is not a folder" });
    expect(d.listed).toEqual([]);
  });

  test("a deep tree does not hit a recursion limit", () => {
    let dir = tree;
    for (let i = 0; i < 300; i += 1) dir = path.join(dir, "d");
    fs.mkdirSync(dir, { recursive: true });
    expect(measureTree(tree, undefined, deps())).toMatchObject({ kind: "measured" });
  });
});

describe("removeTree (destroy, VM-AG-5b)", () => {
  test("removes every entry; links go as themselves and their targets stay", () => {
    fs.symlinkSync(outside, path.join(tree, "a", "to-host"));
    fs.symlinkSync(path.join(outside, "secret"), path.join(tree, "file-link"));
    fs.linkSync(path.join(tree, "a", "one"), path.join(tree, "hard"));
    childProcess.execFileSync("mkfifo", [path.join(tree, "pipe")]);
    const d = deps();
    expect(removeTree(tree, undefined, d)).toEqual({ kind: "removed", entries: 9 });
    expect(fs.existsSync(tree)).toBe(false);
    expect(fs.readFileSync(path.join(outside, "secret"), "utf8")).toBe("host file");
    expect(fs.readFileSync(path.join(outside, "dir", "inner"), "utf8")).toBe("host inner");
    expect(d.listed.some((dir) => dir.startsWith(outside) || dir.includes("to-host"))).toBe(false);
  });

  test("a root that is a link is removed as the link; its target folder stays whole", () => {
    const link = path.join(root, "vm-volumes", "linked");
    fs.symlinkSync(outside, link);
    expect(removeTree(link, undefined, deps())).toEqual({ kind: "removed", entries: 1 });
    expect(fs.existsSync(link)).toBe(false);
    expect(fs.readdirSync(outside).sort()).toEqual(["dir", "secret"]);
  });

  test("entry budget: stops, reports partial; reclaim: the next run removes the rest", () => {
    for (let i = 0; i < 10; i += 1) fs.writeFileSync(path.join(tree, `f${i}`), "");
    const budget = { maxEntries: 6, maxMs: 60_000 };
    const first = removeTree(tree, budget, deps());
    expect(first).toMatchObject({ kind: "partial", reason: "over 6 entries in one run" });
    expect(fs.existsSync(tree)).toBe(true);
    let last = first;
    for (let i = 0; i < 5 && last.kind === "partial"; i += 1) last = removeTree(tree, budget, deps());
    expect(last.kind).toBe("removed");
    expect(fs.existsSync(tree)).toBe(false);
  });

  test("a deep tree is removed without recursion", () => {
    let dir = tree;
    for (let i = 0; i < 300; i += 1) dir = path.join(dir, "d");
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "leaf"), "x");
    expect(removeTree(tree, undefined, deps())).toMatchObject({ kind: "removed" });
    expect(fs.existsSync(tree)).toBe(false);
  });

  test("an absent root is already removed", () => {
    expect(removeTree(path.join(root, "nothing"), undefined, deps())).toEqual({ kind: "removed", entries: 0 });
  });
});

// Review findings F1-F3 (2026-11-25): the guest owns the overlay's names and
// modes, so one entry must not stop destroy for good, a name must not reach
// the terminal raw, and one huge folder must not be read whole.
describe("removeTree against a hostile tree (F1, F2)", () => {
  const chmodBack = (dir: string) => {
    try {
      fs.chmodSync(dir, 0o700);
    } catch {
      // Already gone.
    }
  };

  test("a 0000 folder (guest `chmod 0`) of this user is opened to 0700 and removed", () => {
    const locked = path.join(tree, "locked");
    fs.mkdirSync(path.join(locked, "inner"), { recursive: true });
    fs.writeFileSync(path.join(locked, "inner", "f"), "x");
    fs.chmodSync(path.join(locked, "inner"), 0o000);
    fs.chmodSync(locked, 0o000);
    try {
      expect(removeTree(tree)).toMatchObject({ kind: "removed" });
      expect(fs.existsSync(tree)).toBe(false);
    } finally {
      chmodBack(locked);
      chmodBack(path.join(locked, "inner"));
    }
  });

  test("a 0555 folder (Go's module cache) is removed", () => {
    const ro = path.join(tree, "pkg", "mod", "x@v1");
    fs.mkdirSync(ro, { recursive: true });
    fs.writeFileSync(path.join(ro, "go.mod"), "module x\n");
    fs.chmodSync(ro, 0o555);
    fs.chmodSync(path.dirname(ro), 0o555);
    try {
      expect(removeTree(tree)).toMatchObject({ kind: "removed" });
      expect(fs.existsSync(tree)).toBe(false);
    } finally {
      chmodBack(path.dirname(ro));
      chmodBack(ro);
    }
  });

  test("an entry that will not go is skipped, not a stop: the rest goes, and a second run makes progress past it", () => {
    for (let i = 0; i < 5; i += 1) fs.writeFileSync(path.join(tree, `after-${i}`), "");
    const stuckPath = path.join(tree, "a", "one");
    const unlink = (file: string) => {
      if (file === stuckPath) throw Object.assign(new Error(`EPERM: operation not permitted, unlink '${file}'`), { code: "EPERM" });
      fs.unlinkSync(file);
    };
    const first = removeTree(tree, undefined, { now: () => Date.now(), fs: { ...DEFAULT_TREE_FS, unlink } });
    expect(first.kind).toBe("partial");
    // Everything but the stuck file and its parents is gone.
    expect(fs.readdirSync(tree).sort()).toEqual(["a"]);
    expect(fs.readdirSync(path.join(tree, "a"))).toEqual(["one"]);
    expect(removeTree(tree)).toMatchObject({ kind: "removed" });
    expect(fs.existsSync(tree)).toBe(false);
  });

  test("a stop reason never carries a guest-chosen name raw: ESC and BEL are escaped", () => {
    const evil = path.join(tree, "a", "\u001b]0;pwned\u0007\u001b[2J");
    fs.writeFileSync(evil, "");
    const unlink = (file: string) => {
      if (file === evil) throw Object.assign(new Error(`EPERM: operation not permitted, unlink '${file}'`), { code: "EPERM" });
      fs.unlinkSync(file);
    };
    const r = removeTree(tree, undefined, { now: () => Date.now(), fs: { ...DEFAULT_TREE_FS, unlink } });
    expect(r.kind).toBe("partial");
    const reason = r.kind === "partial" ? r.reason : "";
    expect(reason).toMatch(/EPERM/);
    expect(reason).not.toMatch(/[\u0000-\u001f\u007f-\u009f]/);
  });
});

describe("one huge folder is read in chunks, with the budget checked per entry (F3)", () => {
  test("measure and remove never read a whole listing; the entry budget fires mid-folder", () => {
    const big = path.join(tree, "big");
    fs.mkdirSync(big);
    for (let i = 0; i < 2000; i += 1) fs.writeFileSync(path.join(big, `f${i}`), "");
    const readdir = vi.spyOn(fs, "readdirSync");
    let reads = 0;
    const opendir = fs.opendirSync;
    vi.spyOn(fs, "opendirSync").mockImplementation((dir, options) => {
      const handle = opendir(dir, options);
      const readSync = handle.readSync.bind(handle);
      handle.readSync = () => {
        reads += 1;
        return readSync();
      };
      return handle;
    });
    try {
      const m = measureTree(tree, { maxEntries: 50, maxMs: 60_000 });
      expect(m).toMatchObject({ kind: "refused", reason: "it holds over 50 entries" });
      expect(reads).toBeLessThan(600);
      reads = 0;
      const r = removeTree(tree, { maxEntries: 50, maxMs: 60_000 });
      expect(r).toMatchObject({ kind: "partial", reason: "over 50 entries in one run" });
      expect(reads).toBeLessThan(600);
      expect(readdir).not.toHaveBeenCalled();
    } finally {
      vi.restoreAllMocks();
    }
  });
});
