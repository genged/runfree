import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test } from "vitest";

import { gcSessionFolders, removeTree, SessionFolders, sweepSessionFolders } from "./session-folder.ts";

const uid = process.getuid?.() ?? 0;
let root: string;
let vmDir: string;
let logs: string[];
let counter: number;

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rf-session-folder-")));
  vmDir = path.join(root, "vm");
  fs.mkdirSync(vmDir, { mode: 0o700 });
  logs = [];
  counter = 0;
});

afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

function folders(): SessionFolders {
  return new SessionFolders(vmDir, {
    uid,
    randomBytes: (n) => {
      counter += 1;
      return Buffer.alloc(n, counter);
    },
    log: (line) => logs.push(line),
  });
}

function canary(dir: string): string {
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, "canary");
  fs.writeFileSync(file, "keep");
  return file;
}

describe("claim (VM-PD-1a, S1)", () => {
  test("one mkdir of s-<slot>-<6 hex> directly in vm/, 0700, with its fs/, f/ and scratch/ folders", () => {
    const f = folders();
    const folder = f.claim(7);
    expect(folder.name).toMatch(/^s-7-[0-9a-f]{6}$/);
    expect(path.dirname(folder.path)).toBe(vmDir);
    const stat = fs.lstatSync(folder.path);
    expect(stat.isDirectory() && (stat.mode & 0o7777) === 0o700).toBe(true);
    expect(fs.readdirSync(folder.path).sort()).toEqual(["f", "fs", "scratch"]);
    // VM-AG-1 (M1): the agent QEMU's snapshot layer, on host disk, private.
    const scratch = fs.lstatSync(path.join(folder.path, "scratch"));
    expect(scratch.isDirectory() && (scratch.mode & 0o7777) === 0o700).toBe(true);
    expect([...f.live]).toEqual([folder.name]);
  });

  test("an existing name is refused, never reused: nothing in it changes", () => {
    const f = folders();
    // The next id the fake gives is 010101.
    const taken = path.join(vmDir, "s-1-010101");
    const kept = canary(taken);
    expect(() => f.claim(1)).toThrow(/already exists; a session folder is never reused/);
    expect(fs.readFileSync(kept, "utf8")).toBe("keep");
    expect(f.live.size).toBe(0);
  });

  test("a bad slot is refused before any mkdir", () => {
    const f = folders();
    expect(() => f.claim(0)).toThrow(/bad session slot/);
    expect(() => f.claim(4097)).toThrow(/bad session slot/);
    expect(fs.readdirSync(vmDir)).toEqual([]);
  });
});

describe("release: a replaced folder is refused and not deleted; gc reclaims it", () => {
  test("its own folder: removed (via .trash-*), nothing left", () => {
    const f = folders();
    const folder = f.claim(1);
    fs.writeFileSync(path.join(folder.path, "console"), "x");
    expect(f.release(folder)).toBe("removed");
    expect(fs.readdirSync(vmDir)).toEqual([]);
    expect(f.live.size).toBe(0);
  });

  test("replaced by a link: refused, the link and its target stay; gc unlinks the link without following it", () => {
    const f = folders();
    const folder = f.claim(1);
    const outside = path.join(root, "outside");
    const kept = canary(outside);
    fs.rmSync(folder.path, { recursive: true });
    fs.symlinkSync(outside, folder.path);
    expect(f.release(folder)).toBe("refused");
    expect(logs.join("\n")).toMatch(/left s-1-010101 in place: .*was replaced/);
    expect(fs.lstatSync(folder.path).isSymbolicLink()).toBe(true);
    expect(fs.readFileSync(kept, "utf8")).toBe("keep");
    // Reclaim: the entry is dead now, so gc removes the link itself.
    expect(f.gc()).toEqual([folder.name]);
    expect(fs.existsSync(folder.path)).toBe(false);
    expect(fs.readFileSync(kept, "utf8")).toBe("keep");
  });

  test("replaced by another folder (other inode): refused and left whole; gc then removes it as dead", () => {
    const f = folders();
    const folder = f.claim(1);
    fs.renameSync(folder.path, path.join(root, "moved-away"));
    const kept = canary(folder.path);
    fs.chmodSync(folder.path, 0o700);
    expect(f.release(folder)).toBe("refused");
    expect(fs.readFileSync(kept, "utf8")).toBe("keep");
    expect(f.gc()).toEqual([folder.name]);
    expect(fs.existsSync(folder.path)).toBe(false);
    // The original folder, moved outside vm/, is never touched.
    expect(fs.existsSync(path.join(root, "moved-away", "fs"))).toBe(true);
  });

  test("a folder not claimed by this table is refused", () => {
    const f = folders();
    const folder = f.claim(1);
    expect(f.release({ ...folder })).toBe("refused");
    expect(fs.existsSync(folder.path)).toBe(true);
  });
});

describe("gc: removes dead folders, never a live one", () => {
  test("dead s-* folders, links and trash go; live folders and other names stay", () => {
    const f = folders();
    const live = f.claim(1);
    fs.writeFileSync(path.join(live.path, "console"), "live");
    const dead = path.join(vmDir, "s-2-aaaaaa");
    canary(dead);
    const outside = path.join(root, "outside");
    const kept = canary(outside);
    fs.symlinkSync(outside, path.join(vmDir, "s-3-bbbbbb"));
    canary(path.join(vmDir, ".trash-0123"));
    for (const other of ["proxy", "dialer", "s-x"]) fs.mkdirSync(path.join(vmDir, other));
    fs.writeFileSync(path.join(vmDir, "projectd.log"), "");
    expect(f.gc()).toEqual([".trash-0123", "s-2-aaaaaa", "s-3-bbbbbb"]);
    expect(fs.readdirSync(vmDir).sort()).toEqual(["dialer", "projectd.log", "proxy", "s-x", live.name].sort());
    expect(fs.readFileSync(path.join(live.path, "console"), "utf8")).toBe("live");
    expect(fs.readFileSync(kept, "utf8")).toBe("keep");
  });

  test("a fresh daemon's sweep (VM-PD-6) is gc with nothing live", () => {
    canary(path.join(vmDir, "s-1-aaaaaa"));
    canary(path.join(vmDir, "s-4096-ffffff", "fs"));
    expect(sweepSessionFolders(vmDir, () => "c0ffee")).toEqual(["s-1-aaaaaa", "s-4096-ffffff"]);
    expect(fs.readdirSync(vmDir)).toEqual([]);
    expect(gcSessionFolders(vmDir, new Set(), () => "c0ffee")).toEqual([]);
  });

  test("a macOS session disk clone a crash left (scratch/disk-<n>.img) goes with its dead folder; a live one stays", () => {
    const f = folders();
    const live = f.claim(1);
    fs.writeFileSync(path.join(live.path, "scratch", "disk-0.img"), "live", { mode: 0o600 });
    fs.mkdirSync(path.join(vmDir, "s-4-aaaaaa", "scratch"), { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(vmDir, "s-4-aaaaaa", "scratch", "disk-0.img"), "left by a crash", { mode: 0o600 });
    expect(f.gc()).toEqual(["s-4-aaaaaa"]);
    expect(fs.readdirSync(vmDir)).toEqual([live.name]);
    expect(fs.readFileSync(path.join(live.path, "scratch", "disk-0.img"), "utf8")).toBe("live");
    // Its own end: release removes the folder, clone included.
    expect(f.release(live)).toBe("removed");
    expect(fs.readdirSync(vmDir)).toEqual([]);
  });
});

describe("guest-written trees (review F1): removal opens 000 folders, is budgeted, and never throws", () => {
  test("a folder the guest made 000 inside a writable share is removed with its session folder", () => {
    const f = folders();
    const folder = f.claim(1);
    const locked = path.join(folder.path, "f", "m2", "x");
    fs.mkdirSync(path.join(locked, "y"), { recursive: true });
    fs.writeFileSync(path.join(locked, "y", "z"), "guest");
    fs.chmodSync(locked, 0o000);
    expect(f.release(folder)).toBe("removed");
    expect(fs.readdirSync(vmDir)).toEqual([]);
  });

  test("over the entry budget: refused for now, the rest stays as trash; each later gc continues until it is gone", () => {
    const tree = path.join(vmDir, ".trash-abc");
    for (let i = 0; i < 20; i += 1) fs.mkdirSync(path.join(tree, `d${i}`, "e"), { recursive: true });
    expect(removeTree(tree, 15)).toBe(false);
    expect(fs.existsSync(tree)).toBe(true);
    // Reclaim: later passes finish it.
    let passes = 0;
    while (fs.existsSync(tree) && passes < 20) {
      removeTree(tree, 15);
      passes += 1;
    }
    expect(fs.existsSync(tree)).toBe(false);
  });

  test("a link inside the tree is unlinked, its target untouched", () => {
    const outside = path.join(root, "outside");
    const kept = canary(outside);
    const tree = path.join(vmDir, "s-9-abcdef");
    fs.mkdirSync(tree);
    fs.symlinkSync(outside, path.join(tree, "out"));
    expect(sweepSessionFolders(vmDir, () => "c0ffee")).toEqual(["s-9-abcdef"]);
    expect(fs.readFileSync(kept, "utf8")).toBe("keep");
  });

  test("the start sweep never throws: an unreadable vm/ is reported, not raised", () => {
    const kept: string[] = [];
    expect(sweepSessionFolders(path.join(root, "missing"), () => "c0ffee", kept)).toEqual([]);
    expect(kept).toEqual([expect.stringMatching(/missing: ENOENT/)]);
  });
});
