import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, test, vi } from "vitest";

import { retireLegacyRuntimeFiles } from "./legacy-runtime-files.ts";

const roots: string[] = [];

afterEach(() => {
  vi.restoreAllMocks();
  for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
});

function tempRoot(): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-legacy-runtime-"));
  roots.push(root);
  return root;
}

/** A state dir holding a legacy tree beside the live runtime entries. */
function stateDirWithLiveEntries(): { stateDir: string; runtimeDir: string; liveSnapshot: () => string } {
  const stateDir = path.join(tempRoot(), "state");
  const runtimeDir = path.join(stateDir, "runtime");
  fs.mkdirSync(path.join(runtimeDir, "materializations", "sha256-abc", "agent"), { recursive: true });
  fs.writeFileSync(path.join(runtimeDir, "materializations", "sha256-abc", "agent", "compose.yaml"), "services: {}\n");
  fs.mkdirSync(path.join(runtimeDir, "v2", "launch"), { recursive: true });
  fs.writeFileSync(path.join(runtimeDir, "v2", "launch", "record.json"), "{}\n");
  fs.writeFileSync(path.join(runtimeDir, "effective.json"), "{\"schemaVersion\":1}\n");
  const liveSnapshot = (): string => JSON.stringify(
    ["effective.json", "materializations", "v2"].map((entry) => listTree(path.join(runtimeDir, entry))),
  );
  return { stateDir, runtimeDir, liveSnapshot };
}

function listTree(target: string): Array<[string, string]> {
  const stat = fs.lstatSync(target);
  if (!stat.isDirectory()) return [[target, fs.readFileSync(target, "utf8")]];
  return fs.readdirSync(target).sort().flatMap((entry) => listTree(path.join(target, entry)));
}

function writeLegacyTree(runtimeDir: string): void {
  fs.mkdirSync(path.join(runtimeDir, "agent", "agent-tools"), { recursive: true });
  fs.writeFileSync(path.join(runtimeDir, "agent", "compose.yaml"), "services:\n  proxy:\n    environment:\n      X: ${RUNFREE_MCP_OPERATION_POLICY_HOST_PATH}\n");
  fs.writeFileSync(path.join(runtimeDir, "agent", "agent-tools", "package.json"), "{}\n");
}

function retiredEntries(runtimeDir: string): string[] {
  return fs.readdirSync(runtimeDir).filter((entry) => entry.startsWith("retired-legacy"));
}

function run(stateDir: string, options: { lockHeld?: boolean } = {}): string[] {
  const warnings: string[] = [];
  retireLegacyRuntimeFiles(stateDir, {
    assertLockHeld: () => {
      if (options.lockHeld === false) throw new Error("project lifecycle lock is not held");
    },
    warn: (message) => warnings.push(message),
  });
  return warnings;
}

describe("retireLegacyRuntimeFiles", () => {
  test("removes the legacy runtime/agent tree and leaves the live entries untouched", () => {
    const { stateDir, runtimeDir, liveSnapshot } = stateDirWithLiveEntries();
    writeLegacyTree(runtimeDir);
    const before = liveSnapshot();

    expect(run(stateDir)).toEqual([]);

    expect(fs.existsSync(path.join(runtimeDir, "agent"))).toBe(false);
    expect(retiredEntries(runtimeDir)).toEqual([]);
    expect(liveSnapshot()).toBe(before);
    expect(fs.readdirSync(runtimeDir).sort()).toEqual(["effective.json", "materializations", "v2"]);
  });

  test("does nothing without a legacy tree or without a runtime folder", () => {
    const { stateDir, runtimeDir, liveSnapshot } = stateDirWithLiveEntries();
    const before = liveSnapshot();
    expect(run(stateDir)).toEqual([]);
    expect(liveSnapshot()).toBe(before);
    fs.rmSync(runtimeDir, { recursive: true });
    expect(run(stateDir)).toEqual([]);
    expect(fs.existsSync(runtimeDir)).toBe(false);
  });

  test("refuses a symlink at runtime/agent and never follows it", () => {
    const { stateDir, runtimeDir } = stateDirWithLiveEntries();
    const outside = path.join(tempRoot(), "outside");
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, "keep.txt"), "keep\n");
    fs.symlinkSync(outside, path.join(runtimeDir, "agent"));

    const warnings = run(stateDir);

    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("symlink");
    expect(fs.lstatSync(path.join(runtimeDir, "agent")).isSymbolicLink()).toBe(true);
    expect(fs.readFileSync(path.join(outside, "keep.txt"), "utf8")).toBe("keep\n");
    expect(retiredEntries(runtimeDir)).toEqual([]);
  });

  test("refuses a hard-linked file at runtime/agent", () => {
    const { stateDir, runtimeDir } = stateDirWithLiveEntries();
    const outside = path.join(tempRoot(), "outside.txt");
    fs.writeFileSync(outside, "keep\n");
    fs.linkSync(outside, path.join(runtimeDir, "agent"));

    const warnings = run(stateDir);

    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("hard-linked");
    expect(fs.existsSync(path.join(runtimeDir, "agent"))).toBe(true);
    expect(fs.readFileSync(outside, "utf8")).toBe("keep\n");
    expect(fs.statSync(outside).nlink).toBe(2);
  });

  test("refuses a special file at runtime/agent", () => {
    const { stateDir, runtimeDir } = stateDirWithLiveEntries();
    execFileSync("mkfifo", [path.join(runtimeDir, "agent")]);

    const warnings = run(stateDir);

    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("fifo");
    expect(fs.lstatSync(path.join(runtimeDir, "agent")).isFIFO()).toBe(true);
  });

  test("refuses a runtime folder that is a symlink and touches nothing behind it", () => {
    const stateDir = path.join(tempRoot(), "state");
    const elsewhere = path.join(tempRoot(), "elsewhere");
    writeLegacyTree(elsewhere);
    fs.mkdirSync(path.join(elsewhere, "retired-legacy.old"));
    fs.mkdirSync(stateDir);
    fs.symlinkSync(elsewhere, path.join(stateDir, "runtime"));

    const warnings = run(stateDir);

    expect(warnings).toHaveLength(1);
    expect(fs.existsSync(path.join(elsewhere, "agent", "compose.yaml"))).toBe(true);
    expect(fs.existsSync(path.join(elsewhere, "retired-legacy.old"))).toBe(true);
  });

  test("reclaims leftover retired-legacy.* entries and only the exact prefix", () => {
    const { stateDir, runtimeDir, liveSnapshot } = stateDirWithLiveEntries();
    fs.mkdirSync(path.join(runtimeDir, "retired-legacy.0123abcd", "agent"), { recursive: true });
    fs.writeFileSync(path.join(runtimeDir, "retired-legacy.0123abcd", "agent", "compose.yaml"), "x\n");
    fs.writeFileSync(path.join(runtimeDir, "retired-legacy.file"), "x\n");
    fs.mkdirSync(path.join(runtimeDir, "retired-legacy-not-ours"));
    fs.mkdirSync(path.join(runtimeDir, "retired-legacy"));
    const before = liveSnapshot();

    expect(run(stateDir)).toEqual([]);

    expect(retiredEntries(runtimeDir).sort()).toEqual(["retired-legacy", "retired-legacy-not-ours"]);
    expect(liveSnapshot()).toBe(before);
  });

  test("reclaims a retired-legacy.* symlink by unlinking the link only", () => {
    const { stateDir, runtimeDir } = stateDirWithLiveEntries();
    const outside = path.join(tempRoot(), "outside");
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, "keep.txt"), "keep\n");
    fs.symlinkSync(outside, path.join(runtimeDir, "retired-legacy.link"));

    expect(run(stateDir)).toEqual([]);

    expect(retiredEntries(runtimeDir)).toEqual([]);
    expect(fs.readFileSync(path.join(outside, "keep.txt"), "utf8")).toBe("keep\n");
  });

  test("a retired tree that holds a symlink is removed without following it", () => {
    const { stateDir, runtimeDir } = stateDirWithLiveEntries();
    const outside = path.join(tempRoot(), "outside");
    fs.mkdirSync(outside);
    fs.writeFileSync(path.join(outside, "keep.txt"), "keep\n");
    writeLegacyTree(runtimeDir);
    fs.symlinkSync(outside, path.join(runtimeDir, "agent", "escape"));

    expect(run(stateDir)).toEqual([]);

    expect(fs.existsSync(path.join(runtimeDir, "agent"))).toBe(false);
    expect(fs.readFileSync(path.join(outside, "keep.txt"), "utf8")).toBe("keep\n");
  });

  test("a rename failure logs one warning, throws nothing, and leaves the tree for the next startup", () => {
    const { stateDir, runtimeDir } = stateDirWithLiveEntries();
    writeLegacyTree(runtimeDir);
    const rename = fs.renameSync;
    vi.spyOn(fs, "renameSync").mockImplementation((from, to) => {
      if (String(from) === path.join(runtimeDir, "agent")) throw Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" });
      rename(from, to);
    });

    const warnings = run(stateDir);

    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("EACCES");
    expect(fs.existsSync(path.join(runtimeDir, "agent", "compose.yaml"))).toBe(true);
    expect(retiredEntries(runtimeDir)).toEqual([]);

    vi.restoreAllMocks();
    expect(run(stateDir)).toEqual([]);
    expect(fs.existsSync(path.join(runtimeDir, "agent"))).toBe(false);
  });

  test("a delete failure after the rename warns once and the next run reclaims the retired tree", () => {
    const { stateDir, runtimeDir } = stateDirWithLiveEntries();
    writeLegacyTree(runtimeDir);
    const rm = fs.rmSync;
    const spy = vi.spyOn(fs, "rmSync").mockImplementation((target, options) => {
      if (path.basename(String(target)).startsWith("retired-legacy.")) throw Object.assign(new Error("EBUSY: busy"), { code: "EBUSY" });
      rm(target, options);
    });

    const warnings = run(stateDir);

    expect(warnings).toHaveLength(1);
    expect(fs.existsSync(path.join(runtimeDir, "agent"))).toBe(false);
    expect(retiredEntries(runtimeDir)).toHaveLength(1);

    spy.mockRestore();
    expect(run(stateDir)).toEqual([]);
    expect(retiredEntries(runtimeDir)).toEqual([]);
  });

  test("a leftover that cannot be removed warns once and does not stop the legacy tree from being retired", () => {
    const { stateDir, runtimeDir, liveSnapshot } = stateDirWithLiveEntries();
    const before = liveSnapshot();
    writeLegacyTree(runtimeDir);
    const stuck = path.join(runtimeDir, "retired-legacy.stuck");
    fs.mkdirSync(stuck);
    const rm = fs.rmSync;
    vi.spyOn(fs, "rmSync").mockImplementation((target, options) => {
      if (String(target) === stuck) throw Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" });
      rm(target, options);
    });

    const warnings = run(stateDir);

    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain(stuck);
    expect(fs.existsSync(path.join(runtimeDir, "agent"))).toBe(false);
    expect(retiredEntries(runtimeDir)).toEqual(["retired-legacy.stuck"]);
    expect(liveSnapshot()).toBe(before);
  });

  test("does nothing and warns once when the lifecycle lock is not held", () => {
    const { stateDir, runtimeDir } = stateDirWithLiveEntries();
    writeLegacyTree(runtimeDir);
    fs.mkdirSync(path.join(runtimeDir, "retired-legacy.old"));

    const warnings = run(stateDir, { lockHeld: false });

    expect(warnings).toHaveLength(1);
    expect(fs.existsSync(path.join(runtimeDir, "agent", "compose.yaml"))).toBe(true);
    expect(fs.existsSync(path.join(runtimeDir, "retired-legacy.old"))).toBe(true);
  });
});
