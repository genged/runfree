import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, test } from "vitest";

import { locateVmParts, parseVmPartsManifest, VM_PART_OAUTH_BLANK, type VmParts } from "../assets.ts";
import { ProjectdChildren } from "./children.ts";
import { blankImageFormat, DEFAULT_OAUTH_DISK_DEPS, OAUTH_DISK_BYTES, OAuthDisk, type OAuthDiskDeps, readOAuthBlank } from "./oauth-disk.ts";
import { defaultProxyVmDeps } from "./proxy-vm.ts";
import { projectdPathsForVmDir } from "./state.ts";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});
function tmp(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "rf-oauth-"));
  dirs.push(d);
  return d;
}

/** Real files, fake mkfs (writes a marker), recorded calls. */
function deps(over: Partial<OAuthDiskDeps> = {}) {
  const calls: string[] = [];
  const d: OAuthDiskDeps = {
    ...DEFAULT_OAUTH_DISK_DEPS,
    format: (file) => {
      calls.push(`mkfs ${path.basename(file)}`);
      fs.writeFileSync(file, "EXT4", { flag: "r+" });
    },
    randomHex: () => "abc",
    ...over,
  };
  return { d, calls };
}

describe("VM-PX-7: the OAuth disk", () => {
  test("absent: made 16 MiB under a temp name, then renamed; present: reused as is", () => {
    const dir = tmp();
    const { d, calls } = deps();
    const disk = new OAuthDisk(dir, d);
    expect(disk.ensure()).toBe(path.join(dir, "proxy-oauth.ext4"));
    expect(calls).toEqual(["mkfs proxy-oauth.ext4.tmp-abc"]);
    const stat = fs.statSync(disk.file);
    expect(stat.size).toBe(OAUTH_DISK_BYTES);
    expect(stat.mode & 0o777).toBe(0o600);
    disk.ensure();
    expect(calls).toHaveLength(1);
  });

  test("a failed mkfs leaves no disk and no temp file", () => {
    const dir = tmp();
    const { d } = deps({ format: () => { throw new Error("no mkfs"); } });
    expect(() => new OAuthDisk(dir, d).ensure()).toThrow("no mkfs");
    expect(fs.readdirSync(dir)).toEqual([]);
  });

  test.each([
    ["a link", (file: string) => fs.symlinkSync("/etc/passwd", file)],
    ["another size", (file: string) => fs.writeFileSync(file, "x")],
    ["a folder", (file: string) => fs.mkdirSync(file)],
  ])("%s in its place: refused, nothing changed", (_name, make) => {
    const dir = tmp();
    const file = path.join(dir, "proxy-oauth.ext4");
    make(file);
    const { d, calls } = deps();
    expect(() => new OAuthDisk(dir, d).ensure()).toThrow("Remove it and run `runfree` again");
    expect(calls).toEqual([]);
    expect(fs.readdirSync(dir)).toEqual(["proxy-oauth.ext4"]);
  });

  test("reclaim after a failed mount: moved aside (one kept), and the next ensure makes a fresh disk", () => {
    const dir = tmp();
    const { d, calls } = deps();
    const disk = new OAuthDisk(dir, d);
    disk.ensure();
    fs.writeFileSync(disk.file, "BROKEN", { flag: "r+" });
    disk.quarantine();
    disk.ensure();
    disk.quarantine();
    disk.ensure();
    expect(fs.readdirSync(dir).sort()).toEqual(["proxy-oauth.ext4", "proxy-oauth.ext4.broken"]);
    expect(fs.readFileSync(disk.file).subarray(0, 4).toString()).toBe("EXT4");
    expect(calls).toHaveLength(3);
  });
});

/** A darwin-arm64 parts folder next to a fake installed runfree; `blank` is the part's content, `hashOf` what the manifest records. */
function darwinParts(blank: Buffer, hashOf: Buffer = blank) {
  const base = fs.realpathSync(tmp());
  const prefix = path.join(base, "prefix");
  const root = path.join(prefix, "libexec/runfree/0.7.0");
  const files: Record<string, Buffer> = {
    Image: Buffer.from("K"),
    "agent-initrd.cpio.gz": Buffer.from("i"),
    "converter-initrd.cpio.gz": Buffer.from("c"),
    "proxy.squashfs": Buffer.from("p"),
    [VM_PART_OAUTH_BLANK]: blank,
    "rf-vz": Buffer.from("z"),
  };
  fs.mkdirSync(root, { recursive: true });
  fs.mkdirSync(path.join(prefix, "bin"));
  fs.writeFileSync(path.join(prefix, "bin/runfree"), "b", { mode: 0o755 });
  for (const [n, c] of Object.entries(files)) fs.writeFileSync(path.join(root, n), c, { mode: 0o644 });
  for (let p = root; p !== base; p = path.dirname(p)) fs.chmodSync(p, 0o755);
  const hashes = Object.fromEntries(Object.entries(files).map(([n, c]) => [n, createHash("sha256").update(n === VM_PART_OAUTH_BLANK ? hashOf : c).digest("hex")]));
  const manifest = parseVmPartsManifest({ version: "0.7.0", target: "darwin-arm64", parts: hashes }, "test");
  const execPath = path.join(prefix, "bin/runfree");
  return { base, root, manifest, execPath, parts: (): VmParts => locateVmParts(manifest, execPath) };
}

function blankBytes(): Buffer {
  const b = Buffer.alloc(OAUTH_DISK_BYTES);
  b.write("EXT4-BLANK", 1024);
  return b;
}

describe("VM-PX-7 on macOS: the OAuth disk is the verified blank ext4 part (no mkfs.ext4 there)", () => {
  test("a new disk holds exactly the blank part's bytes, 0600, made under a temp name", () => {
    const blank = blankBytes();
    const p = darwinParts(blank);
    const dir = tmp();
    const disk = new OAuthDisk(dir, { ...DEFAULT_OAUTH_DISK_DEPS, randomHex: () => "abc", format: blankImageFormat(() => readOAuthBlank(p.parts())) });
    disk.ensure();
    expect(fs.readFileSync(disk.file).equals(blank)).toBe(true);
    expect(fs.statSync(disk.file).mode & 0o777).toBe(0o600);
    expect(fs.readdirSync(dir)).toEqual(["proxy-oauth.ext4"]);
  });

  test("production deps on darwin take the blank part; the reclaim (quarantine, then a fresh disk) works the same", () => {
    const blank = blankBytes();
    const p = darwinParts(blank);
    const stateDir = path.join(p.base, "state");
    fs.mkdirSync(stateDir, { mode: 0o700 });
    const deps = defaultProxyVmDeps({
      paths: projectdPathsForVmDir(stateDir, path.join(stateDir, "vm")),
      uid: process.getuid?.() ?? 0,
      children: new ProjectdChildren({ pid: 1, spawn: () => { throw new Error("no process in this test"); } }),
      log: () => {},
      execPath: p.execPath,
      manifest: p.manifest,
      host: { platform: "darwin", arch: "arm64" },
    });
    const file = deps.oauthDisk.ensure();
    expect(fs.readFileSync(file).equals(blank)).toBe(true);
    fs.writeFileSync(file, "BROKEN", { flag: "r+" });
    deps.oauthDisk.quarantine();
    deps.oauthDisk.ensure();
    expect(fs.readFileSync(file).equals(blank)).toBe(true);
    expect(fs.readdirSync(stateDir).filter((n) => n.startsWith("proxy-oauth")).sort()).toEqual(["proxy-oauth.ext4", "proxy-oauth.ext4.broken"]);
  });

  test.each([
    ["a part that does not match the manifest", () => darwinParts(blankBytes(), Buffer.from("other")), /does not match|hash/i],
    ["a part of another size, even with a matching hash", () => darwinParts(Buffer.alloc(OAUTH_DISK_BYTES - 1)), /is 16777215 bytes, not 16777216/],
  ])("%s: refused, and no disk or temp file is left", (_name, make, message) => {
    const p = make();
    const dir = tmp();
    const disk = new OAuthDisk(dir, { ...DEFAULT_OAUTH_DISK_DEPS, format: blankImageFormat(() => readOAuthBlank(p.parts())) });
    expect(() => disk.ensure()).toThrow(message);
    expect(fs.readdirSync(dir)).toEqual([]);
  });

  test("a link in the blank part's place is refused", () => {
    const p = darwinParts(blankBytes());
    const target = path.join(p.base, "elsewhere");
    fs.renameSync(path.join(p.root, VM_PART_OAUTH_BLANK), target);
    fs.symlinkSync(target, path.join(p.root, VM_PART_OAUTH_BLANK));
    expect(() => readOAuthBlank(p.parts())).toThrow();
  });

  test("the writer never follows a link at the temp name: the link's target is untouched", () => {
    const dir = tmp();
    const victim = path.join(dir, "victim");
    fs.writeFileSync(victim, "keep");
    fs.symlinkSync(victim, path.join(dir, "temp"));
    expect(() => blankImageFormat(() => blankBytes())(path.join(dir, "temp"))).toThrow();
    expect(fs.readFileSync(victim, "utf8")).toBe("keep");
  });
});
