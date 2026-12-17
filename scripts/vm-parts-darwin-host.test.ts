// The macOS step of the darwin-arm64 VM parts (plan phase M, M1), with the
// builds faked: what it runs, with which environment, and what it refuses
// before it touches the parts folder.

import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, test } from "vitest";

import { addHelpers, assertArm64MachOExecutable, type HostDeps, type Run } from "./vm-parts-darwin-host.ts";
import { checkVmPartsFolder, recordVmPartsFolder, renderSha256Sums } from "./vm-parts.ts";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

function tmp(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "rf-darwin-host-test-"));
  dirs.push(d);
  return d;
}

/** A thin arm64 Mach-O executable header (MH_MAGIC_64, CPU_TYPE_ARM64, MH_EXECUTE) and a body. */
function machO(body: string, { magic = 0xfeedfacf, cpu = 0x0100000c, type = 2 } = {}): Buffer {
  const header = Buffer.alloc(32);
  header.writeUInt32LE(magic, 0);
  header.writeUInt32LE(cpu, 4);
  header.writeUInt32LE(type, 12);
  return Buffer.concat([header, Buffer.from(body)]);
}

function guestFolder(): string {
  const dir = tmp();
  for (const [n, c] of Object.entries({ Image: "k", "agent-initrd.cpio.gz": "a", "converter-initrd.cpio.gz": "c", "proxy.squashfs": "p", "oauth-blank.ext4": "o" })) fs.writeFileSync(path.join(dir, n), c);
  fs.writeFileSync(path.join(dir, "SHA256SUMS"), renderSha256Sums(recordVmPartsFolder(dir, "0.7.0", "darwin-arm64", { withoutHostBuilt: true })));
  return dir;
}

type Call = { command: string; args: readonly string[]; cwd: string; env: NodeJS.ProcessEnv };

function fakeRun(calls: Call[], outputs: { vz?: Buffer; fail?: string } = {}): Run {
  return (command, args, options) => {
    calls.push({ command, args, cwd: options.cwd, env: options.env });
    if (outputs.fail !== undefined && `${command} ${args.join(" ")}`.includes(outputs.fail)) return { status: 1, stdout: "", stderr: "boom" };
    if (command.endsWith("rf-vz/build.sh")) {
      fs.mkdirSync(args[0] as string, { recursive: true });
      fs.writeFileSync(path.join(args[0] as string, "rf-vz"), outputs.vz ?? machO("vz"));
    }
    return { status: 0, stdout: "", stderr: "" };
  };
}

function deps(run: Run, over: Partial<HostDeps> = {}): HostDeps {
  return { platform: "darwin", arch: "arm64", run, workDir: tmp(), repoRoot: "/repo", env: { PATH: "/usr/bin:/bin", HOME: "/Users/u", RF_VZ_SPIKE: "1", SECRET_TOKEN: "x" }, ...over };
}

const sha = (b: Buffer): string => createHash("sha256").update(b).digest("hex");

describe("vm-parts-darwin-host.ts add-helpers", () => {
  test("builds the release rf-vz (also the lock helper; no Rust, no rustup), adds it, and the folder is a complete darwin-arm64 folder", () => {
    const folder = guestFolder();
    const calls: Call[] = [];
    const hashes = addHelpers(folder, "0.7.0", deps(fakeRun(calls)));
    // One build only: rf-vz's. Nothing runs rustup or cargo.
    expect(calls.map((c) => [c.command, ...c.args])).toEqual([
      ["/repo/packages/vm-runtime/macos/rf-vz/build.sh", expect.stringMatching(/rf-vz$/), "/repo/packages/vm-runtime/macos/rf-vz/rf-vz.entitlements"],
    ]);
    // The release build: never the caller's RF_VZ_SPIKE, and no unrelated environment.
    expect(calls[0]?.env).toEqual({ LC_ALL: "C", PATH: "/usr/bin:/bin", HOME: "/Users/u", RF_VZ_SPIKE: "0" });
    expect(hashes).toEqual({ "rf-vz": sha(machO("vz")) });
    const complete = checkVmPartsFolder(folder, "0.7.0", "darwin-arm64");
    expect(complete.parts["rf-vz"]).toBe(sha(machO("vz")));
    expect(Object.keys(complete.parts)).not.toContain("rflock");
    expect(fs.statSync(path.join(folder, "rf-vz")).mode & 0o777).toBe(0o755);
  });

  test.each([
    ["Linux", { platform: "linux" as const }, /Apple Silicon Mac/],
    ["Intel macOS", { arch: "x64" }, /Apple Silicon Mac/],
  ])("refuses on %s before any build", (_label, over, message) => {
    const calls: Call[] = [];
    expect(() => addHelpers(guestFolder(), "0.7.0", deps(fakeRun(calls), over))).toThrow(message);
    expect(calls).toEqual([]);
  });

  test("refuses a folder that already has a helper, or does not match its SHA256SUMS, before any build", () => {
    const calls: Call[] = [];
    const has = guestFolder();
    fs.writeFileSync(path.join(has, "rf-vz"), "old");
    fs.writeFileSync(path.join(has, "SHA256SUMS"), renderSha256Sums(recordVmPartsFolder(has, "0.7.0", "darwin-arm64", { withoutHostBuilt: true })));
    expect(() => addHelpers(has, "0.7.0", deps(fakeRun(calls)))).toThrow(/already has rf-vz; add-helpers never replaces a part/);
    expect(fs.readFileSync(path.join(has, "rf-vz"), "utf8")).toBe("old");
    const drift = guestFolder();
    fs.writeFileSync(path.join(drift, "Image"), "other kernel");
    expect(() => addHelpers(drift, "0.7.0", deps(fakeRun(calls)))).toThrow(/does not match its SHA256SUMS: changed Image/);
    expect(calls).toEqual([]);
  });

  test.each([
    ["a failed rf-vz build", { fail: "build.sh" }, /rf-vz release build failed \(exit 1\):\nboom/],
    ["an x86_64 rf-vz", { vz: machO("vz", { cpu: 0x01000007 }) }, /rf-vz .*not an arm64 Mach-O file/],
    ["a universal rf-vz", { vz: machO("vz", { magic: 0xbebafeca }) }, /rf-vz .*not a thin 64-bit little-endian Mach-O file/],
    ["an rf-vz that is a library", { vz: machO("vz", { type: 6 }) }, /rf-vz .*not a Mach-O executable/],
  ])("refuses %s and leaves the folder as the Linux build left it", (_label, outputs, message) => {
    const folder = guestFolder();
    const sums = fs.readFileSync(path.join(folder, "SHA256SUMS"), "utf8");
    expect(() => addHelpers(folder, "0.7.0", deps(fakeRun([], outputs)))).toThrow(message);
    expect(fs.existsSync(path.join(folder, "rf-vz"))).toBe(false);
    expect(fs.readFileSync(path.join(folder, "SHA256SUMS"), "utf8")).toBe(sums);
  });

  test("a Mach-O header shorter than 32 bytes is refused", () => {
    expect(() => assertArm64MachOExecutable(Buffer.alloc(8), "x")).toThrow(/too short/);
    expect(() => assertArm64MachOExecutable(machO(""), "x")).not.toThrow();
  });
});
