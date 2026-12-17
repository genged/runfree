import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterAll, describe, expect, test } from "vitest";

import { locateVmParts, parseVmPartsManifest, type VerifiedVmPart, VM_PART_KERNEL, VM_PART_VIRTIOFSD, verifyVmParts } from "./assets.ts";
import { virtiofsdArgv } from "./virtiofs.ts";

const FILES: Record<string, string> = {
  rfconfine: "r",
  vmlinuz: "k",
  "agent-initrd.cpio.gz": "i",
  "converter-initrd.cpio.gz": "ci",
  "proxy.squashfs": "px",
  "virtiofsd/lib64/ld-linux-x86-64.so.2": "ld",
  "virtiofsd/lib/x86_64-linux-gnu/libc.so.6": "libc",
  "virtiofsd/usr/libexec/virtiofsd": "virtiofsd",
};

/** A real installed parts folder; the argv builder only takes what verifyVmParts returned for it. */
const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rf-virtiofs-")));
afterAll(() => fs.rmSync(base, { recursive: true, force: true }));
const prefix = path.join(base, "prefix");
const partsDir = path.join(prefix, "libexec/runfree/0.7.0");
for (const [name, content] of Object.entries(FILES)) {
  fs.mkdirSync(path.dirname(path.join(partsDir, name)), { recursive: true, mode: 0o755 });
  fs.writeFileSync(path.join(partsDir, name), content, { mode: 0o644 });
}
fs.mkdirSync(path.join(prefix, "bin"), { mode: 0o755 });
fs.writeFileSync(path.join(prefix, "bin/runfree"), "binary", { mode: 0o755 });
execFileSync("chmod", ["-R", "go-w", prefix]);
const manifest = parseVmPartsManifest(
  { version: "0.7.0", target: "linux-x64", parts: Object.fromEntries(Object.entries(FILES).map(([n, c]) => [n, createHash("sha256").update(c).digest("hex")])) },
  "test manifest",
);
const parts = locateVmParts(manifest, path.join(prefix, "bin/runfree"));
const [ASSET, KERNEL] = verifyVmParts(parts, [VM_PART_VIRTIOFSD, VM_PART_KERNEL]);

describe("virtiofsdArgv (S12, F2)", () => {
  test("is the exact virtiofsd 1.10 command line through the verified folder's own loader, serving rfconfine's /share (D31)", () => {
    expect(ASSET).toBe(path.join(partsDir, "virtiofsd"));
    expect(virtiofsdArgv({ assetDir: ASSET, socketPath: "/s/fs/s" })).toEqual([
      `${ASSET}/lib64/ld-linux-x86-64.so.2`,
      "--inhibit-cache",
      "--library-path",
      `${ASSET}/lib/x86_64-linux-gnu`,
      `${ASSET}/usr/libexec/virtiofsd`,
      "--socket-path",
      "/s/fs/s",
      "--shared-dir",
      "/share",
      "--sandbox",
      "none",
    ]);
  });

  test("the loader never reads the host's ld.so.cache, and virtiofsd gets no --xattr, --readonly or post-1.10 flag", () => {
    const argv = virtiofsdArgv({ assetDir: ASSET, socketPath: "/s/fs.sock" });
    const loaderFlags = argv.slice(1, argv.indexOf(`${ASSET}/usr/libexec/virtiofsd`)).filter((a) => a.startsWith("--"));
    expect(loaderFlags).toEqual(["--inhibit-cache", "--library-path"]);
    const flags = argv.slice(argv.indexOf(`${ASSET}/usr/libexec/virtiofsd`)).filter((a) => a.startsWith("--"));
    expect(flags).toEqual(["--socket-path", "--shared-dir", "--sandbox"]);
  });

  test("takes only the virtiofsd folder verifyVmParts returned (type level)", () => {
    const typeChecks = () => [
      // @ts-expect-error an unchecked path is not a verified part
      virtiofsdArgv({ assetDir: "/opt/runfree/libexec/runfree/0.7.0/virtiofsd", socketPath: "/s/fs.sock" }),
      // @ts-expect-error a verified part of another name (the kernel) is not the virtiofsd folder
      virtiofsdArgv({ assetDir: KERNEL, socketPath: "/s/fs.sock" }),
      // @ts-expect-error a verified part of an unknown name is not the virtiofsd folder either
      virtiofsdArgv({ assetDir: ASSET as VerifiedVmPart, socketPath: "/s/fs.sock" }),
    ];
    expect(typeof typeChecks).toBe("function");
  });

  test.each([
    { socketPath: "/s/../fs.sock" },
    { socketPath: "s/fs.sock" },
  ])("refuses a socket path that is not absolute and normalized: %j", ({ socketPath }) => {
    expect(() => virtiofsdArgv({ assetDir: ASSET, socketPath })).toThrow(/absolute and normalized/);
  });
});
