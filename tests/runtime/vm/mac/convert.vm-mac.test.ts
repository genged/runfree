// The image converter VM on macOS, live (plan phase M, M1; VM-IC-1, VM-IC-2,
// SEC-10). The macOS half of convert.vm.test.ts (coverage.ts):
//
//   sparse empty file (no host mkfs: macOS has none)
//     ─▶ ConverterVm.boot through rf-vz (VzLauncher), `rf.format=1`
//     ─▶ the guest formats /dev/vda (Ubuntu mke2fs in the darwin-arm64
//        converter initramfs) and mounts it at /out
//     ─▶ extract(tar) into /out ─▶ finish (sync, umount) ─▶ stop
//   a second boot without `rf.format` mounts the same disk: the file reads back
//
// The tar is made by the host's tar from a fixture file; the host never
// parses the tar or the filesystem (VM-IC-2). The full conversion from a
// Docker image (docker create and export) waits for the cli-* files
// (coverage.ts).

import childProcess from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { Readable } from "node:stream";

import { afterAll, describe, expect, onTestFailed, test } from "vitest";

import { locateVmParts } from "../../../../packages/cli/src/vm/assets.ts";
import { ConverterVm, type ConverterVmStart } from "../../../../packages/cli/src/vm/converter-vm.ts";
import { projectdVmFolders } from "../../../../packages/cli/src/vm/projectd/state.ts";
import { leftoverMacFixtureState, MacVmFixture, processesNaming } from "./mac-fixture.ts";

const fixture = MacVmFixture.create();
afterAll(() => {
  fixture.dispose();
  expect(leftoverMacFixtureState()).toEqual([]);
});

const BB = "/bin/busybox";
const PROOF = "rf-mac-convert-proof";
const TEXT = "unpacked into a disk the converter guest formatted\n";

function proofTar(): Buffer {
  const src = fs.mkdtempSync(path.join(fixture.root, "tar-"));
  fs.writeFileSync(path.join(src, PROOF), TEXT);
  const r = childProcess.spawnSync("/usr/bin/tar", ["-C", src, "-cf", "-", PROOF], { maxBuffer: 1024 * 1024, env: { LC_ALL: "C", COPYFILE_DISABLE: "1" } });
  fs.rmSync(src, { recursive: true, force: true });
  if (r.status !== 0) throw new Error(`tar: ${r.stderr.toString("utf8")}`);
  return r.stdout;
}

function start(id: string, disk: string, formatInGuest: boolean): ConverterVmStart {
  const folders = projectdVmFolders(fixture.paths);
  return {
    folders,
    parts: locateVmParts(fixture.manifest, fixture.execPath),
    disk,
    id,
    consolePath: path.join(path.dirname(disk), `.convert-${id}.console`),
    ...(formatInGuest ? { formatInGuest } : {}),
  };
}

describe("image converter VM on macOS (rf-vz, the guest formats its disk)", () => {
  test("a sparse file is formatted by the guest, unpacked into, unmounted; a second boot mounts it and reads the file back; nothing is left", async () => {
    const images = path.join(fixture.paths.stateDir, "vm-images");
    fs.mkdirSync(images, { mode: 0o700 });
    const disk = path.join(images, ".convert-a1b2c3.ext4");
    const fd = fs.openSync(disk, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    fs.ftruncateSync(fd, 256 * 1024 * 1024);
    fs.closeSync(fd);
    // A failure (a timeout above all) names the step it was on and prints each boot's console.
    let step = "first boot";
    onTestFailed(() => {
      console.error(`convert.vm-mac: failed during: ${step}`);
      for (const id of ["a1b2c3", "d4e5f6"]) {
        const c = path.join(images, `.convert-${id}.console`);
        if (fs.existsSync(c)) console.error(`---- console ${id} (last 8 KiB) ----\n${fs.readFileSync(c, "utf8").slice(-8192)}`);
      }
    });

    const first = await ConverterVm.boot(start("a1b2c3", disk, true));
    try {
      step = "first exec (mount check)";
      const mounted = await first.exec([BB, "sh", "-c", `${BB} grep ' /out ' /proc/mounts | ${BB} cut -d' ' -f3,4; ${BB} stat -c '%u:%g' /out`]);
      expect(mounted.status).toBe(0);
      const [line, owner] = mounted.stdout.toString("utf8").trim().split("\n");
      expect(line?.split(" ")[0]).toBe("ext4");
      // nosuid,nodev,noexec as on Linux (converter init).
      expect(line?.split(" ")[1]).toMatch(/nosuid.*nodev.*noexec/);
      expect(owner).toBe("0:0");
      step = "extract";
      const r = await first.extract(Readable.from([proofTar()]));
      expect(r).toEqual({ status: 0, stderr: "" });
      step = "first finish";
      await first.finish();
    } finally {
      step = "first stop";
      await first.stop();
    }
    expect(fs.existsSync(path.join(fixture.paths.vmDir, "c-a1b2c3"))).toBe(false);

    step = "second boot";
    const second = await ConverterVm.boot(start("d4e5f6", disk, false));
    try {
      step = "second exec (cat)";
      const cat = await second.exec([BB, "cat", `/out/${PROOF}`]);
      expect(cat.status).toBe(0);
      expect(cat.stdout.toString("utf8")).toBe(TEXT);
      step = "second finish";
      await second.finish();
    } finally {
      step = "second stop";
      await second.stop();
    }
    expect(fs.existsSync(path.join(fixture.paths.vmDir, "c-d4e5f6"))).toBe(false);
    expect(processesNaming(fixture.root)).toEqual([]);
  }, 180_000);
});
