// The arm64 proxy VM image on macOS, live (VM runtime spec VM-PX-1, VM-PX-3,
// VM-PX-11, D2, D32, SEC-18; plan phase M, M1): proxy-image.vm.test.ts's
// assertions through rf-vz.
//
//   Image + shared initramfs (`rf.role=proxy`) ─▶ `[init] LOCKED`
//     ─▶ proxy.squashfs read-only as root, tmpfs /run ─▶ `runfree-proxy vm-entry` (PID 1)
//     ─▶ vsockbridge proxy ─▶ host opens control (rf.ctl 930) ─▶ `hello`
//
// D2 on macOS: `hello` names the build as the SHA-256 of the running
// executable inside the squashfs. The Linux file compares it with the Docker
// proxy image built on that host; here it is compared with the label the
// darwin-arm64 parts build recorded for this image (`proxy-build`, passed as
// RUNFREE_VM_PROXY_BUILD), so no Docker image is built on the Mac.

import fs from "node:fs";

import { BOOT_ID_PATTERN, VM_CONTROL_PROTOCOL_VERSION } from "@runfree/runtime-contracts/vm-control";
import { afterAll, describe, expect, test } from "vitest";

import { verifyVmParts, VM_PART_PROXY_IMAGE } from "../../../../packages/cli/src/vm/assets.ts";
import { leftoverMacFixtureState, MacVmFixture } from "./mac-fixture.ts";

const fixture = MacVmFixture.create();
afterAll(async () => {
  await fixture.disposeVms();
  expect(leftoverMacFixtureState()).toEqual([]);
});

describe("arm64 proxy VM image (VM-PX-1, VM-PX-11, D2, D32)", () => {
  test("boots read-only through the shared initramfs to vm-entry's control `hello`; its binary is the one the parts build recorded", async () => {
    const expected = fixture.proxyBuild;
    if (expected === undefined) throw new Error("RUNFREE_VM_PROXY_BUILD is not set: scripts/mac-spike.sh vm-suite passes the bundle's proxy-build label");
    const [image] = verifyVmParts(fixture.parts(), [VM_PART_PROXY_IMAGE]);
    const imageBytes = fs.readFileSync(image as string);
    // A squashfs 4.0 superblock (`hsqs`, major 4), zstd (compression id 6).
    expect(imageBytes.subarray(0, 4).toString("latin1")).toBe("hsqs");
    expect(imageBytes.readUInt16LE(20)).toBe(6);
    expect(imageBytes.readUInt16LE(28)).toBe(4);

    const started = Date.now();
    const vm = await fixture.bootProxy();
    try {
      const hello = await vm.control({ v: VM_CONTROL_PROTOCOL_VERSION, op: "hello" });
      const bootToHelloMs = Date.now() - started;
      expect(hello).toMatchObject({ ok: true, v: VM_CONTROL_PROTOCOL_VERSION, started: false, controlGeneration: null });
      expect(String(hello.bootId)).toMatch(BOOT_ID_PATTERN);
      expect(hello.build).toBe(expected);

      const text = vm.consoleText().replace(/\r/g, "");
      expect(text.split("\n")[0]).toBe("[init] LOCKED");
      // vm-entry ran as the image's init on a read-only squashfs root and found no OAuth disk (none attached here).
      expect(text).toContain("vm-entry: oauth store: temporary");
      expect(text).toContain("vm-entry: control receiver ready");
      expect(text).not.toContain("BOOT-FAILED");
      expect(text).not.toContain("powering the proxy VM off");
      expect(vm.violations).toEqual([]);
      process.stderr.write(`proxy VM (macOS): boot to hello ${bootToHelloMs} ms; image ${(imageBytes.length / 1048576).toFixed(1)} MiB\n`);
    } finally {
      await vm.stop();
    }
  });
});
