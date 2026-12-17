// Agent initramfs and boot proof, live (VM runtime spec VM-AG-2, VM-AG-4,
// VM-AG-8, SEC-7, SEC-9, SEC-18; plan WP1.6).
//
//   boot ─▶ initramfs locks the kernel ─▶ prints `[init] LOCKED` ─▶ mounts image
//                    │ a lock step fails
//                    ▼
//            `[init] LOCK-FAILED <step>` ─▶ reset (-no-reboot) ─▶ host kills QEMU
//
// The host trusts only the first `[init]` line of this boot's console stream.

import fs from "node:fs";
import path from "node:path";

import { afterAll, describe, expect, test } from "vitest";

import { verifyVmParts, VM_PART_AGENT_INITRD, VM_PART_KERNEL, VM_PART_RFCONFINE } from "../../../packages/cli/src/vm/assets.ts";
import { HOSTILE_INIT_MARKER, installParts, leftoverFixtureState, processAlive, VmFixture, waitFor } from "./fixture.ts";

const fixture = VmFixture.create();
afterAll(async () => {
  await fixture.dispose();
  expect(leftoverFixtureState()).toEqual([]);
});

const lines = (text: string) => text.replace(/\r/g, "").split("\n");

describe("boot proof (VM-AG-4, SEC-7)", () => {
  test("the first console line of a boot is `[init] LOCKED`; the kernel is locked, virtio-rng is its hwrng, and no image init ever runs", async () => {
    const vm = await fixture.boot();
    try {
      expect(vm.console.proof).toBe("locked");
      expect(lines(vm.consoleText())[0]).toBe("[init] LOCKED");

      const lock = await vm.sh("cat /proc/sys/kernel/modules_disabled /proc/sys/kernel/kexec_load_disabled /sys/kernel/security/lockdown", { uid: 0, gid: 0 });
      expect(lock.status).toBe(0);
      expect(lock.stdout.toString().split("\n").slice(0, 3)).toEqual(["1", "1", expect.stringContaining("[confidentiality]")]);
      // Entropy (M1): the init loads the shipped virtio_rng module before the
      // lock, and QEMU's virtio-rng device is the guest's current hwrng.
      const rng = await vm.sh("grep -c '^virtio_rng ' /proc/modules; cat /sys/class/misc/hw_random/rng_current; head -c 32 /dev/hwrng | wc -c", { uid: 0, gid: 0 });
      expect(rng.status).toBe(0);
      expect(rng.stdout.toString().split("\n").map((l) => l.trim()).slice(0, 3)).toEqual(["1", expect.stringMatching(/^virtio_rng\.\d+$/), "32"]);
      // Readiness is a working exec (VM-AG-4); by now the image is mounted and
      // the guest ran its own init path, which is Runfree's, not the image's.
      expect(vm.consoleText()).not.toContain(HOSTILE_INIT_MARKER);

      // Positive control: the image's hostile init does print the marker when
      // something runs it, so its absence above means it never ran.
      const ran = await vm.exec(["/init"], { uid: 0, gid: 0 });
      expect(ran.status).toBe(0);
      await waitFor("the hostile init marker on the console", () => vm.consoleText().includes(HOSTILE_INIT_MARKER));
    } finally {
      await vm.stop();
    }
  });

  test("rftest=breaklock: LOCK-FAILED is the first [init] line, the VM is off before the image is mounted, and QEMU is gone; reclaim: the next boot locks", async () => {
    const vm = await fixture.boot({ kernelArgs: ["rftest=breaklock"], ready: false });
    try {
      expect(vm.console.proof).toBe("not-locked");
      expect(vm.console.proofLine).toBe("[init] LOCK-FAILED insmod missing");
      // VM-AG-8: the guest resets; with -no-reboot that ends QEMU (or the host kills it on the reset line).
      await waitFor("QEMU to exit after the failed lock", () => vm.qemu.exited && !processAlive(vm.qemu.helperPid ?? -1));
      const text = vm.consoleText();
      expect(text).toMatch(/sysrq: Resetting/);
      expect(text).not.toContain("[init] LOCKED");
      expect(text).not.toContain("BOOT-FAILED");
      expect(text).not.toContain(HOSTILE_INIT_MARKER);
      // No mux was ever attached: nothing reached the guest.
      expect(vm.ctl).toBeUndefined();
    } finally {
      await vm.stop();
    }
    const fresh = await fixture.boot();
    try {
      expect(fresh.console.proof).toBe("locked");
      expect((await fresh.sh("id -u")).stdout.toString()).toBe("1000\n");
    } finally {
      await fresh.stop();
    }
  });

  test("SEC-9: a stale `[init] LOCKED` left in the console file by an older boot is never trusted", async () => {
    const vm = await fixture.boot({ kernelArgs: ["rftest=breaklock"], ready: false, staleConsole: "[init] LOCKED\n" });
    try {
      expect(vm.console.proof).toBe("not-locked");
      await waitFor("QEMU to exit after the failed lock", () => vm.qemu.exited);
      // The old boot's file was replaced, never appended to.
      expect(lines(vm.consoleText()).find((l) => l.startsWith("[init] "))).toBe("[init] LOCK-FAILED insmod missing");
      expect(vm.consoleText()).not.toContain("[init] LOCKED");
    } finally {
      await vm.stop();
    }
  });
});

describe("parts trust (SEC-18, VM-AST-3, VM-AST-4)", () => {
  const flipByte = (file: string) => {
    const fd = fs.openSync(file, "r+");
    try {
      const b = Buffer.alloc(1);
      fs.readSync(fd, b, 0, 1, 4096);
      b[0] = (b[0] ?? 0) ^ 0xff;
      fs.writeSync(fd, b, 0, 1, 4096);
    } finally {
      fs.closeSync(fd);
    }
  };
  const partsDir = () => path.join(fixture.prefix, "libexec/runfree", fixture.manifest.version);
  const virtiofsdLib = () => Object.keys(fixture.manifest.parts).find((n) => n.startsWith("virtiofsd/lib/x86_64-linux-gnu/")) as string;

  test.each([
    [VM_PART_KERNEL, ["virtiofsd"]],
    [VM_PART_AGENT_INITRD, ["virtiofsd"]],
    [VM_PART_RFCONFINE, []],
    ["virtiofsd lib", []],
  ] as const)("a flipped byte in %s is refused before its helper spawns; reclaim: reinstall", async (name, spawnedBefore) => {
    const part = name === "virtiofsd lib" ? virtiofsdLib() : name;
    flipByte(path.join(partsDir(), part));
    try {
      fixture.spawned.length = 0;
      await expect(fixture.boot()).rejects.toThrow(/does not match this build's manifest\. Reinstall runfree/);
      // virtiofsd checks only its own folder and rfconfine; QEMU's parts are checked before QEMU's spawn.
      expect(fixture.spawned).toEqual(spawnedBefore);
      expect(fs.existsSync(path.join(fixture.root, "logs", `console-${fixture.lastSlot}`))).toBe(false);
    } finally {
      installParts(fixture.prefix, fixture.manifest);
    }
    expect(() => verifyVmParts(fixture.parts(), [VM_PART_KERNEL, VM_PART_AGENT_INITRD, VM_PART_RFCONFINE])).not.toThrow();
  });

  test("a world-writable parts folder is refused before any spawn; group-writable is accepted; reclaim: reinstall", async () => {
    fs.chmodSync(partsDir(), 0o777);
    try {
      fixture.spawned.length = 0;
      await expect(fixture.boot()).rejects.toThrow(/world-writable\)\. Reinstall runfree/);
      expect(fixture.spawned).toEqual([]);
      fs.chmodSync(partsDir(), 0o775);
      expect(() => verifyVmParts(fixture.parts(), [VM_PART_KERNEL])).not.toThrow();
    } finally {
      installParts(fixture.prefix, fixture.manifest);
    }
    const vm = await fixture.boot();
    try {
      expect(vm.console.proof).toBe("locked");
    } finally {
      await vm.stop();
    }
  });
});
