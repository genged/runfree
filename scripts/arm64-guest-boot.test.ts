import { describe, expect, test } from "vitest";

import { KERNEL_BASE_ARGS, PROXY_VM_KERNEL_ARG } from "../packages/cli/src/vm/qemu.ts";
import { VZ_KERNEL_BASE_ARGS } from "../packages/cli/src/vm/vz-launcher.ts";
import { ARM64_GUEST_CMDLINE, arm64GuestQemuArgv } from "./arm64-guest-boot.ts";

const O = { kernel: "/p/Image", initrd: "/p/agent-initrd.cpio.gz", disk: "/w/a/disk.ext4", dir: "/w/a" };

describe("arm64 guest boot under qemu-system-aarch64 (plan phase M, M0; guest-image evidence only)", () => {
  test("boots with the VZ launcher's kernel arguments: the linux-x64 set on hvc0, without the x86-only blacklist", () => {
    expect([...ARM64_GUEST_CMDLINE]).toEqual(VZ_KERNEL_BASE_ARGS);
    expect(ARM64_GUEST_CMDLINE.filter((a) => !a.startsWith("console="))).toEqual(KERNEL_BASE_ARGS.filter((a) => !a.startsWith("console=") && !a.startsWith("initcall_blacklist=")));
  });

  test("the stand-ins for the framework's devices: hvc0 console, two named ports as socket servers, virtio-blk, rng, balloon; no network", () => {
    const argv = arm64GuestQemuArgv(O);
    const joined = argv.join(" ");
    expect(argv.slice(0, 5)).toEqual(["/usr/bin/qemu-system-aarch64", "-M", "virt", "-accel", "tcg"]);
    expect(joined).toContain("-device virtconsole,bus=con.0,chardev=hvc");
    expect(joined).toContain("-chardev socket,id=rfctl,path=/w/a/ctl,server=on,wait=off -device virtserialport,bus=ports.0,chardev=rfctl,name=rf.ctl");
    expect(joined).toContain("-chardev socket,id=rfnet,path=/w/a/net,server=on,wait=off -device virtserialport,bus=ports.0,chardev=rfnet,name=rf.net");
    expect(joined).toContain("-device virtio-blk-pci,drive=d0");
    expect(argv).toContain("virtio-rng-pci");
    expect(argv).toContain("virtio-balloon-pci");
    expect(joined).toContain("-nodefaults -no-user-config");
    expect(joined).toContain("-nic none");
    expect(joined).not.toMatch(/-netdev|virtio-net|vhost-vsock|vsock|-monitor|-qmp|-mon /);
  });

  test("the proxy boot: the image read-only, and rf.role=proxy after the shared arguments; the others stay read-write with the base line", () => {
    const proxy = arm64GuestQemuArgv({ ...O, disk: "/p/proxy.squashfs", diskReadOnly: true, extraKernelArgs: [PROXY_VM_KERNEL_ARG] });
    expect(proxy).toContain("id=d0,file=/p/proxy.squashfs,format=raw,if=none,readonly=on");
    expect(proxy[proxy.indexOf("-append") + 1]).toBe([...ARM64_GUEST_CMDLINE, "rf.role=proxy"].join(" "));
    const plain = arm64GuestQemuArgv(O);
    expect(plain).toContain("id=d0,file=/w/a/disk.ext4,format=raw,if=none");
    expect(plain[plain.indexOf("-append") + 1]).toBe(ARM64_GUEST_CMDLINE.join(" "));
  });

  test.each([["a relative kernel", { kernel: "Image" }], ["a comma in the folder (QEMU option injection)", { dir: "/w/a,server=off" }]])("refuses %s", (_label, change) => {
    expect(() => arm64GuestQemuArgv({ ...O, ...change })).toThrow(/absolute path without commas/);
  });
});
