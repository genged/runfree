import { describe, expect, test } from "vitest";

import { assertVmBackendHost, type VmPrerequisiteDeps, vmHostPrerequisites, vmPrerequisiteLines, VM_SYSTEM_PATH, VZ_SPIKE_ENV } from "./host-support.ts";

const O = { qemuBinary: "/usr/bin/qemu-system-x86_64", accelEnv: "RUNFREE_VM_ACCEL", kvmDevice: "/dev/kvm" };

const MAC = { platform: "darwin" as NodeJS.Platform, arch: "arm64" };
const MAC_ENV = { PATH: "/usr/local/bin:/usr/bin", RUNFREE_VZ_SPIKE: "1" };

function deps(over: Partial<VmPrerequisiteDeps> = {}): VmPrerequisiteDeps & { looked: string[] } {
  const looked: string[] = [];
  return {
    looked,
    host: { platform: "linux", arch: "x64" },
    env: { PATH: "/home/u/bin:/usr/bin" },
    isExecutable: () => true,
    findOnPath: (name, searchPath) => {
      looked.push(`${name}@${searchPath}`);
      return `/usr/bin/${name}`;
    },
    canOpenKvm: () => true,
    devSwitches: true,
    locateParts: () => "/opt/runfree/libexec/runfree/0.1.0",
    ...over,
  };
}

describe("VM host prerequisites for runfree doctor (VM-AST-1)", () => {
  test("a ready host passes every check, mkfs.ext4 from the daemon's fixed PATH and docker from the user's", () => {
    const d = deps();
    const checks = vmHostPrerequisites(d, O);
    expect(checks.map((c) => [c.name, c.ok])).toEqual([["host", true], ["kvm", true], ["qemu", true], ["mkfs.ext4", true], ["docker", true], ["parts", true]]);
    expect(d.looked).toEqual([`mkfs.ext4@${VM_SYSTEM_PATH}`, "docker@/home/u/bin:/usr/bin"]);
  });

  test.each([
    ["host", { host: { platform: "win32" as NodeJS.Platform, arch: "x64" } }, /win32 x64: the VM backend runs on Linux x86_64 only/],
    ["host", { host: MAC }, /set RUNFREE_VZ_SPIKE=1 in a developer build/],
    ["host", { host: MAC, env: MAC_ENV, devSwitches: false }, /not part of this release build/],
    ["sandbox-exec", { host: MAC, env: MAC_ENV, isExecutable: (): boolean => false }, /part of macOS and confines the dialer/],
    ["docker", { host: MAC, env: MAC_ENV, findOnPath: () => undefined }, /install Docker Desktop/],
    ["kvm", { canOpenKvm: () => false }, /kvm group/],
    ["kvm", { env: { PATH: "/usr/bin", RUNFREE_VM_ACCEL: "tcg" } }, /unset RUNFREE_VM_ACCEL/],
    ["qemu", { isExecutable: (): boolean => false }, /qemu-system-x86 package/],
    ["mkfs.ext4", { findOnPath: (name: string) => (name === "mkfs.ext4" ? undefined : "/usr/bin/docker") }, /install e2fsprogs/],
    ["docker", { findOnPath: (name: string) => (name === "docker" ? undefined : "/usr/sbin/mkfs.ext4") }, /builds the project image only; install Docker Engine/],
    ["parts", { locateParts: () => { throw new Error("refusing to start a VM: no parts. Reinstall runfree"); } }, /Reinstall runfree/],
  ])("a missing %s fails with its hint", (name, over, hint) => {
    const check = vmHostPrerequisites(deps(over as Partial<VmPrerequisiteDeps>), O).find((c) => c.name === name && !c.ok);
    expect(check?.detail).toMatch(hint);
  });

  test("a ready Mac (developer build, the switch set) passes: the host gate, sandbox-exec for the dialer, docker and parts; no KVM, QEMU or mkfs.ext4 check", () => {
    const d = deps({ host: MAC, env: MAC_ENV, devSwitches: true, canOpenKvm: () => false });
    const checks = vmHostPrerequisites(d, O);
    expect(checks.map((c) => [c.name, c.ok])).toEqual([["host", true], ["sandbox-exec", true], ["docker", true], ["parts", true]]);
    expect(d.looked).toEqual(["docker@/usr/local/bin:/usr/bin"]);
  });

  test("renders one line per check, failures marked", () => {
    const lines = vmPrerequisiteLines(vmHostPrerequisites(deps({ canOpenKvm: () => false }), O));
    expect(lines[0]).toBe("VM host checks (RUNFREE_BACKEND=vm):");
    expect(lines).toContain("  ok   host: Linux x86_64");
    expect(lines.find((l) => l.includes("kvm:"))).toMatch(/^ {2}FAIL kvm: /);
    expect(lines.join("\n")).not.toMatch(/\bdocker (run|exec|ps|rm|stop)\b/);
  });
});

describe("VM backend host gate (assertVmBackendHost; VM-SEL-4, plan phase M M1)", () => {
  const linux = { platform: "linux" as const, arch: "x64" };
  const mac = { platform: "darwin" as const, arch: "arm64" };
  const on = { [VZ_SPIKE_ENV]: "1" };

  test("Linux x86_64 passes in a release and a developer build, with or without the macOS switch", () => {
    for (const dev of [false, true]) {
      expect(() => assertVmBackendHost(linux, {}, dev)).not.toThrow();
      expect(() => assertVmBackendHost(linux, on, dev)).not.toThrow();
    }
  });

  test("macOS Apple Silicon passes only in a developer build with RUNFREE_VZ_SPIKE=1", () => {
    expect(() => assertVmBackendHost(mac, on, true)).not.toThrow();
  });

  test.each([
    ["a release build with the switch", mac, on, false, /not part of this release build.*Unset RUNFREE_VZ_SPIKE/],
    ["a release build without it", mac, {}, false, /not part of this release build of runfree$/],
    ["a developer build without the switch", mac, {}, true, /set RUNFREE_VZ_SPIKE=1/],
    ["a developer build with another value", mac, { [VZ_SPIKE_ENV]: "true" }, true, /set RUNFREE_VZ_SPIKE=1/],
    ["an Intel Mac", { platform: "darwin" as const, arch: "x64" }, on, true, /macOS Apple Silicon only/],
    ["Linux arm64", { platform: "linux" as const, arch: "arm64" }, on, true, /Linux x86_64 only/],
    ["Windows", { platform: "win32" as const, arch: "x64" }, on, true, /Linux x86_64 only/],
  ])("refuses %s", (_what, host, env, dev, message) => {
    expect(() => assertVmBackendHost(host, env, dev)).toThrow(message);
  });
});
