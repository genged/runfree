import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, test } from "vitest";

import { readConfig } from "../config.ts";

import { type AcceleratorDeps, chooseAccelerator, KVM_DEVICE, VM_ACCEL_ENV } from "./accel.ts";
import { assertVmHostSupported } from "./host-support.ts";

function deps(env: Record<string, string | undefined>, kvm: boolean) {
  const calls = { kvmProbes: 0 };
  const d: AcceleratorDeps = {
    env,
    canOpenKvm: () => {
      calls.kvmProbes += 1;
      return kvm;
    },
  };
  return { d, calls };
}

describe("chooseAccelerator (KVM only in the first release, D27)", () => {
  test("KVM when /dev/kvm opens", () => {
    expect(chooseAccelerator(deps({}, true).d)).toBe("kvm");
  });

  test("no KVM refuses with a clear message and never falls back to TCG or offers an opt-in", () => {
    const { d } = deps({}, false);
    expect(() => chooseAccelerator(d)).toThrow(KVM_DEVICE);
    expect(() => chooseAccelerator(d)).toThrow(/does not run VMs without KVM/);
    expect(() => chooseAccelerator(d)).not.toThrow(/=tcg/);
  });

  test.each(["tcg", "kvm", "TCG", "auto", "1"])("%j refuses before /dev/kvm is probed, with or without KVM", (value) => {
    for (const kvm of [true, false]) {
      const { d, calls } = deps({ [VM_ACCEL_ENV]: value }, kvm);
      expect(() => chooseAccelerator(d)).toThrow(new RegExp(`${VM_ACCEL_ENV} is set.*Unset ${VM_ACCEL_ENV}`));
      expect(calls.kvmProbes).toBe(0);
    }
  });

  test("reclaim: unsetting the variable (or an empty value) picks KVM again", () => {
    expect(chooseAccelerator(deps({ [VM_ACCEL_ENV]: "" }, true).d)).toBe("kvm");
    expect(chooseAccelerator(deps({ [VM_ACCEL_ENV]: undefined }, true).d)).toBe("kvm");
  });
});

describe("assertVmHostSupported", () => {
  test("Linux x86_64 passes", () => {
    expect(() => assertVmHostSupported({ platform: "linux", arch: "x64" })).not.toThrow();
  });

  test.each([
    ["linux", "arm64"],
    ["darwin", "arm64"],
    ["darwin", "x64"],
    ["win32", "x64"],
    ["freebsd", "x64"],
  ] as const)("%s %s refuses and names the Docker backend", (platform, arch) => {
    expect(() => assertVmHostSupported({ platform, arch })).toThrow(/Linux x86_64 only.*RUNFREE_BACKEND=docker/);
  });
});

// VM-SEL-1, VM-SEL-6: a repo cannot pick the accelerator. `.runfree/runfree.json`
// keys that name one are ignored: the choice reads the host env and /dev/kvm only.
describe("the accelerator ignores .runfree/runfree.json", () => {
  test("accelerator keys in the project config neither pick TCG nor turn off the KVM refusal", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-accel-project-"));
    const cwd = process.cwd();
    try {
      fs.mkdirSync(path.join(root, ".runfree"));
      const configPath = path.join(root, ".runfree", "runfree.json");
      // Under `runtime` an unknown key is rejected outright ...
      for (const key of ["accelerator", "vmAccel", "RUNFREE_VM_ACCEL", "backend"]) {
        fs.writeFileSync(configPath, JSON.stringify({ runtime: { [key]: "tcg" } }));
        expect(() => readConfig(root), key).toThrow(/is not supported by config version/);
      }
      // ... and at the top level it is ignored, not applied.
      fs.writeFileSync(configPath, JSON.stringify({ accelerator: "tcg", vm: { accelerator: "tcg", accel: "tcg" } }));
      process.chdir(root);
      const config = readConfig(root);
      expect(JSON.stringify(config)).not.toMatch(/"(?:accelerator|accel|vm)"/);
      // ... and the choice is still the host's: no KVM refuses, KVM is KVM.
      expect(() => chooseAccelerator({ env: {}, canOpenKvm: () => false })).toThrow(/needs KVM/);
      expect(chooseAccelerator({ env: {}, canOpenKvm: () => true })).toBe("kvm");
    } finally {
      process.chdir(cwd);
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  test("neither selection module reads project files", () => {
    for (const file of ["accel.ts", "../runtime/backend.ts"]) {
      const source = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), file), "utf8");
      expect(source, file).not.toMatch(/from\s+"[./]*\/?config\.ts"|readConfig|runfree\.json"|projectInfo\(/);
    }
  });
});
