// The proxy VM image, live (VM runtime spec VM-PX-1, VM-PX-3, VM-PX-11, D2,
// D32, SEC-18; plan WP2.8).
//
//   kernel + shared initramfs (`rf.role=proxy`) ─▶ `[init] LOCKED`
//     ─▶ proxy.squashfs read-only as root, tmpfs /run ─▶ `runfree-proxy vm-entry` (PID 1)
//     ─▶ vsockbridge proxy ─▶ host opens control (rf.ctl 930) ─▶ `hello`
//
// D2 (one proxy): `hello` names the build as the SHA-256 of the running
// executable, which is the file inside the squashfs; it must equal the
// SHA-256 of `/app/proxy/runfree-proxy` in the Docker proxy image built the
// shipped way from the same tree. The full lifecycle (CA, generation,
// `start`, readiness) is WP2.4.

import childProcess from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { BOOT_ID_PATTERN, VM_CONTROL_PROTOCOL_VERSION } from "@runfree/runtime-contracts/vm-control";
import { afterAll, describe, expect, test } from "vitest";

import { verifyVmParts, VM_PART_PROXY_IMAGE } from "../../../packages/cli/src/vm/assets.ts";
import { runtimeInputBuildArgFlags } from "../../../packages/cli/src/runtime-inputs.ts";
import { leftoverFixtureState, REPO_ROOT, VmFixture } from "./fixture.ts";

const fixture = VmFixture.create();
afterAll(async () => {
  await fixture.dispose();
  expect(leftoverFixtureState()).toEqual([]);
});

/**
 * Builds the Docker proxy image the way runfree does (`buildRuntimeProxyImage`:
 * the generated runtime context, the lock's build args) and hashes its
 * binary. `make test-runtime-vm` runs `make vm-parts` first, which writes
 * dist/runtime. Docker's layer cache makes a repeat build cheap.
 */
function dockerProxyBinarySha256(): string {
  const runtimeRoot = path.join(REPO_ROOT, "dist/runtime");
  const iidFile = path.join(fixture.root, "proxy-image.iid");
  const build = childProcess.spawnSync(
    "docker",
    ["build", "--quiet", "--iidfile", iidFile, ...runtimeInputBuildArgFlags(runtimeRoot, "proxy-image"), "--file", path.join(runtimeRoot, "proxy", "Dockerfile"), path.join(runtimeRoot, "proxy")],
    { encoding: "utf8", timeout: 15 * 60_000 },
  );
  if (build.status !== 0) throw new Error(`docker build of the proxy image failed: ${build.stderr}`);
  const image = fs.readFileSync(iidFile, "utf8").trim();
  const created = childProcess.spawnSync("docker", ["create", image], { encoding: "utf8" });
  if (created.status !== 0) throw new Error(`docker create failed: ${created.stderr}`);
  const container = created.stdout.trim();
  try {
    const out = path.join(fixture.root, "docker-runfree-proxy");
    const copied = childProcess.spawnSync("docker", ["cp", `${container}:/app/proxy/runfree-proxy`, out], { encoding: "utf8" });
    if (copied.status !== 0) throw new Error(`docker cp failed: ${copied.stderr}`);
    const sha = createHash("sha256").update(fs.readFileSync(out)).digest("hex");
    fs.rmSync(out);
    return sha;
  } finally {
    childProcess.spawnSync("docker", ["rm", container], { stdio: "ignore" });
  }
}

function hostRssKiB(pid: number): number {
  const line = fs.readFileSync(`/proc/${pid}/status`, "utf8").split("\n").find((l) => l.startsWith("VmRSS:"));
  return Number(/(\d+)/.exec(line ?? "")?.[1] ?? Number.NaN);
}

describe("proxy VM image (VM-PX-1, VM-PX-11, D2, D32)", () => {
  test("boots read-only through the shared initramfs to vm-entry's control `hello`; its binary is the Docker proxy image's", async () => {
    const [image] = verifyVmParts(fixture.parts(), [VM_PART_PROXY_IMAGE]);
    const imageBytes = fs.readFileSync(image);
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
      expect(String(hello.build)).toMatch(/^sha256:[0-9a-f]{64}$/);

      const text = vm.consoleText().replace(/\r/g, "");
      expect(text.split("\n")[0]).toBe("[init] LOCKED");
      // vm-entry ran as the image's init: it made its folders on the /run
      // tmpfs (the root is squashfs, read-only by format and by readonly=on)
      // and found no OAuth disk (none attached here).
      expect(text).toContain("vm-entry: oauth store: temporary");
      expect(text).toContain("vm-entry: control receiver ready");
      expect(text).not.toContain("BOOT-FAILED");
      expect(text).not.toContain("powering the proxy VM off");
      expect(vm.violations).toEqual([]);

      // D2: one proxy binary on both backends.
      expect(hello.build).toBe(`sha256:${dockerProxyBinarySha256()}`);

      // O7 owed measurement: boot to control `hello`, and the guest memory
      // the host holds for the idle VM (QEMU's RSS).
      process.stderr.write(`proxy VM: boot to hello ${bootToHelloMs} ms; QEMU RSS idle ${Math.round(hostRssKiB(vm.qemu.helperPid ?? -1) / 1024)} MiB; image ${(imageBytes.length / 1048576).toFixed(1)} MiB\n`);
    } finally {
      await vm.stop();
    }
  });
});
