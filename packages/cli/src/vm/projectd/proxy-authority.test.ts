import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, test } from "vitest";

import { PROXY_VM_PATHS } from "@runfree/runtime-contracts/vm-control";

import { projectControlPaths } from "../../config.ts";
import { hostEffectiveProxyRoot, projectCaPaths, readEffectiveGeneration, readProjectCa } from "./proxy-authority.ts";
import { mintTestProjectCa, publishTestGeneration } from "./proxy-authority.test-harness.ts";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});
function state(): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "rf-authority-"));
  dirs.push(d);
  return d;
}
const UID = process.getuid?.() ?? 0;

test("the host effective root is the one the Docker runtime mounts", () => {
  expect(hostEffectiveProxyRoot("/s")).toBe(projectControlPaths("/s").controlProxyDir);
});

describe("the project CA", () => {
  test("a matching CA pair is read", () => {
    const dir = state();
    mintTestProjectCa(dir);
    const ca = readProjectCa(dir, UID);
    expect(ca.cert.toString()).toContain("BEGIN CERTIFICATE");
  });

  test("missing: refusal names the file; the proxy never mints its own", () => {
    expect(() => readProjectCa(state(), UID)).toThrow(/project CA is missing .*proxy-ca\.crt.*never mints/);
  });

  test("a link in place of the key, or a key of another CA: refused", () => {
    const dir = state();
    mintTestProjectCa(dir);
    const other = state();
    mintTestProjectCa(other);
    const { key } = projectCaPaths(dir);
    fs.copyFileSync(projectCaPaths(other).key, key);
    expect(() => readProjectCa(dir, UID)).toThrow("is not the key of");
    fs.rmSync(key);
    fs.symlinkSync(projectCaPaths(other).key, key);
    expect(() => readProjectCa(dir, UID)).toThrow("is a link");
  });
});

describe("the effective generation", () => {
  test("none saved: undefined; saved: payloads first, active.json last, at their VM paths", () => {
    const dir = state();
    expect(readEffectiveGeneration(hostEffectiveProxyRoot(dir))).toBeUndefined();
    const generation = publishTestGeneration(dir, { hosts: ["api.github.com"], hostServices: { web: { target: "host-loopback", port: 3000 }, db: { target: "host-loopback", port: 22 } } });
    const read = readEffectiveGeneration(hostEffectiveProxyRoot(dir));
    expect(read?.controlGeneration).toBe(generation);
    expect(read?.allowedHosts).toEqual(["api.github.com"]);
    expect(read?.hostServicePorts).toEqual([22, 3000]);
    const hex = generation.slice("sha256:".length);
    expect(read?.files.map((f) => f.path)).toEqual([
      `${PROXY_VM_PATHS.effectiveRoot}/generations/${hex}/manifest.json`,
      `${PROXY_VM_PATHS.effectiveRoot}/generations/${hex}/network-policy.json`,
      `${PROXY_VM_PATHS.effectiveRoot}/generations/${hex}/oauth-mediation-policy.json`,
      `${PROXY_VM_PATHS.effectiveRoot}/active.json`,
    ]);
  });

  test("a payload that does not match its manifest is refused before anything is pushed", () => {
    const dir = state();
    const generation = publishTestGeneration(dir);
    fs.appendFileSync(path.join(hostEffectiveProxyRoot(dir), "generations", generation.slice(7), "network-policy.json"), " ");
    expect(() => readEffectiveGeneration(hostEffectiveProxyRoot(dir))).toThrow("does not load");
  });
});
