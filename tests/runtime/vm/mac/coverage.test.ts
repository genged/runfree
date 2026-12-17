// The macOS VM suite's table (coverage.ts) names every Linux VM live file,
// and only those: a Linux file added without a macOS answer fails here, in
// `pnpm test` on any host.

import childProcess from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import { describe, expect, test } from "vitest";

import { LINUX_VM_FILES_ON_MAC, MAC_AGENT_VM_FILE, MAC_CONVERT_FILE, MAC_DIALER_FILE, PORTED_ON_MAC, SAME_FILE_ON_MAC } from "./coverage.ts";

const REPO_ROOT = path.resolve(import.meta.dirname, "../../../..");
const VM_DIR = path.join(REPO_ROOT, "tests/runtime/vm");

describe("macOS VM suite coverage table", () => {
  test("names exactly the Linux VM live files, each with a reason", () => {
    const linux = fs
      .readdirSync(VM_DIR)
      .filter((n) => n.endsWith(".vm.test.ts"))
      .map((n) => `tests/runtime/vm/${n}`)
      .sort();
    expect(Object.keys(LINUX_VM_FILES_ON_MAC).sort()).toEqual(linux);
    for (const [file, reason] of Object.entries(LINUX_VM_FILES_ON_MAC)) expect(reason.length, file).toBeGreaterThan(20);
  });

  test("the Mac files it points to exist and are macOS suite files", () => {
    for (const file of [MAC_AGENT_VM_FILE, MAC_DIALER_FILE, MAC_CONVERT_FILE, ...Object.values(PORTED_ON_MAC)]) {
      expect(fs.existsSync(path.join(REPO_ROOT, file)), file).toBe(true);
      expect(file).toMatch(/^tests\/runtime\/vm\/mac\/.+\.vm-mac\.test\.ts$/);
    }
  });

  test("a ported Linux file is a Linux VM live file, and its Mac file is named after it", () => {
    for (const [linux, mac] of Object.entries(PORTED_ON_MAC)) {
      expect(LINUX_VM_FILES_ON_MAC[linux], linux).toBeDefined();
      expect(path.basename(mac, ".vm-mac.test.ts"), linux).toBe(path.basename(linux, ".vm.test.ts"));
    }
  });

  test("a file the Mac runs unchanged is a Linux VM live file, is not also ported, and is one the Mac project globs", () => {
    const globbed = childProcess
      .execFileSync("pnpm", ["exec", "vitest", "list", "--filesOnly", "--project", "runtime-vm"], { cwd: REPO_ROOT, encoding: "utf8", env: { ...process.env, RUNFREE_TEST_VM_SUITE_HOST: "darwin" } })
      .split("\n")
      .map((line) => line.replace(/^\[[^\]]+\]\s+/, "").trim())
      .filter((line) => line.endsWith(".vm.test.ts"))
      .sort();
    expect(globbed).toEqual([...SAME_FILE_ON_MAC].sort());
    for (const file of SAME_FILE_ON_MAC) {
      expect(LINUX_VM_FILES_ON_MAC[file], file).toBeDefined();
      expect(file in PORTED_ON_MAC, file).toBe(false);
    }
  }, 60_000);

  test("every Mac suite file is either a port, a named Mac file, or the skipped list", () => {
    const named = new Set([MAC_AGENT_VM_FILE, MAC_DIALER_FILE, MAC_CONVERT_FILE, ...Object.values(PORTED_ON_MAC), "tests/runtime/vm/mac/skipped-on-mac.vm-mac.test.ts"]);
    const macFiles = fs
      .readdirSync(path.join(VM_DIR, "mac"))
      .filter((n) => n.endsWith(".vm-mac.test.ts"))
      .map((n) => `tests/runtime/vm/mac/${n}`);
    for (const file of macFiles) expect(named.has(file), file).toBe(true);
  });
});
