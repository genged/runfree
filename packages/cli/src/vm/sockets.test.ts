import fs from "node:fs";
import path from "node:path";

import { describe, expect, test, vi } from "vitest";

import { runfreeStateRoot } from "../paths.ts";
import {
  assertVmSocketBudget,
  sessionVmFolderName,
  unixSocketPathMax,
  vmFolderSockets,
  worstCaseVmSocketPath,
} from "./sockets.ts";

// `<state root>/runfree/projects/<12 hex>/vm`
const vmDirFor = (stateRoot: string) => path.join(runfreeStateRoot({ XDG_STATE_HOME: stateRoot }), "projects", "0123456789ab", "vm");

describe("VM socket layout (VM-PD-1a)", () => {
  test("short names in the VM folder; virtiofsd's socket in its own fs/ folder on Linux only", () => {
    expect(vmFolderSockets("linux")).toEqual(["ctl", "net", "qmp", "fs/s"]);
    expect(vmFolderSockets("darwin")).toEqual(["ctl", "net", "qmp"]);
    expect(sessionVmFolderName(1, "0a1b2c")).toBe("s-1-0a1b2c");
    expect(sessionVmFolderName(4096, "ffffff")).toBe("s-4096-ffffff");
  });

  test.each<[number, string]>([
    [0, "0a1b2c"],
    [4097, "0a1b2c"],
    [1.5, "0a1b2c"],
    [1, "0A1B2C"],
    [1, "0a1b2"],
    [1, "../xyz"],
  ])("refuses session folder slot %s id %j", (slot, id) => {
    expect(() => sessionVmFolderName(slot, id)).toThrow(/bad session/);
  });

  test("per-platform limits: Linux 107 bytes, macOS 103; any other platform refuses", () => {
    expect(unixSocketPathMax("linux")).toBe(107);
    expect(unixSocketPathMax("darwin")).toBe(103);
    expect(() => unixSocketPathMax("win32")).toThrow(/no unix socket path limit/);
  });

  test("the worst case is the highest slot's longest socket: state root + 52 bytes on Linux, + 51 on macOS", () => {
    const root = "/r";
    const vmDir = vmDirFor(root);
    expect(worstCaseVmSocketPath(vmDir, "linux")).toBe(`${vmDir}/s-4096-ffffff/fs/s`);
    expect(Buffer.byteLength(worstCaseVmSocketPath(vmDir, "linux"))).toBe(root.length + 52);
    expect(worstCaseVmSocketPath(vmDir, "darwin")).toBe(`${vmDir}/s-4096-ffffff/ctl`);
    expect(Buffer.byteLength(worstCaseVmSocketPath(vmDir, "darwin"))).toBe(root.length + 51);
  });

  test.each<[NodeJS.Platform, string]>([
    ["linux", `/home/${"u".repeat(32)}`],
    ["darwin", `/Users/${"u".repeat(32)}`],
  ])("the default state root of a 32-character user name fits on %s", (platform, home) => {
    expect(() => assertVmSocketBudget(vmDirFor(path.join(home, ".local", "state")), platform)).not.toThrow();
  });

  test.each<[NodeJS.Platform, number]>([
    ["linux", 107],
    ["darwin", 103],
  ])("on %s a path of exactly the limit fits and one byte more refuses, naming the folder and the reclaim", (platform, max) => {
    const over = (extra: number) => {
      const longest = Buffer.byteLength(worstCaseVmSocketPath(vmDirFor("/r"), platform));
      return vmDirFor(`/${"r".repeat(max - longest + 1 + extra)}`);
    };
    expect(() => assertVmSocketBudget(over(0), platform)).not.toThrow();
    const tooDeep = over(1);
    expect(() => assertVmSocketBudget(tooDeep, platform)).toThrow(
      new RegExp(`VM folder ${tooDeep} is too deep.* ${max + 1} bytes, over the ${max}-byte limit on ${platform}.*Set XDG_STATE_HOME to a shorter folder`),
    );
  });

  test("a refusal touches nothing on disk (it runs before the lock, the bind and any spawn)", () => {
    const spies = [
      vi.spyOn(fs, "mkdirSync"),
      vi.spyOn(fs, "openSync"),
      vi.spyOn(fs, "writeFileSync"),
      vi.spyOn(fs, "lstatSync"),
      vi.spyOn(fs, "statSync"),
    ];
    try {
      expect(() => assertVmSocketBudget(vmDirFor(`/${"r".repeat(200)}`), "linux")).toThrow(/too deep/);
      for (const spy of spies) expect(spy).not.toHaveBeenCalled();
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
  });

  test("refuses a relative or unnormalized VM folder", () => {
    expect(() => assertVmSocketBudget("state/vm", "linux")).toThrow(/absolute, normalized/);
    expect(() => assertVmSocketBudget("/state/../vm", "linux")).toThrow(/absolute, normalized/);
  });
});
