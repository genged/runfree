// vm-parts-manifest.ts's command line (plan phase M, M1): the target, the
// proxy build label, and the Linux build's darwin-arm64 folder.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, test, vi } from "vitest";

import { parseVmPartsManifest } from "../packages/cli/src/vm/assets.ts";
import { main } from "./vm-parts-manifest.ts";
import { MANIFEST_MODULE_PATH, recordVmPartsFolder, renderSha256Sums } from "./vm-parts.ts";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
  vi.restoreAllMocks();
});

const LABEL = `sha256:${"b".repeat(64)}`;

function darwinFolder(helpers: boolean): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rf-manifest-"));
  dirs.push(dir);
  const files: Record<string, string> = { Image: "k", "agent-initrd.cpio.gz": "a", "converter-initrd.cpio.gz": "c", "proxy.squashfs": "p", "oauth-blank.ext4": "o" };
  if (helpers) Object.assign(files, { "rf-vz": "vz" });
  for (const [n, c] of Object.entries(files)) fs.writeFileSync(path.join(dir, n), c);
  fs.writeFileSync(path.join(dir, "SHA256SUMS"), renderSha256Sums(recordVmPartsFolder(dir, "0.7.0", "darwin-arm64", { withoutHostBuilt: true })));
  return dir;
}

function run(argv: string[]): { code: number; written: Map<string, string>; stderr: string } {
  const written = new Map<string, string>();
  let stderr = "";
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation((m: unknown) => {
    stderr += `${String(m)}\n`;
  });
  const code = main(argv, (file, text) => written.set(file, text));
  return { code, written, stderr };
}

function moduleManifest(text: string): unknown {
  const json = /= (\{[\s\S]*\});\n$/.exec(text)?.[1];
  if (json === undefined) throw new Error(`no manifest in ${text}`);
  return parseVmPartsManifest(JSON.parse(json), "module");
}

describe("vm-parts-manifest.ts", () => {
  test("module compiles in the target and the proxy build label", () => {
    const { code, written } = run(["module", darwinFolder(true), "0.7.0", "darwin-arm64", "--proxy-build", LABEL]);
    expect(code).toBe(0);
    const m = moduleManifest(written.get(MANIFEST_MODULE_PATH) as string) as { target: string; proxyBuild: string; parts: Record<string, string> };
    expect(m.target).toBe("darwin-arm64");
    expect(m.proxyBuild).toBe(LABEL);
    expect(Object.keys(m.parts)).toEqual(expect.arrayContaining(["rf-vz"]));
  });

  test("the Linux build's darwin-arm64 folder checks only with --without-host-built, and never becomes a module", () => {
    const dir = darwinFolder(false);
    expect(run(["check", dir, "0.7.0", "darwin-arm64", "--without-host-built"]).code).toBe(0);
    expect(() => run(["check", dir, "0.7.0", "darwin-arm64"])).toThrow(/missing required part rf-vz/);
    expect(() => run(["module", dir, "0.7.0", "darwin-arm64", "--proxy-build", LABEL])).toThrow(/missing required part rf-vz/);
    const refused = run(["module", dir, "0.7.0", "darwin-arm64", "--without-host-built"]);
    expect(refused.code).toBe(2);
    expect(refused.written.size).toBe(0);
  });

  test.each([
    ["a label that is not sha256:<64 hex>", ["--proxy-build", "sha256:abc"]],
    ["two labels", ["--proxy-build", LABEL, "--proxy-build", LABEL]],
  ])("module refuses %s before writing", (_label, extra) => {
    const dir = darwinFolder(true);
    let written = new Map<string, string>();
    try {
      const r = run(["module", dir, "0.7.0", "darwin-arm64", ...extra]);
      written = r.written;
      expect(r.code).toBe(2);
    } catch (error) {
      expect(String(error)).toMatch(/not a proxy build label/);
    }
    expect(written.size).toBe(0);
  });

  test("usage errors write nothing", () => {
    for (const argv of [["module"], ["check", "x"], ["module", "x", "0.7.0", "linux-arm64"], ["module", "x", "0.7.0", "darwin-arm64", "extra"], ["check", "x", "0.7.0", "--proxy-build", LABEL], ["module-empty", "x"], ["nope"]]) {
      const r = run(argv);
      expect(r.code, argv.join(" ")).toBe(2);
      expect(r.written.size).toBe(0);
    }
  });

  test("module-empty writes the null manifest", () => {
    const r = run(["module-empty"]);
    expect(r.code).toBe(0);
    expect(r.written.get(MANIFEST_MODULE_PATH)).toContain("VM_PARTS_MANIFEST: VmPartsManifest | null = null;");
  });
});
