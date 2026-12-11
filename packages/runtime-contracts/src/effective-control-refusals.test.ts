import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test } from "vitest";

import {
  EFFECTIVE_CONTROL_COMPILER_VERSION,
  effectiveProxyRootFromEnv,
  loadEffectiveProxyControl,
} from "./effective-control.ts";

const ONE_MIB = 1024 * 1024;
const CONTROL_GENERATION = `sha256:${"a".repeat(64)}`;
const HEX_A = "a".repeat(64);
const HEX_B = "b".repeat(64);
// Policy generation of { hosts: ["api.example.com"] }. Pinned so fixtures call no
// production code beyond the two loaders under test; a load that succeeds
// proves the loader still derives this same value.
const FIXTURE_POLICY_GENERATION = "sha256:a43df5d8477a717aa32747510846b871b5a51376de77deecd03244b00ffdf934";

function digest(source: string): string {
  return `sha256:${crypto.createHash("sha256").update(source).digest("hex")}`;
}

function pretty(value: unknown): string {
  return `${JSON.stringify(value, null, 2)}\n`;
}

describe("effective proxy control refusals", () => {
  let tmp: string;
  let root: string;
  let generationDir: string;
  let activePath: string;
  let manifestPath: string;

  beforeEach(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-effective-refusals-"));
    root = path.join(tmp, "root");
    generationDir = path.join(root, "generations", HEX_A);
    activePath = path.join(root, "active.json");
    manifestPath = path.join(generationDir, "manifest.json");
  });

  afterEach(() => fs.rmSync(tmp, { recursive: true, force: true }));

  type Manifest = {
    schemaVersion: unknown;
    compilerVersion: unknown;
    controlGeneration: unknown;
    policyGeneration: unknown;
    files: unknown;
  };

  function publish(input: { mcpSource?: string; listMcp?: boolean } = {}) {
    const networkSource = pretty({ hosts: ["api.example.com"] });
    const oauthSource = pretty({ providers: {} });
    fs.mkdirSync(generationDir, { recursive: true });
    fs.writeFileSync(path.join(generationDir, "network-policy.json"), networkSource);
    fs.writeFileSync(path.join(generationDir, "oauth-mediation-policy.json"), oauthSource);
    if (input.mcpSource !== undefined) fs.writeFileSync(path.join(generationDir, "mcp-operation-policy.json"), input.mcpSource);
    const manifest: Manifest = {
      schemaVersion: 1,
      compilerVersion: EFFECTIVE_CONTROL_COMPILER_VERSION,
      controlGeneration: CONTROL_GENERATION,
      policyGeneration: FIXTURE_POLICY_GENERATION,
      files: {
        "network-policy.json": digest(networkSource),
        "oauth-mediation-policy.json": digest(oauthSource),
        ...(input.mcpSource !== undefined && input.listMcp !== false
          ? { "mcp-operation-policy.json": digest(input.mcpSource) }
          : {}),
      },
    };
    writeManifest(manifest);
    return manifest;
  }

  // Writes the manifest and re-points active.json at its digest, so the check
  // under test is reached instead of the manifest digest binding.
  function writeManifest(manifest: Manifest): void {
    const manifestSource = pretty(manifest);
    fs.writeFileSync(manifestPath, manifestSource);
    writeActive(activeFor(digest(manifestSource)));
  }

  function activeFor(proxyManifestDigest: string): Record<string, unknown> {
    return {
      schemaVersion: 1,
      controlGeneration: CONTROL_GENERATION,
      proxyManifestDigest,
      hostManifestDigest: `sha256:${HEX_B}`,
    };
  }

  function writeActive(active: Record<string, unknown>): string {
    const source = pretty(active);
    fs.writeFileSync(activePath, source);
    return source;
  }

  function currentActive(): Record<string, unknown> {
    return JSON.parse(fs.readFileSync(activePath, "utf8")) as Record<string, unknown>;
  }

  // Replaces a payload and updates its manifest digest (and the pointer), so
  // the payload digest binding holds and the later check is reached.
  function replacePayload(manifest: Manifest, name: string, source: string): void {
    fs.writeFileSync(path.join(generationDir, name), source);
    writeManifest({ ...manifest, files: { ...(manifest.files as Record<string, string>), [name]: digest(source) } });
  }

  // Compares the exact message; the policy validators throw Error subclasses.
  function expectRefusal(message: string): void {
    let thrown: unknown;
    try {
      loadEffectiveProxyControl(root);
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(Error);
    expect((thrown as Error).message).toBe(message);
  }

  describe("B1 strict JSON syntax in active.json", () => {
    const validActive = pretty(activeFor(`sha256:${HEX_B}`));
    const strict = (byte: number, message: string) => `invalid strict JSON at byte ${byte}: ${message}`;

    test.each([
      ["trailing content", `${validActive} x`, strict(Buffer.byteLength(validActive) + 1, "unexpected trailing content")],
      ["unterminated string", '{"schemaVersion":1,"controlGeneration":"abc', strict(43, "unterminated string")],
      ["raw control character", '{"schemaVersion":1,"controlGeneration":"a\u0001b"}', strict(41, "unescaped control character")],
      ["unknown escape", '{"schemaVersion":1,"controlGeneration":"\\q"}', strict(43, "malformed string")],
      ["missing colon", '{"schemaVersion" 1}', strict(17, "expected colon")],
      ["missing object comma", '{"schemaVersion":1 "x":2}', strict(19, "expected comma")],
      ["missing array comma", "[1 2]", strict(3, "expected comma")],
      ["non-string key", "{1:2}", strict(1, "expected string")],
      ["open object", "{", strict(1, "unterminated object")],
      ["object ending after comma", '{"a":1,', strict(7, "unterminated object")],
      ["open array", "[", strict(1, "unterminated array")],
      ["array ending after comma", "[1,", strict(3, "unterminated array")],
      ["array ending after comma and space", "[1, ", strict(4, "expected value")],
      ["unknown token", "@", strict(0, "expected value")],
      ["empty file", "", strict(0, "expected value")],
      ["leading plus", '{"schemaVersion":+1}', strict(17, "expected value")],
      ["infinite number", '{"schemaVersion":1e999,"controlGeneration":"x"}', strict(22, "number is outside the finite range")],
      ["leading zero", '{"schemaVersion":01}', strict(18, "expected comma")],
      ["duplicate decoded key", '{"schemaVersion":1,"\\u0073chemaVersion":1}', strict(39, 'duplicate object key "schemaVersion"')],
      ["UTF-8 byte order mark", `﻿${validActive}`, strict(0, "expected value")],
      ["66 nested arrays", `${"[".repeat(66)}${"]".repeat(66)}`, strict(65, "nesting exceeds 64")],
      ["65 nested objects", `${'{"a":'.repeat(65)}1${"}".repeat(65)}`, strict(325, "nesting exceeds 64")],
    ])("refuses %s", (_name, source, message) => {
      fs.mkdirSync(root);
      fs.writeFileSync(activePath, source);
      expectRefusal(message);
    });

    test.each([
      ["65 nested arrays", `${"[".repeat(65)}${"]".repeat(65)}`, "active effective control selection must be an object"],
      ["64 nested objects", `${'{"a":'.repeat(64)}1${"}".repeat(64)}`, "active effective control selection fields are malformed"],
      ["an empty array", "[]", "active effective control selection must be an object"],
      ["an empty array with space", "[ ]", "active effective control selection must be an object"],
      ["nested arrays", "[[1],[2]]", "active effective control selection must be an object"],
      ["literals", "[true,false,null]", "active effective control selection must be an object"],
      ["an exponent number", "[1.5E-3]", "active effective control selection must be an object"],
      ["top-level null", "null", "active effective control selection must be an object"],
    ])("parses %s, then refuses its shape", (_name, source, message) => {
      fs.mkdirSync(root);
      fs.writeFileSync(activePath, source);
      expectRefusal(message);
    });
  });

  describe("B2 active selection shape", () => {
    test.each([
      ["an extra key", (active: Record<string, unknown>) => ({ ...active, extra: 1 }), "active effective control selection fields are malformed"],
      ["a missing hostManifestDigest", ({ hostManifestDigest: _drop, ...active }: Record<string, unknown>) => active, "active effective control selection fields are malformed"],
      ["schemaVersion 2", (active: Record<string, unknown>) => ({ ...active, schemaVersion: 2 }), "active effective control schema version is unsupported"],
      ["schemaVersion \"1\"", (active: Record<string, unknown>) => ({ ...active, schemaVersion: "1" }), "active effective control schema version is unsupported"],
      ["an uppercase control generation", (active: Record<string, unknown>) => ({ ...active, controlGeneration: `sha256:${"A".repeat(64)}` }), "active control generation is malformed"],
      ["a short control generation", (active: Record<string, unknown>) => ({ ...active, controlGeneration: "sha256:abc" }), "active control generation is malformed"],
      ["a short host manifest digest", (active: Record<string, unknown>) => ({ ...active, hostManifestDigest: "sha256:123" }), "active host manifest digest is malformed"],
      ["a numeric proxy manifest digest", (active: Record<string, unknown>) => ({ ...active, proxyManifestDigest: 5 }), "active proxy manifest digest is malformed"],
    ])("refuses %s", (_name, mutate, message) => {
      publish();
      writeActive(mutate(currentActive()));
      expectRefusal(message);
    });

    test("refuses an own __proto__ key", () => {
      publish();
      const source = fs.readFileSync(activePath, "utf8");
      fs.writeFileSync(activePath, source.replace("{", '{"__proto__":{},'));
      expectRefusal("active effective control selection fields are malformed");
    });
  });

  describe("B3 file-type, size and directory guards", () => {
    test.each([
      ["a symlink", () => {
        const target = path.join(tmp, "active-target.json");
        fs.renameSync(activePath, target);
        fs.symlinkSync(target, activePath);
      }],
      ["a directory", () => {
        fs.rmSync(activePath);
        fs.mkdirSync(activePath);
      }],
      ["a file with a second hard link", () => {
        fs.linkSync(activePath, path.join(tmp, "active-link.json"));
      }],
    ])("refuses active.json as %s", (_name, arrange) => {
      publish();
      arrange();
      expectRefusal("active effective control selection is not a regular single-link file");
    });

    function padActive(totalBytes: number): void {
      const source = pretty(currentActive());
      fs.writeFileSync(activePath, `${source}${" ".repeat(totalBytes - Buffer.byteLength(source))}`);
      expect(fs.statSync(activePath).size).toBe(totalBytes);
    }

    test("refuses active.json one byte over 1 MiB", () => {
      publish();
      padActive(ONE_MIB + 1);
      expectRefusal("active effective control selection exceeds 1048576 bytes");
    });

    test("loads active.json of exactly 1 MiB", () => {
      publish();
      padActive(ONE_MIB);
      expect(loadEffectiveProxyControl(root).active.controlGeneration).toBe(CONTROL_GENERATION);
    });

    test("refuses a root that is a file", () => {
      fs.writeFileSync(root, "{}");
      expectRefusal("effective proxy root is not a directory");
    });

    test("refuses a root that is a symlink to a directory", () => {
      publish();
      const realRoot = path.join(tmp, "real-root");
      fs.renameSync(root, realRoot);
      fs.symlinkSync(realRoot, root);
      expectRefusal("effective proxy root is not a directory");
    });

    test.each([
      ["a file", () => {
        fs.rmSync(generationDir, { recursive: true });
        fs.writeFileSync(generationDir, "{}");
      }],
      ["a symlink", () => {
        const realGeneration = path.join(tmp, "real-generation");
        fs.renameSync(generationDir, realGeneration);
        fs.symlinkSync(realGeneration, generationDir);
      }],
    ])("refuses a generation directory that is %s", (_name, arrange) => {
      publish();
      arrange();
      expectRefusal("selected effective generation is not a regular directory");
    });

    test.each([
      ["manifest.json", "effective proxy manifest is not a regular single-link file"],
      ["network-policy.json", "effective network policy is not a regular single-link file"],
      ["mcp-operation-policy.json", "effective MCP operation policy is not a regular single-link file"],
    ])("refuses a symlinked %s", (name, message) => {
      publish({ mcpSource: pretty({ schemaVersion: 1, servers: [] }) });
      const filePath = path.join(generationDir, name);
      const target = path.join(tmp, `target-${name}`);
      fs.renameSync(filePath, target);
      fs.symlinkSync(target, filePath);
      expectRefusal(message);
    });
  });

  describe("B4 manifest and payload binding", () => {
    test("refuses manifest bytes changed after publishing", () => {
      publish();
      fs.appendFileSync(manifestPath, " ");
      expectRefusal("selected proxy manifest digest does not match active selection");
    });

    const files = (manifest: Manifest) => manifest.files as Record<string, string>;
    test.each([
      ["schemaVersion 2", (m: Manifest): Manifest => ({ ...m, schemaVersion: 2 }), "effective proxy manifest schema version is unsupported"],
      ["another compiler version", (m: Manifest): Manifest => ({ ...m, compilerVersion: "other" }), "effective proxy manifest compiler version is unsupported"],
      ["files as an array", (m: Manifest): Manifest => ({ ...m, files: [] }), "effective proxy manifest files must be an object"],
      ["files with an extra key", (m: Manifest): Manifest => ({ ...m, files: { ...files(m), "extra.json": files(m)["network-policy.json"] } }), "effective proxy manifest files fields are malformed"],
      ["files without the OAuth policy", (m: Manifest): Manifest => ({ ...m, files: { "network-policy.json": files(m)["network-policy.json"] } }), "effective proxy manifest files fields are malformed"],
      ["a non-sha256 network digest", (m: Manifest): Manifest => ({ ...m, files: { ...files(m), "network-policy.json": "md5:abc" } }), "network policy digest is malformed"],
      ["a malformed OAuth digest", (m: Manifest): Manifest => ({ ...m, files: { ...files(m), "oauth-mediation-policy.json": "sha256:" } }), "OAuth policy digest is malformed"],
      ["a malformed policy generation", (m: Manifest): Manifest => ({ ...m, policyGeneration: "x" }), "manifest policy generation is malformed"],
      ["a malformed MCP digest", (m: Manifest): Manifest => ({ ...m, files: { ...files(m), "mcp-operation-policy.json": "sha256:zz" } }), "MCP operation policy digest is malformed"],
    ])("refuses a manifest with %s", (_name, mutate, message) => {
      writeManifest(mutate(publish()));
      expectRefusal(message);
    });

    test("refuses network payload bytes changed after publishing", () => {
      publish();
      fs.appendFileSync(path.join(generationDir, "network-policy.json"), " ");
      expectRefusal("selected effective proxy payload digest does not match its manifest");
    });

    test.each([
      ["another valid host list", "network-policy.json", pretty({ hosts: ["other.example.com"] }), "selected network policy generation does not match its manifest"],
      ["duplicate hosts keys", "network-policy.json", '{"hosts":["a.example.com"],"hosts":[]}', 'invalid strict JSON at byte 34: duplicate object key "hosts"'],
      ["a non-array hosts value", "network-policy.json", '{"hosts":3}', "invalid proxy policy:\n- hosts must be an array of hostnames"],
      ["a non-object providers value", "oauth-mediation-policy.json", '{"providers":3}', "invalid OAuth mediation policy:\n- providers must be an object"],
    ])("refuses a digest-matching payload with %s", (_name, name, source, message) => {
      replacePayload(publish(), name, source);
      expectRefusal(message);
    });

    test("ignores an MCP operation policy the manifest does not list", () => {
      publish({ mcpSource: pretty({ schemaVersion: 1, servers: [] }), listMcp: false });
      expect(fs.existsSync(path.join(generationDir, "mcp-operation-policy.json"))).toBe(true);
      expect(loadEffectiveProxyControl(root).mcpOperationPolicy).toBeUndefined();
    });
  });

  describe("B5 effective proxy root from the environment", () => {
    test.each([
      [{}, undefined],
      [{ RUNFREE_EFFECTIVE_PROXY_ROOT: "  " }, undefined],
      [{ RUNFREE_EFFECTIVE_PROXY_ROOT: "/x" }, "/x"],
    ])("reads %j as %s", (env, expected) => {
      expect(effectiveProxyRootFromEnv(env)).toBe(expected);
    });

    test("loads the environment root when called without an argument", () => {
      publish();
      const previous = process.env.RUNFREE_EFFECTIVE_PROXY_ROOT;
      process.env.RUNFREE_EFFECTIVE_PROXY_ROOT = root;
      try {
        expect(loadEffectiveProxyControl().active.controlGeneration).toBe(CONTROL_GENERATION);
      } finally {
        if (previous === undefined) delete process.env.RUNFREE_EFFECTIVE_PROXY_ROOT;
        else process.env.RUNFREE_EFFECTIVE_PROXY_ROOT = previous;
      }
    });
  });

  describe("B6 selection changed while loading", () => {
    function loadWithActiveRewrite(rewrite: boolean) {
      const original = fs.readFileSync;
      let rewritten = false;
      const wrapper = ((...args: Parameters<typeof fs.readFileSync>) => {
        const result = original(...args);
        if (rewrite && !rewritten && args[0] === activePath) {
          rewritten = true;
          const source = original(activePath, "utf8");
          fs.writeFileSync(activePath, `${source.slice(0, -1)} \n`);
        }
        return result;
      }) as typeof fs.readFileSync;
      fs.readFileSync = wrapper;
      try {
        return loadEffectiveProxyControl(root);
      } finally {
        fs.readFileSync = original;
      }
    }

    test("refuses a pointer rewritten after its first read", () => {
      publish();
      expect(() => loadWithActiveRewrite(true)).toThrow(new Error("active effective control selection changed while loading"));
    });

    test("the same read wrapper without a rewrite loads", () => {
      publish();
      expect(loadWithActiveRewrite(false).active.controlGeneration).toBe(CONTROL_GENERATION);
    });
  });
});
