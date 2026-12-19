import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, test, vi } from "vitest";

import {
  parseRuntimeSecurityContractProbe,
  runtimeSecurityContractProbeScript,
  validateRuntimeSecurityContractEvidence,
  type RuntimeContainerContract,
  type RuntimeSecurityContract,
} from "./security-contract.ts";
import type { DockerContainerInspect } from "./types.ts";

// These tests run the real probe script under `sh -c` with fake-PATH shims, so
// a tool's exit status reaches the validator exactly as it would in a container.
// POSIX sh has no pipefail; the probe must not report a failed tool as status 0.

const SH = "/bin/sh";
const MOUNT_CODE = "agent-mcp-config-read-only";
const CONTENT_CODE = "agent-mcp-config-content";
const DIRECTORY_CODE = "agent-codex-dir-masked";
const GOOD_DIGEST = "a".repeat(64);

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { force: true, recursive: true });
});

function tempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-probe-status-"));
  tempDirs.push(dir);
  return dir;
}

function shellQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

function writeShim(dir: string, name: string, body: string): void {
  const file = path.join(dir, name);
  fs.writeFileSync(file, `#!/bin/sh\n${body}\n`);
  fs.chmodSync(file, 0o755);
}

type FakeResult = { status: number; stdout: string };

// A findmnt stand-in that answers per `-o` column, so each lookup can fail alone.
function writeFakeFindmnt(dir: string, columns: Record<"TARGET" | "FSTYPE" | "OPTIONS", FakeResult>): void {
  const cases = Object.entries(columns).map(([column, result]) =>
    `  ${column}) printf '%s' ${shellQuote(result.stdout)}; exit ${result.status} ;;`);
  writeShim(dir, "findmnt", [
    "col=",
    "while [ $# -gt 0 ]; do",
    "  if [ \"$1\" = -o ]; then shift; col=$1; fi",
    "  shift",
    "done",
    "case \"$col\" in",
    ...cases,
    "esac",
    "exit 99",
  ].join("\n"));
}

function container(overrides: Partial<RuntimeContainerContract>): RuntimeContainerContract {
  return {
    name: "agent",
    mounts: [],
    writeProbes: [],
    absenceProbes: [],
    contentChecks: [],
    directoryChecks: [],
    pathStats: [],
    ...overrides,
  };
}

function contractFor(agent: RuntimeContainerContract): RuntimeSecurityContract {
  return {
    version: 2,
    runtimeId: "probe-status-test",
    components: {} as RuntimeSecurityContract["components"],
    contractHash: "probe-status-test-hash",
    writeApprovalHoldSeconds: 0,
    containers: [agent],
    topologyAssertions: [],
  };
}

// `pathDirs` replaces PATH entirely; the host PATH is appended only when asked,
// so a "missing binary" test cannot pick up the real tool.
function runProbe(agent: RuntimeContainerContract, pathDirs: string[], inheritPath: boolean) {
  const searchPath = inheritPath ? [...pathDirs, process.env.PATH ?? ""] : pathDirs;
  const result = childProcess.spawnSync(SH, ["-c", runtimeSecurityContractProbeScript(agent)], {
    encoding: "utf8",
    env: { PATH: searchPath.join(path.delimiter) },
  });
  expect(result.error).toBeUndefined();
  expect(result.status).toBe(0);
  return { stdout: result.stdout, parsed: parseRuntimeSecurityContractProbe(result.stdout) };
}

function validate(agent: RuntimeContainerContract, stdout: string, inspect: DockerContainerInspect = {}) {
  const onBoundaryViolation = vi.fn();
  const proof = validateRuntimeSecurityContractEvidence(
    contractFor(agent),
    { agent: { inspect, ...parseRuntimeSecurityContractProbe(stdout) } },
    { requireLiveProbes: true, scope: "startup", onBoundaryViolation },
  );
  return { onBoundaryViolation, proof };
}

describe("probe script source", () => {
  const script = runtimeSecurityContractProbeScript(container({
    mounts: [{ code: MOUNT_CODE, containerPath: "/m", requiredMode: "ro" }],
    contentChecks: [{ code: CONTENT_CODE, containerPath: "/c", expectedSha256: GOOD_DIGEST }],
    directoryChecks: [{ code: DIRECTORY_CODE, containerPath: "/d", expected: "empty" }],
  }));

  test("never captures $? after piping findmnt, sha256sum, or find into another tool", () => {
    expect(script).not.toMatch(/findmnt[^\n]*\|/);
    expect(script).not.toMatch(/sha256sum[^\n]*\|/);
    expect(script).not.toMatch(/find "\$target"[^\n]*\|/);
    expect(script).not.toMatch(/^\s*status=0\s*$/m);
  });

  test("uses no bash-only syntax", () => {
    expect(script).not.toMatch(/pipefail|\$'|\[\[|PIPESTATUS/);
  });
});

describe("mount probe", () => {
  const mountPath = "/workspace/.runfree/state/mounts/claude-mcp.json";
  const agent = container({ mounts: [{ code: MOUNT_CODE, containerPath: mountPath, requiredMode: "ro" }] });
  const roInspect: DockerContainerInspect = {
    Mounts: [{ Destination: mountPath, RW: false, Type: "bind" }],
  } as DockerContainerInspect;
  const ok = (stdout: string): FakeResult => ({ status: 0, stdout });

  test("a missing findmnt reports its exit status and is not a boundary violation", () => {
    const { parsed, stdout } = runProbe(agent, [tempDir()], false);

    expect(parsed.mountProbes?.[mountPath]).toEqual({ status: 127, target: "", fsType: "", options: "" });
    const { onBoundaryViolation, proof } = validate(agent, stdout, roInspect);
    expect(proof.ok).toBe(false);
    expect(proof.issues).toContainEqual(expect.objectContaining({ code: MOUNT_CODE, detail: `${mountPath} live mount probe exited 127` }));
    expect(onBoundaryViolation).not.toHaveBeenCalled();
  });

  test.each([
    {
      column: "TARGET",
      columns: { TARGET: { status: 1, stdout: "" }, FSTYPE: ok("ext4\n"), OPTIONS: ok("ro\n") },
      expected: { status: 1, target: "", fsType: "", options: "" },
    },
    {
      column: "FSTYPE",
      columns: { TARGET: ok(`${mountPath}\n`), FSTYPE: { status: 2, stdout: "" }, OPTIONS: ok("ro\n") },
      expected: { status: 2, target: mountPath, fsType: "", options: "" },
    },
    {
      column: "OPTIONS",
      columns: { TARGET: ok(`${mountPath}\n`), FSTYPE: ok("ext4\n"), OPTIONS: { status: 3, stdout: "partial" } },
      expected: { status: 3, target: mountPath, fsType: "ext4", options: "" },
    },
  ])("findmnt failing on $column carries its status and is not a boundary violation", ({ columns, expected }) => {
    const shims = tempDir();
    writeFakeFindmnt(shims, columns);

    const { parsed, stdout } = runProbe(agent, [shims], true);

    expect(parsed.mountProbes?.[mountPath]).toEqual(expected);
    const { onBoundaryViolation, proof } = validate(agent, stdout, roInspect);
    expect(proof.ok).toBe(false);
    expect(proof.issues).toEqual([
      expect.objectContaining({ code: MOUNT_CODE, detail: `${mountPath} live mount probe exited ${expected.status}` }),
    ]);
    expect(onBoundaryViolation).not.toHaveBeenCalled();
  });

  test("a successful findmnt reports only the first output line of each column and passes", () => {
    const shims = tempDir();
    writeFakeFindmnt(shims, {
      TARGET: ok(`${mountPath}\n/\n`),
      FSTYPE: ok("ext4\noverlay\n"),
      OPTIONS: ok("ro,relatime\nrw\n"),
    });

    const { parsed, stdout } = runProbe(agent, [shims], true);

    expect(parsed.mountProbes?.[mountPath]).toEqual({ status: 0, target: mountPath, fsType: "ext4", options: "ro,relatime" });
    const { onBoundaryViolation, proof } = validate(agent, stdout, roInspect);
    expect(proof.issues).toEqual([]);
    expect(proof.ok).toBe(true);
    expect(onBoundaryViolation).not.toHaveBeenCalled();
  });

  test.each([
    { name: "a writable live mount", target: mountPath, options: "rw,relatime", detail: "is not read-only in the live mount namespace" },
    { name: "a non-exact mountpoint", target: "/", options: "ro", detail: "is not an exact live mountpoint" },
  ])("$name is still a boundary violation", ({ target, options, detail }) => {
    const shims = tempDir();
    writeFakeFindmnt(shims, { TARGET: ok(`${target}\n`), FSTYPE: ok("ext4\n"), OPTIONS: ok(`${options}\n`) });

    const { stdout } = runProbe(agent, [shims], true);

    const { onBoundaryViolation, proof } = validate(agent, stdout, roInspect);
    expect(proof.ok).toBe(false);
    expect(proof.issues).toEqual([expect.objectContaining({ code: MOUNT_CODE, detail: `${mountPath} ${detail}` })]);
    expect(onBoundaryViolation).toHaveBeenCalledTimes(1);
  });
});

describe("content probe", () => {
  function setup() {
    const root = tempDir();
    const file = path.join(root, "claude-mcp.json");
    fs.writeFileSync(file, "{}\n");
    const agent = container({ contentChecks: [{ code: CONTENT_CODE, containerPath: file, expectedSha256: GOOD_DIGEST }] });
    return { agent, file };
  }

  function expectUnavailable(agent: RuntimeContainerContract, stdout: string): void {
    const { onBoundaryViolation, proof } = validate(agent, stdout);
    expect(proof.ok).toBe(false);
    expect(proof.issues).toEqual([expect.objectContaining({ code: CONTENT_CODE })]);
    expect(onBoundaryViolation).not.toHaveBeenCalled();
  }

  test("a missing sha256sum reports its exit status and is not a boundary violation", () => {
    const { agent, file } = setup();

    const { parsed, stdout } = runProbe(agent, [tempDir()], false);

    expect(parsed.contentChecks?.[file]).toEqual({ status: 127, sha256: "" });
    expectUnavailable(agent, stdout);
  });

  test("a failing sha256sum (unreadable or directory target) reports its status with no digest", () => {
    const { agent, file } = setup();
    const shims = tempDir();
    writeShim(shims, "sha256sum", `printf '%s  %s\\n' ${GOOD_DIGEST} "$1"; echo "sha256sum: $1: Is a directory" >&2; exit 1`);

    const { parsed, stdout } = runProbe(agent, [shims], false);

    expect(parsed.contentChecks?.[file]).toEqual({ status: 1, sha256: "" });
    expectUnavailable(agent, stdout);
  });

  test("a matching digest passes", () => {
    const { agent, file } = setup();
    const shims = tempDir();
    writeShim(shims, "sha256sum", `printf '%s  %s\\n' ${GOOD_DIGEST} "$1"`);

    const { parsed, stdout } = runProbe(agent, [shims], false);

    expect(parsed.contentChecks?.[file]).toEqual({ status: 0, sha256: GOOD_DIGEST });
    const { onBoundaryViolation, proof } = validate(agent, stdout);
    expect(proof.ok).toBe(true);
    expect(onBoundaryViolation).not.toHaveBeenCalled();
  });

  test("a mismatched digest is a boundary violation", () => {
    const { agent, file } = setup();
    const shims = tempDir();
    writeShim(shims, "sha256sum", `printf '%s  %s\\n' ${"b".repeat(64)} "$1"`);

    const { parsed, stdout } = runProbe(agent, [shims], false);

    expect(parsed.contentChecks?.[file]).toEqual({ status: 0, sha256: "b".repeat(64) });
    const { onBoundaryViolation, proof } = validate(agent, stdout);
    expect(proof.ok).toBe(false);
    expect(proof.issues).toEqual([expect.objectContaining({ code: CONTENT_CODE })]);
    expect(onBoundaryViolation).toHaveBeenCalledTimes(1);
  });
});

describe("directory probe", () => {
  function setup(nonEmpty: boolean) {
    const mask = path.join(tempDir(), "codex-mask");
    fs.mkdirSync(mask);
    if (nonEmpty) fs.writeFileSync(path.join(mask, "auth.json"), "{}\n");
    const agent = container({ directoryChecks: [{ code: DIRECTORY_CODE, containerPath: mask, expected: "empty" }] });
    return { agent, mask };
  }

  function expectUnavailable(agent: RuntimeContainerContract, stdout: string, status: number): void {
    const { onBoundaryViolation, proof } = validate(agent, stdout);
    expect(proof.ok).toBe(false);
    expect(proof.issues).toEqual([expect.objectContaining({ code: DIRECTORY_CODE, detail: expect.stringContaining(`directory probe exited ${status}`) })]);
    expect(onBoundaryViolation).not.toHaveBeenCalled();
  }

  test("a missing find is not reported as an empty directory", () => {
    const { agent, mask } = setup(true);

    const { parsed, stdout } = runProbe(agent, [tempDir()], false);

    expect(parsed.directoryChecks?.[mask]).toEqual({ status: 127, empty: false });
    expectUnavailable(agent, stdout, 127);
  });

  test("a find that fails without output (unreadable directory) is not reported as empty", () => {
    const { agent, mask } = setup(true);
    const shims = tempDir();
    writeShim(shims, "find", "echo \"find: '$1': Permission denied\" >&2; exit 1");

    const { parsed, stdout } = runProbe(agent, [shims], false);

    expect(parsed.directoryChecks?.[mask]).toEqual({ status: 1, empty: false });
    expectUnavailable(agent, stdout, 1);
  });

  test("an empty readable directory passes with the real find", () => {
    const { agent, mask } = setup(false);

    const { parsed, stdout } = runProbe(agent, [], true);

    expect(parsed.directoryChecks?.[mask]).toEqual({ status: 0, empty: true });
    const { onBoundaryViolation, proof } = validate(agent, stdout);
    expect(proof.ok).toBe(true);
    expect(onBoundaryViolation).not.toHaveBeenCalled();
  });

  test("a non-empty readable directory is a boundary violation with the real find", () => {
    const { agent, mask } = setup(true);

    const { parsed, stdout } = runProbe(agent, [], true);

    expect(parsed.directoryChecks?.[mask]).toEqual({ status: 0, empty: false });
    const { onBoundaryViolation, proof } = validate(agent, stdout);
    expect(proof.ok).toBe(false);
    expect(proof.issues).toEqual([expect.objectContaining({ code: DIRECTORY_CODE, detail: `${mask} is not an empty Runfree mask directory` })]);
    expect(onBoundaryViolation).toHaveBeenCalledTimes(1);
  });
});
