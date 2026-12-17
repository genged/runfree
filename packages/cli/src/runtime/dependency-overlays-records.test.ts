// `runfree deps doctor|plan|reset` against the two persisted dependency-overlay
// records (`dependency-overlays.json`, `dependency-overlays.signature.json`).
// A corrupt record must never read as "no drift", and `deps reset` must only
// remove this project's `runfree-deps-<hash>-*` volumes. Docker is a stub that
// throws on any call it does not expect, so no test can reach a real daemon.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, test, vi, type MockInstance } from "vitest";

import { defaultConfig, projectInfo, type ProjectInfo } from "../config.ts";
import { projectHash } from "../project-identity.ts";
import { flushWarnings, pendingWarningsForTest } from "../warnings.ts";
import { createRuntimeAdapters } from "./adapters.ts";
import {
  createDependencyOverlayPlan,
  dependencyOverlayInstallCommands,
  dependencyOverlayMissingEmptySignatureRuntimeDrift,
  dependencyOverlayRuntimeSignature,
  depsRuntime,
  persistedDependencyOverlayPlan,
  prepareDependencyOverlayPlanResult,
  serializeDependencyOverlayPlan,
  serializeDependencyOverlayRuntimeSignature,
  type DependencyOverlayMode,
  type DependencyOverlayPlan,
  type DepsInput,
} from "./dependency-overlays.ts";
import type { CaptureResult, RuntimeContext, RuntimeIO } from "./types.ts";

const REBUILD_REMEDY_LINE = "dependency overlay mount drift detected; recreate the runtime before relying on these mounts: runfree rebuild";

let tmp: string;
let logSpy: MockInstance<typeof console.log>;
let errorSpy: MockInstance<typeof console.error>;

beforeEach(() => {
  flushWarnings();
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-deps-records-")));
  logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
  errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  flushWarnings();
  vi.restoreAllMocks();
  fs.rmSync(tmp, { recursive: true, force: true });
});

type Call = { method: "capture" | "run"; command: string; args: string[] };

type Harness = {
  projectRoot: string;
  project: ProjectInfo;
  stateDir: string;
  context: RuntimeContext;
  io: RuntimeIO;
  calls: Call[];
  questions: string[];
  run: (input: DepsInput) => Promise<number>;
};

function captureResult(status: number, stdout = "", stderr = ""): CaptureResult {
  return { status, stdout, stderr };
}

function writeFile(root: string, relativePath: string, contents: string): void {
  const filePath = path.join(root, relativePath);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, contents);
}

function npmProject(root: string): void {
  writeFile(root, "package.json", JSON.stringify({ packageManager: "npm@10.0.0" }));
  writeFile(root, "package-lock.json", "{}\n");
}

// Git answers "nothing tracked, nothing ignored" unless `gitIgnored` says
// otherwise; Docker answers only `info` (the availability check) and
// `volume rm`. Anything else is a test bug, not a call to forward.
function harness(options: {
  mode?: DependencyOverlayMode;
  confirm?: boolean;
  gitIgnored?: string;
  setup?: (projectRoot: string) => void;
} = {}): Harness {
  const projectRoot = path.join(tmp, "project");
  fs.mkdirSync(projectRoot, { recursive: true });
  options.setup?.(projectRoot);
  const xdg = path.join(tmp, "xdg");
  const env = { PATH: "/fake-bin", XDG_CONFIG_HOME: xdg, XDG_DATA_HOME: xdg, XDG_STATE_HOME: xdg };
  const project = projectInfo(projectRoot, env);
  project.config = { ...defaultConfig(), runtime: { ...defaultConfig().runtime, dependencyOverlays: options.mode ?? "auto" } };
  fs.mkdirSync(project.paths.stateDir, { recursive: true });
  const calls: Call[] = [];
  const questions: string[] = [];
  const io: RuntimeIO = {
    capture(command, args) {
      calls.push({ method: "capture", command, args });
      if (command === "git" && args.includes("--ignored")) return captureResult(0, options.gitIgnored ?? "");
      if (command === "git" && args.includes("ls-files")) return captureResult(0, "");
      if (command === "git") return captureResult(1);
      if (command === "docker" && args[0] === "info") {
        return captureResult(0, JSON.stringify({ ID: "fake-daemon-id", ServerVersion: "29.0.0", KernelVersion: "6.10.14", LiveRestoreEnabled: false }));
      }
      throw new Error(`unexpected ${command} capture: ${args.join(" ")}`);
    },
    run(command, args) {
      calls.push({ method: "run", command, args });
      if (command === "docker" && args[0] === "volume" && args[1] === "rm") return 0;
      throw new Error(`unexpected ${command} run: ${args.join(" ")}`);
    },
    commandExists: () => true,
    confirm(question) {
      questions.push(question);
      return options.confirm ?? false;
    },
    admin: async () => {
      throw new Error("deps must not issue admin intents");
    },
  };
  const context: RuntimeContext = { projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env };
  const adapters = createRuntimeAdapters(context, io);
  const startRuntime = async () => {
    throw new Error("deps must not start the runtime");
  };
  return {
    projectRoot,
    project,
    stateDir: project.paths.stateDir,
    context,
    io,
    calls,
    questions,
    run: (input) => depsRuntime(input, context, io, adapters, startRuntime),
  };
}

function writePlanRecord(h: Harness, contents: string | DependencyOverlayPlan | Record<string, unknown>): void {
  fs.writeFileSync(
    path.join(h.stateDir, "dependency-overlays.json"),
    typeof contents === "string" ? contents : `${JSON.stringify(contents, null, 2)}\n`,
  );
}

function writeSignatureRecord(h: Harness, contents: string | Record<string, unknown>): void {
  fs.writeFileSync(
    path.join(h.stateDir, "dependency-overlays.signature.json"),
    typeof contents === "string" ? contents : `${JSON.stringify(contents, null, 2)}\n`,
  );
}

function output(): string[] {
  return logSpy.mock.calls.map((call) => call.join(" "));
}

function warnings(): string[] {
  return [
    ...pendingWarningsForTest().map((event) => event.message),
    ...errorSpy.mock.calls.map((call) => call.join(" ")),
  ];
}

function dockerCalls(h: Harness): Call[] {
  return h.calls.filter((call) => call.command === "docker");
}

// A plan record exactly as startup would persist it for an npm project with
// a root node_modules overlay and an npm cache store volume.
function npmPlanRecord(projectRoot: string): Record<string, unknown> {
  return JSON.parse(serializeDependencyOverlayPlan(createDependencyOverlayPlan(projectRoot))) as Record<string, unknown>;
}

describe("deps doctor refuses a corrupt plan record (no signature record)", () => {
  const storeVolume = { volume: "runfree-deps-x-npm", target: "/home/agent/.npm", environment: { NPM_CONFIG_CACHE: "/home/agent/.npm" } };
  const overlay = { path: "/workspace/node_modules", hostRelativePath: "node_modules", volume: "runfree-deps-x-root", reason: "r" };
  const base = { version: 1, mode: "auto", overlays: [], storeVolumes: [] };
  test.each([
    ["invalid JSON", "{not json", /^could not parse dependency overlay plan: .*JSON/],
    ["a JSON array", "[]", "could not parse dependency overlay plan: plan is not an object"],
    ["JSON null", "null", "could not parse dependency overlay plan: plan is not an object"],
    ["version 2", { ...base, version: 2 }, "could not parse dependency overlay plan: plan version is not supported"],
    ["an unsupported mode", { ...base, mode: "sometimes" }, "could not parse dependency overlay plan: plan mode is not supported"],
    ["overlays as an object", { ...base, overlays: {} }, "could not parse dependency overlay plan: plan overlays must be an array"],
    ["storeVolumes missing", { version: 1, overlays: [] }, "could not parse dependency overlay plan: plan storeVolumes must be an array"],
    ["an overlay without a volume", { ...base, overlays: [{ ...overlay, volume: undefined }] }, "could not parse dependency overlay plan: plan overlay entries must include hostRelativePath and volume strings"],
    ["an overlay without hostRelativePath", { ...base, overlays: [{ ...overlay, hostRelativePath: 7 }] }, "could not parse dependency overlay plan: plan overlay entries must include hostRelativePath and volume strings"],
    ["a null overlay", { ...base, overlays: [null] }, "could not parse dependency overlay plan: plan overlay entries must include hostRelativePath and volume strings"],
    ["a store volume with a non-string environment value", { ...base, storeVolumes: [{ ...storeVolume, environment: { NPM_CONFIG_CACHE: 1 } }] }, "could not parse dependency overlay plan: plan store volume entries must include volume, target, and string environment values"],
    ["a store volume without environment", { ...base, storeVolumes: [{ volume: storeVolume.volume, target: storeVolume.target }] }, "could not parse dependency overlay plan: plan store volume entries must include volume, target, and string environment values"],
    ["a store volume without target", { ...base, storeVolumes: [{ ...storeVolume, target: undefined }] }, "could not parse dependency overlay plan: plan store volume entries must include volume, target, and string environment values"],
  ] as const)("plan record with %s", async (_name, record, issue) => {
    const h = harness();
    writePlanRecord(h, record as string | Record<string, unknown>);

    const status = await h.run({ kind: "doctor" });

    const lines = output();
    expect(status).toBe(1);
    const issueLine = lines.find((line) => line.startsWith("dependency overlay state issue: "));
    expect(issueLine?.slice("dependency overlay state issue: ".length)).toMatch(typeof issue === "string" ? new RegExp(`^${issue.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`) : issue);
    expect(lines).toContain(REBUILD_REMEDY_LINE);
    expect(lines).toContain("runtime recreate required: yes");
    expect(lines).not.toContain("dependency overlays: no drift detected");
    expect(dockerCalls(h)).toEqual([]);
  });
});

describe("deps doctor refuses a corrupt runtime signature record", () => {
  const mount = { type: "volume", source: "runfree-deps-x-root", target: "/workspace/node_modules", noCopy: true };
  const base = { version: 1, mounts: [], namedVolumes: [], environment: {} };
  test.each([
    ["invalid JSON", "{\"version\":", /^could not parse dependency overlay runtime signature: .*JSON/],
    ["a JSON array", "[]", "signature is not an object"],
    ["a JSON string", "\"signature\"", "signature is not an object"],
    ["version 2", { ...base, version: 2 }, "signature version is not supported"],
    ["mounts as an object", { ...base, mounts: {} }, "signature mounts must be an array"],
    ["namedVolumes as a string", { ...base, namedVolumes: "runfree-deps-x-root" }, "signature namedVolumes must be an array"],
    ["a non-string environment value", { ...base, environment: { NPM_CONFIG_CACHE: false } }, "signature environment must contain string values"],
    ["environment as an array", { ...base, environment: ["NPM_CONFIG_CACHE=/x"] }, "signature environment must contain string values"],
    ["a bind mount entry", { ...base, mounts: [{ ...mount, type: "bind" }] }, "signature mount entries must include type, source, target, and noCopy"],
    ["a mount without noCopy", { ...base, mounts: [{ ...mount, noCopy: undefined }] }, "signature mount entries must include type, source, target, and noCopy"],
    ["a mount with a string noCopy", { ...base, mounts: [{ ...mount, noCopy: "true" }] }, "signature mount entries must include type, source, target, and noCopy"],
    ["a mount without target", { ...base, mounts: [{ ...mount, target: undefined }] }, "signature mount entries must include type, source, target, and noCopy"],
    ["a non-string named volume", { ...base, namedVolumes: [42] }, "signature namedVolumes must contain strings"],
  ] as const)("signature record with %s", async (_name, record, issue) => {
    const h = harness();
    writeSignatureRecord(h, record as string | Record<string, unknown>);

    const status = await h.run({ kind: "doctor" });

    const lines = output();
    expect(status).toBe(1);
    const issueLine = lines.find((line) => line.startsWith("dependency overlay state issue: "));
    if (typeof issue === "string") {
      expect(issueLine).toBe(`dependency overlay state issue: could not parse dependency overlay runtime signature: ${issue}`);
    } else {
      expect(issueLine?.slice("dependency overlay state issue: ".length)).toMatch(issue);
    }
    expect(lines).toContain(REBUILD_REMEDY_LINE);
    expect(lines).toContain("runtime recreate required: yes");
  });

  test("a corrupt signature record wins over a valid plan record", async () => {
    const h = harness();
    writePlanRecord(h, serializeDependencyOverlayPlan(prepareDependencyOverlayPlanResult(h.context, h.io).plan));
    writeSignatureRecord(h, { ...base, version: 3 });

    const status = await h.run({ kind: "doctor" });

    expect(status).toBe(1);
    expect(output()).toContain("dependency overlay state issue: could not parse dependency overlay runtime signature: signature version is not supported");
  });

  test("a valid signature record is used without parsing a corrupt plan record, which then shows only as diagnostic drift", async () => {
    const h = harness();
    writePlanRecord(h, "{corrupt");
    writeSignatureRecord(h, serializeDependencyOverlayRuntimeSignature(
      dependencyOverlayRuntimeSignature(prepareDependencyOverlayPlanResult(h.context, h.io).plan, "/workspace"),
    ));

    const status = await h.run({ kind: "doctor" });

    const lines = output();
    expect(status).toBe(0);
    expect(lines).toContain("runtime recreate required: no");
    expect(lines).toContain("dependency overlay diagnostic drift detected; runtime recreate is not required");
    expect(lines.some((line) => line.startsWith("dependency overlay state issue:"))).toBe(false);
  });
});

describe("deps doctor derives the previous signature from a plan record when the signature record is absent", () => {
  test("an empty previous plan with no persisted Git layout derives the /workspace signature: no drift", async () => {
    const h = harness();
    writePlanRecord(h, serializeDependencyOverlayPlan(prepareDependencyOverlayPlanResult(h.context, h.io).plan));

    const status = await h.run({ kind: "doctor" });

    const lines = output();
    expect(status).toBe(0);
    expect(lines).toContain("runtime recreate required: no");
    expect(lines).toContain("dependency overlays: no drift detected");
  });

  test("an overlays-off previous plan for a project with node_modules is empty, so it derives without a Git layout", async () => {
    const h = harness({ mode: "off", setup: npmProject });
    const previous = createDependencyOverlayPlan(h.projectRoot, { mode: "off" });
    expect(previous.overlays.length).toBeGreaterThan(0);
    writePlanRecord(h, serializeDependencyOverlayPlan(previous));

    const status = await h.run({ kind: "doctor" });

    expect(status).toBe(0);
    expect(output()).not.toContain(REBUILD_REMEDY_LINE);
  });

  test("a non-empty previous plan with no persisted Git layout is a state issue, not a guess", async () => {
    const h = harness({ setup: npmProject });
    writePlanRecord(h, serializeDependencyOverlayPlan(prepareDependencyOverlayPlanResult(h.context, h.io).plan));

    const status = await h.run({ kind: "doctor" });

    const lines = output();
    expect(status).toBe(1);
    expect(lines).toContain("dependency overlay state issue: previous dependency overlay signature is missing and previous Git layout is unavailable");
    expect(lines).toContain(REBUILD_REMEDY_LINE);
  });

  test("a non-empty previous plan derives its signature at the persisted Git layout's container root", async () => {
    const h = harness({ setup: npmProject });
    const prepared = prepareDependencyOverlayPlanResult(h.context, h.io);
    const currentRoot = prepared.runtimeSignature.mounts.find((mount) => mount.target.endsWith("/node_modules"))?.target.replace(/\/node_modules$/, "");
    expect(currentRoot).toBe("/workspace");
    writePlanRecord(h, serializeDependencyOverlayPlan(prepared.plan));

    fs.writeFileSync(path.join(h.stateDir, "git-layout-plan.json"), JSON.stringify({ containerProjectRoot: "/workspace" }));
    expect(await h.run({ kind: "doctor" })).toBe(0);
    expect(output()).toContain("dependency overlays: no drift detected");

    logSpy.mockClear();
    fs.writeFileSync(path.join(h.stateDir, "git-layout-plan.json"), JSON.stringify({ containerProjectRoot: "/workspaces/elsewhere" }));
    expect(await h.run({ kind: "doctor" })).toBe(1);
    expect(output()).toContain(REBUILD_REMEDY_LINE);
    expect(output().some((line) => line.startsWith("dependency overlay state issue:"))).toBe(false);
  });
});

// The live branches of `runningAgentDependencyOverlayState` ("present" for a
// `runfree-deps-<hash>-*` mount or dependency-store env var, "unknown" for a
// failed inspect) are unreachable today: it calls `resolveAgentExecTarget`
// without `sessionRegistry`, and without that option the resolver always
// returns undefined (agent-exec-target.ts; agent-exec-target.test.ts "without
// the registry option..."). Add the live cases here once that call passes the
// session registry. Until then only the reachable "absent" path is pinned.
describe("deps doctor with no persisted records", () => {
  test("an empty current plan and no running session reports no drift", async () => {
    const h = harness();

    const status = await h.run({ kind: "doctor" });

    const lines = output();
    expect(dockerCalls(h).filter((call) => call.args[0] !== "info")).toEqual([]);
    expect(status).toBe(0);
    expect(lines).toContain("runtime recreate required: no");
    expect(lines).toContain("dependency overlays: no drift detected");
    expect(warnings().join("\n")).not.toContain("dependency overlay state exists in the running runtime");
  });

  test("a non-empty current plan needs a recreate and skips live inspection", async () => {
    const h = harness({ setup: npmProject });
    const prepared = prepareDependencyOverlayPlanResult(h.context, h.io);
    expect(prepared.needsLiveRuntimeInspection).toBe(false);
    expect(dependencyOverlayMissingEmptySignatureRuntimeDrift(prepared, h.context, h.io, createRuntimeAdapters(h.context, h.io).docker)).toBe(false);

    const status = await h.run({ kind: "doctor" });

    expect(status).toBe(1);
    expect(output()).toContain(REBUILD_REMEDY_LINE);
    expect(output().some((line) => line.startsWith("dependency overlay state issue:"))).toBe(false);
    expect(dockerCalls(h).filter((call) => call.args[0] !== "info")).toEqual([]);
  });
});

describe("deps plan output", () => {
  test("an empty project prints none for every section and no recreate", async () => {
    const h = harness();

    expect(await h.run({ kind: "plan" })).toBe(0);

    expect(output()).toEqual([
      "dependency overlays",
      "mode: auto",
      "package managers: none",
      "dependency roots: none",
      "install commands: none",
      "workspace roots: none",
      "overlays: none",
      "runtime recreate required: no",
    ]);
  });

  test("warnings and ignored candidates are printed without the credential, and a new plan requires a recreate", async () => {
    const h = harness({
      gitIgnored: "scratch-checkouts/\0",
      setup: (root) => {
        fs.mkdirSync(path.join(root, "scratch-checkouts"));
        writeFile(root, "pyproject.toml", [
          "[project]",
          "name = \"app\"",
          "[tool.uv]",
          "index-url = \"https://user:secret-token@packages.example.test/simple\"",
          "",
        ].join("\n"));
      },
    });

    expect(await h.run({ kind: "plan" })).toBe(0);

    const lines = output();
    const hash = projectHash(h.projectRoot);
    expect(lines).toEqual([
      "dependency overlays",
      "mode: auto",
      "package managers: none",
      "dependency roots:",
      "  .: python uv (pyproject.toml [tool.uv], high)",
      "install commands:",
      "  .: python uv: uv sync",
      "workspace roots: python:.",
      "overlays:",
      `  /workspace/.venv -> runfree-deps-${hash}-python-venv (predicted uv project virtualenv)`,
      "ignored candidates left visible:",
      "  scratch-checkouts (ignored directory did not match dependency artifact allowlist)",
      "warnings:",
      "  pyproject.toml (Python package index config may contain a credential-bearing URL; use exact-host allowlisting plus proxy token policy instead)",
      "runtime recreate required: yes",
    ]);
    expect(lines.join("\n")).not.toContain("secret-token");
  });
});

describe("deps reset guards", () => {
  function foreignOnlyPlan(projectRoot: string): Record<string, unknown> {
    return {
      ...npmPlanRecord(projectRoot),
      overlays: [{ path: "/workspace/node_modules", hostRelativePath: "node_modules", volume: "runfree-deps-0000000000000000-root-node-modules", reason: "other project" }],
      storeVolumes: [{ volume: "shared-npm-cache", target: "/home/agent/.npm", environment: {} }],
    };
  }

  test("no plan record: nothing to remove, no Docker call", async () => {
    const h = harness();

    expect(await h.run({ kind: "reset", force: true })).toBe(0);

    expect(output()).toEqual(["no Runfree dependency volumes recorded for this project"]);
    expect(dockerCalls(h)).toEqual([]);
  });

  test("a plan record listing only other projects' volumes removes nothing and warns about each", async () => {
    const h = harness();
    writePlanRecord(h, foreignOnlyPlan(h.projectRoot));

    expect(await h.run({ kind: "reset", force: true })).toBe(0);

    expect(output()).toEqual(["no Runfree dependency volumes recorded for this project"]);
    expect(warnings()).toEqual(expect.arrayContaining([
      "ignoring non-Runfree dependency volume in persisted plan: runfree-deps-0000000000000000-root-node-modules",
      "ignoring non-Runfree dependency volume in persisted plan: shared-npm-cache",
    ]));
    expect(dockerCalls(h)).toEqual([]);
    expect(h.questions).toEqual([]);
  });

  test("without --force a declined confirmation removes nothing", async () => {
    const h = harness({ setup: npmProject });
    const plan = npmPlanRecord(h.projectRoot);
    writePlanRecord(h, plan);

    expect(await h.run({ kind: "reset", force: false })).toBe(1);

    expect(h.questions).toEqual(["Remove 2 Runfree dependency volume(s)? [y/N] "]);
    expect(h.calls.some((call) => call.command === "docker" && call.args[0] === "volume")).toBe(false);
  });

  test("without --force an accepted confirmation removes exactly this project's volumes", async () => {
    const h = harness({ confirm: true, setup: npmProject });
    const plan = npmPlanRecord(h.projectRoot);
    const hash = projectHash(h.projectRoot);
    writePlanRecord(h, { ...plan, overlays: [...(plan.overlays as unknown[]), { path: "/x", hostRelativePath: "x", volume: "foreign-volume", reason: "r" }] });

    expect(await h.run({ kind: "reset", force: false })).toBe(0);

    expect(h.calls.filter((call) => call.method === "run")).toEqual([{
      method: "run",
      command: "docker",
      args: ["volume", "rm", `runfree-deps-${hash}-npm-cache`, `runfree-deps-${hash}-root-node-modules`],
    }]);
    // `reset` flushes pending warnings to stderr before it asks.
    expect(warnings().join("\n")).toContain("ignoring non-Runfree dependency volume in persisted plan: foreign-volume");
  });

  test("a plan record that is not JSON is refused before any Docker call", async () => {
    const h = harness();
    writePlanRecord(h, "{nope");

    await expect(h.run({ kind: "reset", force: true })).rejects.toThrow(/^could not parse dependency overlay plan: .*JSON/);
    expect(dockerCalls(h)).toEqual([]);
  });
});

describe("persistedDependencyOverlayPlan", () => {
  test("is undefined without a record and returns a record matching mode and project root", () => {
    const h = harness({ setup: npmProject });
    expect(persistedDependencyOverlayPlan(h.context)).toBeUndefined();
    const plan = createDependencyOverlayPlan(h.projectRoot);
    writePlanRecord(h, serializeDependencyOverlayPlan(plan));
    expect(persistedDependencyOverlayPlan(h.context)).toEqual(plan);
  });

  test("a record without a mode counts as auto", () => {
    const h = harness();
    const { mode: _mode, ...record } = npmPlanRecord(h.projectRoot);
    writePlanRecord(h, record);
    expect(persistedDependencyOverlayPlan(h.context)?.projectRoot).toBe(h.projectRoot);
  });

  test("is undefined when the record's mode differs from runtime.dependencyOverlays", () => {
    const h = harness({ mode: "off" });
    writePlanRecord(h, npmPlanRecord(h.projectRoot));
    expect(persistedDependencyOverlayPlan(h.context)).toBeUndefined();
  });

  test("is undefined when the record names another project root", () => {
    const h = harness();
    const other = path.join(tmp, "other");
    fs.mkdirSync(other);
    writePlanRecord(h, npmPlanRecord(other));
    expect(persistedDependencyOverlayPlan(h.context)).toBeUndefined();
  });

  test("is undefined when the project root no longer exists", () => {
    const h = harness();
    writePlanRecord(h, npmPlanRecord(h.projectRoot));
    fs.rmSync(h.projectRoot, { recursive: true });
    expect(persistedDependencyOverlayPlan(h.context)).toBeUndefined();
  });

  test("throws for a corrupt record and names the rebuild remedy", () => {
    const h = harness();
    writePlanRecord(h, { version: 1, overlays: [], storeVolumes: [{ volume: "v", target: "/t", environment: { A: 1 } }] });
    const recordPath = path.join(h.stateDir, "dependency-overlays.json");
    expect(() => persistedDependencyOverlayPlan(h.context)).toThrow(
      `dependency overlay record ${recordPath} is unreadable: plan store volume entries must include volume, target, and string environment values\n`
      + "recreate it from the current project with: runfree rebuild",
    );
  });
});

describe("Python tool detection", () => {
  const venvInstall = "python -m venv .venv && .venv/bin/python -m pip install";
  test.each([
    ["poetry.lock", { "poetry.lock": "" }, "poetry", "poetry.lock", "high", "poetry install"],
    ["[tool.poetry]", { "pyproject.toml": "[tool.poetry]\nname = \"app\"\n" }, "poetry", "pyproject.toml [tool.poetry]", "high", "poetry install"],
    ["Pipfile.lock", { Pipfile: "", "Pipfile.lock": "{}" }, "pipenv", "Pipfile.lock", "high", "pipenv sync"],
    ["Pipfile", { Pipfile: "" }, "pipenv", "Pipfile", "high", "pipenv install"],
    ["pdm.lock", { "pdm.lock": "" }, "pdm", "pdm.lock", "high", "pdm sync"],
    [".pdm-python", { ".pdm-python": "/usr/bin/python3\n" }, "pdm", ".pdm-python", "high", "pdm sync"],
    ["[tool.pdm]", { "pyproject.toml": "[tool.pdm]\n" }, "pdm", "pyproject.toml [tool.pdm]", "high", "pdm sync"],
    ["hatch.toml", { "hatch.toml": "" }, "hatch", "hatch.toml", "high", "hatch env create"],
    ["[tool.hatch]", { "pyproject.toml": "[tool.hatch]\n" }, "hatch", "pyproject.toml [tool.hatch]", "high", "hatch env create"],
    ["requirements.txt", { "requirements.txt": "requests\n" }, "pip", "requirements.txt", "medium", `${venvInstall} -r 'requirements.txt'`],
    ["[project]", { "pyproject.toml": "[project]\nname = \"app\"\n" }, "pip", "pyproject.toml [project]", "medium", `${venvInstall} -e .`],
    ["[build-system] only", { "pyproject.toml": "[build-system]\nrequires = [\"setuptools\"]\n" }, "pip", "pyproject.toml [build-system]", "medium", `${venvInstall} -e .`],
  ] as const)("a root with %s", (_name, files, tool, evidence, confidence, command) => {
    for (const [name, contents] of Object.entries(files)) writeFile(tmp, name, contents);

    const plan = createDependencyOverlayPlan(tmp);

    expect(plan.roots).toEqual([expect.objectContaining({ ecosystem: "python", tool, hostRelativePath: ".", evidence, confidence })]);
    expect(dependencyOverlayInstallCommands(plan)).toEqual([{ ecosystem: "python", tool, hostRelativePath: ".", command }]);
    expect(plan.overlays.map((overlay) => overlay.hostRelativePath)).toEqual(tool === "hatch" ? [] : [".venv"]);
  });

  test("hatch gets its cache and data stores, not a predicted .venv", () => {
    writeFile(tmp, "hatch.toml", "");
    const plan = createDependencyOverlayPlan(tmp);
    expect(plan.storeVolumes.map((store) => store.volume.replace(/^runfree-deps-[^-]+-/, ""))).toEqual(["hatch-cache", "hatch-data"]);
  });

  test("a nested generic pyproject is a low-confidence root with no install command or overlay", () => {
    writeFile(tmp, "lib/pyproject.toml", "[build-system]\n");
    const plan = createDependencyOverlayPlan(tmp);
    expect(plan.roots).toEqual([expect.objectContaining({ tool: "pip", hostRelativePath: "lib", evidence: "pyproject.toml [build-system]", confidence: "low" })]);
    expect(plan.workspaceRoots).toEqual([]);
    expect(dependencyOverlayInstallCommands(plan)).toEqual([]);
    expect(plan.overlays).toEqual([]);
  });

  test("several markers pick uv, then poetry, pipenv, pdm, hatch, pip", () => {
    const markers: Array<[string, string]> = [
      ["uv.lock", "uv"],
      ["poetry.lock", "poetry"],
      ["Pipfile", "pipenv"],
      ["pdm.lock", "pdm"],
      ["hatch.toml", "hatch"],
      ["requirements.txt", "pip"],
    ];
    for (const [file] of markers) writeFile(tmp, file, "");
    const picked: string[] = [];
    for (const [file] of markers) {
      picked.push(createDependencyOverlayPlan(tmp).roots[0]?.tool ?? "none");
      fs.rmSync(path.join(tmp, file));
    }
    expect(picked).toEqual(markers.map(([, tool]) => tool));
    expect(createDependencyOverlayPlan(tmp).roots).toEqual([]);
  });
});
