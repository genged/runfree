// `runfree image init` and `runfree image approve-context`, driven through the
// real yargs tree against a temp project and temp HOME/XDG roots.
//
// approve-context is the host-side approval for a project Dockerfile build,
// which runs before the sandbox: a narrow context must be recorded as an exact
// staged snapshot in the control approvals, and a wide context as an explicit
// risk grant in host state. These tests pin what is printed and what lands on
// disk, without Docker, network, or module mocks.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import { hasWideBuildContextApproval, wideBuildContextApprovalPath } from "../agent-image.ts";
import { projectInfo, type AgentBuildConfig } from "../config.ts";
import { approvedSubjectDirectory } from "../control/approvals.ts";
import { readApprovedNarrowImageBuild } from "../control/image-approval.ts";
import { CliError } from "../errors.ts";
import { setOutputWriterForTest } from "../warnings.ts";
import { runCommandApp } from "./app.ts";
import type { RunfreeCommandContext } from "./context.ts";

const TEMPLATES_DIR = path.resolve(import.meta.dirname, "../../templates");
const DEFAULT_DOCKERFILE = ".runfree/image/Dockerfile";
const NARROW_RISK_LINE = "Docker build runs before the Runfree sandbox and can execute staged files or send them over the network.";
const WIDE_RISK_LINE = "Docker build runs before the Runfree sandbox and can read files in the approved context or send them over the network.";

let tmp: string;
let projectRoot: string;
let env: NodeJS.ProcessEnv;
let stdout: string[];
let warnings: string[];
const runDefault = vi.fn(async () => 0);

beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-image-command-"));
  projectRoot = path.join(tmp, "project");
  fs.mkdirSync(projectRoot);
  env = {
    HOME: path.join(tmp, "home"),
    XDG_CONFIG_HOME: path.join(tmp, "config"),
    XDG_DATA_HOME: path.join(tmp, "data"),
    XDG_STATE_HOME: path.join(tmp, "state"),
  };
  stdout = [];
  warnings = [];
  vi.spyOn(console, "log").mockImplementation((...args: unknown[]) => {
    stdout.push(args.map(String).join(" "));
  });
  setOutputWriterForTest((line) => warnings.push(line));
});

afterEach(() => {
  vi.restoreAllMocks();
  runDefault.mockClear();
  setOutputWriterForTest(undefined);
  fs.rmSync(tmp, { recursive: true, force: true });
});

function context(): RunfreeCommandContext {
  const unavailable = (name: string) => () => {
    throw new Error(`${name}() must not be called`);
  };
  return {
    env,
    projectRoot,
    commandName: "image",
    invocationCwd: projectRoot,
    assets: unavailable("assets"),
    templatesDir: () => TEMPLATES_DIR,
    projectInfo: () => projectInfo(projectRoot, env),
    ensureProject: unavailable("ensureProject"),
    adminContext: unavailable("adminContext"),
    sourceAdminContext: unavailable("sourceAdminContext"),
    runtimeContext: unavailable("runtimeContext"),
  };
}

async function image(...args: string[]): Promise<number> {
  stdout.length = 0;
  const status = await runCommandApp(context(), ["image", ...args], runDefault);
  expect(runDefault).not.toHaveBeenCalled();
  return status;
}

async function imageRefusal(...args: string[]): Promise<CliError> {
  stdout.length = 0;
  const error = await runCommandApp(context(), ["image", ...args], runDefault).then(
    () => undefined,
    (caught: unknown) => caught,
  );
  expect(error).toBeInstanceOf(CliError);
  return error as CliError;
}

function projectPath(relative: string): string {
  return path.join(projectRoot, relative);
}

function readConfig(): { runtime: { agent?: { build?: AgentBuildConfig } } } & Record<string, unknown> {
  return JSON.parse(fs.readFileSync(projectPath(".runfree/runfree.json"), "utf8"));
}

function setBuild(build: AgentBuildConfig): void {
  const config = readConfig();
  config.runtime.agent = { ...config.runtime.agent, build };
  fs.writeFileSync(projectPath(".runfree/runfree.json"), `${JSON.stringify(config, null, 2)}\n`);
}

function approvedDigest(): string | undefined {
  return readApprovedNarrowImageBuild(projectRoot, projectInfo(projectRoot, env))?.subject.digest;
}

function printedDigest(): string {
  const line = stdout.find((entry) => entry.startsWith("approved exact agent build input: "));
  expect(line).toBeDefined();
  return (line as string).slice("approved exact agent build input: ".length);
}

describe("image init", () => {
  test("B1 a fresh project gets the default Dockerfile, .dockerignore and build config", async () => {
    expect(await image("init")).toBe(0);

    const dockerfile = projectPath(DEFAULT_DOCKERFILE);
    expect(stdout).toEqual([
      `project: ${projectRoot}`,
      `agent Dockerfile: ${dockerfile}`,
      `agent build: ${DEFAULT_DOCKERFILE}`,
    ]);
    expect(fs.readFileSync(dockerfile, "utf8")).toContain("FROM ${RUNFREE_BASE_IMAGE}");
    expect(fs.existsSync(projectPath(".runfree/image/.dockerignore"))).toBe(true);
    expect(readConfig().runtime.agent?.build).toEqual({ context: ".runfree/image", dockerfile: DEFAULT_DOCKERFILE });
    expect(warnings).toEqual([]);
  });

  test("B2 a second init keeps the user's Dockerfile byte-for-byte and says both already exist", async () => {
    await image("init");
    const edited = Buffer.from("ARG RUNFREE_BASE_IMAGE\nFROM ${RUNFREE_BASE_IMAGE}\nRUN echo édité \t\n");
    fs.writeFileSync(projectPath(DEFAULT_DOCKERFILE), edited);
    const configBefore = fs.readFileSync(projectPath(".runfree/runfree.json"));

    expect(await image("init")).toBe(0);

    expect(stdout).toEqual([
      `project: ${projectRoot}`,
      `agent Dockerfile: ${projectPath(DEFAULT_DOCKERFILE)}`,
      `agent build: ${DEFAULT_DOCKERFILE}`,
      "agent Dockerfile already exists",
      "agent build already configured",
    ]);
    expect(fs.readFileSync(projectPath(DEFAULT_DOCKERFILE)).equals(edited)).toBe(true);
    expect(fs.readFileSync(projectPath(".runfree/runfree.json")).equals(configBefore)).toBe(true);
  });

  test("B2 init recreates a missing default Dockerfile without touching the configured build", async () => {
    await image("init");
    fs.rmSync(projectPath(DEFAULT_DOCKERFILE));

    expect(await image("init")).toBe(0);

    expect(stdout).toContain("agent build already configured");
    expect(stdout).not.toContain("agent Dockerfile already exists");
    expect(fs.existsSync(projectPath(DEFAULT_DOCKERFILE))).toBe(true);
  });

  test("B3 a custom Dockerfile path is reported and no default assets are created", async () => {
    await image("init");
    fs.rmSync(projectPath(".runfree/image"), { recursive: true });
    fs.mkdirSync(projectPath("docker"));
    fs.writeFileSync(projectPath("docker/agent.Dockerfile"), "FROM ${RUNFREE_BASE_IMAGE}\n");
    setBuild({ context: "docker", dockerfile: "docker/agent.Dockerfile" });
    const configBefore = fs.readFileSync(projectPath(".runfree/runfree.json"));

    expect(await image("init")).toBe(0);

    expect(stdout).toEqual([
      `project: ${projectRoot}`,
      `agent Dockerfile: ${projectPath("docker/agent.Dockerfile")}`,
      "agent build: docker/agent.Dockerfile",
      "agent Dockerfile already exists",
      "agent build already configured",
    ]);
    expect(fs.existsSync(projectPath(".runfree/image"))).toBe(false);
    expect(fs.readFileSync(projectPath(".runfree/runfree.json")).equals(configBefore)).toBe(true);
  });

  test.each([
    ["malformed JSON", "{not json"],
    ["an unsupported version", `${JSON.stringify({ version: 999 })}\n`],
  ])("B4 init with %s refuses before writing image assets", async (_label, contents) => {
    fs.mkdirSync(projectPath(".runfree"));
    fs.writeFileSync(projectPath(".runfree/runfree.json"), contents);

    await expect(runCommandApp(context(), ["image", "init"], runDefault)).rejects.toThrow(/runfree\.json/);

    expect(fs.existsSync(projectPath(".runfree/image"))).toBe(false);
    expect(fs.readFileSync(projectPath(".runfree/runfree.json"), "utf8")).toBe(contents);
    expect(stdout).toEqual([]);
  });
});

describe("image approve-context", () => {
  test("B5 refuses when runtime.agent.build is not configured and writes no approval", async () => {
    const refusal = await imageRefusal("approve-context");

    expect(refusal.message).toBe("runtime.agent.build is not configured; run `runfree image init` first");
    expect(refusal.status).toBe(1);
    expect(stdout).toEqual([]);
    const project = projectInfo(projectRoot, env);
    expect(fs.existsSync(project.paths.controlApprovalsPath)).toBe(false);
    expect(fs.existsSync(wideBuildContextApprovalPath(project.paths.stateDir))).toBe(false);
  });

  test("B6 a first narrow approval shows the staged input and records its exact digest", async () => {
    await image("init");

    expect(await image("approve-context")).toBe(0);

    const project = projectInfo(projectRoot, env);
    const digest = printedDigest();
    expect(digest).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(stdout[0]).toBe("First image-build approval for this project.");
    expect(stdout).toContain("Staged files (2):");
    expect(stdout.some((line) => /^ {2}\.dockerignore {2}\d+ B {2}sha256:[0-9a-f]{12}$/.test(line))).toBe(true);
    expect(stdout.some((line) => /^ {2}Dockerfile {2}\d+ B {2}sha256:[0-9a-f]{12}$/.test(line))).toBe(true);
    expect(stdout).toContain(`Dockerfile (${DEFAULT_DOCKERFILE}):`);
    expect(stdout).toContain("  FROM ${RUNFREE_BASE_IMAGE}");
    expect(stdout.slice(-5)).toEqual([
      `approval record id: ${digest}`,
      "",
      NARROW_RISK_LINE,
      `approved exact agent build input: ${digest}`,
      `approval: ${project.paths.controlApprovalsPath}`,
    ]);
    expect(approvedDigest()).toBe(digest);
    expect(fs.existsSync(wideBuildContextApprovalPath(project.paths.stateDir))).toBe(false);
  });

  test("B7 a changed Dockerfile shows the diff against the previous approval and replaces it", async () => {
    await image("init");
    await image("approve-context");
    const first = printedDigest();
    fs.appendFileSync(projectPath(DEFAULT_DOCKERFILE), "RUN echo changed\n");

    expect(await image("approve-context")).toBe(0);

    const second = printedDigest();
    expect(second).not.toBe(first);
    expect(stdout.slice(0, 2)).toEqual([`Changed since the approved build (${first.slice(0, 19)}…):`, "  ~ Dockerfile"]);
    expect(stdout).toContain(`Dockerfile diff (${DEFAULT_DOCKERFILE}):`);
    expect(stdout).toContain("  + RUN echo changed");
    expect(stdout).not.toContain(`Dockerfile (${DEFAULT_DOCKERFILE}):`);
    expect(stdout).toContain(`approval record id: ${second}`);
    expect(approvedDigest()).toBe(second);
  });

  test("B7 an added staged file is listed and replaces the approval", async () => {
    await image("init");
    await image("approve-context");
    const first = printedDigest();
    fs.writeFileSync(projectPath(".runfree/image/setup.sh"), "#!/bin/sh\n");

    expect(await image("approve-context")).toBe(0);

    expect(stdout.slice(0, 2)).toEqual([`Changed since the approved build (${first.slice(0, 19)}…):`, "  + setup.sh"]);
    expect(stdout).toContain("Staged files (3):");
    expect(stdout).toContain(`Dockerfile (${DEFAULT_DOCKERFILE}):`);
    expect(approvedDigest()).toBe(printedDigest());
    expect(printedDigest()).not.toBe(first);
  });

  test("B7 re-approving unchanged input keeps the same digest and reports no staged file change", async () => {
    await image("init");
    await image("approve-context");
    const first = printedDigest();

    expect(await image("approve-context")).toBe(0);

    // Only the truthful "no staged file changed" part is pinned. The header and
    // the "(build config or base inputs changed)" reason claim a change that did
    // not happen; that wording is reported in EVIDENCE.md, not pinned here.
    expect(stdout.some((line) => line.trimStart().startsWith("no staged file changed"))).toBe(true);
    expect(stdout.some((line) => /^\s+[~+-] /.test(line))).toBe(false);
    expect(printedDigest()).toBe(first);
    expect(approvedDigest()).toBe(first);
  });

  test("B8 a corrupt approved snapshot is shown as a first approval and reclaimed", async () => {
    await image("init");
    await image("approve-context");
    const digest = printedDigest();
    const project = projectInfo(projectRoot, env);
    const approvedDockerfile = path.join(approvedSubjectDirectory(project, "image-build", digest), "context", "Dockerfile");
    fs.rmSync(approvedDockerfile);
    expect(() => readApprovedNarrowImageBuild(projectRoot, project)).toThrow();

    expect(await image("approve-context")).toBe(0);

    expect(stdout[0]).toBe("First image-build approval for this project.");
    expect(printedDigest()).toBe(digest);
    expect(approvedDigest()).toBe(digest);
  });

  test("B9 a wide context records an explicit risk grant in host state, not an image-build subject", async () => {
    await image("init");
    const build = { context: ".", dockerfile: DEFAULT_DOCKERFILE };
    setBuild(build);
    const project = projectInfo(projectRoot, env);
    expect(hasWideBuildContextApproval(projectRoot, build, project.paths.stateDir)).toBe(false);

    expect(await image("approve-context")).toBe(0);

    expect(stdout).toEqual([
      WIDE_RISK_LINE,
      "approved wide agent build context: .",
      `agent Dockerfile: ${DEFAULT_DOCKERFILE}`,
      `approval: ${wideBuildContextApprovalPath(project.paths.stateDir)}`,
    ]);
    expect(hasWideBuildContextApproval(projectRoot, build, project.paths.stateDir)).toBe(true);
    expect(approvedDigest()).toBeUndefined();
    expect(fs.existsSync(path.join(project.paths.controlApprovedDir, "image-build"))).toBe(false);
  });

  test("B10 a symlink in the narrow context is refused before any approval is recorded", async () => {
    await image("init");
    fs.writeFileSync(path.join(tmp, "outside-secret"), "secret\n");
    fs.symlinkSync(path.join(tmp, "outside-secret"), projectPath(".runfree/image/leak"));

    const refusal = await imageRefusal("approve-context");

    expect(refusal.message).toBe("agent build context contains symlink: leak");
    expect(stdout).toEqual([]);
    const project = projectInfo(projectRoot, env);
    expect(approvedDigest()).toBeUndefined();
    expect(fs.existsSync(project.paths.controlApprovalsPath)).toBe(false);
    expect(fs.existsSync(path.join(project.paths.controlApprovedDir, "image-build"))).toBe(false);
    expect(fs.readdirSync(path.join(project.paths.controlCandidatesDir, "image-build"))).toEqual([]);
  });
});
