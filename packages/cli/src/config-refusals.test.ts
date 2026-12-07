import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test } from "vitest";

import {
  assertProjectPolicy,
  defaultConfig,
  ensureProject,
  ensureProjectAgentImage,
  projectInfo,
  readConfig,
  readRawProjectConfig,
  resolveAgentCommand,
  resolveAgentResumeCommand,
  resolveDefaultAgentCommand,
} from "./config.ts";
import { CliError } from "./errors.ts";

const repoRoot = path.resolve(new URL("../../..", import.meta.url).pathname);
const templatesDir = path.join(repoRoot, "packages/cli/templates");
const PREFIX = "invalid .runfree/runfree.json: ";

let tmp: string;
let projectRoot: string;
let env: NodeJS.ProcessEnv;

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-config-refusals-")));
  projectRoot = path.join(tmp, "project");
  fs.mkdirSync(projectRoot);
  env = {
    HOME: path.join(tmp, "home"),
    XDG_CONFIG_HOME: path.join(tmp, "xdg-config"),
    XDG_DATA_HOME: path.join(tmp, "xdg-data"),
    XDG_STATE_HOME: path.join(tmp, "xdg-state"),
  };
});

afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

function configPath(): string {
  return path.join(projectRoot, ".runfree", "runfree.json");
}

function writeConfig(config: unknown): void {
  fs.mkdirSync(path.join(projectRoot, ".runfree"), { recursive: true });
  fs.writeFileSync(configPath(), `${JSON.stringify(config)}\n`);
}

function withV4(fields: Record<string, unknown>): Record<string, unknown> {
  return { version: 4, ...fields };
}

function refusal(action: () => unknown): CliError {
  try {
    action();
  } catch (error) {
    expect(error).toBeInstanceOf(CliError);
    return error as CliError;
  }
  throw new Error("expected a CliError, but nothing was thrown");
}

function readConfigRefusal(config: unknown): string {
  writeConfig(config);
  return refusal(() => readConfig(projectRoot)).message;
}

function expectReadConfigRefusal(config: unknown, fragment: string): void {
  const message = readConfigRefusal(config);
  expect(message.startsWith(PREFIX)).toBe(true);
  expect(message).toContain(fragment);
}

function mode(filePath: string): number {
  return fs.statSync(filePath).mode & 0o777;
}

describe("config version and removed legacy keys", () => {
  test("an omitted version reads as version 4", () => {
    writeConfig({});
    expect(readConfig(projectRoot).version).toBe(4);
  });

  test.each([0, -1, 1.5, "4"])("version %j is refused as not a positive integer", (version) => {
    expect(readConfigRefusal({ version })).toBe(`${PREFIX}version must be a positive integer`);
  });

  test("a newer version names the upgrade path and says the config is not invalid", () => {
    const message = readConfigRefusal({ version: 5 });
    expect(message.startsWith(PREFIX)).toBe(true);
    expect(message).toContain("this project's config is version 5, newer than this installation supports (version 4)");
    expect(message).toContain("the config is not invalid");
    expect(message).toContain("`runfree update`");
  });

  test.each(["agent", "paths"])("top-level legacy key %s is refused with the init remedy", (key) => {
    const message = readConfigRefusal(withV4({ [key]: {} }));
    expect(message.startsWith(PREFIX)).toBe(true);
    expect(message).toContain(`uses the removed legacy key ${key}, which this release no longer migrates`);
    expect(message).toContain("run `runfree init`");
  });
});

describe("agents config", () => {
  test.each([null, [], "claude"])("agents %j is refused", (agents) => {
    expectReadConfigRefusal(withV4({ agents }), "agents must be an object");
  });

  test.each([null, [], "run-x"])("agent entry %j is refused", (entry) => {
    expect(readConfigRefusal(withV4({ agents: { x: entry } }))).toBe(`${PREFIX}agents.x must be an object`);
  });

  test.each([{}, { command: "" }, { command: "   " }, { command: 42 }])("agent entry %j has no usable command", (entry) => {
    expect(readConfigRefusal(withV4({ agents: { x: entry } })))
      .toBe(`${PREFIX}agents.x.command must be a non-empty string`);
  });

  test.each(["", "  ", 1])("resumeCommand %j is refused", (resumeCommand) => {
    expect(readConfigRefusal(withV4({ agents: { x: { command: "run-x", resumeCommand } } })))
      .toBe(`${PREFIX}agents.x.resumeCommand must be a non-empty string`);
  });

  test.each(["", 7])("agents.default %j is refused", (value) => {
    expect(readConfigRefusal(withV4({ agents: { default: value } })))
      .toBe(`${PREFIX}agents.default must be a non-empty string`);
  });

  test("agents.default naming an unknown agent is refused", () => {
    expect(readConfigRefusal(withV4({ agents: { default: "nope" } })))
      .toBe(`${PREFIX}agents.default references unknown agent: nope`);
  });

  test("a custom default agent resolves to its command and has no resume command", () => {
    writeConfig(withV4({ agents: { default: "mine", mine: { command: "run-mine" } } }));
    const config = readConfig(projectRoot);
    expect(config.agents.default).toBe("mine");
    expect(resolveAgentCommand(config, "mine")).toBe("run-mine");
    expect(resolveDefaultAgentCommand(config)).toBe("run-mine");
    expect(resolveAgentResumeCommand(config, "mine")).toBeUndefined();
    expect(resolveAgentCommand(config, "unknown-agent")).toBeUndefined();
    expect(resolveAgentResumeCommand(config, "unknown-agent")).toBeUndefined();
    expect(resolveAgentCommand(config, "claude")).toBe(resolveAgentCommand(defaultConfig(), "claude"));
  });
});

describe("runtime config", () => {
  test.each([null, [], "x"])("runtime %j is refused", (runtime) => {
    expectReadConfigRefusal(withV4({ runtime }), "runtime must be an object");
  });

  const addressCases = ["subnet", "proxyIp", "agentIp"].flatMap((key) =>
    ["", "  ", 5].map((value) => [key, value] as const));
  test.each(addressCases)("runtime.%s %j is refused", (key, value) => {
    expect(readConfigRefusal(withV4({ runtime: { [key]: value } })))
      .toBe(`${PREFIX}runtime.${key} must be a non-empty string`);
  });

  test("non-empty runtime address strings are kept as given", () => {
    writeConfig(withV4({ runtime: { subnet: "10.9.0.0/24", proxyIp: "10.9.0.2", agentIp: "10.9.0.3" } }));
    const runtime = readConfig(projectRoot).runtime;
    expect(runtime.subnet).toBe("10.9.0.0/24");
    expect(runtime.proxyIp).toBe("10.9.0.2");
    expect(runtime.agentIp).toBe("10.9.0.3");
  });

  test.each([null, []])("runtime.agent %j is refused", (agent) => {
    expect(readConfigRefusal(withV4({ runtime: { agent } }))).toBe(`${PREFIX}runtime.agent must be an object`);
  });

  test("an empty runtime.agent is accepted with no build", () => {
    writeConfig(withV4({ runtime: { agent: {} } }));
    expect(readConfig(projectRoot).runtime.agent).toEqual({});
  });

  test.each([null, "x"])("runtime.agent.build %j is refused", (build) => {
    expect(readConfigRefusal(withV4({ runtime: { agent: { build } } })))
      .toBe(`${PREFIX}runtime.agent.build must be an object`);
  });

  const buildRefusals: Array<[string, Record<string, unknown>, string]> = [
    ["missing dockerfile", {}, "runtime.agent.build.dockerfile must be a non-empty string"],
    ["empty dockerfile", { dockerfile: "" }, "runtime.agent.build.dockerfile must be a non-empty string"],
    ["empty context", { dockerfile: "Dockerfile", context: "" }, "runtime.agent.build.context must be a non-empty string"],
    ["empty target", { dockerfile: "Dockerfile", target: "" }, "runtime.agent.build.target must be a non-empty string"],
    ["array args", { dockerfile: "Dockerfile", args: [] }, "runtime.agent.build.args must be an object"],
    ["null args", { dockerfile: "Dockerfile", args: null }, "runtime.agent.build.args must be an object"],
    ["empty arg name", { dockerfile: "Dockerfile", args: { "": "v" } }, "runtime.agent.build.args names must be non-empty"],
    ["blank arg name", { dockerfile: "Dockerfile", args: { "  ": "v" } }, "runtime.agent.build.args names must be non-empty"],
    ["number arg value", { dockerfile: "Dockerfile", args: { NODE_VERSION: 1 } }, "runtime.agent.build.args.NODE_VERSION must be a string"],
    ["null arg value", { dockerfile: "Dockerfile", args: { NODE_VERSION: null } }, "runtime.agent.build.args.NODE_VERSION must be a string"],
  ];
  test.each(buildRefusals)("build with %s is refused", (_name, build, message) => {
    expect(readConfigRefusal(withV4({ runtime: { agent: { build } } }))).toBe(`${PREFIX}${message}`);
  });

  test("build context defaults to the project root and a target is kept", () => {
    writeConfig(withV4({ runtime: { agent: { build: { dockerfile: "Dockerfile", target: "stage" } } } }));
    expect(readConfig(projectRoot).runtime.agent?.build).toEqual({ context: ".", dockerfile: "Dockerfile", target: "stage" });
  });
});

describe("project block", () => {
  test.each([null, [], "x"])("project %j is refused", (project) => {
    expectReadConfigRefusal(withV4({ project }), "project must be an object");
  });

  test("a legacy project.root key is refused with the init remedy", () => {
    const message = readConfigRefusal(withV4({ project: { name: "a", root: "/x" } }));
    expect(message.startsWith(PREFIX)).toBe(true);
    expect(message).toContain("uses removed legacy keys project.root, which this release no longer migrates");
    expect(message).toContain("run `runfree init`");
  });

  test("an omitted project block reads as empty", () => {
    writeConfig(withV4({}));
    expect(readConfig(projectRoot).project).toEqual({});
  });
});

describe("raw project config read", () => {
  test("invalid JSON is refused with the config path", () => {
    fs.mkdirSync(path.join(projectRoot, ".runfree"));
    fs.writeFileSync(configPath(), "{ not json");
    const error = refusal(() => readRawProjectConfig(projectRoot, configPath()));
    expect(error.message.startsWith(PREFIX)).toBe(true);
  });

  test("a missing file reads as an empty object", () => {
    expect(readRawProjectConfig(projectRoot, configPath())).toEqual({});
  });
});

describe("ensureProjectAgentImage", () => {
  const defaultDockerfile = () => path.join(projectRoot, ".runfree", "image", "Dockerfile");
  const defaultDockerignore = () => path.join(projectRoot, ".runfree", "image", ".dockerignore");
  const defaultBuild = { context: ".runfree/image", dockerfile: ".runfree/image/Dockerfile" };

  test("a fresh project gets the default Dockerfile, .dockerignore, and build config; a re-run changes nothing", () => {
    const result = ensureProjectAgentImage(projectRoot, templatesDir, env);

    expect(result).toMatchObject({ dockerfilePath: defaultDockerfile(), dockerfileCreated: true, configUpdated: true });
    expect(fs.readFileSync(defaultDockerfile(), "utf8")).toContain("FROM ${RUNFREE_BASE_IMAGE}");
    expect(fs.readFileSync(defaultDockerignore(), "utf8")).toContain("Build size hints only");
    expect(mode(defaultDockerfile())).toBe(0o600);
    expect(mode(defaultDockerignore())).toBe(0o600);
    expect(mode(configPath())).toBe(0o600);
    const written = JSON.parse(fs.readFileSync(configPath(), "utf8")) as Record<string, unknown>;
    expect(written.version).toBe(4);
    expect(written).not.toHaveProperty("project");
    expect((written.runtime as { agent: unknown }).agent).toEqual({ build: defaultBuild });
    expect(readConfig(projectRoot).runtime.agent?.build).toEqual(defaultBuild);

    const before = [configPath(), defaultDockerfile(), defaultDockerignore()].map((file) => fs.readFileSync(file));
    const again = ensureProjectAgentImage(projectRoot, templatesDir, env);
    expect(again).toMatchObject({ dockerfilePath: defaultDockerfile(), dockerfileCreated: false, configUpdated: false });
    const after = [configPath(), defaultDockerfile(), defaultDockerignore()].map((file) => fs.readFileSync(file));
    expect(after).toEqual(before);
  });

  test("the config rewrite keeps unknown top-level keys and project.name", () => {
    writeConfig(withV4({ project: { name: "demo" }, services: { github: { enabled: true } } }));

    const result = ensureProjectAgentImage(projectRoot, templatesDir, env);

    expect(result.configUpdated).toBe(true);
    const written = JSON.parse(fs.readFileSync(configPath(), "utf8")) as Record<string, unknown>;
    expect(written.services).toEqual({ github: { enabled: true } });
    expect(written.project).toEqual({ name: "demo" });
    expect((written.runtime as { agent: unknown }).agent).toEqual({ build: defaultBuild });
  });

  test("a user-edited default Dockerfile is kept while the config is still updated", () => {
    writeConfig(withV4({}));
    fs.mkdirSync(path.dirname(defaultDockerfile()), { recursive: true });
    const userDockerfile = "FROM ${RUNFREE_BASE_IMAGE}\nRUN echo user-edit\n";
    fs.writeFileSync(defaultDockerfile(), userDockerfile);

    const result = ensureProjectAgentImage(projectRoot, templatesDir, env);

    expect(result).toMatchObject({ dockerfilePath: defaultDockerfile(), dockerfileCreated: false, configUpdated: true });
    expect(fs.readFileSync(defaultDockerfile(), "utf8")).toBe(userDockerfile);
    expect(fs.existsSync(defaultDockerignore())).toBe(true);
    expect(readConfig(projectRoot).runtime.agent?.build).toEqual(defaultBuild);
  });

  test("a configured custom Dockerfile gets no default files and no config rewrite", () => {
    writeConfig(withV4({ runtime: { agent: { build: { dockerfile: "docker/Agent.Dockerfile" } } } }));
    const configBefore = fs.readFileSync(configPath());

    const result = ensureProjectAgentImage(projectRoot, templatesDir, env);

    expect(result).toMatchObject({
      dockerfilePath: path.join(projectRoot, "docker", "Agent.Dockerfile"),
      dockerfileCreated: false,
      configUpdated: false,
    });
    expect(fs.existsSync(defaultDockerfile())).toBe(false);
    expect(fs.existsSync(defaultDockerignore())).toBe(false);
    expect(fs.existsSync(path.join(projectRoot, "docker", "Agent.Dockerfile"))).toBe(false);
    expect(fs.readFileSync(configPath())).toEqual(configBefore);
  });
});

describe("assertProjectPolicy", () => {
  test("a missing network policy is refused with the init remedy", () => {
    const project = projectInfo(projectRoot, env);
    const error = refusal(() => assertProjectPolicy(project));
    expect(error.message).toBe(`missing project network policy: ${project.paths.policyPath}\nrun: runfree init`);
  });

  test.each([
    ["invalid JSON", "{ not json"],
    ["a refused policy", `${JSON.stringify({ version: 2, hosts: ["*.example.com"] })}\n`],
  ])("%s is refused as an invalid project network policy", (_name, body) => {
    const project = ensureProject(projectRoot, templatesDir, env);
    fs.writeFileSync(project.paths.policyPath, body);
    expect(refusal(() => assertProjectPolicy(project)).message).toContain("invalid project network policy:");
  });

  test("the template policy written by ensureProject passes", () => {
    const project = ensureProject(projectRoot, templatesDir, env);
    expect(() => assertProjectPolicy(project)).not.toThrow();
  });
});
