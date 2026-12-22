// `runfree image init` must report whether the configured agent Dockerfile
// actually exists. A custom `runtime.agent.build.dockerfile` is never created by
// init, so a missing one must not be reported as "already exists" (only
// `runfree up` would fail later).

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import { projectInfo } from "../config.ts";
import { runCommandApp } from "./app.ts";
import type { RunfreeCommandContext } from "./context.ts";

const repoRoot = path.resolve(new URL("../../../..", import.meta.url).pathname);
const templatesDir = path.join(repoRoot, "packages/cli/templates");
const CUSTOM_DOCKERFILE = "docker/Agent.Dockerfile";

let projectRoot: string;
let homeRoot: string;
let env: NodeJS.ProcessEnv;

function context(): RunfreeCommandContext {
  const fail = (name: string) => () => {
    throw new Error(`${name}() must not be called`);
  };
  return {
    env,
    projectRoot,
    commandName: "image",
    invocationCwd: projectRoot,
    assets: fail("assets"),
    templatesDir: () => templatesDir,
    projectInfo: () => projectInfo(projectRoot, env),
    ensureProject: fail("ensureProject"),
    adminContext: fail("adminContext"),
    sourceAdminContext: fail("sourceAdminContext"),
    runtimeContext: fail("runtimeContext"),
  };
}

async function imageInit(): Promise<string> {
  const lines: string[] = [];
  const spy = vi.spyOn(console, "log").mockImplementation((...args: unknown[]) => {
    lines.push(args.join(" "));
  });
  const runDefault = vi.fn(async () => 0);
  try {
    expect(await runCommandApp(context(), ["image", "init"], runDefault)).toBe(0);
  } finally {
    spy.mockRestore();
  }
  expect(runDefault).not.toHaveBeenCalled();
  return lines.join("\n");
}

function writeCustomBuildConfig(): string {
  const configPath = projectInfo(projectRoot, env).paths.configPath;
  fs.mkdirSync(path.dirname(configPath), { recursive: true });
  const template = JSON.parse(fs.readFileSync(path.join(templatesDir, "runfree.json"), "utf8")) as {
    runtime: Record<string, unknown>;
  };
  template.runtime.agent = { build: { context: ".", dockerfile: CUSTOM_DOCKERFILE } };
  fs.writeFileSync(configPath, `${JSON.stringify(template, null, 2)}\n`);
  return configPath;
}

beforeEach(() => {
  projectRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-image-init-")));
  homeRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-image-init-home-")));
  env = {
    HOME: homeRoot,
    XDG_CONFIG_HOME: path.join(homeRoot, "config"),
    XDG_STATE_HOME: path.join(homeRoot, "state"),
  };
});

afterEach(() => {
  vi.restoreAllMocks();
  fs.rmSync(projectRoot, { recursive: true, force: true });
  fs.rmSync(homeRoot, { recursive: true, force: true });
});

describe("runfree image init", () => {
  test("reports a missing custom Dockerfile as not found without creating it or rewriting config", async () => {
    const configPath = writeCustomBuildConfig();
    const configBefore = fs.readFileSync(configPath);
    const customPath = path.join(projectRoot, CUSTOM_DOCKERFILE);

    const output = await imageInit();

    expect(output).toContain(`agent Dockerfile not found: ${CUSTOM_DOCKERFILE}`);
    expect(output).toContain("create it before running `runfree up`");
    expect(output).not.toContain("agent Dockerfile already exists");
    expect(output).toContain("agent build already configured");
    expect(fs.existsSync(customPath)).toBe(false);
    expect(fs.existsSync(path.dirname(customPath))).toBe(false);
    expect(fs.readFileSync(configPath).equals(configBefore)).toBe(true);
  });

  test("reports an existing custom Dockerfile as already existing", async () => {
    writeCustomBuildConfig();
    const customPath = path.join(projectRoot, CUSTOM_DOCKERFILE);
    fs.mkdirSync(path.dirname(customPath), { recursive: true });
    fs.writeFileSync(customPath, "FROM scratch\n");

    const output = await imageInit();

    expect(output).toContain("agent Dockerfile already exists");
    expect(output).not.toContain("not found");
    expect(fs.readFileSync(customPath, "utf8")).toBe("FROM scratch\n");
  });

  test("reports a custom Dockerfile symlinked to a project file as already existing", async () => {
    writeCustomBuildConfig();
    const target = path.join(projectRoot, "Real.Dockerfile");
    fs.writeFileSync(target, "FROM scratch\n");
    fs.mkdirSync(path.join(projectRoot, "docker"));
    fs.symlinkSync(target, path.join(projectRoot, CUSTOM_DOCKERFILE));

    const output = await imageInit();

    expect(output).toContain("agent Dockerfile already exists");
    expect(output).not.toContain("not found");
  });

  test("creates the default Dockerfile once, then reports it and the build as already present", async () => {
    const first = await imageInit();
    const defaultDockerfile = path.join(projectRoot, ".runfree/image/Dockerfile");
    expect(fs.statSync(defaultDockerfile).isFile()).toBe(true);
    expect(first).not.toContain("already exists");
    expect(first).not.toContain("not found");

    const second = await imageInit();
    expect(second).toContain("agent Dockerfile already exists");
    expect(second).toContain("agent build already configured");
    expect(second).not.toContain("not found");
  });
});
