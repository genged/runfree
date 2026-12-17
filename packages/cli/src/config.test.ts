import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test } from "vitest";

import {
  defaultConfig,
  ensureProject,
  projectInfo,
  readConfig,
  readRawProjectConfig,
  resolveAgentCommand,
  resolveAgentResumeCommand,
} from "./config.ts";
import { CliError } from "./errors.ts";

let tmp: string;

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-config-tests-")));
});

afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

describe("runfree config", () => {
  test("rejects a symlinked .runfree root before reading config descendants", () => {
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-outside-config-"));
    try {
      fs.writeFileSync(path.join(outside, "runfree.json"), `${JSON.stringify({ version: 4 })}\n`);
      fs.symlinkSync(outside, path.join(tmp, ".runfree"), "dir");

      expect(() => readConfig(tmp)).toThrow("project .runfree root is not a normal directory: .runfree (symlink)");
    } finally {
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  test("rejects a dangling .runfree root symlink instead of treating config as absent", () => {
    fs.symlinkSync(path.join(tmp, "missing-runfree-target"), path.join(tmp, ".runfree"), "dir");

    expect(() => readConfig(tmp)).toThrow("project .runfree root is not a normal directory: .runfree (symlink)");
  });

  test("rejects a non-directory .runfree root before reading config descendants", () => {
    fs.writeFileSync(path.join(tmp, ".runfree"), "not a directory\n");

    expect(() => readConfig(tmp)).toThrow("project .runfree root is not a directory: .runfree (regular file)");
  });

  test("rejects a symlinked config file before parsing its external target", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"));
    const outside = path.join(tmp, "outside-runfree.json");
    fs.writeFileSync(outside, `${JSON.stringify({ version: 4 })}\n`);
    fs.symlinkSync(outside, path.join(tmp, ".runfree", "runfree.json"));

    expect(() => readConfig(tmp))
      .toThrow("refusing to write unsafe project-controlled path: .runfree/runfree.json");
  });

  test("rejects a hard-linked config file before parsing it", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"));
    const outside = path.join(tmp, "outside-runfree.json");
    fs.writeFileSync(outside, `${JSON.stringify({ version: 4 })}\n`);
    fs.linkSync(outside, path.join(tmp, ".runfree", "runfree.json"));

    expect(() => readConfig(tmp))
      .toThrow("refusing to write unsafe project-controlled path: .runfree/runfree.json");
  });

  test("default and existing project configs include Pi without a version bump", () => {
    expect(resolveAgentCommand(readConfig(tmp), "pi")).toBe("pi");

    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".runfree", "runfree.json"), `${JSON.stringify({
      version: 4,
      agents: {
        default: "claude",
        claude: { command: "claude --dangerously-skip-permissions" },
        codex: { command: "codex --dangerously-bypass-approvals-and-sandbox" },
      },
    }, null, 2)}\n`);

    const config = readConfig(tmp);

    expect(resolveAgentCommand(config, "pi")).toBe("pi");
    expect(config.version).toBe(4);
  });

  test("resolves former built-in defaults to the current managed command without changing custom commands", () => {
    const config = defaultConfig();
    config.agents.claude = { command: "claude --dangerously-skip-permissions" };
    config.agents.codex = { command: "codex --dangerously-bypass-approvals-and-sandbox" };

    expect(resolveAgentCommand(config, "claude"))
      .toBe("claude --dangerously-skip-permissions --add-dir /runfree/inbox");
    expect(resolveAgentCommand(config, "codex"))
      .toBe("codex -c check_for_update_on_startup=false --dangerously-bypass-approvals-and-sandbox");

    config.agents.claude = { command: "claude --model opus --dangerously-skip-permissions" };
    expect(resolveAgentCommand(config, "claude"))
      .toBe("claude --model opus --dangerously-skip-permissions");
  });

  test.each([
    ["an old config version", { version: 3, agents: { default: "claude" } }, "config version 3"],
    ["the legacy agent key", { version: 4, agent: { command: "claude" } }, "the removed legacy key agent"],
    ["the legacy paths key", { version: 4, paths: { networkPolicy: "policy.json" } }, "the removed legacy key paths"],
    ["legacy project keys", { version: 4, project: { mount: "read-only", name: "x" } }, "removed legacy keys project.mount"],
  ])("refuses %s with the init remedy instead of migrating", (_name, config, what) => {
    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".runfree", "runfree.json"), `${JSON.stringify(config, null, 2)}\n`);

    expect(() => readConfig(tmp)).toThrow(what);
    expect(() => readConfig(tmp)).toThrow("move .runfree aside and run `runfree init`");
  });

  test("ensureProject refuses a project inside Runfree's own state, config or data root (through a parent link too) before any write", () => {
    const env = { XDG_STATE_HOME: path.join(tmp, "xdg-state"), XDG_CONFIG_HOME: path.join(tmp, "xdg-config"), XDG_DATA_HOME: path.join(tmp, "xdg-data") };
    const caDir = path.join(env.XDG_STATE_HOME, "runfree", "projects", "abc", "proxy-ca");
    fs.mkdirSync(caDir, { recursive: true });
    fs.writeFileSync(path.join(caDir, "ca.key"), "key\n", { mode: 0o600 });
    // The project's path reaches <state>/proxy-ca through a link in a parent component.
    const elsewhere = path.join(tmp, "elsewhere");
    fs.mkdirSync(elsewhere);
    fs.symlinkSync(path.dirname(caDir), path.join(elsewhere, "link"), "dir");
    const linked = path.join(elsewhere, "link", "proxy-ca");
    const templatesDir = path.join(tmp, "templates");
    fs.mkdirSync(templatesDir);
    for (const project of [linked, path.join(env.XDG_CONFIG_HOME, "runfree", "p"), path.join(env.XDG_DATA_HOME, "runfree")]) {
      const before = fs.existsSync(project) ? fs.readdirSync(project) : undefined;
      expect(() => ensureProject(project, templatesDir, env), project).toThrow(/refusing to share the project .*inside Runfree's own folder/);
      expect(fs.existsSync(project) ? fs.readdirSync(project) : undefined, project).toEqual(before);
    }
    expect(fs.readdirSync(caDir)).toEqual(["ca.key"]);
    // A project beside the roots is fine (the check names only Runfree's own folders).
    fs.writeFileSync(path.join(templatesDir, "network-policy.json"), '{"version":2,"hosts":[]}\n');
    fs.writeFileSync(path.join(templatesDir, "runfree.json"), '{"version":4,"agents":{"default":"claude"}}\n');
    expect(() => ensureProject(path.join(tmp, "project"), templatesDir, env)).not.toThrow();
  });

  test("ensureProject refuses a pre-v4 config before any project write", () => {
    const runfreeDir = path.join(tmp, ".runfree");
    fs.mkdirSync(runfreeDir, { recursive: true });
    const configPath = path.join(runfreeDir, "runfree.json");
    const policyPath = path.join(runfreeDir, "network-policy.json");
    fs.writeFileSync(configPath, '{"version":3,"agents":{"default":"claude"}}\n');
    fs.writeFileSync(policyPath, '{"hosts":["example.com"]}\n');
    const templatesDir = path.join(tmp, "templates");
    fs.mkdirSync(templatesDir);
    fs.writeFileSync(path.join(templatesDir, "network-policy.json"), '{"version":2,"hosts":[]}\n');
    fs.writeFileSync(path.join(templatesDir, "runfree.json"), '{"version":4,"agents":{"default":"claude"}}\n');
    const configBefore = fs.readFileSync(configPath, "utf8");
    const policyBefore = fs.readFileSync(policyPath, "utf8");

    expect(() => ensureProject(tmp, templatesDir, { XDG_STATE_HOME: path.join(tmp, "state") })).toThrow("config version 3");

    expect(fs.readFileSync(configPath, "utf8")).toBe(configBefore);
    expect(fs.readFileSync(policyPath, "utf8")).toBe(policyBefore);
    expect(fs.existsSync(path.join(runfreeDir, ".gitignore"))).toBe(false);
  });

  test("rejects unsupported agent config keys", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".runfree", "runfree.json"), `${JSON.stringify({
      version: 4,
      agents: {
        default: "claude",
        claude: {
          command: "claude --dangerously-skip-permissions",
          env: {
            AWS_PROFILE: "host",
          },
        },
      },
    }, null, 2)}\n`);

    expect(() => readConfig(tmp)).toThrow("agents.claude.env is not supported; agent config only supports command");
  });

  test("accepts an explicit custom resume command without interpreting it", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".runfree", "runfree.json"), `${JSON.stringify({
      version: 4,
      agents: {
        default: "claude",
        claude: {
          command: "claude --model opus",
          resumeCommand: "claude --model opus --resume \"$RUNFREE_RESUME_SESSION\"",
        },
      },
    }, null, 2)}\n`);

    const config = readConfig(tmp);

    expect(resolveAgentResumeCommand(config, "claude")).toBe(
      "claude --model opus --resume \"$RUNFREE_RESUME_SESSION\"",
    );
  });

  test("accepts project.name without treating project config as legacy", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".runfree", "runfree.json"), `${JSON.stringify({
      version: 4,
      project: { name: "  Client / API  " },
      agents: {
        default: "claude",
        claude: { command: "claude --dangerously-skip-permissions" },
      },
    }, null, 2)}\n`);

    const project = projectInfo(tmp, { XDG_STATE_HOME: path.join(tmp, "state") });

    expect(project.config.project).toEqual({ name: "  Client / API  " });
  });

  test("readRawProjectConfig exposes unknown keys the typed config drops", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    const configPath = path.join(tmp, ".runfree", "runfree.json");
    fs.writeFileSync(configPath, `${JSON.stringify({
      version: 4,
      services: { node: { revision: 1 } },
    }, null, 2)}\n`);

    expect(readRawProjectConfig(tmp, configPath)).toEqual({
      version: 4,
      services: { node: { revision: 1 } },
    });
    expect((readConfig(tmp) as unknown as { services?: unknown }).services).toBeUndefined();
  });

  test("ensureProject leaves a legacy domains policy untouched", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    const policyPath = path.join(tmp, ".runfree", "network-policy.json");
    const legacy = `${JSON.stringify({ domains: ["api.github.com"], tokens: {} }, null, 2)}\n`;
    fs.writeFileSync(policyPath, legacy);

    const templatesDir = path.join(tmp, "templates");
    fs.mkdirSync(templatesDir);
    fs.writeFileSync(path.join(templatesDir, "network-policy.json"), `${JSON.stringify({ hosts: [], tokens: {} }, null, 2)}\n`);
    fs.writeFileSync(path.join(templatesDir, "runfree.json"), `${JSON.stringify({ version: 4, agents: { default: "claude" }, runtime: {} }, null, 2)}\n`);

    ensureProject(tmp, templatesDir, { XDG_STATE_HOME: path.join(tmp, "state") });
    expect(fs.readFileSync(policyPath, "utf8")).toBe(legacy);
  });

  test("initializes local .runfree gitignore entries for host-owned config and state", () => {
    const templatesDir = path.join(tmp, "templates");
    fs.mkdirSync(templatesDir);
    fs.writeFileSync(path.join(templatesDir, "network-policy.json"), `${JSON.stringify({ hosts: [], tokens: {} }, null, 2)}\n`);
    fs.writeFileSync(path.join(templatesDir, "runfree.json"), `${JSON.stringify({ version: 4, agents: { default: "claude" }, runtime: {} }, null, 2)}\n`);

    ensureProject(tmp, templatesDir, {
      XDG_STATE_HOME: path.join(tmp, "state"),
    });

    expect(fs.readFileSync(path.join(tmp, ".runfree", ".gitignore"), "utf8")).toBe([
      "state/",
      "config/tokens.json",
      "config/agent.env",
      "",
    ].join("\n"));
  });

  test("rejects blank project.name", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".runfree", "runfree.json"), `${JSON.stringify({
      version: 4,
      project: { name: "  " },
    }, null, 2)}\n`);

    expect(() => readConfig(tmp)).toThrow("project.name must be a non-empty string");
  });

  test("accepts dependency overlay runtime policy", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".runfree", "runfree.json"), `${JSON.stringify({
      version: 4,
      runtime: {
        dependencyOverlays: "off",
      },
    }, null, 2)}\n`);

    expect(readConfig(tmp).runtime.dependencyOverlays).toBe("off");
  });

  test("rejects unsupported dependency overlay runtime policy", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".runfree", "runfree.json"), `${JSON.stringify({
      version: 4,
      runtime: {
        dependencyOverlays: "required",
      },
    }, null, 2)}\n`);

    expect(() => readConfig(tmp)).toThrow("runtime.dependencyOverlays must be either \"auto\" or \"off\"");
  });

  test("validates the write-approval posture and hold window before any runtime startup", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    const writeRuntime = (runtime: Record<string, unknown>) => {
      fs.writeFileSync(path.join(tmp, ".runfree", "runfree.json"), `${JSON.stringify({ version: 4, runtime }, null, 2)}\n`);
    };

    writeRuntime({ writeApprovalHoldSeconds: 60 });
    expect(readConfig(tmp).runtime.writeApprovalHoldSeconds).toBe(60);

    for (const value of [4, 301, 12.5, "120"]) {
      writeRuntime({ writeApprovalHoldSeconds: value });
      expect(() => readConfig(tmp), String(value)).toThrow("runtime.writeApprovalHoldSeconds must be an integer between 5 and 300");
    }
  });

  test("rejects legacy write authority and unknown runtime keys in config v4", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    const writeRuntime = (runtime: Record<string, unknown>) => {
      fs.writeFileSync(path.join(tmp, ".runfree", "runfree.json"), `${JSON.stringify({ version: 4, runtime }, null, 2)}\n`);
    };

    writeRuntime({ writeApproval: "ask" });
    expect(() => readConfig(tmp)).toThrow("runtime.writeApproval is not supported by config version 4");

    writeRuntime({ unexpectedAuthority: true });
    expect(() => readConfig(tmp)).toThrow("runtime.unexpectedAuthority is not supported by config version 4");
  });

  test("new v4 projects do not create the inert legacy agent env file", () => {
    const templatesDir = path.join(tmp, "templates");
    fs.mkdirSync(templatesDir);
    fs.writeFileSync(path.join(templatesDir, "network-policy.json"), `${JSON.stringify({ version: 2, hosts: [] }, null, 2)}\n`);
    fs.writeFileSync(path.join(templatesDir, "runfree.json"), `${JSON.stringify({ version: 4, agents: { default: "claude" }, runtime: {} }, null, 2)}\n`);

    ensureProject(tmp, templatesDir, { XDG_STATE_HOME: path.join(tmp, "state") });

    expect(fs.existsSync(path.join(tmp, ".runfree", "config", "agent.env"))).toBe(false);
  });

  test("rejects host-owned token config paths that realpath into the project", () => {
    const projectRoot = path.join(tmp, "project");
    const projectOwnedConfig = path.join(projectRoot, "project-owned-config");
    const hostConfigLink = path.join(tmp, "host-config-link");
    fs.mkdirSync(projectOwnedConfig, { recursive: true });
    fs.symlinkSync(projectOwnedConfig, hostConfigLink, "dir");

    expect(() => ensureProject(projectRoot, path.join(tmp, "templates"), {
      XDG_CONFIG_HOME: hostConfigLink,
      XDG_STATE_HOME: path.join(tmp, "state"),
    })).toThrow("token source config path must be outside the project");
  });

  test("normalizes project agent build config", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".runfree", "runfree.json"), `${JSON.stringify({
      version: 4,
      runtime: {
        agent: {
          build: {
            dockerfile: ".runfree/Dockerfile",
            target: "runfree-agent",
            args: {
              EXAMPLE_VERSION: "1.2.3",
            },
          },
        },
      },
    }, null, 2)}\n`);

    const config = readConfig(tmp);

    expect(config.runtime.agent?.build).toEqual({
      context: ".",
      dockerfile: ".runfree/Dockerfile",
      target: "runfree-agent",
      args: {
        EXAMPLE_VERSION: "1.2.3",
      },
    });
  });

  test("rejects unsupported runtime agent image override", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".runfree", "runfree.json"), `${JSON.stringify({
      version: 4,
      runtime: {
        agent: {
          image: "example/custom-agent:latest",
        },
      },
    }, null, 2)}\n`);

    expect(() => readConfig(tmp)).toThrow(CliError);
    expect(() => readConfig(tmp)).toThrow("runtime.agent.image is not supported");
  });

  test("rejects reserved project agent build args", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".runfree", "runfree.json"), `${JSON.stringify({
      version: 4,
      runtime: {
        agent: {
          build: {
            dockerfile: ".runfree/Dockerfile",
            args: {
              RUNFREE_BASE_IMAGE: "other",
            },
          },
        },
      },
    }, null, 2)}\n`);

    expect(() => readConfig(tmp)).toThrow("reserved RUNFREE_ build arg");
  });

  test("rejects project agent build paths outside the project root", () => {
    fs.mkdirSync(path.join(tmp, ".runfree"), { recursive: true });
    fs.writeFileSync(path.join(tmp, ".runfree", "runfree.json"), `${JSON.stringify({
      version: 4,
      runtime: {
        agent: {
          build: {
            context: "..",
            dockerfile: ".runfree/Dockerfile",
          },
        },
      },
    }, null, 2)}\n`);

    expect(() => readConfig(tmp)).toThrow("runtime.agent.build.context must resolve inside the project root");
  });
});
