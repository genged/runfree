import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, test, vi } from "vitest";

const { disposeLaunchHandoff } = vi.hoisted(() => ({ disposeLaunchHandoff: vi.fn() }));

vi.mock("./prepared-runtime.ts", () => ({
  preparedRuntimeContext: (prepared: { context: unknown }) => prepared.context,
  disposeLaunchHandoff,
}));

import { projectInfo } from "../config.ts";
import { mcpApprovalPath, mcpInventory, saveMcpApproval } from "./mcp.ts";
import { mcpAuthRuntime } from "./mcp-auth.ts";
import type { SessionMcpLoginLaunchInput } from "./session-public-launch.ts";
import type { RuntimeContext, RuntimeIO } from "./types.ts";

const tempDirs: string[] = [];

afterEach(() => {
  vi.restoreAllMocks();
  disposeLaunchHandoff.mockReset();
  for (const dir of tempDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function tempContext(configToml: string): RuntimeContext {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-mcp-auth-"));
  tempDirs.push(tmp);
  const projectRoot = path.join(tmp, "project");
  const home = path.join(tmp, "home");
  const codexHome = path.join(home, ".codex");
  fs.mkdirSync(codexHome, { recursive: true });
  fs.mkdirSync(projectRoot, { recursive: true });
  fs.writeFileSync(path.join(codexHome, "config.toml"), configToml);
  const env = {
    HOME: home,
    CODEX_HOME: codexHome,
    XDG_CONFIG_HOME: path.join(tmp, "config"),
    XDG_STATE_HOME: path.join(tmp, "state"),
  };
  const project = projectInfo(projectRoot, env);
  expect(project.paths.stateDir).toContain(tmp);
  return {
    projectRoot,
    project,
    runtimeRoot: path.join(tmp, "runtime"),
    env,
  };
}

function fakeIo(): RuntimeIO {
  return {
    admin: vi.fn(async () => 0),
    capture: vi.fn((_command: string, args: string[]) => {
      if (args[0] === "container" && args[1] === "inspect") {
        return {
          status: 1,
          stdout: "",
          stderr: `Error response from daemon: No such container: ${args[2]}`,
        };
      }
      if (args[0] === "network" && args[1] === "inspect") {
        return {
          status: 1,
          stdout: "",
          stderr: `Error response from daemon: network ${args[2]} not found`,
        };
      }
      return { status: 0, stdout: "", stderr: "" };
    }),
    commandExists: vi.fn(() => true),
    confirm: vi.fn(() => false),
    run: vi.fn(() => 0),
  };
}

function writeProjectCodexServer(context: RuntimeContext, server = "repo_tools", url = "https://repo-tools.example.com/mcp"): void {
  fs.mkdirSync(path.join(context.projectRoot, ".codex"), { recursive: true });
  fs.writeFileSync(path.join(context.projectRoot, ".codex", "config.toml"), [
    `[mcp_servers.${server}]`,
    `url = ${JSON.stringify(url)}`,
    "",
  ].join("\n"));
}

function approveProjectServer(context: RuntimeContext, server = "repo_tools"): void {
  const inventory = mcpInventory({
    approvalPath: mcpApprovalPath(context.project.paths.stateDir),
    env: context.env ?? process.env,
    projectRoot: context.projectRoot,
  });
  const entry = inventory.entries.find((candidate) =>
    candidate.agent === "codex" && candidate.source === "project" && candidate.name === server);
  if (!entry) throw new Error(`missing project MCP server: ${server}`);
  saveMcpApproval(context.projectRoot, mcpApprovalPath(context.project.paths.stateDir), entry);
}

const SIGN_IN = "https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A47101%2Fcallback";

/** A login session that prints the sign-in URL and succeeds. */
function loginLaunch() {
  return vi.fn(async (input: SessionMcpLoginLaunchInput) => {
    input.onOutput(Buffer.from(`${SIGN_IN}\n`));
    return { status: 0, cancelled: false };
  });
}

describe("MCP auth runtime", () => {
  test("refuses a server name the agent would read as an option, before runtime startup", async () => {
    const context = tempContext([
      "[mcp_servers.--no-browser]",
      'url = "https://mcp.example.com/mcp"',
      "",
    ].join("\n"));
    const start = vi.fn();

    await expect(mcpAuthRuntime({ agent: "codex", server: "--no-browser" }, context, fakeIo(), { start })).rejects.toThrow(
      "would read this name as an option",
    );
    expect(start).not.toHaveBeenCalled();
  });

  test("rejects static-header targets before runtime startup", async () => {
    const context = tempContext([
      "[mcp_servers.static_mcp]",
      'url = "https://static.example.com/mcp"',
      'bearer_token_env_var = "STATIC_MCP_TOKEN"',
      "",
    ].join("\n"));
    const start = vi.fn();

    await expect(mcpAuthRuntime({ agent: "codex", server: "static_mcp" }, context, fakeIo(), { start })).rejects.toThrow(
      "static-header MCP server codex static_mcp uses a credential source, not OAuth login",
    );
    expect(start).not.toHaveBeenCalled();
  });

  test("rejects a loopback HTTP target before runtime startup", async () => {
    const context = tempContext([
      "[mcp_servers.astro]",
      'url = "http://127.0.0.1:8089/mcp"',
      "",
    ].join("\n"));
    const start = vi.fn();

    await expect(mcpAuthRuntime({ agent: "codex", server: "astro" }, context, fakeIo(), { start })).rejects.toThrow(
      "no OAuth login is available for loopback MCP server codex astro",
    );
    expect(start).not.toHaveBeenCalled();
  });

  test("rejects unapproved project targets before runtime startup", async () => {
    const context = tempContext("");
    writeProjectCodexServer(context);
    const start = vi.fn();

    await expect(mcpAuthRuntime({ agent: "codex", server: "repo_tools", source: "project" }, context, fakeIo(), { start })).rejects.toThrow(
      "project MCP server must be approved before auth: runfree mcp enable codex repo_tools --source project",
    );
    expect(start).not.toHaveBeenCalled();
  });

  test("auth starts only for currently approved project targets", async () => {
    const context = tempContext("");
    writeProjectCodexServer(context);
    approveProjectServer(context);
    const io = fakeIo();
    const preparedRuntime = Object.freeze({ version: 1, context }) as never;
    const start = vi.fn(async () => ({
      kind: "ready" as const,
      preparedRuntime,
      fastPath: true,
      status: 0 as const,
      tokenResolutionReceipts: [],
    }));
    const launch = loginLaunch();
    const log = vi.spyOn(console, "log").mockImplementation(() => {});

    await expect(mcpAuthRuntime({ agent: "codex", server: "repo_tools", source: "project" }, context, io, {
      launch,
      start,
    })).resolves.toBe(0);

    expect(start).toHaveBeenCalled();
    expect(launch).toHaveBeenCalledWith(expect.objectContaining({ preparedRuntime, io, agentName: "codex", server: "repo_tools" }));
    expect(log).toHaveBeenCalledWith(expect.stringContaining(`Sign in to repo_tools at auth.example.com:\n\n${SIGN_IN}\n`));
  });

  test("rejects changed project targets before runtime startup", async () => {
    const context = tempContext("");
    writeProjectCodexServer(context, "repo_tools", "https://repo-tools.example.com/mcp");
    approveProjectServer(context);
    writeProjectCodexServer(context, "repo_tools", "https://changed.example.com/mcp");
    const start = vi.fn();

    await expect(mcpAuthRuntime({ agent: "codex", server: "repo_tools", source: "project" }, context, fakeIo(), { start })).rejects.toThrow(
      "project MCP server must be approved before auth: runfree mcp enable codex repo_tools --source project",
    );
    expect(start).not.toHaveBeenCalled();
  });

  test("rejects a Codex Desktop built-in before runtime startup", async () => {
    const context = tempContext([
      "[mcp_servers.node_repl]",
      'command = "/Applications/Codex.app/Contents/Resources/node_repl"',
      "",
    ].join("\n"));
    const start = vi.fn();

    await expect(mcpAuthRuntime({ agent: "codex", server: "node_repl" }, context, fakeIo(), { start })).rejects.toThrow(
      "cannot authenticate MCP server codex node_repl: Codex Desktop built-in; not used in Runfree",
    );
    expect(start).not.toHaveBeenCalled();
  });

  test("asks for the launch handoff and releases it when the launch fails", async () => {
    const context = tempContext([
      "[mcp_servers.posthog]",
      'url = "https://mcp.posthog.com/mcp"',
      "",
    ].join("\n"));
    const preparedRuntime = Object.freeze({ version: 1, context }) as never;
    const start = vi.fn(async () => ({
      kind: "ready" as const,
      preparedRuntime,
      fastPath: true,
      status: 0 as const,
      tokenResolutionReceipts: [],
      credentialFreshness: "receipt-gated" as const,
    }));
    const watcherStop = vi.fn();
    const startTokenAutoRefresh = vi.fn(() => ({ stop: watcherStop }));
    const launch = vi.fn(async () => {
      expect(disposeLaunchHandoff).not.toHaveBeenCalled();
      throw new Error("launch failed");
    });
    vi.spyOn(console, "log").mockImplementation(() => {});

    await expect(mcpAuthRuntime({ agent: "codex", server: "posthog" }, context, { ...fakeIo(), startTokenAutoRefresh }, {
      launch,
      start,
    })).rejects.toThrow("launch failed");

    expect(start).toHaveBeenCalledWith(context, expect.anything(), false, expect.objectContaining({ launch: true, launchHandoff: true }));
    // A receipt-gated preparation skipped source reads, so the watcher's first
    // pass must sync source truth.
    expect(startTokenAutoRefresh).toHaveBeenCalledWith(context, [], { initialSourceTruth: true });
    expect(watcherStop).toHaveBeenCalledTimes(1);
    expect(disposeLaunchHandoff).toHaveBeenCalledTimes(1);
    expect(disposeLaunchHandoff).toHaveBeenCalledWith(preparedRuntime);
  });

  test("starts validated runtime and runs the login for public HTTP targets", async () => {
    const context = tempContext([
      "[mcp_servers.posthog]",
      'url = "https://mcp.posthog.com/mcp"',
      "",
    ].join("\n"));
    const io = fakeIo();
    const preparedRuntime = Object.freeze({ version: 1, context }) as never;
    const start = vi.fn(async () => ({
      kind: "ready" as const,
      preparedRuntime,
      fastPath: true,
      status: 0 as const,
      tokenResolutionReceipts: [],
    }));
    const launch = loginLaunch();
    const log = vi.spyOn(console, "log").mockImplementation(() => {});

    await expect(mcpAuthRuntime({ agent: "codex", server: "posthog" }, context, io, {
      launch,
      start,
    })).resolves.toBe(0);

    expect(start).toHaveBeenCalled();
    expect(launch).toHaveBeenCalledWith(expect.objectContaining({ preparedRuntime, io, agentName: "codex", server: "posthog" }));
    expect(log).toHaveBeenCalledWith(expect.stringContaining("Sign in to posthog at auth.example.com:"));
  });
});
