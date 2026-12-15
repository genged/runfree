import path from "node:path";

import { describe, expect, test } from "vitest";

import {
  BUILTIN_AGENT_DESCRIPTORS,
  MCP_AGENT_IDS,
  agentChoiceLabel,
  agentStateEnvironment,
  agentStateHostPath,
  composeAgentEnvironment,
  composeAgentStateMounts,
  defaultBuiltinAgentCommands,
  validateBuiltinAgentDescriptors,
  type BuiltinAgentDescriptor,
} from "./agents.ts";

const [claudeDescriptor] = BUILTIN_AGENT_DESCRIPTORS;

function cloneDescriptor(overrides: Partial<BuiltinAgentDescriptor>): BuiltinAgentDescriptor {
  if (!claudeDescriptor) throw new Error("missing Claude descriptor");
  return {
    ...claudeDescriptor,
    stateMounts: claudeDescriptor.stateMounts.map((mount) => ({
      ...mount,
      bootstrap: { ...mount.bootstrap },
    })),
    ...overrides,
  };
}

describe("built-in agent descriptors", () => {
  test("defines the current built-in commands as trusted descriptors", () => {
    expect(defaultBuiltinAgentCommands()).toEqual({
      claude: { command: "claude --dangerously-skip-permissions --add-dir /runfree/inbox" },
      codex: {
        command: "codex -c check_for_update_on_startup=false --dangerously-bypass-approvals-and-sandbox",
      },
      pi: { command: "pi" },
      antigravity: { command: "agy --dangerously-skip-permissions" },
    });
    expect(BUILTIN_AGENT_DESCRIPTORS.map((descriptor) => descriptor.id)).toEqual(["claude", "codex", "pi", "antigravity"]);
    expect(BUILTIN_AGENT_DESCRIPTORS.map((descriptor) => descriptor.directLaunch)).toEqual([
      {
        path: "/usr/local/bin/claude",
        args: ["--dangerously-skip-permissions", "--add-dir", "/runfree/inbox"],
      },
      {
        path: "/usr/local/bin/codex",
        args: ["-c", "check_for_update_on_startup=false", "--dangerously-bypass-approvals-and-sandbox"],
      },
      { path: "/usr/local/bin/pi", args: [] },
      { path: "/usr/local/bin/agy", args: ["--dangerously-skip-permissions"] },
    ]);
    expect(BUILTIN_AGENT_DESCRIPTORS.map((descriptor) => descriptor.label)).toEqual(["Claude Code", "Codex CLI", "Pi", "Antigravity CLI"]);
    expect(MCP_AGENT_IDS).toEqual(["claude", "codex"]);
    expect(BUILTIN_AGENT_DESCRIPTORS.map((descriptor) => agentChoiceLabel(descriptor.id)))
      .toEqual(["Claude Code (claude)", "Codex CLI (codex)", "Pi (pi)", "Antigravity CLI (antigravity)"]);
    expect(agentChoiceLabel("custom-agent")).toBe("custom-agent");
    expect(BUILTIN_AGENT_DESCRIPTORS.map((descriptor) => descriptor.requiredServices)).toEqual([
      ["agent-claude"],
      ["agent-codex"],
      ["agent-pi"],
      ["agent-antigravity"],
    ]);
  });

  test("derives state host paths and compose inputs from descriptors", () => {
    const project = { paths: { stateDir: path.join("/tmp", "runfree-state") } };

    expect(agentStateHostPath(project, BUILTIN_AGENT_DESCRIPTORS[0].stateMounts[0]))
      .toBe(path.join("/tmp", "runfree-state", "claude"));
    expect(agentStateEnvironment(project)).toEqual({
      RUNFREE_AGENT_STATE_CLAUDE_CONFIG_DIR: path.join("/tmp", "runfree-state", "claude"),
      RUNFREE_AGENT_STATE_CLAUDE_CONFIG_JSON: path.join("/tmp", "runfree-state", "claude-json", "claude.json"),
      RUNFREE_AGENT_STATE_CODEX_HOME: path.join("/tmp", "runfree-state", "codex"),
      RUNFREE_AGENT_STATE_PI_AGENT_DIR: path.join("/tmp", "runfree-state", "pi"),
      RUNFREE_AGENT_STATE_ANTIGRAVITY_GEMINI_DIR: path.join("/tmp", "runfree-state", "antigravity-gemini"),
      RUNFREE_AGENT_STATE_ANTIGRAVITY_CONFIG_DIR: path.join("/tmp", "runfree-state", "antigravity-config"),
    });
    expect(composeAgentStateMounts()).toEqual([
      {
        sourceEnv: "RUNFREE_AGENT_STATE_CLAUDE_CONFIG_DIR",
        target: "/home/agent/.claude",
      },
      {
        sourceEnv: "RUNFREE_AGENT_STATE_CLAUDE_CONFIG_JSON",
        target: "/home/agent/.claude.json",
      },
      {
        sourceEnv: "RUNFREE_AGENT_STATE_CODEX_HOME",
        target: "/home/agent/.codex",
      },
      {
        sourceEnv: "RUNFREE_AGENT_STATE_PI_AGENT_DIR",
        target: "/home/agent/.pi/agent",
      },
      {
        sourceEnv: "RUNFREE_AGENT_STATE_ANTIGRAVITY_GEMINI_DIR",
        target: "/home/agent/.gemini",
      },
      {
        sourceEnv: "RUNFREE_AGENT_STATE_ANTIGRAVITY_CONFIG_DIR",
        target: "/home/agent/.config/antigravity",
      },
    ]);
    expect(composeAgentEnvironment()).toEqual({
      AGY_CLI_DISABLE_AUTO_UPDATE: "true",
      AGY_CLI_FORCE_FILE_TOKEN_STORAGE: "1",
      CODEX_CA_CERTIFICATE: "/etc/proxy-ca/proxy-ca.crt",
      CODEX_HOME: "/home/agent/.codex",
      DISABLE_AUTOUPDATER: "1",
      PI_CODING_AGENT_DIR: "/home/agent/.pi/agent",
      PI_SKIP_VERSION_CHECK: "1",
      PI_TELEMETRY: "0",
    });
  });

  test("rejects unsafe descriptor definitions", () => {
    expect(() => validateBuiltinAgentDescriptors([
      cloneDescriptor({ id: "Bad" }),
    ])).toThrow("invalid built-in agent id");
    expect(() => validateBuiltinAgentDescriptors([
      cloneDescriptor({ stateMounts: [{ ...claudeDescriptor.stateMounts[0], hostSubdir: "/host/.claude" }] }),
    ])).toThrow("hostSubdir must be relative");
    expect(() => validateBuiltinAgentDescriptors([
      cloneDescriptor({ stateMounts: [{ ...claudeDescriptor.stateMounts[0], containerPath: "/workspace/.claude" }] }),
    ])).toThrow("containerPath must be under /home/agent");
    expect(() => validateBuiltinAgentDescriptors([
      cloneDescriptor({ env: { RUNFREE_SECRET: "/tmp/nope" } }),
    ])).toThrow("uses reserved RUNFREE_ env");
    expect(() => validateBuiltinAgentDescriptors([
      cloneDescriptor({ directLaunch: { path: "/bin/claude", args: [] } }),
    ])).toThrow("direct launch must use bounded canonical argv");
    expect(() => validateBuiltinAgentDescriptors([
      cloneDescriptor({ directLaunch: { path: "/usr/local/bin/claude", args: ["--different"] } }),
    ])).toThrow("direct launch must match its default command");
    expect(() => validateBuiltinAgentDescriptors([
      cloneDescriptor({
        stateMounts: [
          claudeDescriptor.stateMounts[0],
          { ...claudeDescriptor.stateMounts[0] },
        ],
      }),
    ])).toThrow("duplicate agent state env");
    // Host-chosen conversation id (spec `2026-10-04-same-terminal-session-
    // resume-design.md` section 2): the flag that carries it into a fresh
    // launch is fixed at "--session-id", and it must never appear in resume
    // or picker argv.
    expect(() => validateBuiltinAgentDescriptors([
      cloneDescriptor({
        launchConversationIdFlag: "--session" as unknown as BuiltinAgentDescriptor["launchConversationIdFlag"],
      }),
    ])).toThrow("launch conversation id flag must be --session-id");
    expect(() => validateBuiltinAgentDescriptors([
      cloneDescriptor({ resume: { pickerArgv: ["claude", "--session-id", "x"] } }),
    ])).toThrow("resume argv must not carry --session-id");
    expect(() => validateBuiltinAgentDescriptors([
      cloneDescriptor({ resume: { pickerArgv: ["claude", "--resume"], pickerWarning: "two\nlines" } }),
    ])).toThrow("resume picker warning must be one non-empty line next to a picker argv");
    expect(() => validateBuiltinAgentDescriptors([
      cloneDescriptor({ resume: { exactArgvPrefix: ["claude", "--resume"], pickerWarning: "no picker" } }),
    ])).toThrow("resume picker warning must be one non-empty line next to a picker argv");
  });

  // Headless-run spec §3.1 table: the headless argv lives on the descriptor.
  test("carries each agent's headless argv and output format on the descriptor", () => {
    expect(BUILTIN_AGENT_DESCRIPTORS.map((descriptor) => [descriptor.id, descriptor.headless])).toEqual([
      ["claude", { args: ["-p", "--output-format", "stream-json", "--verbose"], outputFormat: "claude-stream-json" }],
      ["codex", { args: ["exec", "--json", "-"], outputFormat: "codex-exec-json" }],
      ["pi", { args: ["--mode", "json", "-p"], outputFormat: "pi-json" }],
      // No contract-gated headless argv yet, so no `runfree run antigravity`.
      ["antigravity", undefined],
    ]);
  });

  test.each([
    [["-p", ""], "headless argv"],
    [["-p", "a\nb"], "headless argv"],
    [["-p", "a\u0007"], "headless argv"],
    [[], "headless argv"],
    [["--session-id"], "headless argv must not carry --session-id"],
  ])("rejects unsafe headless argv %j", (args, message) => {
    expect(() => validateBuiltinAgentDescriptors([
      cloneDescriptor({ headless: { args, outputFormat: "claude-stream-json" } }),
    ])).toThrow(message);
  });

  test("rejects an unknown headless output format", () => {
    expect(() => validateBuiltinAgentDescriptors([
      cloneDescriptor({
        headless: { args: ["-p"], outputFormat: "text" as unknown as "claude-stream-json" },
      }),
    ])).toThrow("headless output format");
  });
});
