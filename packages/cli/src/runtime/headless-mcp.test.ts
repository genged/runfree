import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

const control = vi.hoisted(() => ({ tokens: {} as Record<string, unknown> }));
vi.mock("../control/effective.ts", async (original) => ({
  ...await original<typeof import("../control/effective.ts")>(),
  readActiveEffectiveControl: () => ({ policy: { tokens: control.tokens } }),
}));

import { projectInfo } from "../config.ts";
import {
  assertHeadlessMcpSelectionCurrent,
  headlessMcpArgs,
  HeadlessMcpSelectionError,
  omittedMcpServers,
  parseMcpSelection,
  resolveHeadlessMcpSelection,
} from "./headless-mcp.ts";
import { deleteInboxPrompt } from "./headless-prompt.ts";
import type { RuntimeContext } from "./types.ts";

const RUN_ID = "run-20270101T120000Z-0a1b2c3d";
let tmp: string;
let context: RuntimeContext;
let inboxDir: string;

beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-headless-mcp-"));
  control.tokens = {};
  const projectRoot = path.join(tmp, "project");
  const home = path.join(tmp, "home");
  fs.mkdirSync(path.join(home, ".codex"), { recursive: true });
  fs.mkdirSync(projectRoot, { recursive: true });
  const bearer = { Authorization: "Bearer ${DOCS_TOKEN}" };
  fs.writeFileSync(path.join(home, ".claude.json"), JSON.stringify({
    mcpServers: {
      docs: { type: "http", url: "https://docs.example.com/mcp", headers: bearer },
      linear: { type: "http", url: "https://linear.example.com/mcp" },
      files: { command: "node", args: ["server.js"] },
    },
  }));
  fs.writeFileSync(path.join(projectRoot, ".mcp.json"), JSON.stringify({
    mcpServers: { wiki: { type: "http", url: "https://wiki.example.com/mcp" } },
  }));
  fs.writeFileSync(path.join(home, ".codex", "config.toml"), [
    "[mcp_servers.docs]", 'url = "https://docs.example.com/mcp"', 'bearer_token_env_var = "DOCS_TOKEN"', "",
  ].join("\n"));
  const env = { HOME: home, CODEX_HOME: path.join(home, ".codex"), XDG_CONFIG_HOME: path.join(tmp, "config"), XDG_STATE_HOME: path.join(tmp, "state") };
  const project = projectInfo(projectRoot, env);
  context = { projectRoot, project, runtimeRoot: path.join(tmp, "runtime"), env };
  inboxDir = project.paths.inboxDir;
  fs.mkdirSync(path.dirname(project.paths.claudeMcpConfigPath), { recursive: true });
  fs.mkdirSync(project.paths.codexDir, { recursive: true });
  fs.mkdirSync(path.dirname(inboxDir), { recursive: true });
});

afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

test("--mcp takes names or comma lists, sorted and unique, and refuses an empty name", () => {
  expect(parseMcpSelection(["linear, docs", "docs"])).toEqual(["docs", "linear"]);
  expect(() => parseMcpSelection(["docs,"])).toThrow("--mcp needs an MCP server name");
  expect(() => parseMcpSelection([Array.from({ length: 17 }, (_, index) => `s${index}`).join(",")])).toThrow("at most 16");
});

describe("the selection", () => {
  test("names only remote servers to the proxy; a local one has no id", () => {
    expect(resolveHeadlessMcpSelection(context, "claude", ["files", "linear"])).toEqual({
      names: ["files", "linear"], serverIds: ["claude:user:linear"], credentials: [],
    });
    expect(resolveHeadlessMcpSelection(context, "claude", [])).toEqual({ names: [], serverIds: [], credentials: [] });
    expect(omittedMcpServers(context, "claude", ["linear"])).toEqual(["docs", "files"]);
  });

  test("brings the server's token, also when the other agent's server or a wider credential supplies it", () => {
    expect(resolveHeadlessMcpSelection(context, "codex", ["docs"]).credentials).toEqual(["mcp-claude-docs-auth", "mcp-codex-docs-auth"]);
    control.tokens = {
      wide: { credentials: [{ host: "docs.example.com", header: "Authorization", scheme: "bearer" }] },
      elsewhere: { credentials: [{ host: "docs.example.com", header: "Authorization", scheme: "bearer", pathPrefix: "/other" }] },
      git: { credentials: [{ host: "docs.example.com", header: "Authorization", scheme: "bearer", protocol: "git-http" }] },
    };
    const { credentials } = resolveHeadlessMcpSelection(context, "codex", ["docs"]);
    expect(credentials).toEqual(["mcp-claude-docs-auth", "mcp-codex-docs-auth", "wide"]);
  });

  test("an unknown name, another agent's server, and an unapproved project server refuse the run", () => {
    expect(() => resolveHeadlessMcpSelection(context, "claude", ["nope"])).toThrow(HeadlessMcpSelectionError);
    expect(() => resolveHeadlessMcpSelection(context, "claude", ["nope"])).toThrow("claude MCP servers: docs, files, linear");
    expect(() => resolveHeadlessMcpSelection(context, "codex", ["linear"])).toThrow("codex has no such MCP server");
    expect(() => resolveHeadlessMcpSelection(context, "claude", ["wiki"])).toThrow(/requires approval; run runfree mcp enable/);
  });

  test("a token that moved while the run started refuses it; the next run resolves the new one", () => {
    const selection = resolveHeadlessMcpSelection(context, "claude", ["docs"]);
    expect(() => assertHeadlessMcpSelectionCurrent(context, "claude", selection, selection.credentials)).not.toThrow();
    control.tokens = { wide: { credentials: [{ host: "docs.example.com", header: "Authorization", scheme: "bearer" }] } };
    expect(() => assertHeadlessMcpSelectionCurrent(context, "claude", selection, selection.credentials)).toThrow("start the run again");
    const next = resolveHeadlessMcpSelection(context, "claude", ["docs"]);
    expect(() => assertHeadlessMcpSelectionCurrent(context, "claude", next, next.credentials)).not.toThrow();
  });
});

describe("the agent's own list", () => {
  test("Claude gets a run file with only the selected servers, and the run's cleanup removes it", () => {
    fs.writeFileSync(context.project.paths.claudeMcpConfigPath, JSON.stringify({ mcpServers: { docs: { url: "a" }, linear: { url: "b" } } }));
    const args = headlessMcpArgs(context, "claude", ["linear"], { inboxDir, runId: RUN_ID });
    expect(args).toEqual(["--mcp-config", `/runfree/inbox/${RUN_ID}.mcp.json`, "--strict-mcp-config"]);
    const file = path.join(inboxDir, `${RUN_ID}.mcp.json`);
    expect(JSON.parse(fs.readFileSync(file, "utf8"))).toEqual({ mcpServers: { linear: { url: "b" } } });
    expect(fs.statSync(file).mode & 0o777).toBe(0o600);
    // Never over an existing entry, a planted link included.
    expect(() => headlessMcpArgs(context, "claude", [], { inboxDir, runId: RUN_ID })).toThrow("EEXIST");
    deleteInboxPrompt(inboxDir, RUN_ID);
    expect(fs.existsSync(file)).toBe(false);
  });

  test("Codex switches off every other server its own config holds, whatever the name", () => {
    const config = path.join(context.project.paths.codexDir, "config.toml");
    const run = { inboxDir, runId: RUN_ID };
    expect(headlessMcpArgs(context, "codex", [], run)).toEqual([]);
    const text = '[mcp_servers.docs]\nurl = "a"\n[mcp_servers."two.x"]\ncommand = "b"\n[mcp_servers."my server"]\ncommand = "c"\n';
    fs.writeFileSync(config, text);
    expect(headlessMcpArgs(context, "codex", ["docs"], run)).toEqual(["-c", 'mcp_servers={"my server"={enabled=false},"two.x"={enabled=false}}']);
    expect(fs.readFileSync(config, "utf8")).toBe(text);
    fs.writeFileSync(config, "not [ toml");
    expect(() => headlessMcpArgs(context, "codex", [], run)).toThrow(HeadlessMcpSelectionError);
    fs.rmSync(config);
    fs.symlinkSync("/etc/passwd", config);
    expect(() => headlessMcpArgs(context, "codex", [], run)).toThrow(HeadlessMcpSelectionError);
  });

  test("Pi has no MCP servers", () => {
    expect(headlessMcpArgs(context, "pi", [], { inboxDir, runId: RUN_ID })).toEqual([]);
  });
});
