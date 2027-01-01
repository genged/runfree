import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test } from "vitest";

let tmp: string;
let helper: string;
let home: string;
let recordPath: string;
const SERVERS = { mcpServers: { docs: { type: "http", url: "https://docs.example.com/mcp" }, other: { type: "http", url: "https://other.example.com/mcp" } } };

// Stands in for each launcher: records what the helper gave it.
const LAUNCHER = `#!/usr/bin/env node
const fs = require("node:fs");
const home = process.env.HOME;
const read = (file) => { try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return null; } };
fs.writeFileSync(home + "/.claude/login-marker", "stored");
fs.writeFileSync(process.env.RUNFREE_TEST_RECORD, JSON.stringify({
  argv: process.argv.slice(2), browser: process.env.BROWSER, home, cwd: process.cwd(),
  config: read(home + "/.claude.json"), tty: process.stdin.isTTY === true && process.stdout.isTTY === true,
}));
process.exit(Number(process.env.RUNFREE_TEST_EXIT_STATUS || 0));
`;

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-mcp-login-")));
  home = path.join(tmp, "home");
  fs.mkdirSync(path.join(home, ".claude"), { recursive: true });
  helper = path.join(tmp, "mcp-login");
  fs.copyFileSync(path.resolve("packages/agent-runtime/agent/mcp-login.sh"), helper);
  fs.chmodSync(helper, 0o755);
  for (const agent of ["claude", "codex"]) fs.writeFileSync(path.join(tmp, agent), LAUNCHER, { mode: 0o755 });
  fs.writeFileSync(path.join(tmp, "claude.json"), JSON.stringify(SERVERS));
  recordPath = path.join(tmp, "record.json");
});

afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

function run(args: string[], exitStatus = 0, extraEnv: Record<string, string> = {}) {
  return childProcess.spawnSync(helper, args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    env: {
      ...process.env,
      HOME: home,
      TMPDIR: tmp,
      BROWSER: "/home/agent/.local/bin/chromium",
      RUNFREE_CLAUDE_MCP_CONFIG: path.join(tmp, "claude.json"),
      RUNFREE_TEST_RECORD: recordPath,
      RUNFREE_TEST_EXIT_STATUS: String(exitStatus),
      ...extraEnv,
    },
  });
}

const record = () => JSON.parse(fs.readFileSync(recordPath, "utf8")) as Record<string, unknown>;

describe("mcp-login helper", () => {
  test("codex: runs its own login, and never in the image's browser", () => {
    const result = run(["codex", "docs"]);
    expect(result.status, result.stderr).toBe(0);
    expect(record()).toMatchObject({ argv: ["mcp", "login", "docs"], browser: "/bin/true", home });
  });

  test("codex: the real launcher keeps the helper's BROWSER, so Codex finds no browser in the image", () => {
    fs.copyFileSync(path.resolve("packages/agent-runtime/agent/codex-runfree.sh"), path.join(tmp, "codex"));
    fs.chmodSync(path.join(tmp, "codex"), 0o755);
    fs.writeFileSync(path.join(tmp, "codex-real"), LAUNCHER, { mode: 0o755 });
    const portFile = path.join(tmp, "callback-port");
    fs.writeFileSync(portFile, "47612\n");
    const result = run(["codex", "docs"], 0, { RUNFREE_MCP_OAUTH_CALLBACK_PORT_FILE: portFile });
    expect(result.status, result.stderr).toBe(0);
    expect(record()).toMatchObject({ argv: ["-c", "mcp_oauth_callback_port=47612", "mcp", "login", "docs"], browser: "/bin/true" });
  });

  // The helper runs only in the Linux image; `script` takes other flags on macOS.
  test.runIf(process.platform === "linux")("claude: gets a terminal and a throwaway home with only the approved server", () => {
    fs.writeFileSync(path.join(home, ".claude.json"), "{}");
    const result = run(["claude", "docs"]);
    expect(result.status, result.stderr).toBe(0);
    const seen = record();
    expect(seen).toMatchObject({
      argv: ["mcp", "login", "docs"],
      browser: "/bin/true",
      config: { mcpServers: { docs: SERVERS.mcpServers.docs } },
      tty: true,
    });
    expect(Object.keys((seen.config as typeof SERVERS).mcpServers)).toEqual(["docs"]);
    expect(seen.home).not.toBe(home);
    expect(seen.cwd).toBe(seen.home);
    // The login is stored in the real state; the shared config is untouched.
    expect(fs.readFileSync(path.join(home, ".claude", "login-marker"), "utf8")).toBe("stored");
    expect(fs.readFileSync(path.join(home, ".claude.json"), "utf8")).toBe("{}");
  });

  test.runIf(process.platform === "linux")("a failed login keeps its exit status", () => {
    expect(run(["claude", "docs"], 7).status).toBe(7);
    expect(run(["codex", "docs"], 7).status).toBe(7);
  });

  test.each([
    [["claude", "missing"], 65],
    [["claude", "--no-browser"], 64],
    [["codex", "-c"], 64],
    [["codex", ""], 64],
    [["pi", "docs"], 64],
    [["codex"], 64],
  ])("refuses %j before any agent runs", (args, status) => {
    expect(run(args).status).toBe(status);
    expect(fs.existsSync(recordPath)).toBe(false);
  });
});
