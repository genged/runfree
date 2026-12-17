// Claude's ~/.claude.json in its own folder (claude-json.ts; FILE-1, FILE-3,
// VM-AG-5a). In the VM the folder is a read-write share, so guest root can
// swap the file for a link, a hard link or a FIFO at any time. Every host
// access refuses those before a byte is read or written; the next launch
// moves the entry aside and starts a fresh file (reclaim).

import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test } from "vitest";

import {
  CLAUDE_JSON_ASIDE_DIR,
  CLAUDE_JSON_MAX_BYTES,
  claudeJsonPath,
  ensureClaudeJson,
  readClaudeJson,
  UnsafeClaudeJsonError,
  updateClaudeJson,
} from "./claude-json.ts";
import { mcpApprovalPath, prepareMcpRuntime } from "./runtime/mcp.ts";

let tmp: string;
let stateDir: string;
let file: string;
let outside: string;
let logs: string[];
const OUTSIDE_BYTES = `${JSON.stringify({ auths: { "registry.example": { auth: "c2VjcmV0" } }, mcpServers: { x: { command: "y" } } }, null, 2)}\n`;

beforeEach(() => {
  tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rf-claude-json-")));
  stateDir = path.join(tmp, "state");
  fs.mkdirSync(stateDir, { mode: 0o700 });
  file = claudeJsonPath(stateDir);
  // A host file the agent must never read or change (a registry login, say).
  outside = path.join(tmp, "outside.json");
  fs.writeFileSync(outside, OUTSIDE_BYTES, { mode: 0o640 });
  logs = [];
});

afterEach(() => {
  fs.rmSync(tmp, { recursive: true, force: true });
});

const ensure = () => ensureClaudeJson(stateDir, (l) => logs.push(l));
const aside = () => (fs.existsSync(path.join(stateDir, CLAUDE_JSON_ASIDE_DIR)) ? fs.readdirSync(path.join(stateDir, CLAUDE_JSON_ASIDE_DIR)) : []);
function expectOutsideUntouched(): void {
  expect(fs.readFileSync(outside, "utf8")).toBe(OUTSIDE_BYTES);
  expect(fs.statSync(outside).mode & 0o777).toBe(0o640);
}

/** The launch's MCP step, which strips agent-added mcpServers from the file. */
function prepareMcp(): void {
  const projectRoot = path.join(tmp, "project");
  fs.mkdirSync(projectRoot, { recursive: true });
  prepareMcpRuntime({
    approvalPath: mcpApprovalPath(stateDir),
    callbackPort: 47638,
    claudeConfigPath: file,
    claudeMcpConfigPath: path.join(stateDir, "mounts", "claude-mcp.json"),
    codexDir: path.join(stateDir, "codex"),
    env: { HOME: path.join(tmp, "home") },
    mcpOAuthPolicyPath: path.join(stateDir, "mcp-oauth-policy.json"),
    mcpOperationPolicyPath: path.join(stateDir, "mcp-operation-policy.json"),
    policy: { hosts: [], tokens: {} },
    projectRoot,
    tokenConfig: {},
  });
}

describe("ensureClaudeJson: the folder and the file", () => {
  test("a fresh state folder: claude-json/ 0700 holding only claude.json 0600 with {}", () => {
    ensure();
    expect(fs.lstatSync(path.dirname(file)).mode & 0o777).toBe(0o700);
    expect(fs.readdirSync(path.dirname(file))).toEqual(["claude.json"]);
    expect(fs.readFileSync(file, "utf8")).toBe("{}\n");
    expect(fs.lstatSync(file).mode & 0o777).toBe(0o600);
  });

  test("an existing file is kept byte for byte, its inode too (a live Docker bind keeps seeing it)", () => {
    ensure();
    fs.writeFileSync(file, '{"numStartups":3}\n');
    fs.chmodSync(file, 0o644);
    const ino = fs.lstatSync(file).ino;
    ensure();
    expect(fs.readFileSync(file, "utf8")).toBe('{"numStartups":3}\n');
    expect(fs.lstatSync(file).ino).toBe(ino);
    expect(fs.lstatSync(file).mode & 0o777).toBe(0o600);
  });

  test("a claude-json folder that is a link (host tampering) is refused; nothing is written through it", () => {
    const target = path.join(tmp, "elsewhere");
    fs.mkdirSync(target);
    fs.symlinkSync(target, path.join(stateDir, "claude-json"));
    expect(() => ensure()).toThrow(/symlink/);
    expect(fs.readdirSync(target)).toEqual([]);
  });
});

describe("migration from <state>/claude.json (crash-safe, repeatable)", () => {
  const legacy = () => path.join(stateDir, "claude.json");

  test("the legacy bytes move into the folder; the legacy file goes; a second run changes nothing", () => {
    fs.writeFileSync(legacy(), '{"hasCompletedOnboarding":true}\n', { mode: 0o600 });
    ensure();
    expect(fs.readFileSync(file, "utf8")).toBe('{"hasCompletedOnboarding":true}\n');
    expect(fs.existsSync(legacy())).toBe(false);
    ensure();
    expect(fs.readFileSync(file, "utf8")).toBe('{"hasCompletedOnboarding":true}\n');
    expect(aside()).toEqual([]);
  });

  test("crash after the copy (both present, same bytes): the legacy file is removed", () => {
    fs.mkdirSync(path.dirname(file), { mode: 0o700 });
    fs.writeFileSync(file, '{"a":1}\n', { mode: 0o600 });
    fs.writeFileSync(legacy(), '{"a":1}\n', { mode: 0o600 });
    ensure();
    expect(fs.existsSync(legacy())).toBe(false);
    expect(fs.readFileSync(file, "utf8")).toBe('{"a":1}\n');
  });

  test("both present with other bytes: the new file wins, the legacy one is moved aside, never lost", () => {
    fs.mkdirSync(path.dirname(file), { mode: 0o700 });
    fs.writeFileSync(file, '{"new":1}\n', { mode: 0o600 });
    fs.writeFileSync(legacy(), '{"old":1}\n', { mode: 0o600 });
    ensure();
    expect(fs.readFileSync(file, "utf8")).toBe('{"new":1}\n');
    expect(fs.existsSync(legacy())).toBe(false);
    const [moved] = aside();
    expect(fs.readFileSync(path.join(stateDir, CLAUDE_JSON_ASIDE_DIR, moved as string), "utf8")).toBe('{"old":1}\n');
  });

  test("a legacy link to a host file is moved aside as a link: never read, never followed", () => {
    fs.symlinkSync(outside, legacy());
    ensure();
    expect(fs.readFileSync(file, "utf8")).toBe("{}\n");
    expect(fs.existsSync(legacy())).toBe(false);
    expect(fs.lstatSync(path.join(stateDir, CLAUDE_JSON_ASIDE_DIR, aside()[0] as string)).isSymbolicLink()).toBe(true);
    expectOutsideUntouched();
  });
});

describe("agent-side swaps (VM share): refused before any read or write; reclaim on the next launch", () => {
  beforeEach(() => ensure());

  test("a link to a host file: read and update refuse, the launch's MCP step refuses, the host file is unchanged byte for byte", () => {
    fs.rmSync(file);
    fs.symlinkSync(outside, file);
    expect(() => readClaudeJson(file)).toThrow(UnsafeClaudeJsonError);
    expect(() => updateClaudeJson(file, () => "{}\n")).toThrow(/symbolic link/);
    expect(() => prepareMcp()).toThrow(/refusing to use .*claude.json: it is a symbolic link/);
    expectOutsideUntouched();

    // Reclaim: the link itself moves aside, a fresh file takes its place, the host file stays as it was.
    ensure();
    expect(fs.lstatSync(file).isFile()).toBe(true);
    expect(fs.readFileSync(file, "utf8")).toBe("{}\n");
    expect(fs.lstatSync(path.join(stateDir, CLAUDE_JSON_ASIDE_DIR, aside()[0] as string)).isSymbolicLink()).toBe(true);
    expectOutsideUntouched();
    expect(logs.join("\n")).toMatch(/moved .*claude.json aside .*symbolic link/);
    prepareMcp();
  });

  test("a hard link (two names): refused; reclaim moves this name aside, the other name keeps its bytes", () => {
    const other = path.join(path.dirname(file), "other");
    fs.writeFileSync(file, '{"mcpServers":{"a":{}}}\n');
    fs.linkSync(file, other);
    expect(() => readClaudeJson(file)).toThrow(/hard link \(links=2\)/);
    expect(() => prepareMcp()).toThrow(/hard link/);
    expect(fs.readFileSync(other, "utf8")).toBe('{"mcpServers":{"a":{}}}\n');
    ensure();
    expect(fs.readFileSync(file, "utf8")).toBe("{}\n");
    expect(fs.lstatSync(file).nlink).toBe(1);
    // `other` was moved aside too: only claude.json stays in the folder.
    expect(fs.readdirSync(path.dirname(file))).toEqual(["claude.json"]);
  });

  test("a FIFO: refused at once, never blocking; reclaim replaces it", () => {
    fs.rmSync(file);
    childProcess.execFileSync("mkfifo", [file]);
    // Backstop so a regression fails this test instead of hanging the worker:
    // opening the FIFO after 20 s releases a blocked open, past the bound below
    // and inside the test's timeout.
    const unblocker = childProcess.spawn("sh", ["-c", 'sleep 20; exec 3<>"$1"', "sh", file], { stdio: "ignore" });
    try {
      const started = Date.now();
      expect(() => readClaudeJson(file)).toThrow(/a FIFO/);
      expect(() => updateClaudeJson(file, () => "{}\n")).toThrow(/not a regular file|a FIFO/);
      expect(Date.now() - started).toBeLessThan(10_000);
    } finally {
      unblocker.kill("SIGKILL");
    }
    ensure();
    expect(fs.lstatSync(file).isFile()).toBe(true);
  }, 30_000);

  test("over the size limit: refused; reclaim moves it aside whole", () => {
    fs.truncateSync(file, CLAUDE_JSON_MAX_BYTES + 1);
    expect(() => readClaudeJson(file)).toThrow(/over the .*-byte limit/);
    ensure();
    expect(fs.readFileSync(file, "utf8")).toBe("{}\n");
    expect(fs.lstatSync(path.join(stateDir, CLAUDE_JSON_ASIDE_DIR, aside()[0] as string)).size).toBe(CLAUDE_JSON_MAX_BYTES + 1);
  });

  test("a folder in the file's place: refused; reclaim moves it aside", () => {
    fs.rmSync(file);
    fs.mkdirSync(file);
    expect(() => readClaudeJson(file)).toThrow(/a folder/);
    ensure();
    expect(fs.lstatSync(file).isFile()).toBe(true);
  });

  test("other names in the folder (links included) are moved aside without being followed", () => {
    fs.symlinkSync(outside, path.join(path.dirname(file), "evil"));
    fs.writeFileSync(path.join(path.dirname(file), "note"), "x");
    ensure();
    expect(fs.readdirSync(path.dirname(file))).toEqual(["claude.json"]);
    expect(aside()).toHaveLength(2);
    expectOutsideUntouched();
  });
});

describe("moved-aside entries (L1): reclaimed on the next launch, never followed; folders left for destroy", () => {
  const asideDir = () => path.join(stateDir, CLAUDE_JSON_ASIDE_DIR);
  const dir = () => path.dirname(file);

  test("the next launch unlinks moved-aside files and links (never their targets) and empty folders; a non-empty folder stays for runfree destroy", () => {
    ensure();
    fs.symlinkSync(outside, path.join(dir(), "evil"));
    fs.writeFileSync(path.join(dir(), "note"), "x");
    childProcess.execFileSync("mkfifo", [path.join(dir(), "pipe")]);
    fs.mkdirSync(path.join(dir(), "empty"));
    fs.mkdirSync(path.join(dir(), "tree"));
    fs.symlinkSync(outside, path.join(dir(), "tree", "inner-link"));
    ensure();
    expect(aside()).toHaveLength(5);
    logs.length = 0;

    ensure();
    // Only the non-empty folder is left; nothing it holds was followed or removed.
    const left = aside();
    expect(left).toHaveLength(1);
    expect(fs.readdirSync(path.join(asideDir(), left[0] as string))).toEqual(["inner-link"]);
    expectOutsideUntouched();
    expect(logs.join("\n")).toMatch(/removed 4 moved-aside entries/);
    expect(logs.join("\n")).toMatch(/kept 1 moved-aside folder\(s\) .*`runfree destroy` removes them/);
  });

  test("each launch reclaims at most a budget of entries; the next one goes on", () => {
    fs.mkdirSync(asideDir(), { mode: 0o700 });
    for (let i = 0; i < 600; i += 1) fs.writeFileSync(path.join(asideDir(), `f${i}`), "x");
    ensure();
    expect(aside().length).toBe(600 - 512);
    ensure();
    expect(aside()).toEqual([]);
  });

  test("an aside folder that is a link (host tampering) is not walked: nothing behind it is touched, the launch goes on", () => {
    const target = path.join(tmp, "elsewhere");
    fs.mkdirSync(target);
    fs.writeFileSync(path.join(target, "keep"), "k");
    fs.symlinkSync(target, asideDir());
    ensure();
    expect(fs.readdirSync(target)).toEqual(["keep"]);
    expect(logs.join("\n")).toMatch(/not a folder; left for `runfree destroy`/);
  });
});

describe("updateClaudeJson: in place through one descriptor", () => {
  test("strips agent-added mcpServers in place (same inode) and leaves a file without them as it is", () => {
    ensure();
    fs.writeFileSync(file, '{"keep":1,"mcpServers":{"a":{"command":"x"}}}\n');
    const ino = fs.lstatSync(file).ino;
    prepareMcp();
    expect(JSON.parse(fs.readFileSync(file, "utf8"))).toEqual({ keep: 1 });
    expect(fs.lstatSync(file).ino).toBe(ino);
    const mtime = fs.lstatSync(file).mtimeMs;
    prepareMcp();
    expect(fs.lstatSync(file).mtimeMs).toBe(mtime);
  });

  test("a missing file is left missing", () => {
    expect(updateClaudeJson(file, () => "{}\n")).toBe("missing");
    expect(fs.existsSync(file)).toBe(false);
  });
});
