import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, test, vi } from "vitest";

import { runAdminAction, type McpEnableInput, type McpRulesInput, type TokenSourceSelection } from "./admin-core.ts";
import { createAdminState } from "./context.ts";
import { mcpEnableIntent, mcpExplainIntent, mcpRulesIntent, type McpEnableDeps } from "./mcp-admin.ts";

// Project MCP config (Claude `.mcp.json`). Every host is a placeholder; no
// test reaches the network.
const PROJECT_MCP = {
  mcpServers: {
    solo: { type: "http", url: "https://solo.example.com/mcp", headers: { Authorization: "Bearer ${SOLO_TOKEN}" } },
    pair: {
      type: "http",
      url: "https://pair.example.com/v1",
      headers: { Authorization: "Bearer ${PAIR_TOKEN}", "X-Api-Key": "${PAIR_KEY}" },
    },
    oauthy: { type: "http", url: "https://oauth.example.com/mcp", oauth: true },
    open: { type: "http", url: "https://open.example.com/mcp" },
    loop: { type: "http", url: "http://127.0.0.1:8123/mcp" },
    plain: { type: "http", url: "http://plain.example.com/mcp" },
    dup: { type: "http", url: "https://dup.example.com/mcp" },
  },
};

// User Claude config: `dup` wins over the project entry (conflict), and a
// user STDIO server has no HTTP endpoint.
const USER_CLAUDE = {
  mcpServers: {
    dup: { type: "http", url: "https://dup-user.example.com/mcp", headers: { Authorization: "Bearer ${DUP_TOKEN}" } },
    tools: { type: "stdio", command: "echo" },
  },
};

// A Codex Desktop built-in in the project Codex config is `skipped`.
const PROJECT_CODEX = `[mcp_servers.node_repl]\ncommand = "/Applications/Codex.app/Contents/Resources/node_repl"\n`;

type Fixture = {
  root: string;
  projectRoot: string;
  stateDir: string;
  tokenConfigPath: string;
  state: ReturnType<typeof createAdminState>;
};

type Outcome = { status: number; out: string; err: string };

const roots: string[] = [];

afterEach(() => {
  vi.restoreAllMocks();
  for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
});

function fixture(): Fixture {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-mcp-admin-"));
  roots.push(root);
  const projectRoot = path.join(root, "project");
  const home = path.join(root, "home");
  const stateDir = path.join(root, "state");
  fs.mkdirSync(path.join(projectRoot, ".codex"), { recursive: true });
  fs.mkdirSync(home, { recursive: true });
  fs.writeFileSync(path.join(projectRoot, ".mcp.json"), JSON.stringify(PROJECT_MCP, null, 2));
  fs.writeFileSync(path.join(projectRoot, ".codex", "config.toml"), PROJECT_CODEX);
  fs.writeFileSync(path.join(home, ".claude.json"), JSON.stringify(USER_CLAUDE, null, 2));
  const tokenConfigPath = path.join(root, "config", "tokens.json");
  const state = createAdminState({
    projectRoot,
    stateDir,
    tokenConfigPath,
    sourceConfigPath: path.join(root, "config", "sources.json"),
    policyPath: path.join(projectRoot, ".runfree", "network-policy.json"),
    env: {
      HOME: home,
      CODEX_HOME: path.join(home, ".codex"),
      XDG_CONFIG_HOME: path.join(root, "config"),
      PATH: process.env.PATH ?? "",
      // `--from-env` requires a set variable; a fake placeholder, never sent.
      SOLO_TOKEN: "placeholder-not-a-secret",
    },
  });
  return { root, projectRoot, stateDir, tokenConfigPath, state };
}

async function run(fx: Fixture, action: () => Promise<unknown> | unknown): Promise<Outcome> {
  const out: string[] = [];
  const err: string[] = [];
  const log = vi.spyOn(console, "log").mockImplementation((...args: unknown[]) => {
    out.push(args.map(String).join(" "));
  });
  const error = vi.spyOn(console, "error").mockImplementation((...args: unknown[]) => {
    err.push(args.map(String).join(" "));
  });
  try {
    const status = await runAdminAction(fx.state, async () => {
      await action();
    });
    return { status, out: out.join("\n"), err: err.join("\n") };
  } finally {
    log.mockRestore();
    error.mockRestore();
  }
}

// Every file under the fixture's host-owned dirs (state + token config), with
// contents: a refusal must leave this unchanged.
function hostState(fx: Fixture): Record<string, string> {
  const files: Record<string, string> = {};
  const walk = (dir: string): void => {
    if (!fs.existsSync(dir)) return;
    for (const name of fs.readdirSync(dir)) {
      const full = path.join(dir, name);
      if (fs.statSync(full).isDirectory()) walk(full);
      else files[path.relative(fx.root, full)] = fs.readFileSync(full, "utf8");
    }
  };
  walk(fx.stateDir);
  walk(path.dirname(fx.tokenConfigPath));
  return files;
}

// No discovery request, prompt, or approved-policy read may happen in these
// tests; each seam fails the test if reached.
const offline: McpEnableDeps = {
  confirm: () => Promise.reject(new Error("unexpected prompt")),
  serviceOAuthProviders: () => ({}),
  discovery: {
    resolve: () => Promise.reject(new Error("unexpected DNS lookup")),
    request: () => Promise.reject(new Error("unexpected request")),
  },
};

const NONE: TokenSourceSelection = { kind: "none" };

function enableInput(server: string, overrides: Partial<McpEnableInput> = {}): McpEnableInput {
  return {
    agent: "claude",
    server,
    source: "project",
    tokenSource: NONE,
    replaceSource: false,
    oauthHosts: [],
    discover: false,
    interactive: false,
    ...overrides,
  };
}

async function enable(fx: Fixture, server: string, overrides: Partial<McpEnableInput> = {}): Promise<Outcome> {
  return run(fx, () => mcpEnableIntent(enableInput(server, overrides), offline));
}

async function expectRefusedWithoutWrites(fx: Fixture, action: () => Promise<Outcome>, message: string): Promise<Outcome> {
  const before = hostState(fx);
  const outcome = await action();
  expect(outcome.status).toBe(1);
  expect(outcome.err).toContain(message);
  expect(outcome.out).not.toContain("approved project MCP server");
  expect(outcome.out).not.toContain("enabled MCP server");
  expect(hostState(fx)).toEqual(before);
  return outcome;
}

function rules(fx: Fixture, input: Partial<McpRulesInput> & { server: string }): Promise<Outcome> {
  return run(fx, () => mcpRulesIntent({ agent: "claude", ...input }));
}

function explain(fx: Fixture, server: string): Promise<Outcome> {
  return run(fx, () => mcpExplainIntent({ agent: "claude", server, source: "project", json: false }));
}

// Approves `solo` the way a script does: --from-env with --no-discover.
async function approveSolo(fx: Fixture): Promise<Outcome> {
  const outcome = await enable(fx, "solo", { tokenSource: { kind: "env", env: "SOLO_TOKEN" } });
  expect(outcome.status).toBe(0);
  return outcome;
}

const REFUSED_ENTRIES: Array<[string, Pick<McpEnableInput, "agent" | "server" | "source">, string]> = [
  ["unsupported", { agent: "claude", server: "plain", source: "project" }, "remote HTTP MCP must use https; plain HTTP is allowed only to 127.0.0.1"],
  ["skipped", { agent: "codex", server: "node_repl", source: "project" }, "Codex Desktop built-in; not used in Runfree"],
  ["conflict", { agent: "claude", server: "dup", source: "project" }, "conflicts with an imported user MCP server"],
];

describe("mcp enable refusals", () => {
  test.each(REFUSED_ENTRIES)("B1 refuses a server with status %s and writes nothing", async (_status, target, reason) => {
    const fx = fixture();
    const outcome = await expectRefusedWithoutWrites(
      fx,
      () => run(fx, () => mcpEnableIntent({ ...enableInput(target.server), ...target }, offline)),
      `cannot enable MCP server ${target.agent} ${target.server}: `,
    );
    expect(outcome.err).toContain(reason);
  });

  test("B2 refuses --from-* on a user server with the credential set-source hint", async () => {
    const fx = fixture();
    await expectRefusedWithoutWrites(
      fx,
      () => enable(fx, "dup", { source: "user", tokenSource: { kind: "env", env: "DUP_TOKEN" } }),
      "--from-* applies to project MCP servers; bind a user server's credential with: runfree credential set-source <name> --from-env <env>",
    );
  });

  test.each(["open", "oauthy", "loop"])("B2 refuses --from-* on the non-static project server %s", async (server) => {
    const fx = fixture();
    await expectRefusedWithoutWrites(
      fx,
      () => enable(fx, server, { tokenSource: { kind: "env", env: "SOME_TOKEN" } }),
      "--from-* is only valid for static-header project MCP servers",
    );
  });

  test.each(["solo", "pair"])("B3 refuses static server %s with no source when its token has none configured", async (server) => {
    const fx = fixture();
    await expectRefusedWithoutWrites(
      fx,
      () => enable(fx, server),
      "static project MCP credentials require --from-env, --from-1password, or --from-source",
    );
  });

  test("B3 refuses a source for a server with several credential bindings and lists one set-source line per binding", async () => {
    const fx = fixture();
    const outcome = await expectRefusedWithoutWrites(
      fx,
      // A set variable, so only the multi-binding rule stands between the
      // source and a write of one source for both bindings.
      () => enable(fx, "pair", { tokenSource: { kind: "env", env: "SOLO_TOKEN" } }),
      "static project MCP server has multiple credential bindings; configure each credential source explicitly:",
    );
    expect(outcome.err).toContain("runfree credential set-source mcp-claude-pair-auth --from-env MCP_CLAUDE_PAIR_AUTH_TOKEN");
    expect(outcome.err).toContain("runfree credential set-source mcp-claude-pair-x-api-key --from-env MCP_CLAUDE_PAIR_X_API_KEY_TOKEN");
  });

  test("B4 refuses --oauth-host on a loopback server", async () => {
    const fx = fixture();
    await expectRefusedWithoutWrites(
      fx,
      () => enable(fx, "loop", { oauthHosts: ["auth.example.com"] }),
      "--oauth-host does not apply to loopback MCP servers: their traffic does not pass the proxy",
    );
  });

  test.each([
    ["static", "solo", { tokenSource: { kind: "env", env: "SOLO_TOKEN" } as TokenSourceSelection }],
    ["user static", "dup", { source: "user" as const }],
  ])("B4 refuses --oauth-host on a %s server that is not OAuth-capable", async (_label, server, overrides) => {
    const fx = fixture();
    await expectRefusedWithoutWrites(
      fx,
      () => enable(fx, server, { ...overrides, oauthHosts: ["auth.example.com"] }),
      "--oauth-host applies only to OAuth-capable HTTP MCP servers",
    );
  });

  test.each([
    ["1.2.3.4", "IP addresses are not allowed; use a hostname"],
    ["*.example.com", "wildcard hostnames are not supported"],
    ["https://auth.example.com/", "expected hostname, got URL"],
    ["login.runfree.internal", "login.runfree.internal uses the reserved runfree.internal suffix"],
  ])("B4 refuses the invalid --oauth-host %s", async (host, reason) => {
    const fx = fixture();
    await expectRefusedWithoutWrites(
      fx,
      () => enable(fx, "oauthy", { oauthHosts: [host], discover: true }),
      `--oauth-host ${host}: ${reason}`,
    );
  });

  test.each(["oauthy", "open"])("B5 refuses discovery for %s without a terminal and names --no-discover", async (server) => {
    const fx = fixture();
    const outcome = await expectRefusedWithoutWrites(
      fx,
      () => enable(fx, server, { discover: true }),
      "mcp enable discovers OAuth hosts only on a terminal, where you review them before anything is saved",
    );
    expect(outcome.err).toContain(`run it on a terminal, or enable the server with no discovered OAuth hosts: runfree mcp enable claude ${server} --source project --no-discover`);
    expect(outcome.out).not.toContain("Discovering OAuth hosts");
  });
});

describe("mcp enable success", () => {
  test("B5 --no-discover enables a static server with a source and saves the credential source and approval", async () => {
    const fx = fixture();
    const outcome = await approveSolo(fx);
    expect(outcome.err).toBe("");
    expect(outcome.out).toContain("credential source: mcp-claude-solo-auth from env SOLO_TOKEN");
    expect(outcome.out).toContain("credential source: configured mcp-claude-solo-auth (env SOLO_TOKEN)");
    expect(outcome.out).toContain("approved project MCP server: claude solo");
    expect(outcome.out).toContain("enabled MCP server: claude solo");
    const tokens = JSON.parse(fs.readFileSync(fx.tokenConfigPath, "utf8")) as Record<string, unknown>;
    expect(JSON.stringify(tokens)).toContain("mcp-claude-solo-auth");
  });

  test("B3 a configured source is kept when no --from-* is given", async () => {
    const fx = fixture();
    await approveSolo(fx);
    const outcome = await enable(fx, "solo");
    expect(outcome.status).toBe(0);
    expect(outcome.out).toContain("credential source: keep mcp-claude-solo-auth (env SOLO_TOKEN)");
    expect(outcome.out).toContain("approve project MCP server claude solo (already approved)");
  });
});

describe("mcp rules", () => {
  test.each(REFUSED_ENTRIES)("B6 refuses a server with status %s and writes nothing", async (_status, target, reason) => {
    const fx = fixture();
    const outcome = await expectRefusedWithoutWrites(
      fx,
      () => rules(fx, { ...target, write: "allow" }),
      `cannot set MCP rules for ${target.agent} ${target.server}: `,
    );
    expect(outcome.err).toContain(reason);
  });

  test("B6 refuses an unapproved project server and names the enable remedy", async () => {
    const fx = fixture();
    await expectRefusedWithoutWrites(
      fx,
      () => rules(fx, { server: "solo", source: "project", write: "allow" }),
      "cannot set MCP rules for unapproved project MCP server: runfree mcp enable claude solo --source project",
    );
  });

  test("B6 refuses a server with no HTTP endpoint", async () => {
    const fx = fixture();
    await expectRefusedWithoutWrites(
      fx,
      () => rules(fx, { server: "tools", source: "user", write: "deny" }),
      "MCP rules apply only to HTTP MCP servers imported through the proxy",
    );
  });

  test("B6 saves the default and per-tool rules, sorted by tool name, under the state dir", async () => {
    const fx = fixture();
    await approveSolo(fx);
    const rulesFile = path.join(fx.stateDir, "mcp-rules.json");

    const shown = await rules(fx, { server: "solo", source: "project" });
    expect(shown.status).toBe(0);
    expect(shown.out).toContain("MCP tool default: ask");
    expect(shown.out).toContain(`rules: ${rulesFile}`);
    expect(fs.existsSync(rulesFile)).toBe(false);

    const byDefault = await rules(fx, { server: "solo", source: "project", write: "allow" });
    expect(byDefault.status).toBe(0);
    expect(byDefault.out).toContain("server: claude solo (project)");
    expect(byDefault.out).toContain("endpoint: solo.example.com/mcp");
    expect(byDefault.out).toContain("MCP tool default: allow");
    expect(byDefault.out).not.toContain("MCP tool rule:");

    expect((await rules(fx, { server: "solo", source: "project", tool: "zeta_write", write: "deny" })).status).toBe(0);
    const second = await rules(fx, { server: "solo", source: "project", tool: "alpha_write", write: "ask" });
    expect(second.status).toBe(0);
    const ruleLines = second.out.split("\n").filter((line) => line.startsWith("MCP tool rule:"));
    expect(ruleLines).toEqual(["MCP tool rule: alpha_write ask", "MCP tool rule: zeta_write deny"]);
    expect(second.out).toContain("MCP tool default: allow");

    const saved = fs.readFileSync(rulesFile, "utf8");
    expect(saved).toContain("zeta_write");
    expect(saved).toContain("alpha_write");
  });
});

describe("mcp explain", () => {
  test("B7 prints each credential binding and the enable hint while unapproved", async () => {
    const fx = fixture();
    const outcome = await explain(fx, "pair");
    expect(outcome.status).toBe(0);
    expect(outcome.out).toContain("status: unapproved");
    const bindings = outcome.out.split("\n").filter((line) => line.startsWith("credential binding:"));
    expect(bindings).toEqual([
      "credential binding: mcp-claude-pair-auth -> pair.example.com Authorization bearer /v1",
      "credential binding: mcp-claude-pair-x-api-key -> pair.example.com X-Api-Key raw /v1",
    ]);
    expect(outcome.out).toContain("enable: runfree mcp enable claude pair --source project --from-env <ENV>");
    expect(outcome.out).not.toContain("revoke:");
  });

  test("B7 prints the revoke hint once the server is approved", async () => {
    const fx = fixture();
    await approveSolo(fx);
    const outcome = await explain(fx, "solo");
    expect(outcome.status).toBe(0);
    expect(outcome.out).toContain("status: approved");
    expect(outcome.out).toContain("credential binding: mcp-claude-solo-auth -> solo.example.com Authorization bearer /mcp");
    expect(outcome.out).toContain("revoke: runfree mcp revoke claude solo");
    expect(outcome.out).not.toContain("enable:");
  });
});
