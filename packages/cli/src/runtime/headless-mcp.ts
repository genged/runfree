// The MCP servers one headless run may use (`runfree run --mcp`).
//
// Three parts carry the selection. The proxy refuses the other remote servers
// for the run's session, from the server ids in its session file: that is the
// enforcement. The credentials of a selected server join the run's credential
// selection. The agent's own server list is narrowed by launch arguments, so
// it does not start or try the others; for a local (stdio or loopback) server,
// which never passes the proxy, that is all Runfree does.
//
// The agent config files are shared by every session of the project, so
// nothing here changes them.

import fs from "node:fs";

import { pathMatchesPrefix, type PolicyJson } from "@runfree/runtime-contracts/network-policy";
import { SESSION_MCP_SERVERS_MAX } from "@runfree/runtime-contracts/session-registry";
import { parse as parseToml } from "smol-toml";

import { readActiveEffectiveControl } from "../control/effective.ts";
import { remedy } from "../remedies.ts";
import { isRecord } from "../strict-primitives.ts";
import { updateCodexConfig } from "./codex-config.ts";
import { writeInboxMcpConfig } from "./headless-prompt.ts";
import { mcpApprovalPath, mcpInventory, mcpRulesPath, printable, type McpInventoryEntry } from "./mcp.ts";
import type { RuntimeContext } from "./types.ts";

/** A selection the run refuses before its launch (exit 65). */
export class HeadlessMcpSelectionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "HeadlessMcpSelectionError";
  }
}

export type HeadlessMcpSelection = Readonly<{
  /** The selected names, sorted. */
  names: readonly string[];
  /** Operation-policy ids of the selected remote servers, sorted: what the proxy admits. */
  serverIds: readonly string[];
  /** Every token name that may serve a selected server, sorted; some may not exist in the policy. */
  credentials: readonly string[];
}>;

/** Parses `--mcp` values, each one name or a comma-separated list, into unique sorted names. */
export function parseMcpSelection(values: readonly string[]): readonly string[] {
  const names = new Set<string>();
  for (const value of values) {
    for (const part of value.split(",")) {
      const name = part.trim();
      if (name === "") throw new Error("--mcp needs an MCP server name, or names separated by commas");
      names.add(name);
    }
  }
  if (names.size > SESSION_MCP_SERVERS_MAX) throw new Error(`--mcp accepts at most ${SESSION_MCP_SERVERS_MAX} servers`);
  return Object.freeze([...names].sort());
}

function inventoryEntries(context: RuntimeContext): readonly McpInventoryEntry[] {
  return mcpInventory({
    approvalPath: mcpApprovalPath(context.project.paths.stateDir),
    env: context.env ?? process.env,
    projectRoot: context.projectRoot,
    rulesPath: mcpRulesPath(context.project.paths.stateDir),
  }).entries;
}

type Tokens = NonNullable<PolicyJson["tokens"]>;

function activeTokens(context: RuntimeContext): Tokens {
  try {
    return readActiveEffectiveControl(context.project)?.policy.tokens ?? {};
  } catch {
    return {};
  }
}

/** The tokens the proxy selects at a server's endpoint: the longest covering mappings of its host. */
function endpointTokens(tokens: Tokens, entry: McpInventoryEntry): string[] {
  const { endpoint } = entry;
  if (!endpoint) return [];
  const covering = Object.entries(tokens).flatMap(([name, token]) => token.credentials
    .filter((mapping) => mapping.protocol === undefined
      && mapping.host === endpoint.host
      && (mapping.pathPrefix === undefined || pathMatchesPrefix(endpoint.path, mapping.pathPrefix)))
    .map((mapping) => ({ name, length: mapping.pathPrefix?.length ?? 0 })));
  const longest = Math.max(0, ...covering.map(({ length }) => length));
  return covering.filter(({ length }) => length === longest).map(({ name }) => name);
}

function selectedEntries(entries: readonly McpInventoryEntry[], agent: string, names: readonly string[]): McpInventoryEntry[] {
  return entries.filter((entry) => entry.agent === agent && entry.target === "generated" && names.includes(entry.name));
}

/**
 * Resolves the selected names against the agent's servers. A name the agent
 * does not have, or a project server nobody approved, refuses the run.
 */
export function resolveHeadlessMcpSelection(
  context: RuntimeContext,
  agent: string,
  names: readonly string[],
): HeadlessMcpSelection {
  if (names.length === 0) return { names, serverIds: [], credentials: [] };
  const entries = inventoryEntries(context);
  const selected = selectedEntries(entries, agent, names);
  const missing = names.filter((name) => !selected.some((entry) => entry.name === name));
  if (missing.length > 0) {
    const lines = missing.map((name) => {
      const excluded = entries.find((entry) => entry.agent === agent && entry.name === name);
      if (!excluded) return `--mcp ${printable(name)}: ${agent} has no such MCP server in this project`;
      const fix = excluded.source === "project" && (excluded.decision.status === "unapproved" || excluded.decision.status === "changed")
        ? `; run ${remedy.mcpEnableProject(excluded.agent, excluded.name)}`
        : "";
      return `--mcp ${printable(name)}: ${printable(excluded.decision.reason ?? excluded.decision.status)}${fix}`;
    });
    const available = [...new Set(entries
      .filter((entry) => entry.agent === agent && entry.target === "generated")
      .map((entry) => printable(entry.name)))].sort();
    throw new HeadlessMcpSelectionError([...lines, `  ${agent} MCP servers: ${available.join(", ") || "none"}`].join("\n"));
  }
  const tokens = activeTokens(context);
  const credentials = new Set<string>();
  for (const entry of selected) {
    for (const name of endpointTokens(tokens, entry)) credentials.add(name);
    for (const { credential } of entry.tokenBindings ?? []) {
      // Two agents that configure one endpoint share one proxy token, named
      // after either of them, so the token of each is the selected server's.
      for (const sibling of entries) {
        if (sibling.target !== "generated") continue;
        for (const binding of sibling.tokenBindings ?? []) {
          if (binding.credential.host === credential.host
            && binding.credential.header.toLowerCase() === credential.header.toLowerCase()
            && binding.credential.pathPrefix === credential.pathPrefix) credentials.add(binding.tokenName);
        }
      }
    }
  }
  return {
    names,
    serverIds: [...new Set(selected.flatMap((entry) => entry.mcpPolicy ? [entry.mcpPolicy.operationServerId] : []))].sort(),
    credentials: [...credentials].sort(),
  };
}

/**
 * Checks the selection again on the policy generation the start selected. The
 * run already holds its credentials, so a policy that now serves a selected
 * server with another token refuses this run; the next one starts on it.
 */
export function assertHeadlessMcpSelectionCurrent(
  context: RuntimeContext,
  agent: string,
  selection: HeadlessMcpSelection,
  heldCredentials: readonly string[],
): void {
  if (selection.names.length === 0) return;
  const current = resolveHeadlessMcpSelection(context, agent, selection.names);
  const tokens = activeTokens(context);
  const moved = current.credentials.filter((name) => Object.hasOwn(tokens, name) && !heldCredentials.includes(name));
  if (moved.length > 0 || JSON.stringify(current.serverIds) !== JSON.stringify(selection.serverIds)) {
    throw new HeadlessMcpSelectionError(
      `--mcp ${selection.names.map(printable).join(",")}: the project's MCP servers or their credentials changed while the run started; start the run again`,
    );
  }
}

/** The agent's servers the run leaves out, sorted; empty when they cannot be read. */
export function omittedMcpServers(context: RuntimeContext, agent: string, names: readonly string[]): readonly string[] {
  try {
    return [...new Set(inventoryEntries(context)
      .filter((entry) => entry.agent === agent && entry.target === "generated" && !names.includes(entry.name))
      .map((entry) => printable(entry.name)))].sort();
  } catch {
    return [];
  }
}

function claudeMcpArgs(context: RuntimeContext, names: readonly string[], inboxDir: string, runId: string): readonly string[] {
  const parsed = JSON.parse(fs.readFileSync(context.project.paths.claudeMcpConfigPath, "utf8")) as unknown;
  const servers = isRecord(parsed) && isRecord(parsed.mcpServers) ? parsed.mcpServers : {};
  const mcpServers = Object.fromEntries(Object.entries(servers).filter(([name]) => names.includes(name)));
  const containerPath = writeInboxMcpConfig(inboxDir, runId, `${JSON.stringify({ mcpServers }, null, 2)}\n`);
  return ["--mcp-config", containerPath, "--strict-mcp-config"];
}

/**
 * Codex reads one config file per project, so the run switches the other
 * servers off on its command line. The names come from that same file: Codex
 * refuses to start when told to switch off a server it does not have. One
 * inline table, because a dotted key cannot name a server with a dot in it.
 */
function codexMcpArgs(context: RuntimeContext, names: readonly string[]): readonly string[] {
  let configured: string[] = [];
  let invalid = false;
  const result = updateCodexConfig(context.project.paths.codexDir, (current) => {
    try {
      const { mcp_servers: servers } = parseToml(current ?? "", { maxDepth: 32 });
      configured = isRecord(servers) ? Object.keys(servers) : [];
    } catch {
      invalid = true;
    }
    return undefined;
  });
  if (invalid || result === "unsafe") {
    throw new HeadlessMcpSelectionError("the project's Codex config.toml could not be read, so its MCP servers cannot be switched off for this run");
  }
  const off = configured.filter((name) => !names.includes(name)).sort();
  if (off.length === 0) return [];
  return ["-c", `mcp_servers={${off.map((name) => `${JSON.stringify(name)}={enabled=false}`).join(",")}}`];
}

/** The launch arguments that leave the agent only the selected servers. Pi has no MCP servers. */
export function headlessMcpArgs(
  context: RuntimeContext,
  agent: string,
  names: readonly string[],
  run: Readonly<{ inboxDir: string; runId: string }>,
): readonly string[] {
  if (agent === "claude") return claudeMcpArgs(context, names, run.inboxDir, run.runId);
  if (agent === "codex") return codexMcpArgs(context, names);
  return [];
}
