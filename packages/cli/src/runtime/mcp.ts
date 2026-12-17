import crypto from "node:crypto";
import fs from "node:fs";
import { isIP } from "node:net";
import os from "node:os";
import path from "node:path";

import {
  type McpOperationPolicyJson,
  type McpOperationServerPolicyJson,
  validateMcpOperationPolicy,
  type McpToolOperationPolicyJson,
} from "@runfree/runtime-contracts/mcp-operation-policy";
import {
  type OAuthMediationPolicyJson,
  type OAuthProviderPolicyJson,
  validateOAuthMediationPolicy,
  type OAuthTokenEndpointJson,
  type OAuthProviderKind,
  type OAuthSeedJson,
} from "@runfree/runtime-contracts/oauth-mediation-policy";
import {
  credentialIdentityKey,
  isIpLiteralHostname,
  normalizeHostname,
  normalizePathPrefix,
  pathMatchesPrefix,
  type CredentialPolicyJson,
  type PolicyJson,
  validateNetworkPolicy,
} from "@runfree/runtime-contracts/network-policy";
import { HOST_SERVICE_NAME_RE, type HostServicesJson, refusedHostServicePortReason } from "@runfree/runtime-contracts/host-services";
import { parse as parseToml } from "smol-toml";
import { isMcpAgentId, MCP_AGENT_IDS } from "../agents.ts";
import { updateClaudeJson } from "../claude-json.ts";
import type { ProjectInfo } from "../config.ts";
import { readActiveEffectiveControl } from "../control/effective.ts";
import { projectHash } from "../project-identity.ts";
import { atomicReplaceFile, isPathInsideByRealpath, safeReadProjectFile } from "../safe-fs.ts";
import { runfreeLog, warn } from "../warnings.ts";
import { updateCodexConfig } from "./codex-config.ts";
import { CODEX_DESKTOP_BUILTIN_REASON, isCodexDesktopBuiltIn } from "./mcp-desktop-builtins.ts";
import { checkPolicyHostname } from "../admin/mcp-discovery.ts";
import {
  type McpEnabledRecord,
  projectEnabledOAuthEndpoints,
  projectEnabledOAuthHosts,
  readMcpEnabled,
  saveMcpShareGroups,
  withoutSharedEnabledEndpoints,
} from "./mcp-enabled.ts";
import { credentialDestinationHosts, curatedServiceHosts } from "./mcp-oauth-claims.ts";
import { mcpOAuthStateEpoch, updateMcpOAuthEpochs } from "./mcp-oauth-epochs.ts";
import {
  type ClaimServerView,
  claimRulesFor,
  filterClaims,
  type FilteredClaims,
  serviceClaimUses,
  settleShareGroupOwners,
} from "./mcp-oauth-projection.ts";
import { RUNFREE_RUNTIME_TARGETS, workspaceMetadataTarget } from "./mount-target-policy.ts";
import { sha256Hex, isRecord } from "../strict-primitives.ts";
import { remedy } from "../remedies.ts";

type TokenSource =
  | { source: "env"; env: string }
  | { source: "1password"; ref: string }
  | { source: "named"; name: string }
  | { source: "file"; path: string }
  | { source: "cmd"; command: string };

type TokenSourceConfig = Record<string, TokenSource>;

export type McpAgent = (typeof MCP_AGENT_IDS)[number];
export type McpSourceScope = "user" | "local" | "project";

export type NativeMcpServer = {
  agent: McpAgent;
  config: Record<string, unknown>;
  name: string;
  scope: McpSourceScope;
  sourcePath?: string;
};

type HeaderTokenBinding = {
  credential: CredentialPolicyJson;
  env?: string;
  tokenName: string;
};

type McpTransport = "http" | "http-loopback" | "stdio";

type PreparedMcpServer = {
  agent: McpAgent;
  auth: "public" | "static" | "oauth" | "none";
  codexConfig?: CodexGeneratedServer;
  claudeConfig?: Record<string, unknown>;
  descriptorDigest?: string;
  endpoint?: {
    host: string;
    path: string;
  };
  // `http-loopback` only: the TCP port the normalized URL dials (80 when the
  // URL names none).
  loopbackPort?: number;
  oauthPolicy?: McpOAuthServerPolicyJson;
  name: string;
  source: McpSourceScope;
  tokenBindings: HeaderTokenBinding[];
  transport: McpTransport;
};

// `skipped`: a Codex Desktop built-in that Runfree deliberately ignores (see
// mcp-desktop-builtins.ts). Like `unsupported`, it is never generated,
// approved, enabled, or authenticated.
export type McpDecisionStatus = "approved" | "imported" | "unapproved" | "changed" | "unsupported" | "skipped" | "conflict";

export type McpInventoryEntry = {
  agent: McpAgent;
  auth: PreparedMcpServer["auth"] | "unknown";
  descriptor?: Record<string, unknown>;
  descriptorDigest?: string;
  decision: {
    reason?: string;
    status: McpDecisionStatus;
  };
  endpoint?: {
    host: string;
    path: string;
  };
  // `http-loopback` only: the normalized URL the agent config carries, and its
  // port. `reach` is present only when the caller supplied host services, or
  // when an admin surface could not read them (`unknown`).
  loopback?: {
    port: number;
    reach?: McpLoopbackShownReach;
    url: string;
  };
  mcpPolicy?: {
    defaultToolWriteAction?: McpWriteAction;
    operationServerId: string;
    summary: string;
    tools: Record<string, McpToolOperationPolicyJson>;
  };
  name: string;
  source: McpSourceScope;
  sourcePath?: string;
  target: "excluded" | "generated";
  tokenBindings?: Array<{
    credential: CredentialPolicyJson;
    env?: string;
    tokenName: string;
  }>;
  transport: McpTransport | "unknown";
};

export type McpInventory = {
  entries: McpInventoryEntry[];
};

type McpInventoryRecord = McpInventoryEntry & {
  descriptor?: Record<string, unknown>;
  prepared?: PreparedMcpServer;
  server: NativeMcpServer;
};

export type McpApprovalRecord = {
  agent: McpAgent;
  approvedAt: string;
  auth: PreparedMcpServer["auth"];
  digest: string;
  schemaVersion: 1;
  server: string;
  source: "project";
  summary: string;
  transport: McpTransport;
};

export type McpApprovalFile = {
  approvals: Record<string, McpApprovalRecord>;
  projectHash: string;
  schemaVersion: 1;
};

export type McpWriteAction = "allow" | "ask" | "deny";

export type McpRuleRecord = {
  agent: McpAgent;
  defaultToolWriteAction?: McpWriteAction;
  identity: string;
  schemaVersion: 1;
  server: string;
  source: McpSourceScope;
  tools?: Record<string, McpToolOperationPolicyJson>;
  updatedAt: string;
};

export type McpRulesFile = {
  projectHash: string;
  rules: Record<string, McpRuleRecord>;
  schemaVersion: 1;
};

type CodexGeneratedServer = {
  args?: string[];
  command?: string;
  cwd?: string;
  disabled_tools?: string[];
  enabled?: boolean;
  enabled_tools?: string[];
  env?: Record<string, string>;
  oauth?: boolean;
  oauth_resource?: string;
  required?: boolean;
  scopes?: string[];
  startup_timeout_sec?: number;
  tool_timeout_sec?: number;
  url?: string;
};

export type OAuthProviderPolicyForWrite = Omit<OAuthProviderPolicyJson, "kind"> & {
  kind: OAuthProviderKind;
};

export type OAuthMediationPolicyForWrite = OAuthMediationPolicyJson & {
  callback: { port: number; url: string };
};

type McpOAuthServerPolicyJson = {
  resourceHost: string;
  resourcePathPrefix: string;
  oauth?: {
    authServerMetadataUrl?: string;
  };
  tokenEndpoints?: OAuthTokenEndpointJson[];
  registrationEndpoints?: Array<OAuthTokenEndpointJson | { exact?: true; host: string; path: string }>;
  // Set only by the effective preparation, never from MCP config: the
  // recorded mediated endpoints (`mcp enable`), the revoke epoch, the user
  // hosts the proxy binds (P1-b), and the share group non-owner mark (R16).
  protocolReadEndpoints?: Array<{ host: string; path: string }>;
  bindingHosts?: string[];
  captureOwner?: false;
  seeds?: OAuthSeedJson[];
  stateEpoch?: string;
};

// A service OAuth provider's endpoints, for the MCP claim rules (X4, R6).
export type ServiceOAuthEndpoints = {
  tokenEndpoints: ReadonlyArray<{ host: string; path: string }>;
  registrationEndpoints?: ReadonlyArray<{ host: string; path: string }>;
};

export type McpMaskPaths = {
  projectCodexDirMaskPath: string;
};

export type McpAgentMaskProject = {
  paths: McpMaskPaths;
};

export type ClaudeMcpConfigProject = {
  paths: {
    claudeMcpConfigPath: string;
  };
};

export type McpPrepareOptions = {
  approvalPath?: string;
  callbackPort?: number;
  claudeConfigPath: string;
  claudeMcpConfigPath: string;
  codexDir: string;
  env: NodeJS.ProcessEnv;
  // Host-owned `runfree mcp enable` records: their OAuth hosts are projected
  // beside the matching server's endpoint host.
  mcpEnabledPath?: string;
  // Host-owned OAuth state epochs (`runfree mcp revoke` tombstones): each MCP
  // OAuth provider publishes its epoch so the proxy clears older state.
  mcpOAuthEpochsPath?: string;
  mcpOperationPolicyPath?: string;
  mcpOAuthPolicyPath: string;
  mcpRulesPath?: string;
  policy: PolicyJson;
  projectRoot: string;
  // The approved service OAuth providers (compiled desired policy). An MCP
  // endpoint that overlaps one of theirs is dropped (X4, R6).
  serviceOAuthProviders?: Record<string, ServiceOAuthEndpoints>;
  tokenConfig: TokenSourceConfig;
};

export type McpPrepareResult = {
  policy: PolicyJson;
  policyChanged: boolean;
  tokenConfig: TokenSourceConfig;
  tokenConfigChanged: boolean;
};

const GENERATED_CODEX_BEGIN = "# BEGIN RUNFREE GENERATED MCP";
const GENERATED_CODEX_END = "# END RUNFREE GENERATED MCP";
const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
export const MCP_APPROVAL_FILE = "approved-mcp.json";
const MCP_OPERATION_POLICY_FILE = "mcp-operation-policy.json";
export const MCP_RULES_FILE = "mcp-rules.json";
const MCP_OAUTH_CALLBACK_BASE_PORT = 47100;
const MCP_OAUTH_CALLBACK_PORT_SPAN = 1000;


function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return isRecord(value) && Object.prototype.toString.call(value) === "[object Object]";
}

function stableJson(value: unknown): string {
  return JSON.stringify(value);
}

function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map((entry) => canonicalize(entry));
  if (!isRecord(value)) return value;
  const result: Record<string, unknown> = {};
  for (const key of Object.keys(value).sort((left, right) => left.localeCompare(right))) {
    result[key] = canonicalize(value[key]);
  }
  return result;
}

function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalize(value));
}


export function mcpOAuthCallbackPort(projectRoot: string): number {
  const offset = Number.parseInt(projectHash(projectRoot).slice(0, 6), 16) % MCP_OAUTH_CALLBACK_PORT_SPAN;
  return MCP_OAUTH_CALLBACK_BASE_PORT + offset;
}

export function mcpOAuthCallbackUrl(projectRoot: string): string {
  return `http://localhost:${mcpOAuthCallbackPort(projectRoot)}/callback`;
}

function hostHome(env: NodeJS.ProcessEnv): string {
  return env.HOME || os.homedir();
}

function hostClaudeConfigPath(env: NodeJS.ProcessEnv): string {
  return path.join(hostHome(env), ".claude.json");
}

function hostCodexConfigPath(env: NodeJS.ProcessEnv): string {
  const inheritedCodexHome = env.CODEX_HOME && env.CODEX_HOME !== env.RUNFREE_CODEX_HOME && !env.CODEX_HOME.startsWith("/home/agent/")
    ? env.CODEX_HOME
    : undefined;
  const codexHome = inheritedCodexHome && inheritedCodexHome.trim() !== ""
    ? inheritedCodexHome
    : path.join(hostHome(env), ".codex");
  return path.join(codexHome, "config.toml");
}

function safeReadHostText(filePath: string, projectRoot: string, label: string): string | undefined {
  const resolved = path.resolve(filePath);
  if (isPathInsideByRealpath(projectRoot, resolved)) {
    warn(`mcp: skipped ${label} config inside project path: ${path.relative(projectRoot, resolved)}`);
    return undefined;
  }
  try {
    return fs.readFileSync(resolved, "utf8");
  } catch (error) {
    if (error && typeof error === "object" && "code" in error && error.code === "ENOENT") return undefined;
    warn(`mcp: skipped ${label} config ${resolved}: ${printable(error instanceof Error ? error.message : String(error))}`);
    return undefined;
  }
}

function readJsonConfig(filePath: string, projectRoot: string, label: string): Record<string, unknown> | undefined {
  const source = safeReadHostText(filePath, projectRoot, label);
  if (source === undefined) return undefined;
  try {
    const parsed = JSON.parse(source) as unknown;
    if (isRecord(parsed)) return parsed;
  } catch (error) {
    warn(`mcp: skipped ${label} config ${filePath}: ${printable(error instanceof Error ? error.message : String(error))}`);
    return undefined;
  }
  warn(`mcp: skipped ${label} config ${filePath}: expected JSON object`);
  return undefined;
}

// Render text that came from MCP config or remote metadata: escape anything
// that is not printable ASCII (control, C1, bidi, and other formatting
// characters), so it cannot move the cursor or reorder the review.
export function printable(value: string): string {
  return value.replace(/[^\x20-\x7e]/g, (char) => `\\u{${(char.codePointAt(0) ?? 0).toString(16)}}`);
}

// Server names each agent's own `mcp add` accepts (Claude Code: letters,
// digits, `-`, `_`; codex-cli 0.156.1 also `:`, `@`, `/`, `.`), with a length
// cap of Runfree's own. A name outside them is skipped, never generated.
const MCP_SERVER_NAME_MAX_LENGTH = 128;
const MCP_SERVER_NAME_RULES: Record<McpAgent, { pattern: RegExp; characters: string }> = {
  claude: { pattern: /^[A-Za-z0-9_-]+$/, characters: "letters, numbers, '-', '_'" },
  codex: { pattern: /^[A-Za-z0-9_\-:@/.]+$/, characters: "letters, numbers, '-', '_', ':', '@', '/', '.'" },
};

export function mcpServerNameRefusal(agent: McpAgent, name: string): string | undefined {
  if (name === "__proto__") return "server name __proto__ is reserved";
  if (name.length === 0 || name.length > MCP_SERVER_NAME_MAX_LENGTH) {
    return `server name must be 1-${MCP_SERVER_NAME_MAX_LENGTH} characters`;
  }
  const rule = MCP_SERVER_NAME_RULES[agent];
  return rule.pattern.test(name) ? undefined : `server name must use only ${rule.characters}`;
}

// Null-prototype so a server named `__proto__` is kept as an entry (and then
// refused by name) instead of replacing the prototype.
function mcpServersFromRecord(value: unknown): Record<string, Record<string, unknown>> {
  const servers: Record<string, Record<string, unknown>> = Object.create(null);
  if (!isRecord(value)) return servers;
  for (const [name, server] of Object.entries(value)) {
    if (!isRecord(server)) continue;
    servers[name] = server;
  }
  return servers;
}

function projectPathAliases(projectRoot: string): Set<string> {
  const aliases = new Set([path.resolve(projectRoot)]);
  try {
    aliases.add(fs.realpathSync(projectRoot));
  } catch {
    // The resolved path is still useful if realpath is unavailable.
  }
  return aliases;
}

function collectClaudeServers(projectRoot: string, env: NodeJS.ProcessEnv): NativeMcpServer[] {
  const servers: NativeMcpServer[] = [];
  const claudeConfigPath = hostClaudeConfigPath(env);
  const native = readJsonConfig(claudeConfigPath, projectRoot, "claude user");
  if (native) {
    for (const [name, config] of Object.entries(mcpServersFromRecord(native.mcpServers))) {
      servers.push({ agent: "claude", scope: "user", name, config, sourcePath: claudeConfigPath });
    }
    const projects = isRecord(native.projects) ? native.projects : {};
    for (const projectPath of projectPathAliases(projectRoot)) {
      const projectConfig = projects[projectPath];
      if (!isRecord(projectConfig)) continue;
      for (const [name, config] of Object.entries(mcpServersFromRecord(projectConfig.mcpServers))) {
        servers.push({ agent: "claude", scope: "local", name, config, sourcePath: claudeConfigPath });
      }
    }
  }

  const projectMcpPath = path.join(projectRoot, ".mcp.json");
  let projectSource: string | undefined;
  try {
    projectSource = safeReadProjectFile(projectRoot, projectMcpPath);
  } catch (error) {
    warn(`mcp: skipped project claude config .mcp.json: ${printable(error instanceof Error ? error.message : String(error))}`);
  }
  if (projectSource !== undefined) {
    if (projectSource.trim() === "") return servers;
    try {
      const parsed = JSON.parse(projectSource) as unknown;
      for (const [name, config] of Object.entries(mcpServersFromRecord(isRecord(parsed) ? parsed.mcpServers : undefined))) {
        servers.push({ agent: "claude", scope: "project", name, config, sourcePath: projectMcpPath });
      }
    } catch (error) {
      warn(`mcp: skipped project claude config .mcp.json: ${printable(error instanceof Error ? error.message : String(error))}`);
    }
  }

  return servers;
}

function unsupportedCodexTomlValuePath(value: unknown, path: string): string | undefined {
  if (typeof value === "string" || typeof value === "boolean") return undefined;
  if (typeof value === "number") return Number.isFinite(value) ? undefined : path;
  if (Array.isArray(value)) return value.every((item) => typeof item === "string") ? undefined : path;
  if (!isPlainRecord(value)) return path;
  for (const [key, entry] of Object.entries(value)) {
    if (typeof entry === "string" || typeof entry === "boolean") continue;
    if (typeof entry === "number" && Number.isFinite(entry)) continue;
    if (Array.isArray(entry) && entry.every((item) => typeof item === "string")) continue;
    return `${path}.${key}`;
  }
  return undefined;
}

function parseCodexToml(source: string): Record<string, Record<string, unknown>> {
  const servers: Record<string, Record<string, unknown>> = Object.create(null);
  let parsed: Record<string, unknown>;
  try {
    parsed = parseToml(source, { maxDepth: 32 });
  } catch (error) {
    warn(`mcp: skipped codex config reason=invalid TOML: ${printable(error instanceof Error ? error.message : String(error))}`);
    return servers;
  }
  if (!isPlainRecord(parsed.mcp_servers)) return servers;
  for (const [name, config] of Object.entries(parsed.mcp_servers)) {
    if (!isPlainRecord(config)) continue;
    let unsupportedPath: string | undefined;
    for (const [key, value] of Object.entries(config)) {
      unsupportedPath = unsupportedCodexTomlValuePath(value, key);
      if (unsupportedPath) break;
    }
    if (unsupportedPath) {
      warn(`mcp: skipped codex server ${printable(name)} reason=unsupported TOML value for ${printable(unsupportedPath)}`);
      continue;
    }
    servers[name] = config;
  }
  return servers;
}

function collectCodexServers(projectRoot: string, env: NodeJS.ProcessEnv): NativeMcpServer[] {
  const servers: NativeMcpServer[] = [];
  const codexConfigPath = hostCodexConfigPath(env);
  const nativeSource = safeReadHostText(codexConfigPath, projectRoot, "codex user");
  if (nativeSource !== undefined) {
    for (const [name, config] of Object.entries(parseCodexToml(nativeSource))) {
      servers.push({ agent: "codex", scope: "user", name, config, sourcePath: codexConfigPath });
    }
  }

  const projectCodexPath = path.join(projectRoot, ".codex", "config.toml");
  let projectSource: string | undefined;
  try {
    projectSource = safeReadProjectFile(projectRoot, projectCodexPath);
  } catch (error) {
    warn(`mcp: skipped project codex config .codex/config.toml: ${printable(error instanceof Error ? error.message : String(error))}`);
  }
  if (projectSource !== undefined) {
    for (const [name, config] of Object.entries(parseCodexToml(projectSource))) {
      servers.push({ agent: "codex", scope: "project", name, config, sourcePath: projectCodexPath });
    }
  }
  return servers;
}

// L1: a URL is loopback class when WHATWG parsing yields exactly `http:` and
// `127.0.0.1`. WHATWG folds `127.1`, `2130706433`, `0x7f.0.0.1`, and
// `127.0.0.1.` to `127.0.0.1`, the address every agent's parser dials.
function loopbackUrl(raw: string): URL | undefined {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "http:" && parsed.hostname === "127.0.0.1" ? parsed : undefined;
  } catch {
    return undefined;
  }
}

function nativeTransport(server: NativeMcpServer): McpTransport | undefined {
  const type = typeof server.config.type === "string" ? server.config.type : undefined;
  if (type === "stdio") return "stdio";
  // Any other `type` with a loopback URL (Claude `sse`, `streamable-http`) is
  // classed here and refused by name in `prepareLoopbackHttpServer` (N5).
  if (typeof server.config.url === "string" && loopbackUrl(server.config.url)) return "http-loopback";
  if (type === "http") return "http";
  if (typeof server.config.url === "string") return "http";
  if (typeof server.config.command === "string") return "stdio";
  return undefined;
}

// A deliberate refusal to import an MCP server. The inventory turns it into
// an `unsupported` decision carrying `refused` as the reason and prints the one
// warning line for it; `undefined` from a prepare function instead means the
// entry is deliberately not imported and not a problem to report.
type McpRefusal = { refused: string };

const LOOPBACK_REASONS = {
  userinfo: "loopback MCP URL must not contain a username or password",
  fragment: "loopback MCP URL must not contain a fragment",
  dollar: "loopback MCP URL must not contain $; the agent would expand it",
  portZero: "loopback MCP port must be between 1 and 65535",
  reserved: (port: number, why: string) => `loopback MCP port ${port} is reserved: ${why}`,
  claudeType: (type: string) => `loopback MCP supports only Claude type "http", not ${type}`,
  credentials: "loopback MCP cannot carry credentials or OAuth: its traffic does not pass the proxy",
  key: (key: string) => `loopback MCP does not support config key ${key}`,
  keyType: (key: string, expected: string) => `loopback MCP config key ${key} must be ${expected}`,
  localhost: "loopback MCP must use 127.0.0.1, not localhost: localhost may resolve to ::1, which the session relay does not bind",
  otherLoopback: "loopback MCP must use 127.0.0.1",
  ipv6: "loopback MCP must use 127.0.0.1: the session relay binds IPv4 loopback only",
  plainHttp: "remote HTTP MCP must use https; plain HTTP is allowed only to 127.0.0.1",
} as const;

function isMcpRefusal(value: PreparedMcpServer | McpRefusal | undefined): value is McpRefusal {
  return value !== undefined && "refused" in value;
}

function normalizeMcpUrl(url: string): McpRefusal | { host: string; pathPrefix: string; url: string } {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { refused: "invalid URL" };
  }
  if (parsed.protocol !== "https:") {
    if (parsed.protocol !== "http:") return { refused: "remote HTTP MCP must use https" };
    // `http://127.0.0.1` is `http-loopback` and never reaches here.
    if (parsed.hostname === "localhost") return { refused: LOOPBACK_REASONS.localhost };
    if (parsed.hostname.startsWith("[")) return { refused: LOOPBACK_REASONS.ipv6 };
    if (isIP(parsed.hostname) === 4 && parsed.hostname.startsWith("127.")) return { refused: LOOPBACK_REASONS.otherLoopback };
    return { refused: LOOPBACK_REASONS.plainHttp };
  }
  const bare = parsed.hostname.startsWith("[") ? parsed.hostname.slice(1, -1) : parsed.hostname;
  if (isIpLiteralHostname(bare)) return { refused: "HTTPS MCP endpoint must be a hostname, not an IP address" };
  let host: string;
  try {
    host = normalizeHostname(parsed.hostname);
  } catch (error) {
    return { refused: error instanceof Error ? error.message : String(error) };
  }
  return {
    host,
    pathPrefix: normalizePathPrefix(parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : "/"),
    url,
  };
}

function stringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string")) return undefined;
  return value;
}

function stringRecord(value: unknown): Record<string, string> | undefined {
  if (!isRecord(value)) return undefined;
  const entries: Record<string, string> = {};
  for (const [key, item] of Object.entries(value)) {
    if (typeof item !== "string") return undefined;
    entries[key] = item;
  }
  return entries;
}

function boolValue(value: unknown): boolean | undefined {
  return typeof value === "boolean" ? value : undefined;
}

function numberValue(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function headerEnvReference(value: string): { env: string; scheme: "bearer" | "raw" } | undefined {
  const trimmed = value.trim();
  const bearer = /^Bearer\s+(?:\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*))$/i.exec(trimmed);
  if (bearer) return { env: bearer[1] ?? bearer[2], scheme: "bearer" };
  const raw = /^(?:\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*))$/.exec(trimmed);
  if (raw) return { env: raw[1] ?? raw[2], scheme: "raw" };
  return undefined;
}

// The proxy token name a static header of an MCP server is bound to.
export function mcpStaticTokenName(agent: McpAgent, serverName: string, header: string): string {
  return tokenNameFor(agent, serverName, header);
}

function tokenNameFor(agent: McpAgent, serverName: string, header: string): string {
  const raw = `mcp-${agent}-${serverName}-${header.toLowerCase() === "authorization" ? "auth" : header}`;
  let slug = raw.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "");
  if (!/^[a-z]/.test(slug)) slug = `mcp-${slug}`;
  if (slug.length <= 64) return slug;
  const hash = crypto.createHash("sha256").update(raw).digest("hex").slice(0, 8);
  return `${slug.slice(0, 55).replace(/[-_]+$/g, "")}-${hash}`;
}

function bindingFor(
  agent: McpAgent,
  serverName: string,
  host: string,
  pathPrefix: string,
  header: string,
  env: string | undefined,
  scheme: "bearer" | "raw",
): HeaderTokenBinding {
  return {
    tokenName: tokenNameFor(agent, serverName, header),
    env,
    credential: {
      host,
      header,
      scheme,
      ...(pathPrefix === "/" ? {} : { pathPrefix }),
    },
  };
}

function literalHeaderScheme(value: string): "bearer" | "raw" {
  return /^Bearer\s+\S+/i.test(value.trim()) ? "bearer" : "raw";
}

function codexGeneratedOptions(config: Record<string, unknown>, includeUrl: string | undefined): CodexGeneratedServer {
  return {
    ...(includeUrl ? { url: includeUrl } : {}),
    ...(stringArray(config.enabled_tools) ? { enabled_tools: stringArray(config.enabled_tools) } : {}),
    ...(stringArray(config.disabled_tools) ? { disabled_tools: stringArray(config.disabled_tools) } : {}),
    ...(stringArray(config.scopes) ? { scopes: stringArray(config.scopes) } : {}),
    ...(boolValue(config.enabled) === undefined ? {} : { enabled: boolValue(config.enabled) }),
    ...(boolValue(config.oauth) === undefined ? {} : { oauth: boolValue(config.oauth) }),
    ...(boolValue(config.required) === undefined ? {} : { required: boolValue(config.required) }),
    ...(typeof config.oauth_resource === "string" ? { oauth_resource: config.oauth_resource } : {}),
    ...(numberValue(config.startup_timeout_sec) === undefined ? {} : { startup_timeout_sec: numberValue(config.startup_timeout_sec) }),
    ...(numberValue(config.tool_timeout_sec) === undefined ? {} : { tool_timeout_sec: numberValue(config.tool_timeout_sec) }),
  };
}

function hasOAuthConfig(server: NativeMcpServer): boolean {
  if (isRecord(server.config.oauth)) return true;
  if (typeof server.config.oauth === "boolean") return server.config.oauth;
  if (typeof server.config.oauth_resource === "string") return true;
  if (typeof server.config.authServerMetadataUrl === "string") return true;
  if (typeof server.config.mcp_oauth_callback_port === "number") return true;
  return false;
}

function httpsUrl(value: unknown): URL | undefined {
  if (typeof value !== "string") return undefined;
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" ? parsed : undefined;
  } catch {
    return undefined;
  }
}

const OAUTH_METADATA_IP_REASON = "OAuth metadata URL must be a hostname, not an IP address";
const OAUTH_TOKEN_ENDPOINT_IP_REASON = "OAuth token endpoint must be a hostname, not an IP address";
const OAUTH_METADATA_SCHEME_REASON = "OAuth metadata URL must use https";
const OAUTH_TOKEN_ENDPOINT_SCHEME_REASON = "OAuth token endpoint must use https";

// An OAuth URL host becomes an effective policy host, so it must be a name:
// WHATWG folds decimal and hex IPv4 forms first, and IPv6 keeps its brackets.
function ipLiteralUrlHost(parsed: URL): boolean {
  const bare = parsed.hostname.startsWith("[") ? parsed.hostname.slice(1, -1) : parsed.hostname;
  return isIpLiteralHostname(bare);
}

// A configured OAuth URL on an HTTPS MCP server. Absent is fine; anything else
// must be an https URL naming a host. A non-https value can never reach its
// issuer (the proxy refuses plain HTTP, and http://127.0.0.1 is the agent's own
// loopback, outside OAuth mediation), yet it would still be copied into the
// generated agent config, so it is refused rather than ignored.
function configuredOAuthUrl(value: unknown, reasons: { scheme: string; ip: string }): McpRefusal | URL | undefined {
  if (value === undefined || value === null) return undefined;
  const parsed = httpsUrl(value);
  if (!parsed) return { refused: reasons.scheme };
  if (ipLiteralUrlHost(parsed)) return { refused: reasons.ip };
  return parsed;
}

function oauthAuthServerMetadataUrl(config: Record<string, unknown>): McpRefusal | string | undefined {
  const candidates = [config.authServerMetadataUrl, isRecord(config.oauth) ? config.oauth.authServerMetadataUrl : undefined];
  let selected: string | undefined;
  for (const candidate of candidates) {
    const parsed = configuredOAuthUrl(candidate, { scheme: OAUTH_METADATA_SCHEME_REASON, ip: OAUTH_METADATA_IP_REASON });
    if (parsed === undefined) continue;
    if ("refused" in parsed) return parsed;
    selected ??= candidate as string;
  }
  return selected;
}

function tokenEndpointFromConfigValue(value: unknown): McpRefusal | { host: string; path: string } | undefined {
  const parsed = configuredOAuthUrl(value, { scheme: OAUTH_TOKEN_ENDPOINT_SCHEME_REASON, ip: OAUTH_TOKEN_ENDPOINT_IP_REASON });
  if (parsed === undefined || "refused" in parsed) return parsed;
  let host: string;
  try {
    host = normalizeHostname(parsed.hostname);
  } catch (error) {
    return { refused: `OAuth token endpoint: ${error instanceof Error ? error.message : String(error)}` };
  }
  return { host, path: normalizePathPrefix(parsed.pathname || "/") };
}

function oauthTokenEndpoints(config: Record<string, unknown>): McpRefusal | Array<{ host: string; path: string }> {
  const endpoints: Array<{ host: string; path: string }> = [];
  const sources = [config, ...(isRecord(config.oauth) ? [config.oauth] : [])];
  for (const source of sources) {
    for (const key of ["tokenEndpoint", "token_endpoint", "tokenUrl", "token_url"]) {
      const endpoint = tokenEndpointFromConfigValue(source[key]);
      if (endpoint === undefined) continue;
      if ("refused" in endpoint) return endpoint;
      endpoints.push(endpoint);
    }
  }
  return Array.from(new Map(endpoints.map((endpoint) => [`${endpoint.host}\0${endpoint.path}`, endpoint])).values());
}

function oauthPolicyFor(config: Record<string, unknown>, parsed: { host: string; pathPrefix: string }): McpRefusal | McpOAuthServerPolicyJson {
  const authServerMetadataUrl = oauthAuthServerMetadataUrl(config);
  if (typeof authServerMetadataUrl === "object") return authServerMetadataUrl;
  const tokenEndpoints = oauthTokenEndpoints(config);
  if ("refused" in tokenEndpoints) return tokenEndpoints;
  return {
    resourceHost: parsed.host,
    resourcePathPrefix: parsed.pathPrefix,
    ...(authServerMetadataUrl ? { oauth: { authServerMetadataUrl } } : {}),
    ...(tokenEndpoints.length > 0 ? { tokenEndpoints } : {}),
  };
}

const SAFE_OAUTH_CONFIG_KEYS = new Set([
  "authServerMetadataUrl",
  "authorizationEndpoint",
  "authorization_endpoint",
  "clientId",
  "client_id",
  "issuer",
  "scope",
  "scopes",
  "tokenEndpoint",
  "tokenUrl",
  "token_endpoint",
  "token_url",
]);

function sanitizedOauthConfig(value: unknown): true | Record<string, unknown> | undefined {
  if (typeof value === "boolean") return value ? true : undefined;
  if (!isRecord(value)) return undefined;
  const sanitized: Record<string, unknown> = {};
  for (const [key, entry] of Object.entries(value)) {
    if (!SAFE_OAUTH_CONFIG_KEYS.has(key)) continue;
    if (typeof entry === "string" || typeof entry === "number" || typeof entry === "boolean") {
      sanitized[key] = entry;
      continue;
    }
    if (Array.isArray(entry) && entry.every((item) => typeof item === "string")) {
      sanitized[key] = entry;
    }
  }
  return Object.keys(sanitized).length > 0 ? sanitized : true;
}

type McpLogEvent = {
  kind: "imported" | "skipped";
  scope: string;
  agent: "claude" | "codex";
  name: string;
  detail: string;
  // Set on the unapproved-project skip so several collapse into one line.
  unapprovedProject?: true;
};

type PrepareServerOptions = {
  allowProject?: boolean;
  // false: silent. A function collects events for the caller to render
  // (filtered to the launched agent and collapsed across agents). Otherwise
  // each event renders as a warning line at once.
  log?: boolean | ((event: McpLogEvent) => void);
};

function renderMcpLogEvent(event: McpLogEvent, agents: readonly string[] = [event.agent]): string {
  const who = agents.length === 1 ? `${agents[0]} server` : `server (${agents.join(", ")})`;
  return `mcp: ${event.kind} ${event.scope} ${who} ${event.name} ${event.detail}`;
}

function logMcp(options: PrepareServerOptions, event: McpLogEvent): void {
  if (options.log === false) return;
  if (typeof options.log === "function") {
    options.log(event);
    return;
  }
  warn(renderMcpLogEvent(event));
}

// The launch context for MCP log lines: `agent` filters import/skip lines to
// the launched agent (a `runfree claude` launch does not report Codex's
// servers); `verbose` gates the OAuth callback guidance. Set by the launch and
// `up` paths in this process before the effective controls are prepared.
let mcpLogContext: { agent?: "claude" | "codex"; verbose?: boolean } = {};

export function setMcpLogContext(context: { agent?: "claude" | "codex"; verbose?: boolean }): void {
  mcpLogContext = { ...context };
}

export function mcpLogContextForTest(): { agent?: "claude" | "codex"; verbose?: boolean } {
  return mcpLogContext;
}

function prepareHttpServer(server: NativeMcpServer, options: PrepareServerOptions = {}): PreparedMcpServer | McpRefusal | undefined {
  if (server.scope === "project" && !options.allowProject) return undefined;
  const url = typeof server.config.url === "string" ? server.config.url : "";
  const parsed = normalizeMcpUrl(url);
  if ("refused" in parsed) return parsed;
  if (hasOAuthConfig(server)) {
    const oauthPolicy = oauthPolicyFor(server.config, parsed);
    if ("refused" in oauthPolicy) return oauthPolicy;
    const oauthConfig = sanitizedOauthConfig(server.config.oauth);
    logMcp(options, { kind: "imported", scope: server.scope, agent: server.agent, name: server.name, detail: "transport=http auth=oauth" });
    return {
      agent: server.agent,
      auth: "oauth",
      name: server.name,
      source: server.scope,
      transport: "http",
      tokenBindings: [],
      endpoint: {
        host: parsed.host,
        path: parsed.pathPrefix,
      },
      oauthPolicy,
      claudeConfig: server.agent === "claude"
        ? {
          type: "http",
          url: parsed.url,
          ...(oauthConfig !== undefined ? { oauth: oauthConfig } : {}),
          ...(typeof server.config.authServerMetadataUrl === "string" ? { authServerMetadataUrl: server.config.authServerMetadataUrl } : {}),
        }
        : undefined,
      codexConfig: server.agent === "codex"
        ? {
          ...codexGeneratedOptions(server.config, parsed.url),
          oauth: true,
        }
        : undefined,
    };
  }

  const bindings: HeaderTokenBinding[] = [];
  if (server.agent === "codex") {
    const bearerEnv = typeof server.config.bearer_token_env_var === "string" ? server.config.bearer_token_env_var : undefined;
    if (bearerEnv) {
      if (!ENV_NAME_RE.test(bearerEnv)) {
        return { refused: "invalid bearer token env var" };
      }
      bindings.push(bindingFor(server.agent, server.name, parsed.host, parsed.pathPrefix, "Authorization", bearerEnv, "bearer"));
    }
    const envHeaders = stringRecord(server.config.env_http_headers);
    if (envHeaders) {
      for (const [header, envName] of Object.entries(envHeaders)) {
        if (!ENV_NAME_RE.test(envName)) {
          return { refused: "invalid env header source" };
        }
        bindings.push(bindingFor(server.agent, server.name, parsed.host, parsed.pathPrefix, header, envName, "raw"));
      }
    }
    if (isRecord(server.config.http_headers) && Object.keys(server.config.http_headers).length > 0) {
      const headers = stringRecord(server.config.http_headers);
      if (!headers) {
        return { refused: "invalid static HTTP headers" };
      }
      if (server.scope !== "project") {
        return { refused: "literal static HTTP headers require host-owned credential source reconfiguration" };
      }
      for (const [header, value] of Object.entries(headers)) {
        bindings.push(bindingFor(server.agent, server.name, parsed.host, parsed.pathPrefix, header, undefined, literalHeaderScheme(value)));
      }
    }
  } else {
    if (typeof server.config.headersHelper === "string") {
      return { refused: "headersHelper would execute a host command" };
    }
    const headers = stringRecord(server.config.headers);
    if (headers) {
      for (const [header, value] of Object.entries(headers)) {
        const reference = headerEnvReference(value);
        if (!reference) {
          if (server.scope !== "project") {
            return { refused: "literal static HTTP headers require host-owned credential source reconfiguration" };
          }
          bindings.push(bindingFor(server.agent, server.name, parsed.host, parsed.pathPrefix, header, undefined, literalHeaderScheme(value)));
          continue;
        }
        bindings.push(bindingFor(server.agent, server.name, parsed.host, parsed.pathPrefix, header, reference.env, reference.scheme));
      }
    }
  }

  const auth = bindings.length === 0 ? "public" : "static";
  const publicOauthPolicy = auth === "public" ? oauthPolicyFor(server.config, parsed) : undefined;
  if (publicOauthPolicy !== undefined && "refused" in publicOauthPolicy) return publicOauthPolicy;
  logMcp(options, { kind: "imported", scope: server.scope, agent: server.agent, name: server.name, detail: `transport=http auth=${auth}` });
  return {
    agent: server.agent,
    auth,
    name: server.name,
    source: server.scope,
    transport: "http",
    tokenBindings: bindings,
    endpoint: {
      host: parsed.host,
      path: parsed.pathPrefix,
    },
    // Public remote HTTP MCP servers commonly advertise OAuth dynamically at
    // runtime (HTTP 401 + WWW-Authenticate), so register the resource binding
    // for the proxy mediator and start the callback bridge. This adds no egress:
    // only the already-allowlisted resource host is recorded, and the proxy
    // mediates tokens lazily behind the firewall. Static-header servers carry a
    // credential and never run OAuth, so they get no resource binding.
    ...(publicOauthPolicy ? { oauthPolicy: publicOauthPolicy } : {}),
    claudeConfig: server.agent === "claude" ? { type: "http", url: parsed.url } : undefined,
    codexConfig: server.agent === "codex" ? codexGeneratedOptions(server.config, parsed.url) : undefined,
  };
}

// L2: credential and OAuth keys of either agent. Loopback traffic never
// passes the proxy, so a credential would have to live in the agent config.
const LOOPBACK_CREDENTIAL_KEYS = new Set([
  "authServerMetadataUrl",
  "bearer_token_env_var",
  "env_http_headers",
  "headers",
  "headersHelper",
  "http_headers",
  "http_headers_helper",
  "mcp_oauth_callback_port",
  "oauth",
  "oauth_resource",
  "scopes",
]);

// S3: the only keys a loopback entry may carry, per agent.
const LOOPBACK_ALLOWED_KEYS: Record<McpAgent, ReadonlySet<string>> = {
  claude: new Set(["type", "url"]),
  codex: new Set(["url", "enabled", "required", "enabled_tools", "disabled_tools", "startup_timeout_sec", "tool_timeout_sec"]),
};

function pickCodexLoopbackOptions(config: Record<string, unknown>): CodexGeneratedServer {
  return {
    ...(stringArray(config.enabled_tools) ? { enabled_tools: stringArray(config.enabled_tools) } : {}),
    ...(stringArray(config.disabled_tools) ? { disabled_tools: stringArray(config.disabled_tools) } : {}),
    ...(boolValue(config.enabled) === undefined ? {} : { enabled: boolValue(config.enabled) }),
    ...(boolValue(config.required) === undefined ? {} : { required: boolValue(config.required) }),
    ...(numberValue(config.startup_timeout_sec) === undefined ? {} : { startup_timeout_sec: numberValue(config.startup_timeout_sec) }),
    ...(numberValue(config.tool_timeout_sec) === undefined ? {} : { tool_timeout_sec: numberValue(config.tool_timeout_sec) }),
  };
}

// F7: the type each allowlisted Codex option must have. A wrongly typed option
// is refused, never dropped: a dropped `enabled_tools` would widen the tool set
// to every tool the server offers. Loopback only; HTTPS keeps
// `codexGeneratedOptions`, which drops it.
const LOOPBACK_CODEX_OPTION_TYPES: Record<string, { expected: string; valid: (value: unknown) => boolean }> = {
  enabled: { expected: "a boolean", valid: (value) => typeof value === "boolean" },
  required: { expected: "a boolean", valid: (value) => typeof value === "boolean" },
  enabled_tools: { expected: "an array of strings", valid: (value) => stringArray(value) !== undefined },
  disabled_tools: { expected: "an array of strings", valid: (value) => stringArray(value) !== undefined },
  startup_timeout_sec: { expected: "a finite number of at least 0", valid: (value) => (numberValue(value) ?? -1) >= 0 },
  tool_timeout_sec: { expected: "a finite number of at least 0", valid: (value) => (numberValue(value) ?? -1) >= 0 },
};

function loopbackKeyRefusal(server: NativeMcpServer): McpRefusal | undefined {
  const keys = Object.keys(server.config);
  if (hasOAuthConfig(server) || keys.some((key) => LOOPBACK_CREDENTIAL_KEYS.has(key))) {
    return { refused: LOOPBACK_REASONS.credentials };
  }
  const unknown = keys.find((key) => !LOOPBACK_ALLOWED_KEYS[server.agent].has(key));
  if (unknown !== undefined) return { refused: LOOPBACK_REASONS.key(printable(unknown)) };
  if (server.agent !== "codex") return undefined;
  for (const key of keys) {
    const type = LOOPBACK_CODEX_OPTION_TYPES[key];
    if (type && !type.valid(server.config[key])) return { refused: LOOPBACK_REASONS.keyType(key, type.expected) };
  }
  return undefined;
}

// An `http-loopback` server: auth `none`, no endpoint, no OAuth policy, no
// token bindings, so it projects nothing into any proxy policy (B1). Its
// config carries the normalized `href`, so the approved digest and the running
// config name the same target (S4).
function prepareLoopbackHttpServer(server: NativeMcpServer, options: PrepareServerOptions = {}): PreparedMcpServer | McpRefusal | undefined {
  if (server.scope === "project" && !options.allowProject) return undefined;
  const raw = typeof server.config.url === "string" ? server.config.url : "";
  const parsed = loopbackUrl(raw);
  if (!parsed) return { refused: "invalid URL" };
  if (raw.includes("$")) return { refused: LOOPBACK_REASONS.dollar };
  if (parsed.username !== "" || parsed.password !== "") return { refused: LOOPBACK_REASONS.userinfo };
  if (parsed.hash !== "" || parsed.href.endsWith("#")) return { refused: LOOPBACK_REASONS.fragment };
  const port = parsed.port === "" ? 80 : Number(parsed.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return { refused: LOOPBACK_REASONS.portZero };
  const reserved = refusedHostServicePortReason(port);
  if (reserved !== undefined) return { refused: LOOPBACK_REASONS.reserved(port, reserved) };
  if (server.agent === "claude" && server.config.type !== undefined && server.config.type !== "http") {
    return { refused: LOOPBACK_REASONS.claudeType(printable(String(server.config.type))) };
  }
  const keyRefusal = loopbackKeyRefusal(server);
  if (keyRefusal) return keyRefusal;
  logMcp(options, { kind: "imported", scope: server.scope, agent: server.agent, name: server.name, detail: "transport=http-loopback auth=none" });
  return {
    agent: server.agent,
    auth: "none",
    name: server.name,
    source: server.scope,
    transport: "http-loopback",
    tokenBindings: [],
    loopbackPort: port,
    claudeConfig: server.agent === "claude" ? { type: "http", url: parsed.href } : undefined,
    codexConfig: server.agent === "codex" ? { url: parsed.href, ...pickCodexLoopbackOptions(server.config) } : undefined,
  };
}

function looksLikeHostPath(value: string, projectRoot: string): boolean {
  if (value.startsWith(projectRoot)) return true;
  if (/^\/(?:Users|Volumes|private|var\/folders)\//.test(value)) return true;
  if (/^[A-Za-z]:\\/.test(value)) return true;
  if (value.startsWith("file://")) return true;
  return false;
}

function containerLocalStdioRefusal(server: NativeMcpServer, projectRoot: string): McpRefusal | undefined {
  const command = typeof server.config.command === "string" ? server.config.command : "";
  if (command.trim() === "" || command.includes("/") || command.includes("\\") || path.isAbsolute(command)) {
    return { refused: "local stdio command must be installed in the container PATH" };
  }
  const args = stringArray(server.config.args) ?? [];
  for (const arg of args) {
    if (looksLikeHostPath(arg, projectRoot)) {
      return { refused: "local stdio args contain a host path" };
    }
  }
  const cwd = typeof server.config.cwd === "string" ? server.config.cwd : undefined;
  if (cwd && looksLikeHostPath(cwd, projectRoot)) {
    return { refused: "local stdio cwd is a host path" };
  }
  return undefined;
}

function prepareStdioServer(server: NativeMcpServer, projectRoot: string, options: PrepareServerOptions = {}): PreparedMcpServer | McpRefusal | undefined {
  if (server.scope === "project" && !options.allowProject) return undefined;
  const refusal = containerLocalStdioRefusal(server, projectRoot);
  if (refusal) return refusal;
  const command = server.config.command as string;
  const args = stringArray(server.config.args);
  const env = stringRecord(server.config.env);
  if (env && Object.keys(env).length > 0) {
    return { refused: "local stdio env would expose host config values to the agent" };
  }
  const cwd = typeof server.config.cwd === "string" ? server.config.cwd : undefined;
  logMcp(options, { kind: "imported", scope: server.scope, agent: server.agent, name: server.name, detail: "transport=stdio auth=none" });
  return {
    agent: server.agent,
    auth: "none",
    name: server.name,
    source: server.scope,
    transport: "stdio",
    tokenBindings: [],
    claudeConfig: server.agent === "claude"
      ? {
        type: "stdio",
        command,
        ...(args ? { args } : {}),
      }
      : undefined,
    codexConfig: server.agent === "codex"
      ? {
        ...codexGeneratedOptions(server.config, undefined),
        command,
        ...(args ? { args } : {}),
        ...(cwd ? { cwd } : {}),
      }
      : undefined,
  };
}

function isDesktopBuiltIn(server: NativeMcpServer): boolean {
  return nativeTransport(server) === "stdio" && isCodexDesktopBuiltIn({ agent: server.agent, name: server.name, config: server.config });
}

function prepareServer(server: NativeMcpServer, projectRoot: string, options: PrepareServerOptions = {}): PreparedMcpServer | McpRefusal | undefined {
  const transport = nativeTransport(server);
  if (transport === "http-loopback") return prepareLoopbackHttpServer(server, options);
  if (transport === "http") return prepareHttpServer(server, options);
  if (transport === "stdio") {
    // A Codex Desktop built-in is skipped before the generic STDIO rules, so
    // it neither warns nor reaches the generated config.
    if (isDesktopBuiltIn(server)) return undefined;
    return prepareStdioServer(server, projectRoot, options);
  }
  if (server.scope !== "project") logMcp(options, { kind: "skipped", scope: server.scope, agent: server.agent, name: server.name, detail: "reason=unsupported MCP transport" });
  return undefined;
}

export function discoverMcpServers(projectRoot: string, env: NodeJS.ProcessEnv): NativeMcpServer[] {
  return [
    ...collectClaudeServers(projectRoot, env),
    ...collectCodexServers(projectRoot, env),
  ];
}

export function mcpApprovalPath(stateDir: string): string {
  return path.join(stateDir, MCP_APPROVAL_FILE);
}

export function mcpRulesPath(stateDir: string): string {
  return path.join(stateDir, MCP_RULES_FILE);
}

function emptyMcpApprovals(projectRoot: string): McpApprovalFile {
  return {
    approvals: {},
    projectHash: projectHash(projectRoot),
    schemaVersion: 1,
  };
}

function isMcpApprovalRecord(value: unknown): value is McpApprovalRecord {
  if (!isRecord(value)) return false;
  return value.schemaVersion === 1
    && value.source === "project"
    && isMcpAgentId(typeof value.agent === "string" ? value.agent : undefined)
    && typeof value.approvedAt === "string"
    && typeof value.digest === "string"
    && typeof value.server === "string"
    && typeof value.summary === "string"
    && (value.auth === "public" || value.auth === "static" || value.auth === "oauth" || value.auth === "none")
    && (value.transport === "http" || value.transport === "http-loopback" || value.transport === "stdio");
}

export function readMcpApprovals(projectRoot: string, filePath?: string): McpApprovalFile {
  const empty = emptyMcpApprovals(projectRoot);
  if (!filePath) return empty;
  if (isPathInsideByRealpath(projectRoot, filePath)) {
    warn("mcp: ignored project-controlled approval file; MCP approvals must live outside the project");
    return empty;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(filePath, "utf8")) as unknown;
  } catch (error) {
    if (error && typeof error === "object" && "code" in error && error.code === "ENOENT") return empty;
    warn(`mcp: ignored malformed approval file ${filePath}: ${printable(error instanceof Error ? error.message : String(error))}`);
    return empty;
  }
  if (!isRecord(parsed) || parsed.schemaVersion !== 1 || parsed.projectHash !== projectHash(projectRoot) || !isRecord(parsed.approvals)) {
    return empty;
  }
  const approvals: Record<string, McpApprovalRecord> = {};
  for (const [key, record] of Object.entries(parsed.approvals)) {
    if (isMcpApprovalRecord(record)) approvals[key] = record;
  }
  return {
    approvals,
    projectHash: projectHash(projectRoot),
    schemaVersion: 1,
  };
}

function writeMcpApprovals(projectRoot: string, filePath: string, approvals: McpApprovalFile): void {
  if (isPathInsideByRealpath(projectRoot, filePath)) {
    throw new Error("MCP approval file must be outside the project");
  }
  atomicReplaceFile(filePath, `${JSON.stringify(approvals, null, 2)}\n`, 0o600);
}

function emptyMcpRules(projectRoot: string): McpRulesFile {
  return {
    projectHash: projectHash(projectRoot),
    rules: {},
    schemaVersion: 1,
  };
}

function isMcpWriteAction(value: unknown): value is McpWriteAction {
  return value === "allow" || value === "ask" || value === "deny";
}

function isMcpToolPolicy(value: unknown): value is McpToolOperationPolicyJson {
  return isRecord(value) && isMcpWriteAction(value.writeAction);
}

function isMcpRuleRecord(value: unknown): value is McpRuleRecord {
  if (!isRecord(value)) return false;
  if (value.schemaVersion !== 1) return false;
  if (value.agent !== "claude" && value.agent !== "codex") return false;
  if (value.source !== "user" && value.source !== "local" && value.source !== "project") return false;
  if (typeof value.server !== "string" || value.server === "") return false;
  if (typeof value.identity !== "string" || value.identity === "") return false;
  if (typeof value.updatedAt !== "string") return false;
  if (value.defaultToolWriteAction !== undefined && !isMcpWriteAction(value.defaultToolWriteAction)) return false;
  if (value.tools !== undefined) {
    if (!isRecord(value.tools)) return false;
    for (const [tool, policy] of Object.entries(value.tools)) {
      if (tool === "" || !isMcpToolPolicy(policy)) return false;
    }
  }
  return true;
}

export function readMcpRules(projectRoot: string, filePath?: string): McpRulesFile {
  const empty = emptyMcpRules(projectRoot);
  if (!filePath) return empty;
  if (isPathInsideByRealpath(projectRoot, filePath)) {
    warn("mcp: ignored project-controlled rules file; MCP rules must live outside the project");
    return empty;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(filePath, "utf8")) as unknown;
  } catch (error) {
    if (error && typeof error === "object" && "code" in error && error.code === "ENOENT") return empty;
    warn(`mcp: ignored malformed rules file ${filePath}: ${printable(error instanceof Error ? error.message : String(error))}`);
    return empty;
  }
  if (!isRecord(parsed) || parsed.schemaVersion !== 1 || parsed.projectHash !== projectHash(projectRoot) || !isRecord(parsed.rules)) {
    return empty;
  }
  const rules: Record<string, McpRuleRecord> = {};
  for (const [key, record] of Object.entries(parsed.rules)) {
    if (isMcpRuleRecord(record)) rules[key] = record;
  }
  return {
    projectHash: projectHash(projectRoot),
    rules,
    schemaVersion: 1,
  };
}

export function writeMcpRules(projectRoot: string, filePath: string, rules: McpRulesFile): void {
  if (isPathInsideByRealpath(projectRoot, filePath)) {
    throw new Error("MCP rules file must be outside the project");
  }
  atomicReplaceFile(filePath, `${JSON.stringify(rules, null, 2)}\n`, 0o600);
}

function approvalKey(agent: McpAgent, serverName: string, digest: string): string {
  return `${agent}:${encodeURIComponent(serverName)}:${digest}`;
}

function approvalFor(approvals: McpApprovalFile, agent: McpAgent, serverName: string, digest: string): McpApprovalRecord | undefined {
  return approvals.approvals[approvalKey(agent, serverName, digest)];
}

function hasApprovalForServer(approvals: McpApprovalFile, agent: McpAgent, serverName: string): boolean {
  return Object.values(approvals.approvals).some((approval) => approval.agent === agent && approval.server === serverName);
}

function mcpDescriptor(projectRoot: string, server: NativeMcpServer, prepared: PreparedMcpServer): Record<string, unknown> {
  const tokenBindings = prepared.tokenBindings
    .map((binding) => ({
      credential: binding.credential,
      tokenName: binding.tokenName,
    }))
    .sort((left, right) => `${left.credential.host}\0${left.credential.header}\0${left.tokenName}`.localeCompare(`${right.credential.host}\0${right.credential.header}\0${right.tokenName}`));
  return {
    schemaVersion: 1,
    projectHash: projectHash(projectRoot),
    agent: server.agent,
    source: server.scope,
    server: server.name,
    transport: prepared.transport,
    auth: prepared.auth,
    ...(prepared.claudeConfig ? { claudeConfig: prepared.claudeConfig } : {}),
    ...(prepared.codexConfig ? { codexConfig: prepared.codexConfig } : {}),
    ...(prepared.oauthPolicy ? { oauthPolicy: prepared.oauthPolicy } : {}),
    ...(tokenBindings.length > 0 ? { tokenBindings } : {}),
  };
}

function descriptorDigest(projectRoot: string, server: NativeMcpServer, prepared: PreparedMcpServer): string {
  return sha256Hex(canonicalJson(mcpDescriptor(projectRoot, server, prepared)));
}

/**
 * The agent-free digest of an OAuth-capable MCP server (R16): the servers of
 * one share group are the same server, source, endpoint, and OAuth policy for
 * different agents. The agent, its generated config, and the auth label
 * (public or oauth; both are mediated the same way) are left out, so the same
 * server enabled for Claude and for Codex forms one group.
 */
export function mcpShareGroupDigest(
  projectRoot: string,
  server: { name: string; source: McpSourceScope; transport: string; endpoint?: { host: string; path: string }; oauthPolicy?: unknown },
): string {
  return sha256Hex(canonicalJson({
    schemaVersion: 1,
    projectHash: projectHash(projectRoot),
    source: server.source,
    server: server.name,
    transport: server.transport,
    ...(server.endpoint ? { endpoint: server.endpoint } : {}),
    ...(server.oauthPolicy ? { oauthPolicy: server.oauthPolicy } : {}),
  }));
}

function mcpRuleKey(input: {
  agent: McpAgent;
  descriptorDigest?: string;
  endpoint?: { host: string; path: string };
  server: string;
  source: McpSourceScope;
}): string | undefined {
  const serverName = encodeURIComponent(input.server);
  if (input.source === "project") {
    if (!input.descriptorDigest) return undefined;
    return `project:${input.agent}:${serverName}:${input.descriptorDigest}`;
  }
  if (!input.endpoint) return undefined;
  const endpointHash = sha256Hex(`${input.endpoint.host}\n${input.endpoint.path}`);
  return `configured:${input.agent}:${input.source}:${serverName}:${endpointHash}`;
}

export function mcpRuleKeyForEntry(entry: Pick<McpInventoryEntry, "agent" | "descriptorDigest" | "endpoint" | "name" | "source">): string | undefined {
  return mcpRuleKey({
    agent: entry.agent,
    descriptorDigest: entry.descriptorDigest,
    endpoint: entry.endpoint,
    server: entry.name,
    source: entry.source,
  });
}

export function saveMcpApproval(projectRoot: string, filePath: string, entry: McpInventoryEntry): McpApprovalRecord {
  if (entry.source !== "project") throw new Error("only project MCP entries can be approved");
  if (!entry.descriptorDigest) throw new Error("unsupported project MCP entry cannot be approved");
  if (entry.auth === "unknown" || entry.transport === "unknown") throw new Error("unsupported project MCP entry cannot be approved");
  const approvals = readMcpApprovals(projectRoot, filePath);
  for (const [key, approval] of Object.entries(approvals.approvals)) {
    if (approval.agent === entry.agent && approval.server === entry.name) delete approvals.approvals[key];
  }
  const record: McpApprovalRecord = {
    agent: entry.agent,
    approvedAt: new Date().toISOString(),
    auth: entry.auth,
    digest: entry.descriptorDigest,
    schemaVersion: 1,
    server: entry.name,
    source: "project",
    summary: `${entry.agent} ${entry.name} ${entry.transport}/${entry.auth}`,
    transport: entry.transport,
  };
  approvals.approvals[approvalKey(entry.agent, entry.name, entry.descriptorDigest)] = record;
  writeMcpApprovals(projectRoot, filePath, approvals);
  return record;
}

export function revokeMcpApproval(projectRoot: string, filePath: string, agent: McpAgent, serverName: string): { changed: boolean; remainingTokenNames: string[] } {
  const approvals = readMcpApprovals(projectRoot, filePath);
  let changed = false;
  for (const [key, approval] of Object.entries(approvals.approvals)) {
    if (approval.agent === agent && approval.server === serverName) {
      delete approvals.approvals[key];
      changed = true;
    }
  }
  if (changed) writeMcpApprovals(projectRoot, filePath, approvals);
  return { changed, remainingTokenNames: [] };
}

function mcpPolicySummary(rule: McpRuleRecord | undefined): string {
  const defaultAction = rule?.defaultToolWriteAction ?? "ask";
  const tools = Object.keys(rule?.tools ?? {}).length;
  return tools > 0 ? `tools=${defaultAction} (${tools} overrides)` : `tools=${defaultAction}`;
}

type McpNameRefusal = { status: "unsupported" | "conflict"; reason: string };

// Name checks, run before anything derives an ID or a key from a name. Two
// different names that map to one OAuth provider ID or one MCP operation
// server ID would make the generated policy invalid, so every entry of such a
// group is skipped. When user or local servers hold one name of the group,
// they keep it and the colliding project entries are the ones skipped, as for
// an exact-name conflict: project config cannot take a configured server away.
function mcpNameRefusals(servers: NativeMcpServer[]): Map<NativeMcpServer, McpNameRefusal> {
  const refusals = new Map<NativeMcpServer, McpNameRefusal>();
  const groups = new Map<string, NativeMcpServer[]>();
  // One exact name in both of Claude's imported scopes is one server to
  // Claude: its local (per-project) entry overrides the user entry. Both would
  // otherwise import, and the two identical OAuth provider IDs would make the
  // generated policy invalid at every launch. The shadowed user entry is
  // skipped here, with the reason the inventory shows.
  const localByName = new Set(
    servers.filter((server) => server.scope === "local").map((server) => `${server.agent}\0${server.name}`),
  );
  for (const server of servers) {
    const reason = mcpServerNameRefusal(server.agent, server.name);
    if (reason) {
      refusals.set(server, { status: "unsupported", reason });
      continue;
    }
    if (isDesktopBuiltIn(server)) continue;
    if (server.scope === "user" && localByName.has(`${server.agent}\0${server.name}`)) {
      refusals.set(server, { status: "unsupported", reason: "shadowed by the local MCP server of the same name" });
      continue;
    }
    const ids = [
      `oauth\0${mcpOAuthProviderId(server.agent, server.name)}`,
      `operation\0${mcpOperationServerId({ agent: server.agent, name: server.name, source: server.scope })}`,
    ];
    for (const id of ids) groups.set(id, [...(groups.get(id) ?? []), server]);
  }
  for (const group of groups.values()) {
    const names = new Set(group.map((server) => server.name));
    if (names.size < 2) continue;
    const importedNames = new Set(group.filter((server) => server.scope !== "project").map((server) => server.name));
    for (const server of group) {
      if (refusals.has(server)) continue;
      const others = [...names].filter((name) => name !== server.name).map(printable).join(", ");
      if (importedNames.size === 1) {
        // The imported name stays; an exact-name project entry is a conflict later.
        if (importedNames.has(server.name)) continue;
        refusals.set(server, { status: "conflict", reason: `server name collides with imported MCP server ${others}` });
      } else {
        refusals.set(server, { status: "unsupported", reason: `server name collides with MCP server ${others}` });
      }
    }
  }
  return refusals;
}

function loopbackConfigUrl(prepared: PreparedMcpServer): string {
  const url = prepared.claudeConfig?.url ?? prepared.codexConfig?.url;
  if (typeof url !== "string") throw new Error(`loopback MCP server ${prepared.name} has no URL`);
  return url;
}

type McpInventoryOptions = {
  approvalPath?: string;
  env: NodeJS.ProcessEnv;
  // The selected effective policy's host services. When given, loopback
  // entries carry `loopback.reach`; when absent, no `reach` key.
  hostServices?: HostServicesJson;
  projectRoot: string;
  rulesPath?: string;
};

// L5: reach is shown, never granted. A loopback port is reached on the host
// only when the selected effective policy already has a host service on it;
// otherwise the server works only if a process in the session listens there.
export type McpLoopbackReach =
  | { kind: "host-service"; name: string; port: number }
  | { kind: "container-local"; port: number };

// What an admin surface shows: the reach, or `unknown` with the reason when
// the selected effective policy generation cannot be read. Never a fallback to
// container-local.
export type McpLoopbackShownReach = McpLoopbackReach | { kind: "unknown"; port: number; reason: string };

export function mcpLoopbackReach(port: number, hostServices: HostServicesJson): McpLoopbackReach {
  const match = Object.entries(hostServices).find(([, service]) => service.port === port);
  return match ? { kind: "host-service", name: match[0], port } : { kind: "container-local", port };
}

// The host-service name suggested for a container-local loopback server: the
// server name when it is a valid host-service name that no host service on
// another port already uses (so the printed `host-service add` can run), else
// `mcp-<port>`.
export function loopbackHostServiceName(serverName: string, port: number, hostServices: HostServicesJson): string {
  const taken = Object.hasOwn(hostServices, serverName) && hostServices[serverName].port !== port;
  return HOST_SERVICE_NAME_RE.test(serverName) && !taken ? serverName : `mcp-${port}`;
}

// The decision reason of a server no rule refused that still has no prepared
// form (an unknown transport): silent at launch, as before inventory reads
// stopped warning.
const UNSUPPORTED_MCP_SERVER_REASON = "unsupported MCP transport or unsafe MCP configuration";

function mcpInventoryRecords(options: McpInventoryOptions): McpInventoryRecord[] {
  const approvals = readMcpApprovals(options.projectRoot, options.approvalPath);
  const rules = readMcpRules(options.projectRoot, options.rulesPath);
  const importedByName = new Map<string, McpSourceScope>();
  const servers = discoverMcpServers(options.projectRoot, options.env);
  const refusals = mcpNameRefusals(servers);
  return servers.map((server): McpInventoryRecord => {
    const transport = nativeTransport(server) ?? "unknown";
    const refusal = refusals.get(server);
    if (refusal) {
      return {
        agent: server.agent,
        auth: "unknown",
        decision: refusal,
        name: server.name,
        server,
        source: server.scope,
        ...(server.sourcePath ? { sourcePath: server.sourcePath } : {}),
        target: "excluded",
        transport,
      };
    }
    const desktopBuiltIn = isDesktopBuiltIn(server);
    const outcome = prepareServer(server, options.projectRoot, { allowProject: true, log: false });
    // Silent: the refusal stays in the decision, which `mcp explain` prints
    // and a launch prepare reports once for the launched agent.
    const refused = isMcpRefusal(outcome) ? outcome.refused : undefined;
    const prepared = isMcpRefusal(outcome) ? undefined : outcome;
    const supported = prepared !== undefined;
    const digest = prepared ? descriptorDigest(options.projectRoot, server, prepared) : undefined;
    const descriptor = prepared ? mcpDescriptor(options.projectRoot, server, prepared) : undefined;
    if (prepared && digest) prepared.descriptorDigest = digest;
    const nameKey = `${server.agent}:${server.name}`;
    let status: McpDecisionStatus;
    let reason: string | undefined;
    let approval: McpApprovalRecord | undefined;
    if (desktopBuiltIn) {
      status = "skipped";
      reason = CODEX_DESKTOP_BUILTIN_REASON;
    } else if (refused !== undefined) {
      status = "unsupported";
      reason = refused;
    } else if (!supported) {
      status = "unsupported";
      reason = UNSUPPORTED_MCP_SERVER_REASON;
    } else if (server.scope !== "project") {
      status = "imported";
      importedByName.set(nameKey, server.scope);
    } else if (importedByName.has(nameKey)) {
      const winner = importedByName.get(nameKey);
      status = "conflict";
      reason = `conflicts with an imported ${winner} MCP server`;
    } else {
      approval = approvalFor(approvals, server.agent, server.name, digest as string);
      if (approval) {
        status = "approved";
      } else if (hasApprovalForServer(approvals, server.agent, server.name)) {
        status = "changed";
        reason = "approval changed";
      } else {
        status = "unapproved";
        reason = "project MCP requires approval";
      }
    }
    const ruleKey = prepared
      ? mcpRuleKey({
        agent: server.agent,
        descriptorDigest: digest,
        endpoint: prepared.endpoint,
        server: server.name,
        source: server.scope,
      })
      : undefined;
    const rule = ruleKey ? rules.rules[ruleKey] : undefined;
    const operationServerId = prepared?.endpoint ? mcpOperationServerId(prepared) : undefined;
    return {
      agent: server.agent,
      auth: prepared?.auth ?? "unknown",
      ...(descriptor ? { descriptor } : {}),
      ...(digest ? { descriptorDigest: digest } : {}),
      decision: {
        status,
        ...(reason ? { reason } : {}),
      },
      ...(prepared?.endpoint ? { endpoint: prepared.endpoint } : {}),
      ...(prepared?.transport === "http-loopback" && prepared.loopbackPort !== undefined
        ? {
          loopback: {
            url: loopbackConfigUrl(prepared),
            port: prepared.loopbackPort,
            ...(options.hostServices ? { reach: mcpLoopbackReach(prepared.loopbackPort, options.hostServices) } : {}),
          },
        }
        : {}),
      ...(operationServerId
        ? {
          mcpPolicy: {
            ...(rule?.defaultToolWriteAction !== undefined ? { defaultToolWriteAction: rule.defaultToolWriteAction } : {}),
            operationServerId,
            summary: mcpPolicySummary(rule),
            tools: rule?.tools ?? {},
          },
        }
        : {}),
      name: server.name,
      prepared,
      server,
      source: server.scope,
      ...(server.sourcePath ? { sourcePath: server.sourcePath } : {}),
      target: desktopBuiltIn || status === "unsupported" || (server.scope === "project" && status !== "approved") ? "excluded" : "generated",
      ...(prepared && prepared.tokenBindings.length > 0 ? { tokenBindings: prepared.tokenBindings } : {}),
      transport,
    };
  });
}

export function mcpInventory(options: McpInventoryOptions): McpInventory {
  const entries = mcpInventoryRecords(options).map((record): McpInventoryEntry => {
    const {
      prepared: _prepared,
      server: _server,
      ...entry
    } = record;
    return entry;
  });
  return { entries };
}

function declaredTokenEndpointsOf(oauthPolicy: { tokenEndpoints?: unknown } | undefined): Array<{ host: string; path: string }> {
  const endpoints = Array.isArray(oauthPolicy?.tokenEndpoints) ? oauthPolicy.tokenEndpoints as unknown[] : [];
  return endpoints.flatMap((endpoint) => {
    if (typeof endpoint === "string") {
      const parsed = safeEndpoint(endpoint);
      return parsed ? [parsed] : [];
    }
    return isRecord(endpoint) && typeof endpoint.host === "string" && typeof endpoint.path === "string"
      ? [{ host: endpoint.host, path: endpoint.path }]
      : [];
  });
}

/**
 * The claimants `mcp enable` checks one entry against: every entry a
 * projection would prepare (imported user and local entries, approved project
 * entries), plus the entry itself, grouped into share groups exactly as the
 * projection groups them (R16), with the enable records joined by identity.
 * `selfKey` names the entry's own claimant; the records of the entry itself
 * are left out, since the enable being reviewed replaces them.
 */
export function mcpEnableClaimViews(
  projectRoot: string,
  entries: readonly McpInventoryEntry[],
  records: Readonly<Record<string, McpEnabledRecord>>,
  self: McpInventoryEntry,
): { views: ClaimServerView[]; selfKey: string } {
  const isSelf = (entry: McpInventoryEntry): boolean => entry.agent === self.agent && entry.name === self.name && entry.source === self.source;
  const members = entries.filter((entry) => isSelf(entry) || entry.decision.status === "imported" || entry.decision.status === "approved");
  const keyOf = (entry: McpInventoryEntry): string => {
    const oauthPolicy = entry.descriptor?.oauthPolicy;
    return oauthPolicy !== undefined && entry.transport === "http"
      ? mcpShareGroupDigest(projectRoot, { name: entry.name, source: entry.source, transport: entry.transport, endpoint: entry.endpoint, oauthPolicy })
      : `server\0${entry.agent}\0${entry.source}\0${entry.name}`;
  };
  const groups = new Map<string, McpInventoryEntry[]>();
  for (const entry of members) groups.set(keyOf(entry), [...(groups.get(keyOf(entry)) ?? []), entry]);
  const views = [...groups.entries()].map(([key, group]): ClaimServerView => {
    const first = group[0] as McpInventoryEntry;
    const oauthPolicy = first.descriptor?.oauthPolicy as { oauth?: { authServerMetadataUrl?: unknown }; tokenEndpoints?: unknown } | undefined;
    const metadataUrl = oauthPolicy?.oauth?.authServerMetadataUrl;
    const agents = [...new Set(group.map((entry) => entry.agent))].sort();
    return {
      key,
      label: `${agents.join(" and ")} server ${printable(first.name)}`,
      ...(first.endpoint ? { resourceHost: first.endpoint.host } : {}),
      ...(typeof metadataUrl === "string" ? { declaredMetadataUrl: metadataUrl } : {}),
      declaredTokenEndpoints: declaredTokenEndpointsOf(oauthPolicy),
      records: group.flatMap((entry) => {
        if (isSelf(entry) || entry.transport === "http-loopback") return [];
        const identity = mcpRuleKeyForEntry(entry);
        const record = identity ? records[identity] : undefined;
        return record ? [record] : [];
      }),
    };
  });
  return { views, selfKey: keyOf(self) };
}

function parseClaudeRuntimeConfig(text: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(text) as unknown;
    return isRecord(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function writeHostMountFile(filePath: string, contents: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(filePath, contents, { mode: 0o644 });
  fs.chmodSync(filePath, 0o644);
}

export function ensureClaudeMcpConfigFile(filePath: string): void {
  if (fs.existsSync(filePath)) return;
  writeHostMountFile(filePath, `${JSON.stringify({ mcpServers: {} }, null, 2)}\n`);
}

function writeClaudeRuntimeConfig(
  filePath: string,
  mcpConfigPath: string,
  servers: PreparedMcpServer[],
): void {
  const mcpServers: Record<string, unknown> = {};
  for (const server of servers) {
    if (server.agent !== "claude" || !server.claudeConfig) continue;
    // No `oauth.callbackPort` (session MCP OAuth callback decisions,
    // 2026-09-30): each eligible session owns its callback port, which the
    // session's `claude` adapter exports as MCP_OAUTH_CALLBACK_PORT. The pinned
    // Claude Code prefers a configured `oauth.callbackPort` over that variable,
    // so one here would send every session's login to a single port only one
    // session can own. Import already drops a source-configured callbackPort
    // (it is not a safe OAuth key), so the prepared config carries none.
    mcpServers[server.name] = server.claudeConfig;
  }
  writeHostMountFile(mcpConfigPath, `${JSON.stringify({ mcpServers }, null, 2)}\n`);

  // Agent-written (FILE-3): one descriptor, never through a link, in place so
  // a live Docker session's file bind keeps the inode. A refusal stops the
  // launch; the next launch's `ensureClaudeJson` moves the file aside.
  updateClaudeJson(filePath, (text) => {
    const current = parseClaudeRuntimeConfig(text);
    if (current.mcpServers === undefined) return undefined;
    const { mcpServers: _mcpServers, ...next } = current;
    return `${JSON.stringify(next, null, 2)}\n`;
  });
}

function tomlString(value: string): string {
  return JSON.stringify(value);
}

function tomlArray(values: string[]): string {
  return `[${values.map(tomlString).join(", ")}]`;
}

function tomlKey(value: string): string {
  return /^[A-Za-z0-9_-]+$/.test(value) ? value : tomlString(value);
}

function renderCodexServer(name: string, server: CodexGeneratedServer): string {
  const serverKey = tomlKey(name);
  const lines = [`[mcp_servers.${serverKey}]`];
  if (server.url) lines.push(`url = ${tomlString(server.url)}`);
  if (server.command) lines.push(`command = ${tomlString(server.command)}`);
  if (server.args) lines.push(`args = ${tomlArray(server.args)}`);
  if (server.cwd) lines.push(`cwd = ${tomlString(server.cwd)}`);
  if (server.enabled_tools) lines.push(`enabled_tools = ${tomlArray(server.enabled_tools)}`);
  if (server.disabled_tools) lines.push(`disabled_tools = ${tomlArray(server.disabled_tools)}`);
  if (server.scopes) lines.push(`scopes = ${tomlArray(server.scopes)}`);
  if (server.enabled !== undefined) lines.push(`enabled = ${server.enabled ? "true" : "false"}`);
  if (server.oauth !== undefined) lines.push(`oauth = ${server.oauth ? "true" : "false"}`);
  if (server.oauth_resource) lines.push(`oauth_resource = ${tomlString(server.oauth_resource)}`);
  if (server.required !== undefined) lines.push(`required = ${server.required ? "true" : "false"}`);
  if (server.startup_timeout_sec !== undefined) lines.push(`startup_timeout_sec = ${server.startup_timeout_sec}`);
  if (server.tool_timeout_sec !== undefined) lines.push(`tool_timeout_sec = ${server.tool_timeout_sec}`);
  if (server.env && Object.keys(server.env).length > 0) {
    lines.push(`[mcp_servers.${serverKey}.env]`);
    for (const [key, value] of Object.entries(server.env).sort(([left], [right]) => left.localeCompare(right))) {
      lines.push(`${tomlKey(key)} = ${tomlString(value)}`);
    }
  }
  return lines.join("\n");
}

function firstTomlTableIndex(source: string): number {
  const match = /^[ \t]*\[\[?[^\]\r\n]+\]\]?[ \t]*(?:#.*)?$/m.exec(source);
  return match?.index ?? -1;
}

function stripGeneratedCodexBlock(current: string): string {
  const lines = current.split(/\r?\n/);
  const output: string[] = [];
  let insideGeneratedBlock = false;
  let removedBlock = false;

  for (const line of lines) {
    const marker = line.trim();
    if (!insideGeneratedBlock && marker === GENERATED_CODEX_BEGIN) {
      insideGeneratedBlock = true;
      removedBlock = true;
      continue;
    }
    if (insideGeneratedBlock) {
      if (marker === GENERATED_CODEX_END) insideGeneratedBlock = false;
      continue;
    }
    output.push(line);
  }

  return removedBlock && !insideGeneratedBlock ? output.join("\n") : current;
}

function replaceGeneratedCodexBlock(current: string, block: string): string {
  const stripped = stripGeneratedCodexBlock(current).trimEnd();
  if (block === "") return stripped === "" ? "" : `${stripped}\n`;
  const generated = `${GENERATED_CODEX_BEGIN}\n${block}\n${GENERATED_CODEX_END}`;
  if (stripped === "") return `${generated}\n`;
  const tableIndex = firstTomlTableIndex(stripped);
  if (tableIndex < 0) return `${stripped}\n\n${generated}\n`;
  const beforeTables = stripped.slice(0, tableIndex).trimEnd();
  const fromFirstTable = stripped.slice(tableIndex).trimStart();
  return `${[
    beforeTables,
    generated,
    fromFirstTable,
  ].filter(Boolean).join("\n\n")}\n`;
}

function writeCodexRuntimeConfig(codexDir: string, servers: PreparedMcpServer[]): void {
  const codexServers = servers.filter((server) => server.agent === "codex" && server.codexConfig);
  // No callback settings (session MCP OAuth callback decisions, 2026-09-30).
  // The session's `codex` adapter supplies the session's own port
  // (`-c mcp_oauth_callback_port=<port>`). A shared fallback port here would
  // send a login run outside the adapter to a port another session — or,
  // with a colliding project hash, another project — owns; without one, such
  // a login listens on an unforwarded ephemeral port and fails closed. No
  // `mcp_oauth_callback_url` either: the pinned Codex advertises that URL's
  // port while it listens on the override.
  // A loopback server has auth "none", so it never asks for a callback.
  const hasCodexCallback = codexServers.some(
    (server) => (server.auth === "oauth" || server.auth === "public") && typeof server.codexConfig?.url === "string",
  );
  const block = codexServers
    .map((server) => renderCodexServer(server.name, server.codexConfig as CodexGeneratedServer))
    .join("\n\n");
  updateCodexConfig(codexDir, (current) => {
    if (hasCodexCallback) warnOnOperatorCodexCallbackUrl(stripGeneratedCodexBlock(current ?? ""));
    return replaceGeneratedCodexBlock(current ?? "", block);
  });
}

/**
 * Names an operator-written top-level `mcp_oauth_callback_url`, which Runfree
 * preserves but cannot serve: Codex would advertise that URL's port instead of
 * the session's forwarded one, so the login could not return.
 */
function warnOnOperatorCodexCallbackUrl(operatorConfig: string): void {
  const tableIndex = firstTomlTableIndex(operatorConfig);
  const topLevel = tableIndex < 0 ? operatorConfig : operatorConfig.slice(0, tableIndex);
  if (!/^[ \t]*mcp_oauth_callback_url[ \t]*=/m.test(topLevel)) return;
  warn("mcp: the Codex config sets mcp_oauth_callback_url; Runfree forwards only the session's own callback port, "
    + "so Codex MCP OAuth logins in this project cannot complete until that setting is removed");
}

function safeEndpoint(raw: string): { host: string; path: string } | undefined {
  try {
    const url = new URL(raw);
    return { host: url.hostname.toLowerCase(), path: url.pathname || "/" };
  } catch {
    return undefined;
  }
}

function ensureDomain(policy: PolicyJson, host: string): void {
  policy.hosts ??= [];
  if (!policy.hosts.includes(host)) {
    policy.hosts.push(host);
    policy.hosts.sort((left, right) => left.localeCompare(right));
  }
}

// The token the proxy would already inject on the MCP endpoint, or undefined.
// This follows the proxy's host-wide selection (packages/proxy/src/policy.ts,
// selectedCredentialMappings) for a request to the endpoint path:
//   - a protocol-scoped mapping (git-http, git-lfs) applies only to git
//     requests, and MCP traffic is never one, so it is never selected;
//   - of the rest, the longest pathPrefix that matches the path wins, using
//     the contract's boundary-aware pathMatchesPrefix; unscoped-by-path
//     mappings apply only when no prefix matches.
// A selected mapping with the binding's header owns it if it was in the
// input policy, or if this pass generated it for the binding's exact scope
// (two servers at one endpoint coalesce). A broader mapping generated in this
// pass for another MCP server never owns it: that would send one server's
// token to another server's endpoint. Otherwise a path-scoped binding is added; at its own path it is then the longest match,
// so the proxy selects it. A root endpoint's binding has no pathPrefix, and
// the proxy never selects an unscoped mapping while a path-scoped mapping on
// the host (any header) matches the path, so that binding is refused rather
// than added where it would never be injected.
function credentialOwner(
  policy: PolicyJson,
  credential: CredentialPolicyJson,
  generated: ReadonlySet<CredentialPolicyJson>,
): string | undefined {
  const { owner, scopedMatches } = selectedCredentialOwner(policy, credential, generated);
  if (owner) return owner;
  if (credential.pathPrefix === undefined && scopedMatches.length > 0) {
    const shadowing = [...new Set(scopedMatches.map(({ tokenName }) => tokenName))].sort().join(", ");
    throw new Error(`mcp: ${credential.host} ${credential.header} cannot be injected for this MCP endpoint: `
      + `proxy token ${shadowing} is scoped to a path prefix that covers the endpoint, and the proxy prefers it on that host; `
      + "remove that path-scoped mapping from the network policy, or point the MCP server at a URL with a path");
  }
  return undefined;
}

// The token the proxy selects for the binding's header at the endpoint path,
// when that mapping may own the binding (see credentialOwner), and the
// path-scoped mappings on the host that match that path.
function selectedCredentialOwner(
  policy: PolicyJson,
  credential: CredentialPolicyJson,
  generated: ReadonlySet<CredentialPolicyJson>,
): {
  owner: string | undefined;
  scopedMatches: { tokenName: string; existing: CredentialPolicyJson }[];
} {
  const endpointPath = credential.pathPrefix ?? "/";
  const sameHeader = (existing: CredentialPolicyJson) => existing.header.toLowerCase() === credential.header.toLowerCase();
  const candidates = Object.entries(policy.tokens ?? {}).flatMap(([tokenName, tokenPolicy]) =>
    tokenPolicy.credentials
      .filter((existing) => existing.protocol === undefined && existing.host === credential.host)
      .map((existing) => ({ tokenName, existing })));
  const scopedMatches = candidates.filter(({ existing }) =>
    existing.pathPrefix !== undefined && pathMatchesPrefix(endpointPath, existing.pathPrefix));
  const longest = Math.max(...scopedMatches.map(({ existing }) => existing.pathPrefix?.length ?? 0));
  const selected = scopedMatches.length > 0
    ? scopedMatches.filter(({ existing }) => existing.pathPrefix?.length === longest)
    : candidates.filter(({ existing }) => existing.pathPrefix === undefined);
  const owner = selected.find(({ existing }) => sameHeader(existing)
    && (!generated.has(existing) || existing.pathPrefix === credential.pathPrefix));
  return { owner: owner?.tokenName, scopedMatches };
}

function sameCredential(left: CredentialPolicyJson, right: CredentialPolicyJson): boolean {
  return credentialIdentityKey(left) === credentialIdentityKey(right);
}

function applyTokenBinding(
  policy: PolicyJson,
  tokenConfig: TokenSourceConfig,
  binding: HeaderTokenBinding,
  options: { autoTokenSource: boolean },
  generated: Set<CredentialPolicyJson>,
): void {
  policy.tokens ??= {};
  ensureDomain(policy, binding.credential.host);
  const owner = credentialOwner(policy, binding.credential, generated);
  if (owner && owner !== binding.tokenName) {
    warn(`mcp: ${binding.credential.host} ${binding.credential.header} already uses proxy token ${owner}; generated MCP config will reuse existing proxy injection`);
    return;
  }
  addTokenBinding(policy, tokenConfig, binding, options, generated);
}

// Selection is host-wide, so a binding added at its endpoint's path prefix
// moves the selected tier past any shorter covering mapping that another
// binding (of the same server or another server on the host) reused. After
// every server's bindings are applied, a reused header the proxy no longer
// selects at its endpoint gets its own mapping there, where it is then the
// longest match; that can shadow another reuse, so this repeats until no
// binding loses selection. Each round adds a mapping at a binding's own
// scope, so it ends within one round per binding. The result does not depend
// on the order of servers or of their headers. An unscoped (root) binding
// never reaches this: unscoped additions never shadow another unscoped
// mapping, and a covering path-scoped mapping already refused it.
function reconcileTokenBindings(
  policy: PolicyJson,
  tokenConfig: TokenSourceConfig,
  bindings: readonly { binding: HeaderTokenBinding; options: { autoTokenSource: boolean } }[],
  generated: Set<CredentialPolicyJson>,
): void {
  for (let round = 0; round <= bindings.length; round += 1) {
    let added = false;
    // Selection is re-read before each insertion: a mapping just added can
    // already serve a later binding for the same header and endpoint, which
    // then reuses it instead of adding a duplicate scope.
    for (const { binding, options } of bindings) {
      if (selectedCredentialOwner(policy, binding.credential, generated).owner !== undefined) continue;
      addTokenBinding(policy, tokenConfig, binding, options, generated);
      added = true;
    }
    if (!added) return;
  }
  throw new Error("mcp: credential bindings did not settle; review the MCP server URLs and network policy credentials for this host");
}

function addTokenBinding(
  policy: PolicyJson,
  tokenConfig: TokenSourceConfig,
  binding: HeaderTokenBinding,
  options: { autoTokenSource: boolean },
  generated: Set<CredentialPolicyJson>,
): void {
  policy.tokens ??= {};
  policy.tokens[binding.tokenName] ??= {
    description: `MCP ${binding.credential.host} credential`,
    credentials: [],
  };
  const credentials = policy.tokens[binding.tokenName].credentials;
  if (!credentials.some((credential) => sameCredential(credential, binding.credential))) {
    credentials.push(binding.credential);
    generated.add(binding.credential);
    credentials.sort((left, right) => `${left.host}\0${left.header}`.localeCompare(`${right.host}\0${right.header}`));
  }
  const existingSource = tokenConfig[binding.tokenName];
  if (!existingSource) {
    if (options.autoTokenSource && binding.env) {
      tokenConfig[binding.tokenName] = { source: "env", env: binding.env };
    } else {
      warn(`mcp: ${binding.tokenName} credential source is unconfigured; run runfree credential set-source ${binding.tokenName} --from-env ${binding.tokenName.toUpperCase().replace(/[^A-Z0-9_]+/g, "_")}_TOKEN`);
    }
  } else if (options.autoTokenSource && binding.env && (existingSource.source !== "env" || existingSource.env !== binding.env)) {
    warn(`mcp: ${binding.tokenName} credential source already exists; keeping ${existingSource.source} source`);
  }
}

// Generated token names are slugs (an Authorization header becomes `auth`,
// and punctuation folds to `-`), so two different headers or sources can map
// to one token. One token has one source, so the second header would be sent
// the first one's secret. Refuse before any policy change rather than pick one.
function refuseTokenNameCollisions(bindings: readonly HeaderTokenBinding[]): void {
  const byName = new Map<string, HeaderTokenBinding>();
  for (const binding of bindings) {
    const first = byName.get(binding.tokenName);
    if (!first) {
      byName.set(binding.tokenName, binding);
      continue;
    }
    if (first.credential.header.toLowerCase() !== binding.credential.header.toLowerCase()
      || first.env !== binding.env
      || first.credential.scheme !== binding.credential.scheme) {
      throw new Error(`mcp: MCP headers ${first.credential.header} and ${binding.credential.header} both map to proxy token ${binding.tokenName}, `
        + "so one would be sent the other's credential; rename one of the headers or MCP servers");
    }
  }
}

function applyPolicyAndTokens(policy: PolicyJson, tokenConfig: TokenSourceConfig, servers: PreparedMcpServer[]): void {
  const applied: { binding: HeaderTokenBinding; options: { autoTokenSource: boolean } }[] = [];
  // Mappings this pass adds; only input mappings, or a generated mapping of
  // the exact scope, may own an MCP binding.
  const generated = new Set<CredentialPolicyJson>();
  for (const server of servers) {
    // Only the prepared endpoint names an egress host. A generated config URL
    // (a loopback server's `http://127.0.0.1:<port>`) never reaches the policy.
    if (server.endpoint) ensureDomain(policy, server.endpoint.host);
    if (server.oauthPolicy?.oauth?.authServerMetadataUrl) {
      ensureDomain(policy, new URL(server.oauthPolicy.oauth.authServerMetadataUrl).hostname.toLowerCase());
    }
    for (const endpoint of server.oauthPolicy?.tokenEndpoints ?? []) {
      ensureDomain(policy, typeof endpoint === "string" ? new URL(endpoint).hostname.toLowerCase() : endpoint.host);
    }
    const options = { autoTokenSource: server.source !== "project" };
    for (const binding of server.tokenBindings) applied.push({ binding, options });
  }
  // Bindings are applied in token-name order, not config order, so which of
  // two servers at one endpoint supplies the shared mapping is the same on
  // every run.
  applied.sort((left, right) => left.binding.tokenName.localeCompare(right.binding.tokenName));
  refuseTokenNameCollisions(applied.map(({ binding }) => binding));
  for (const { binding, options } of applied) applyTokenBinding(policy, tokenConfig, binding, options, generated);
  reconcileTokenBindings(policy, tokenConfig, applied, generated);
}

export const applyPolicyAndTokensForTest = applyPolicyAndTokens;

export function mcpOAuthProviderId(agent: McpAgent, serverName: string): string {
  const key = `${agent}-${serverName}`.toLowerCase().replace(/[^a-z0-9_-]+/g, "-");
  return `mcp:${key}`;
}

// The host-owned top-level OAuth policy fields the MCP projection computes.
// Service providers are merged later, by the effective policy generation.
export type McpOAuthTopLevel = Omit<OAuthMediationPolicyJson, "providers">;

export function mcpOAuthPolicyJson(
  servers: PreparedMcpServer[],
  callbackPort: number,
  topLevel: McpOAuthTopLevel = {},
): OAuthMediationPolicyForWrite {
  const providers: Record<string, OAuthProviderPolicyJson> = {};
  for (const server of servers) {
    if (!server.oauthPolicy) continue;
    const providerId = mcpOAuthProviderId(server.agent, server.name);
    if (providers[providerId]) throw new Error(`duplicate OAuth provider id: ${providerId}`);
    providers[providerId] = { ...server.oauthPolicy, kind: "mcp" };
  }
  const policy = {
    callback: {
      port: callbackPort,
      url: `http://localhost:${callbackPort}/callback`,
    },
    ...(topLevel.blockedEndpoints?.length ? { blockedEndpoints: topLevel.blockedEndpoints } : {}),
    ...(topLevel.recordEndpointHosts?.length ? { recordEndpointHosts: topLevel.recordEndpointHosts } : {}),
    ...(topLevel.recordOnlyHosts?.length ? { recordOnlyHosts: topLevel.recordOnlyHosts } : {}),
    ...(topLevel.refusedHosts?.length ? { refusedHosts: topLevel.refusedHosts } : {}),
    providers,
  };
  validateOAuthMediationPolicy(policy);
  return policy;
}

export function writeOAuthMediationPolicy(filePath: string, policy: OAuthMediationPolicyForWrite): void {
  validateOAuthMediationPolicy(policy, filePath);
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const tmpPath = `${filePath}.${process.pid}.${Date.now().toString(36)}.tmp`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(policy, null, 2)}\n`, { mode: 0o644 });
  fs.renameSync(tmpPath, filePath);
  fs.chmodSync(filePath, 0o644);
}

function writeMcpOAuthPolicy(filePath: string, servers: PreparedMcpServer[], callbackPort: number, topLevel: McpOAuthTopLevel = {}): void {
  writeOAuthMediationPolicy(filePath, mcpOAuthPolicyJson(servers, callbackPort, topLevel));
}

function mcpOperationServerId(server: Pick<PreparedMcpServer, "agent" | "name" | "source">): string {
  const slug = server.name.toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "");
  const safeName = slug === "" ? sha256Hex(server.name).slice(0, 12) : slug.slice(0, 96);
  return `${server.agent}:${server.source}:${safeName}`;
}

export function mcpOperationPolicyJson(
  servers: PreparedMcpServer[],
  rules: Record<string, { defaultToolWriteAction?: McpOperationServerPolicyJson["defaultToolWriteAction"]; tools?: Record<string, McpToolOperationPolicyJson> }> = {},
): McpOperationPolicyJson {
  const operationServers: McpOperationServerPolicyJson[] = [];
  for (const server of servers) {
    // A loopback server is not proxy-mediated: no endpoint, no operation policy.
    if (server.transport !== "http" || !server.endpoint) continue;
    const id = mcpOperationServerId(server);
    const rule = rules[id];
    operationServers.push({
      id,
      agent: server.agent,
      name: server.name,
      source: server.source,
      host: server.endpoint.host,
      path: server.endpoint.path,
      ...(rule?.defaultToolWriteAction !== undefined ? { defaultToolWriteAction: rule.defaultToolWriteAction } : {}),
      ...(rule?.tools && Object.keys(rule.tools).length > 0 ? { tools: rule.tools } : {}),
    });
  }
  const policy = {
    schemaVersion: 1,
    servers: operationServers.sort((left, right) => left.id.localeCompare(right.id)),
  } satisfies McpOperationPolicyJson;
  validateMcpOperationPolicy(policy);
  return policy;
}

function mcpOperationRulesForServers(
  servers: PreparedMcpServer[],
  rulesFile: McpRulesFile,
): Record<string, { defaultToolWriteAction?: McpOperationServerPolicyJson["defaultToolWriteAction"]; tools?: Record<string, McpToolOperationPolicyJson> }> {
  const operationRules: Record<string, { defaultToolWriteAction?: McpOperationServerPolicyJson["defaultToolWriteAction"]; tools?: Record<string, McpToolOperationPolicyJson> }> = {};
  for (const server of servers) {
    if (!server.endpoint) continue;
    const key = mcpRuleKey({
      agent: server.agent,
      descriptorDigest: server.descriptorDigest,
      endpoint: server.endpoint,
      server: server.name,
      source: server.source,
    });
    const rule = key ? rulesFile.rules[key] : undefined;
    if (!rule) continue;
    operationRules[mcpOperationServerId(server)] = {
      ...(rule.defaultToolWriteAction !== undefined ? { defaultToolWriteAction: rule.defaultToolWriteAction } : {}),
      ...(rule.tools && Object.keys(rule.tools).length > 0 ? { tools: rule.tools } : {}),
    };
  }
  return operationRules;
}

export function mcpOperationPolicyPath(stateDir: string): string {
  return path.join(stateDir, MCP_OPERATION_POLICY_FILE);
}

export function writeMcpOperationPolicy(filePath: string, policy: McpOperationPolicyJson): void {
  validateMcpOperationPolicy(policy, filePath);
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const tmpPath = `${filePath}.${process.pid}.${Date.now().toString(36)}.tmp`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(policy, null, 2)}\n`, { mode: 0o644 });
  fs.renameSync(tmpPath, filePath);
  fs.chmodSync(filePath, 0o644);
}

export function mcpOAuthPolicyHasServers(filePath: string): boolean {
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8")) as unknown;
    if (isRecord(parsed) && isRecord(parsed.providers)) {
      return Object.values(parsed.providers).some((provider) => isRecord(provider) && (provider.kind === undefined || provider.kind === "mcp"));
    }
    return isRecord(parsed) && isRecord(parsed.servers) && Object.keys(parsed.servers).length > 0;
  } catch {
    return false;
  }
}

export function runtimeMcpOAuthPolicyPath(project: ProjectInfo): string {
  if (project.config.version !== 4) return project.paths.mcpOAuthPolicyPath;
  const effective = readActiveEffectiveControl(project);
  if (!effective) throw new Error("selected effective controls are required before MCP OAuth topology inspection");
  return effective.oauthPolicyPath;
}

export function runtimeMcpOAuthPolicyHasServers(project: ProjectInfo): boolean {
  return mcpOAuthPolicyHasServers(runtimeMcpOAuthPolicyPath(project));
}

export function ensureMcpOAuthPolicyFile(filePath: string, projectRoot: string): void {
  if (fs.existsSync(filePath)) return;
  writeMcpOAuthPolicy(filePath, [], mcpOAuthCallbackPort(projectRoot));
}

export function ensureMcpOperationPolicyFile(filePath: string): void {
  if (fs.existsSync(filePath)) return;
  writeMcpOperationPolicy(filePath, { schemaVersion: 1, servers: [] });
}

export function ensureMcpProjectMasks(paths: McpMaskPaths): void {
  replaceEmptyDirectory(paths.projectCodexDirMaskPath, 0o555);
}

function replaceEmptyDirectory(dirPath: string, mode: number): void {
  fs.mkdirSync(path.dirname(dirPath), { recursive: true, mode: 0o700 });
  try {
    const stat = fs.lstatSync(dirPath);
    if (stat.isDirectory() && !stat.isSymbolicLink()) {
      fs.chmodSync(dirPath, 0o700);
      for (const entry of fs.readdirSync(dirPath)) {
        removeMaskPath(path.join(dirPath, entry));
      }
      fs.chmodSync(dirPath, mode);
      return;
    }
    removeMaskPath(dirPath);
  } catch (error) {
    if (!(error && typeof error === "object" && "code" in error && error.code === "ENOENT")) throw error;
  }
  fs.mkdirSync(dirPath, { recursive: true, mode });
  fs.chmodSync(dirPath, mode);
}

function removeMaskPath(targetPath: string): void {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(targetPath);
  } catch (error) {
    if (error && typeof error === "object" && "code" in error && error.code === "ENOENT") return;
    throw error;
  }

  if (stat.isDirectory() && !stat.isSymbolicLink()) {
    fs.chmodSync(targetPath, 0o700);
    for (const entry of fs.readdirSync(targetPath)) {
      removeMaskPath(path.join(targetPath, entry));
    }
    fs.rmdirSync(targetPath);
    return;
  }

  fs.unlinkSync(targetPath);
}

export function mcpProjectMaskMounts(
  _projectRoot: string,
  project: McpAgentMaskProject,
  projectContainerRoot = "/workspace",
): Array<{ type: "bind"; source: string; target: string; readOnly: true }> {
  return [{
    type: "bind",
    source: project.paths.projectCodexDirMaskPath,
    target: workspaceMetadataTarget(projectContainerRoot, "codex"),
    readOnly: true,
  }];
}

export function claudeMcpConfigMount(
  project: ClaudeMcpConfigProject,
): { type: "bind"; source: string; target: string; readOnly: true } {
  return {
    type: "bind",
    source: project.paths.claudeMcpConfigPath,
    target: RUNFREE_RUNTIME_TARGETS.claudeMcpConfig,
    readOnly: true,
  };
}

function replaceObjectContents<T extends object>(target: T, source: T): void {
  for (const key of Object.keys(target)) delete (target as Record<string, unknown>)[key];
  Object.assign(target, source);
}

export function prepareMcpRuntime(options: McpPrepareOptions): McpPrepareResult {
  const originalPolicy = stableJson(options.policy);
  const originalTokenConfig = stableJson(options.tokenConfig);
  const callbackPort = options.callbackPort ?? mcpOAuthCallbackPort(options.projectRoot);
  // L5 reach source: the approved base policy's host services. Validated
  // before any write, so an invalid base policy fails before side effects.
  const hostServices = validateNetworkPolicy(options.policy).hostServices;
  const servers: PreparedMcpServer[] = [];
  const events: McpLogEvent[] = [];
  const desktopBuiltIns: McpInventoryRecord[] = [];
  for (const entry of mcpInventoryRecords({
    approvalPath: options.approvalPath,
    env: options.env,
    projectRoot: options.projectRoot,
    rulesPath: options.mcpRulesPath,
  })) {
    // Refused at inventory (unsafe config, IP literal, name rule or name
    // collision): no prepared server, a reason, and nothing generated. A
    // Desktop built-in is "skipped" and stays silent below.
    const refusedAtInventory = (entry.decision.status === "unsupported" && entry.decision.reason !== UNSUPPORTED_MCP_SERVER_REASON)
      || (entry.decision.status === "conflict" && !entry.prepared);
    if (refusedAtInventory && entry.decision.reason !== undefined) {
      events.push({
        kind: "skipped", scope: entry.source, agent: entry.agent, name: printable(entry.name), detail: `reason=${printable(entry.decision.reason)}`,
      });
      continue;
    }
    if (!entry.prepared) {
      // A Codex Desktop built-in is not a problem to warn about: it gets one
      // line under --verbose and nothing otherwise.
      if (entry.decision.status === "skipped") desktopBuiltIns.push(entry);
      continue;
    }
    if (entry.source === "project" && entry.decision.status !== "approved") {
      const reason = entry.decision.reason ?? "project MCP requires approval";
      const suffix = entry.decision.status === "unapproved"
        ? `; run ${remedy.mcpEnableProject(entry.agent, entry.name)}`
        : "";
      events.push({
        kind: "skipped", scope: "project", agent: entry.agent, name: entry.name, detail: `reason=${reason}${suffix}`,
        ...(entry.decision.status === "unapproved" ? { unapprovedProject: true as const } : {}),
      });
      continue;
    }
    const prepared = prepareServer(entry.server, options.projectRoot, {
      allowProject: entry.source === "project",
      log: (event) => events.push(event),
    });
    // A refusal here was already reported by the inventory pass above.
    if (prepared && !isMcpRefusal(prepared)) {
      if (entry.descriptorDigest) prepared.descriptorDigest = entry.descriptorDigest;
      servers.push(prepared);
    }
  }

  // `runfree mcp enable` records join the servers prepared in this pass by the
  // MCP rules identity (descriptor digest for project servers, endpoint for
  // user/local servers): a changed or deleted server matches no record.
  const enabledRead = options.mcpEnabledPath ? readMcpEnabled(options.projectRoot, options.mcpEnabledPath) : undefined;
  const enabled = enabledRead?.file;
  const recordOf = new Map<PreparedMcpServer, McpEnabledRecord>();
  for (const server of servers) {
    // F5: a loopback server claims no record, so whatever a record keyed to
    // its identity names never reaches the policy ("adds nothing to policy"
    // by construction, not because `mcp enable` writes none).
    const identity = enabled && server.transport !== "http-loopback"
      ? mcpRuleKey({ agent: server.agent, descriptorDigest: server.descriptorDigest, endpoint: server.endpoint, server: server.name, source: server.source })
      : undefined;
    const record = identity ? enabled?.records[identity] : undefined;
    if (record) recordOf.set(server, record);
  }

  // R16: the same OAuth server for several agents forms one share group,
  // which claims once and is captured by one owner. Every other prepared
  // server is a claimant of its own. The digest is taken before this pass
  // changes any OAuth policy.
  const groups = new Map<string, PreparedMcpServer[]>();
  const oauthGroupKeys = new Set<string>();
  for (const server of servers) {
    const shared = server.oauthPolicy !== undefined && server.transport === "http";
    const key = shared ? mcpShareGroupDigest(options.projectRoot, server) : `server\0${server.agent}\0${server.source}\0${server.name}`;
    if (shared) oauthGroupKeys.add(key);
    groups.set(key, [...(groups.get(key) ?? []), server]);
  }

  // X1, R1, R2, R9, R17: every declared and recorded claim passes the claim
  // rules again here, so a later credential destination, curated host,
  // service endpoint, or other server's use drops it. A dropped token or
  // registration endpoint becomes a blocked endpoint below (R3).
  const credentialHosts = credentialDestinationHosts(options.policy.tokens);
  for (const server of servers) {
    for (const binding of server.tokenBindings) credentialHosts.add(binding.credential.host);
  }
  const serviceUses = serviceClaimUses(options.serviceOAuthProviders ?? {});
  const claimBase = { credentialHosts, curatedHosts: curatedServiceHosts(), serviceUses };
  const views: ClaimServerView[] = [...groups.entries()].map(([key, members]) => {
    const first = members[0] as PreparedMcpServer;
    const agents = [...new Set(members.map((member) => member.agent))].sort();
    return {
      key,
      label: `${agents.join(" and ")} server ${printable(first.name)}`,
      ...(first.endpoint ? { resourceHost: first.endpoint.host } : {}),
      ...(first.oauthPolicy?.oauth?.authServerMetadataUrl ? { declaredMetadataUrl: first.oauthPolicy.oauth.authServerMetadataUrl } : {}),
      declaredTokenEndpoints: (first.oauthPolicy?.tokenEndpoints ?? []).flatMap((endpoint) => {
        if (typeof endpoint !== "string") return [{ host: endpoint.host, path: endpoint.path }];
        try {
          const url = new URL(endpoint);
          return [{ host: url.hostname.toLowerCase(), path: url.pathname || "/" }];
        } catch {
          return [];
        }
      }),
      records: members.flatMap((member) => {
        const record = recordOf.get(member);
        return record ? [record] : [];
      }),
    };
  });
  const filtered = new Map<string, FilteredClaims>();
  for (const view of views) {
    const result = filterClaims(view, claimRulesFor(views, view.key, claimBase));
    filtered.set(view.key, result);
    const members = groups.get(view.key) ?? [];
    const first = members[0];
    for (const { subject, refusal } of result.drops) {
      const wellKnown = refusal.use === "curated"
        ? "; for a well-known host, use a static token instead: add an Authorization header to the server entry"
        : "";
      warn(`mcp: ${view.label}: ${subject} is not used: ${refusal.reason}; the proxy blocks token requests there${wellKnown}; `
        + `to restore it, remove the conflicting use and run ${remedy.mcpEnable(first?.agent ?? "claude", first?.name ?? "", first?.source ?? "user")}, `
        + `or remove the server's OAuth hosts with ${remedy.mcpRevoke(first?.agent ?? "claude", first?.name ?? "")}`);
    }
    // R9, R17: a refused declared endpoint is not static and its host is not
    // allowed for this server; a refused metadata URL is dropped, so its host
    // never becomes a binding host.
    for (const member of members) {
      const policy = member.oauthPolicy;
      if (!policy) continue;
      if (result.refusedDeclaredTokenEndpoints.length > 0 && policy.tokenEndpoints) {
        const refused = new Set(result.refusedDeclaredTokenEndpoints.map((endpoint) => `${endpoint.host}\0${endpoint.path}`));
        policy.tokenEndpoints = policy.tokenEndpoints.filter((endpoint) => {
          const parsed = typeof endpoint === "string" ? safeEndpoint(endpoint) : endpoint;
          return !parsed || !refused.has(`${parsed.host}\0${parsed.path}`);
        });
        if (policy.tokenEndpoints.length === 0) delete policy.tokenEndpoints;
      }
      if (result.metadataUrlRefused) delete policy.oauth;
    }
  }

  // Policy and token bindings are computed on copies before any file is
  // written, so a refusal (a shadowed root endpoint, a token-name collision)
  // leaves the caller's policy and token config and the generated agent
  // configs unchanged.
  const baseHosts = new Set(options.policy.hosts ?? []);
  const policyDraft = structuredClone(options.policy);
  const tokenConfigDraft = structuredClone(options.tokenConfig);
  applyPolicyAndTokens(policyDraft, tokenConfigDraft, servers);
  // The completed draft must validate before anything is written; a refusal
  // here leaves every output unchanged.
  validateNetworkPolicy(policyDraft);
  writeClaudeRuntimeConfig(options.claudeConfigPath, options.claudeMcpConfigPath, servers);
  writeCodexRuntimeConfig(options.codexDir, servers);
  replaceObjectContents(options.policy, policyDraft);
  replaceObjectContents(options.tokenConfig, tokenConfigDraft);

  // R16: settle each share group's sticky owner. Without a readable enable
  // file there is nowhere to keep the owner, so no group is recorded as
  // formed and no OAuth state is cleared for it.
  const persistGroups = options.mcpEnabledPath !== undefined && enabledRead !== undefined && !enabledRead.malformed;
  const settlement = settleShareGroupOwners(
    [...oauthGroupKeys].map((digest) => ({
      digest,
      members: (groups.get(digest) ?? []).map((member) => ({
        providerId: mcpOAuthProviderId(member.agent, member.name),
        ...(recordOf.get(member) ? { enabledAt: recordOf.get(member)?.enabledAt } : {}),
      })),
    })),
    persistGroups ? enabled?.shareGroups ?? {} : {},
  );
  const groupBumps = persistGroups ? settlement.bumps : [];

  // Bumps are recorded before the owners: if the owner write fails, the next
  // projection forms the group again and clears its state again.
  const oauthCapable = servers.filter((server) => server.oauthPolicy !== undefined);
  let epochs: ReturnType<typeof updateMcpOAuthEpochs> | undefined;
  if (options.mcpOAuthEpochsPath && oauthCapable.length > 0) {
    const bumpIds = [...new Set(groupBumps.flatMap((bump) => bump.providerIds))].sort();
    epochs = updateMcpOAuthEpochs(options.projectRoot, options.mcpOAuthEpochsPath, { revoke: bumpIds });
    if (epochs.reset === "reclaimed") {
      warn(`mcp: the MCP OAuth state epoch store ${options.mcpOAuthEpochsPath} was invalid; Runfree replaced it, so the proxy clears all MCP OAuth state and every MCP server needs a new OAuth login`);
    }
    for (const bump of groupBumps) {
      const label = views.find((view) => view.key === bump.digest)?.label ?? bump.providerIds.join(", ");
      warn(bump.reason === "formed"
        ? `mcp: ${label} now shares one OAuth login across agents; Runfree cleared its proxy OAuth state, so each agent needs a new OAuth login`
        : `mcp: ${label}: the agent that held its shared OAuth login left, so Runfree moved the login and cleared its proxy OAuth state; each agent needs a new OAuth login`);
    }
  }
  // A group whose new owner cannot be stored is unsettled: no member captures
  // or carries its endpoints, which become blocked endpoints, so its login
  // fails closed for this launch instead of the launch failing. The next
  // projection that can write the file settles it.
  const unsettled = new Set<string>();
  if (persistGroups && options.mcpEnabledPath) {
    try {
      saveMcpShareGroups(options.projectRoot, options.mcpEnabledPath, settlement.state);
    } catch (error) {
      const stored = enabled?.shareGroups ?? {};
      for (const [digest, state] of Object.entries(settlement.state)) {
        if (stored[digest]?.owner !== state.owner) unsettled.add(digest);
      }
      for (const digest of unsettled) {
        const label = views.find((view) => view.key === digest)?.label ?? digest;
        warn(`mcp: ${label}: Runfree could not store which agent holds its shared OAuth login in ${options.mcpEnabledPath} `
          + `(${error instanceof Error ? error.message : String(error)}); the proxy blocks its OAuth login until that file can be written. `
          + `Make the file and its directory writable, or remove the server's OAuth hosts with ${remedy.mcpRevoke((groups.get(digest) ?? [])[0]?.agent ?? "claude", (groups.get(digest) ?? [])[0]?.name ?? "")}`);
      }
    }
  }

  // The OAuth endpoints a group's records name, merged onto its owner: only
  // the owner carries them, so the proxy never sees one endpoint on two
  // providers of the same server (R10, R16).
  const ownerOf = (key: string): PreparedMcpServer | undefined => {
    if (unsettled.has(key)) return undefined;
    const members = groups.get(key) ?? [];
    const owner = settlement.owners.get(key);
    return members.find((member) => mcpOAuthProviderId(member.agent, member.name) === owner) ?? members[0];
  };
  const mergedRecord = (key: string): McpEnabledRecord | undefined => {
    const records = filtered.get(key)?.records ?? [];
    const [first] = records;
    if (!first) return undefined;
    const hosts = new Map<string, McpEnabledRecord["oauthHosts"][number]>();
    const endpoints = new Map<string, NonNullable<McpEnabledRecord["oauthEndpoints"]>[number]>();
    for (const record of records) {
      for (const host of record.oauthHosts) if (!hosts.has(host.host) || host.origin === "user") hosts.set(host.host, host);
      for (const endpoint of record.oauthEndpoints ?? []) endpoints.set(`${endpoint.kind}\0${endpoint.host}\0${endpoint.path}\0${endpoint.exact === true}`, endpoint);
    }
    return { ...first, oauthHosts: [...hosts.values()], oauthEndpoints: [...endpoints.values()] };
  };
  const claimants = [...groups.keys()].filter((key) => !unsettled.has(key)).flatMap((key) => {
    const owner = ownerOf(key);
    const record = mergedRecord(key);
    if (!owner?.oauthPolicy && !record) return [];
    return [{
      serverKey: key,
      label: views.find((view) => view.key === key)?.label ?? key,
      ...(owner?.oauthPolicy ? { policy: owner.oauthPolicy } : {}),
      ...(record ? { record } : {}),
    }];
  });
  const mediation = withoutSharedEnabledEndpoints(claimants);
  for (const message of mediation.dropped) warn(message);
  claimants.forEach((claimant, index) => {
    const record = mediation.records[index];
    const owner = ownerOf(claimant.serverKey);
    if (!owner?.oauthPolicy) return;
    if (record) {
      const applied = projectEnabledOAuthEndpoints(owner.oauthPolicy, record);
      if (applied.length > 0) owner.oauthPolicy.protocolReadEndpoints = applied;
    }
    // P1-b: the record's user hosts bind the endpoints the server's own
    // metadata names there.
    const userHosts = [...new Set((filtered.get(claimant.serverKey)?.records ?? [])
      .flatMap((entry) => entry.oauthHosts.filter((host) => host.origin === "user").map((host) => host.host)))]
      .filter((host) => host !== owner.oauthPolicy?.resourceHost)
      .sort();
    if (userHosts.length > 0) owner.oauthPolicy.bindingHosts = userHosts;
  });
  // Non-owners keep only their resource binding: no endpoint copy, and the
  // proxy never matches metadata to them.
  for (const key of oauthGroupKeys) {
    const owner = ownerOf(key);
    for (const member of groups.get(key) ?? []) {
      if (member === owner || !member.oauthPolicy) continue;
      member.oauthPolicy = {
        resourceHost: member.oauthPolicy.resourceHost,
        resourcePathPrefix: member.oauthPolicy.resourcePathPrefix,
        captureOwner: false,
      };
    }
  }

  if (epochs) {
    for (const server of oauthCapable) {
      if (server.oauthPolicy) server.oauthPolicy.stateEpoch = mcpOAuthStateEpoch(epochs, mcpOAuthProviderId(server.agent, server.name));
    }
  }

  // Hosts only records add get narrowed rules; their union is the record-only
  // host set (R6), minus every prepared server's endpoint host.
  const filteredRecords = [...filtered.values()].flatMap((entry) => entry.records);
  const recordAdded = projectEnabledOAuthHosts(options.policy, filteredRecords);
  const endpointHosts = new Set(servers.flatMap((server) => server.endpoint ? [server.endpoint.host] : []));
  const recordOnlyHosts = recordAdded.filter((host) => !endpointHosts.has(host));
  // R15: a host a record names that also serves an MCP endpoint, and that
  // nothing outside MCP allows, gets the narrower endpoint-host check.
  const recordNamedHosts = new Set(filteredRecords.flatMap((record) => [
    ...record.oauthHosts.map((host) => host.host),
    ...(record.oauthEndpoints ?? []).map((endpoint) => endpoint.host),
  ]));
  const recordEndpointHosts = [...recordNamedHosts].filter((host) => endpointHosts.has(host) && !baseHosts.has(host)).sort();

  // R3: every token or registration endpoint a record names, and every
  // refused declared token endpoint, that no provider mediates statically (an
  // MCP provider here, or a service provider in the effective generation) is
  // a blocked endpoint, so its token request never passes unmediated on a
  // host something else allows.
  const staticKeys = new Set([
    ...servers.flatMap((server) => [
      ...(server.oauthPolicy?.tokenEndpoints ?? []),
      ...(server.oauthPolicy?.registrationEndpoints ?? []),
    ].flatMap((endpoint) => {
      const parsed = typeof endpoint === "string" ? safeEndpoint(endpoint) : endpoint;
      return parsed ? [`${parsed.host}\0${parsed.path}`] : [];
    })),
    ...serviceUses.flatMap((use) => use.endpoints.map((endpoint) => `${endpoint.host}\0${endpoint.path}`)),
  ]);
  const blocked = new Map<string, { host: string; path: string }>();
  for (const view of views) {
    const candidates = [
      ...view.records.flatMap((record) => (record.oauthEndpoints ?? []).filter((endpoint) => endpoint.kind !== "metadata")),
      ...(filtered.get(view.key)?.refusedDeclaredTokenEndpoints ?? []),
      ...(unsettled.has(view.key) ? view.declaredTokenEndpoints : []),
    ];
    for (const endpoint of candidates) {
      const key = `${endpoint.host}\0${endpoint.path}`;
      if (!staticKeys.has(key)) blocked.set(key, { host: endpoint.host, path: endpoint.path });
    }
  }
  const hasMcpProvider = servers.some((server) => server.oauthPolicy !== undefined);
  const refusedHosts = hasMcpProvider
    ? [...new Set([...credentialHosts, ...claimBase.curatedHosts])].filter((host) => {
      const checked = checkPolicyHostname(host);
      return checked.ok && checked.host === host;
    }).sort()
    : [];
  writeMcpOAuthPolicy(options.mcpOAuthPolicyPath, servers, callbackPort, {
    blockedEndpoints: [...blocked.values()].sort((left, right) => `${left.host}\0${left.path}`.localeCompare(`${right.host}\0${right.path}`)),
    recordEndpointHosts,
    recordOnlyHosts,
    refusedHosts,
  });
  writeMcpOperationPolicy(
    options.mcpOperationPolicyPath ?? mcpOperationPolicyPath(path.dirname(options.mcpOAuthPolicyPath)),
    mcpOperationPolicyJson(servers, mcpOperationRulesForServers(servers, readMcpRules(options.projectRoot, options.mcpRulesPath))),
  );

  // Import/skip lines: only the launched agent's servers, one line per server
  // when both agents import it with the same outcome, and one line for an
  // agent's unapproved project servers when there are several.
  const visible = events.filter((event) => mcpLogContext.agent === undefined || event.agent === mcpLogContext.agent);
  const unapprovedByAgent = new Map<string, string[]>();
  for (const event of visible) {
    if (event.unapprovedProject) unapprovedByAgent.set(event.agent, [...(unapprovedByAgent.get(event.agent) ?? []), event.name]);
  }
  const collapsed = new Set([...unapprovedByAgent].filter(([, names]) => names.length > 1).map(([agent]) => agent));
  for (const agent of collapsed) {
    const names = (unapprovedByAgent.get(agent) ?? []).map(printable);
    warn(`mcp: ${names.length} project ${agent} servers need approval: ${names.join(", ")}; enable each with ${remedy.mcpEnableProject(agent, "<server>")}`);
  }
  const grouped = new Map<string, { event: McpLogEvent; agents: string[] }>();
  for (const event of visible) {
    if (event.unapprovedProject && collapsed.has(event.agent)) continue;
    const key = [event.kind, event.scope, event.name, event.detail].join("\0");
    const group = grouped.get(key);
    if (group) group.agents.push(event.agent);
    else grouped.set(key, { event, agents: [event.agent] });
  }
  for (const { event, agents } of grouped.values()) warn(renderMcpLogEvent(event, agents));
  if (mcpLogContext.verbose) {
    for (const entry of desktopBuiltIns) {
      if (mcpLogContext.agent !== undefined && entry.agent !== mcpLogContext.agent) continue;
      runfreeLog(`mcp: skipped Codex Desktop built-in ${entry.name}; not used in Runfree`);
    }
  }

  // L5: one warning per generated loopback server of the launched agent that
  // no approved host service backs. Reach is shown here, never granted.
  for (const server of servers) {
    if (server.transport !== "http-loopback" || server.loopbackPort === undefined) continue;
    if (mcpLogContext.agent !== undefined && server.agent !== mcpLogContext.agent) continue;
    const port = server.loopbackPort;
    if (mcpLoopbackReach(port, hostServices).kind !== "container-local") continue;
    warn(`mcp: ${server.agent} server ${printable(server.name)} targets 127.0.0.1:${port}, which is not an approved host service;\n`
      + `it works only if a process in the session listens there. To reach the host, and only if you trust the host process listening on port ${port}: ${remedy.hostServiceAdd(loopbackHostServiceName(server.name, port, hostServices), port)}`);
  }

  // The OAuth callback guidance is verbose-only: the host cannot see whether
  // the proxy already holds a live OAuth token for a server, and the agent
  // prints the authorization URL itself when a login is actually needed.
  const oauthServers = servers.filter((server) => server.oauthPolicy && (mcpLogContext.agent === undefined || server.agent === mcpLogContext.agent));
  if (mcpLogContext.verbose && oauthServers.length > 0) {
    warn(`mcp: OAuth login for ${[...new Set(oauthServers.map((server) => server.name))].sort().join(", ")} returns through the session's own loopback callback port; open the authorization URL the agent prints to complete it`);
  }

  return {
    policy: options.policy,
    tokenConfig: options.tokenConfig,
    policyChanged: stableJson(options.policy) !== originalPolicy,
    tokenConfigChanged: stableJson(options.tokenConfig) !== originalTokenConfig,
  };
}
