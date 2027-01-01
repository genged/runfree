import { die } from "../errors.ts";
import { flushWarnings } from "../warnings.ts";
import { runMcpLogin } from "./mcp-login.ts";
import { launchMcpLoginThroughAdmission, withSignalCancellation } from "./session-public-launch.ts";
import {
  mcpApprovalPath,
  mcpInventory,
  mcpRulesPath,
  type McpAgent,
  type McpInventoryEntry,
  type McpSourceScope,
} from "./mcp.ts";
import { startRuntime, type RuntimeStartResult } from "./startup.ts";
import { disposeLaunchHandoff, preparedRuntimeContext } from "./prepared-runtime.ts";
import type { RuntimeContext, RuntimeIO } from "./types.ts";
import { remedy } from "../remedies.ts";

export type McpAuthInput = {
  agent: McpAgent;
  server: string;
  source?: McpSourceScope;
  verbose?: boolean;
};

type McpAuthRuntimeDependencies = {
  launch?: typeof launchMcpLoginThroughAdmission;
  start?: typeof startRuntime;
};

export function resolveMcpAuthEntry(input: McpAuthInput, context: RuntimeContext): McpInventoryEntry {
  const inventory = mcpInventory({
    approvalPath: mcpApprovalPath(context.project.paths.stateDir),
    env: context.env ?? process.env,
    projectRoot: context.projectRoot,
    rulesPath: mcpRulesPath(context.project.paths.stateDir),
  });
  const matches = inventory.entries.filter((entry) =>
    entry.agent === input.agent
    && entry.name === input.server
    && (input.source === undefined || entry.source === input.source));
  if (matches.length === 0) {
    die(input.source
      ? `unknown ${input.source} MCP server: ${input.agent} ${input.server}`
      : `unknown MCP server: ${input.agent} ${input.server}`);
  }
  if (matches.length > 1) {
    die(`multiple MCP entries match ${input.agent} ${input.server}; pass --source user, --source local, or --source project`);
  }
  const entry = matches[0];
  if (entry.decision.status === "unsupported" || entry.decision.status === "skipped" || entry.decision.status === "conflict") {
    die(`cannot authenticate MCP server ${entry.agent} ${entry.name}: ${entry.decision.reason ?? entry.decision.status}`);
  }
  if (entry.source === "project" && entry.decision.status !== "approved") {
    die(`project MCP server must be approved before auth: ${remedy.mcpEnableProject(entry.agent, entry.name)}`);
  }
  if (entry.transport === "stdio") {
    die(`no OAuth login is available for stdio MCP server ${entry.agent} ${entry.name}`);
  }
  // L4: loopback traffic does not pass the proxy, so there is no mediated login.
  if (entry.transport === "http-loopback") {
    die(`no OAuth login is available for loopback MCP server ${entry.agent} ${entry.name}`);
  }
  if (entry.auth === "static") {
    die(`static-header MCP server ${entry.agent} ${entry.name} uses a credential source, not OAuth login`);
  }
  if (entry.auth !== "oauth" && entry.auth !== "public") {
    die(`MCP server ${entry.agent} ${entry.name} is not OAuth-capable`);
  }
  if (!entry.endpoint) {
    die(`MCP server ${entry.agent} ${entry.name} has no HTTP endpoint for OAuth login`);
  }
  if (entry.name.startsWith("-")) {
    die(`cannot authenticate MCP server ${entry.agent} ${entry.name}: the agent's login command would read this name as an option; rename the server`);
  }
  return entry;
}

export async function mcpAuthRuntime(
  input: McpAuthInput,
  context: RuntimeContext,
  io: RuntimeIO,
  deps: McpAuthRuntimeDependencies = {},
): Promise<number> {
  const entry = resolveMcpAuthEntry(input, context);
  const start = deps.start ?? startRuntime;
  const runtime: RuntimeStartResult = await start(context, io, false, { verbose: input.verbose, launch: true, launchHandoff: true });
  if (runtime.kind === "failed") return runtime.status;
  try {
    return await launchMcpAuthSession(input, context, io, deps, entry, runtime);
  } finally {
    // The held-lock handoff belongs to the launch; released here if the launch
    // never took it.
    disposeLaunchHandoff(runtime.preparedRuntime);
  }
}

async function launchMcpAuthSession(
  input: McpAuthInput,
  context: RuntimeContext,
  io: RuntimeIO,
  deps: McpAuthRuntimeDependencies,
  entry: ReturnType<typeof resolveMcpAuthEntry>,
  runtime: Extract<RuntimeStartResult, { kind: "ready" }>,
): Promise<number> {
  const start = deps.start ?? startRuntime;
  const activeContext = preparedRuntimeContext(runtime.preparedRuntime);
  flushWarnings();
  const watcher = io.startTokenAutoRefresh?.(activeContext, runtime.tokenResolutionReceipts, {
    initialSourceTruth: runtime.credentialFreshness === "receipt-gated",
  }) ?? { stop: () => {} };
  try {
    // The OAuth callback path is not owned here: every eligible session —
    // this one included — gets its own loopback forwarder and bridge from the
    // shared launch lifecycle, set up before the session starts and removed
    // with it.
    return await runMcpLogin(entry, async ({ onOutput, deadline }) => {
      let interrupted = false;
      const status = await withSignalCancellation(process, (cancellation) => {
        cancellation.signal.addEventListener("abort", () => { interrupted = true; }, { once: true });
        return (deps.launch ?? launchMcpLoginThroughAdmission)({
          preparedRuntime: runtime.preparedRuntime,
          io,
          agentName: entry.agent,
          server: entry.name,
          onOutput,
          cancellation: { signal: AbortSignal.any([cancellation.signal, deadline]), escalate: cancellation.escalate },
          reprepare: async () => {
            const refreshed = await start(context, io, false, { verbose: input.verbose, launch: true, launchHandoff: true });
            if (refreshed.kind === "failed") {
              throw new Error(`runtime re-preparation failed with status ${refreshed.status}`);
            }
            return refreshed.preparedRuntime;
          },
        });
      });
      return { status, interrupted };
    });
  } finally {
    watcher.stop();
  }
}
