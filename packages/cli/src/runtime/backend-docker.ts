// The Docker implementation of `RuntimeBackend` (backend.ts). Each operation
// calls today's Docker code unchanged; nothing here adds behaviour. This module
// and the modules it wraps are the only ones allowed to reach Docker
// (backend-boundary.test.ts). At the VM cutover it is deleted with them.

import {
  adminDockerClient,
  composeProject,
  dockerAvailable,
  proxyContainerId,
  reloadProxy,
  removeProxyRuntimeToken,
  writeProxyRuntimeToken,
} from "../admin/admin-core.ts";
import { activateApprovedControlsAfterMutation, discoverLiveProxyId } from "../control/activation.ts";
import {
  destroyRuntime,
  logsRuntime,
  resourcesRuntime,
  resumeRecoveryRuntime,
  runAgentCommand,
  sessionsRuntime,
  shellRuntime,
  statusRuntime,
  stopRuntime,
  runHeadlessAgentRuntime,
} from "../runtime.ts";
import { createRuntimeAdapters } from "./adapters.ts";
import { approvalsRuntime, approveRuntime } from "./approvals.ts";
import { auditRuntime, enableAuditMode } from "./audit.ts";
import type { FollowLogsRequest, ProxyLogRead, RuntimeBackend, TailLogsRequest } from "./backend.ts";
import { readControlPlaneRebindTransaction } from "./control-plane-rebind.ts";
import { readProxyControlReceipts } from "./docker.ts";
import { composeProjectName, projectHash } from "./env.ts";
import { forwardRuntime } from "./forward.ts";
import { runHeadlessAgent } from "./headless-run.ts";
import { mcpAuthRuntime } from "./mcp-auth.ts";
import { startRuntime, up } from "./startup.ts";
import type { RuntimeContext, RuntimeIO } from "./types.ts";
import { vncRuntime } from "./vnc.ts";

function assertDockerAvailable(context: RuntimeContext, io: RuntimeIO): void {
  createRuntimeAdapters(context, io).docker.assertAvailable();
}

// A denial line stays under 1 KiB, so this holds `--tail`'s maximum of 99,999
// lines; Node's 1 MiB default fails the read at about a thousand.
const PROXY_LOG_READ_MAX_BYTES = 128 * 1024 * 1024;

// `runfree doctor`'s read of recent proxy logs, inside the admin state.
function readRecentProxyLogs(tail: number): ProxyLogRead {
  if (!dockerAvailable()) return { ok: false, message: "docker unavailable" };
  const project = composeProject();
  if (!project) return { ok: false, message: "no agent compose project found; try 'runfree up' first" };
  const id = proxyContainerId(project);
  if (!id) return { ok: false, message: "no proxy container found; try 'runfree up' first" };

  const logs = adminDockerClient().logs(id, { tail }, { maxBuffer: PROXY_LOG_READ_MAX_BYTES });
  if (logs.status !== 0) {
    return { ok: false, message: logs.stderr.trim() || "failed to read proxy logs" };
  }
  return { ok: true, logs: `${logs.stdout}${logs.stderr}` };
}

function logs(request: FollowLogsRequest): number;
function logs(request: TailLogsRequest): ProxyLogRead;
function logs(request: FollowLogsRequest | TailLogsRequest): number | ProxyLogRead {
  if (request.kind === "tail") return readRecentProxyLogs(request.tail);
  return logsRuntime(request.context, request.io, request.input);
}

export const dockerRuntimeBackend: RuntimeBackend = Object.freeze({
  startSession: (request) => {
    switch (request.mode) {
      case "interactive":
        return runAgentCommand(request.context, request.io, request.agent, request.options);
      case "headless":
        return runHeadlessAgent(request.context, request.io, request.agent, request.options, { runtime: runHeadlessAgentRuntime });
      case "shell":
        return shellRuntime(request.context, request.io, request.options);
      case "resume":
        return resumeRecoveryRuntime(request.context, request.io, request.item, request.options);
    }
  },
  inspectActiveSessions: (context, io) => sessionsRuntime(context, io),

  setPolicy: (context, io, options) => activateApprovedControlsAfterMutation(context, io, options),
  setToken: (runtime, name, value) => writeProxyRuntimeToken(runtime.id, name, value),
  removeToken: (runtime, name) => removeProxyRuntimeToken(runtime.id, name),
  decide: async (input, context, io) => {
    assertDockerAvailable(context, io);
    return approveRuntime(input, context, io);
  },
  clearDeny: async (context, io) => {
    assertDockerAvailable(context, io);
    return approvalsRuntime({ kind: "clear-deny" }, context, io);
  },
  audit: (request, context, io) => {
    if (request.kind === "enable") return enableAuditMode(context, io, request.options);
    assertDockerAvailable(context, io);
    return auditRuntime(request, context, io);
  },
  restart: (options) => reloadProxy(options),

  status: (context, io, options) => statusRuntime(context, io, options),
  pending: async (input, context, io) => {
    assertDockerAvailable(context, io);
    return approvalsRuntime(input, context, io);
  },
  proxyStatusFile: (context, io) => {
    const proxyId = discoverLiveProxyId(context, io);
    return proxyId ? readProxyControlReceipts(context, io, proxyId)?.requestProxy : undefined;
  },
  logs,

  up: (context, io, options) => up(context, io, false, options),
  stop: (context, io, options) => stopRuntime(context, io, options),
  rebuild: (context, io, options) => up(context, io, true, options),
  destroy: (context, io, options) => destroyRuntime(context, io, options),
  resources: (context, io) => resourcesRuntime(context, io),
  recover: async (context, io, options) => {
    const transaction = readControlPlaneRebindTransaction(context.project.paths.stateDir,
      { projectId: projectHash(context.projectRoot), composeProject: composeProjectName(context.projectRoot) });
    if (!transaction) throw new Error("no proxy replacement is pending; use runfree up to prove the current runtime");
    return (await startRuntime(context, io, false, { useApprovedPolicy: true, recoveryRetry: options.retry })).status;
  },

  forward: (options, context, io) => forwardRuntime(options, context, io, createRuntimeAdapters(context, io)),
  vnc: (options, context, io) => vncRuntime(options, context, io, createRuntimeAdapters(context, io)),
  mcpCallback: (input, context, io) => mcpAuthRuntime(input, context, io),
});
