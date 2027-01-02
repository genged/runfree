// `doctor` typed intent + proxy log diagnosis (split from options.ts). The
// proxy log read goes through the runtime backend (runtime/backend.ts).

import {
  countBlockedHostDiagnoses,
  denialReport,
  diagnoseBlockedHosts,
  sanitizeForTerminal,
  summarizeProtocolDenials,
  type ProtocolDenialSummary,
} from "../../../../scripts/domain-diagnostics.ts";
import {
  serviceSuggestionLines,
} from "../../../../scripts/services.ts";
import { projectInfo, resolveAgentCommand } from "../config.ts";
import { JsonCommandError, printJsonResult } from "../json-output.ts";
import { remedy } from "../remedies.ts";
import { RUNFREE_RUNTIME_TARGETS } from "../runtime/mount-target-policy.ts";
import { combinedServiceRegistry } from "../user-services.ts";
import { runtimeBackend, runtimeBackendName } from "../runtime/backend.ts";
import { vmHostPrerequisiteReport } from "../vm/host-support.ts";
import {
  currentAdminState,
  die,
  type DoctorInput,
  loadPolicy,
} from "./admin-core.ts";

function parseTailOption(value: string | undefined): number {
  if (value === undefined) return 300;
  if (!/^[1-9][0-9]{0,4}$/.test(value)) die("--tail must be a positive integer");
  return Number(value);
}

function claudeInboxGrantWarning(): string | undefined {
  const state = currentAdminState();
  const command = resolveAgentCommand(projectInfo(state.projectRoot, state.env.child).config, "claude");
  if (!command) return undefined;
  const escapedPath = RUNFREE_RUNTIME_TARGETS.inbox.replaceAll("/", "\\/");
  const hasGrant = new RegExp(`(?:^|\\s)--add-dir(?:=|\\s+)["']?${escapedPath}(?:["']?(?:\\s|$))`).test(command);
  if (hasGrant) return undefined;
  return `doctor: agents.claude.command does not grant the Runfree inbox; add --add-dir ${RUNFREE_RUNTIME_TARGETS.inbox}`;
}

/**
 * `runfree doctor --json`. Reads the same logs as the text form and reports
 * every distinct refusal in them. Read-only.
 */
export function doctorJsonIntent(input: Pick<DoctorInput, "tail">): void {
  const tail = parseTailOption(input.tail);
  const policy = loadPolicy();
  const logs = runtimeBackend().logs({ kind: "tail", tail });
  if (!logs.ok) throw new JsonCommandError("logs-unavailable", logs.message);
  const lines = logs.logs.split("\n").filter((line) => line !== "").length;
  const report = denialReport(logs.logs, policy.raw);
  printJsonResult({
    // At the line limit there may be older lines that were not read.
    log: { tail, lines, truncated: lines >= tail },
    suppressed: report.suppressed,
    unreadableHosts: report.unreadableHosts,
    refusals: report.refusals,
    protocolDenials: report.protocolDenials,
  });
}

// Read-only diagnostic. Takes typed intent and re-validates `--tail` via
// parseTailOption. Driven by the yargs `doctor` command module.
export function doctorIntent(input: DoctorInput): void {
  const postFailure = input.postFailure;
  const tail = parseTailOption(input.tail);
  const policy = loadPolicy();
  const inboxGrantWarning = claudeInboxGrantWarning();
  if (inboxGrantWarning && !postFailure) console.log(inboxGrantWarning);
  // Developer builds only (RUNFREE_BACKEND=vm, spec VM-AST-1): the host
  // prerequisites first, so a missing one shows before any runtime read.
  if (!postFailure && runtimeBackendName() === "vm") {
    for (const line of vmHostPrerequisiteReport()) console.log(line);
  }
  const logs = runtimeBackend().logs({ kind: "tail", tail });

  if (!logs.ok) {
    if (!postFailure) {
      console.log(`doctor: ${logs.message}`);
    }
    return;
  }

  const diagnostics = diagnoseBlockedHosts(logs.logs, policy.raw);
  const state = currentAdminState();
  const registry = combinedServiceRegistry(state.projectRoot, state.env.child);
  // Connection-guard denials have no host and no widening command, so they are
  // reported as their own section rather than being silently dropped.
  const protocolDenials = summarizeProtocolDenials(logs.logs);
  if (diagnostics.length === 0 && protocolDenials.length === 0) {
    if (!postFailure) {
      console.log(`doctor: no blocked proxy hosts found in the last ${tail} proxy log lines`);
    }
    return;
  }
  if (diagnostics.length === 0) {
    printProtocolDenials(protocolDenials, postFailure);
    return;
  }

  console.log(postFailure ? "\nrunfree: proxy allowlist diagnosis" : "Proxy allowlist diagnosis");
  const total = countBlockedHostDiagnoses(logs.logs);
  if (total > diagnostics.length) console.log(`showing the ${diagnostics.length} most recent of ${total} blocked entries`);
  for (const diagnostic of diagnostics) {
    const host = sanitizeForTerminal(diagnostic.host);
    const requests = diagnostic.count === 1 ? "1 request" : `${diagnostic.count} requests`;
    if (diagnostic.status === "host-service") {
      const authority = diagnostic.port !== undefined ? `${host}:${diagnostic.port}` : host;
      console.log(`${authority} refused as a host service (${sanitizeForTerminal(diagnostic.reason ?? "host-service")}, ${requests})`);
      if (diagnostic.command === undefined) {
        console.log("no remedy: not a host service runfree can approve");
      } else {
        console.log(`${diagnostic.commandKind === "inspect" ? "inspect" : "suggested fix (requested by the agent)"}: ${diagnostic.command}`);
      }
    } else if (diagnostic.status === "oauth-endpoint") {
      console.log(`${host}: an OAuth token or client registration request the proxy does not mediate was refused (${requests})`);
      console.log("the host is allowed; if an MCP server's login uses this endpoint, enable that server again so the proxy records and mediates it:");
      console.log(`  ${remedy.mcpEnable("<agent>", "<server>")}`);
      console.log(`  or remove the server and its OAuth hosts: ${remedy.mcpRevoke("<agent>", "<server>")}`);
      console.log(`inspect: ${diagnostic.command}`);
    } else if (diagnostic.status === "request-body") {
      console.log(`${host}: a request body over the proxy's per-request limit was refused with a 413 (${requests})`);
      console.log("the host is allowed and no policy change raises the limit; the agent must send a smaller body (split the upload)");
    } else if (diagnostic.status === "request-shape") {
      const method = diagnostic.method ? ` method ${sanitizeForTerminal(diagnostic.method)}` : "";
      console.log(`${host} blocked by request rules (${sanitizeForTerminal(diagnostic.reason ?? "request-shape")}${method}, ${requests})`);
      // The bare `host rules <host>` form only shows the rule; labeling it a
      // fix told the operator that pasting it changes something.
      console.log(`${diagnostic.commandKind === "inspect" ? "inspect rule" : "suggested fix"}: ${diagnostic.command}`);
    } else if (diagnostic.status === "missing") {
      console.log(`${host} is not allowlisted (${requests})`);
      console.log(`suggested fix: ${diagnostic.command}`);
      if (diagnostic.mcpOAuthIssuer) {
        console.log(`context: OAuth issuer for MCP server ${sanitizeForTerminal(diagnostic.mcpOAuthIssuer.serverName)} (resource ${sanitizeForTerminal(diagnostic.mcpOAuthIssuer.resourceHost)})`);
      }
      // Secondary option only: the exact host stays the primary suggestion;
      // a service is named but never auto-applied, with broad-host warnings
      // inlined by serviceSuggestionLines.
      for (const line of serviceSuggestionLines(diagnostic.host, registry)) {
        console.log(`  ${sanitizeForTerminal(line)}`);
      }
    } else {
      console.log(`${host} is already allowlisted in policy (${requests})`);
      console.log(`suggested fix: ${diagnostic.command}`);
    }
  }
  printProtocolDenials(protocolDenials, postFailure);
}

function printProtocolDenials(summaries: ProtocolDenialSummary[], postFailure: boolean | undefined): void {
  if (summaries.length === 0) return;
  console.log(postFailure ? "\nrunfree: proxy connection guard denials" : "Proxy connection guard denials");
  for (const summary of summaries) {
    const requests = summary.count === 1 ? "1 connection" : `${summary.count} connections`;
    console.log(`${sanitizeForTerminal(summary.reason)} (${requests})`);
  }
  console.log("These are refused before any host is known, so there is no allowlist change to make.");
}
