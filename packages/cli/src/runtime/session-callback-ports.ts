// The per-session MCP OAuth callback's port choice, with no Docker code
// (VM runtime plan WP6.5, review S5): both backends pick a session's callback
// port the same way. The Docker forwarder lifecycle stays in
// session-mcp-callback.ts, which re-exports these.

import crypto from "node:crypto";

import { mcpOAuthCallbackPort, runtimeMcpOAuthPolicyHasServers } from "./mcp.ts";
import type { RuntimeContext } from "./types.ts";

/** Ports tried per session: the legacy project port, then up to 31 alternatives. */
export const SESSION_CALLBACK_PORT_ATTEMPTS = 32;
// Same range as the legacy project port (mcp.ts), so every Runfree callback
// port stays in one recognizable unprivileged block.
const CALLBACK_PORT_BASE = 47100;
const CALLBACK_PORT_SPAN = 1000;

/** Whether this project's sessions need a callback path at all. */
export function sessionMcpCallbackRequired(context: RuntimeContext): boolean {
  return runtimeMcpOAuthPolicyHasServers(context.project);
}

/**
 * The ordered port candidates for one session: the project's legacy port
 * first (a single-session project keeps the port it always had), then
 * pseudo-random alternatives seeded by the session id, skipping `excluded`.
 */
export function sessionCallbackPortCandidates(
  projectRoot: string,
  sessionId: string,
  excluded: ReadonlySet<number> = new Set(),
): number[] {
  const candidates: number[] = [];
  const seen = new Set<number>(excluded);
  const add = (port: number) => {
    if (seen.has(port) || candidates.length >= SESSION_CALLBACK_PORT_ATTEMPTS) return;
    seen.add(port);
    candidates.push(port);
  };
  add(mcpOAuthCallbackPort(projectRoot));
  for (let index = 0; candidates.length < SESSION_CALLBACK_PORT_ATTEMPTS && index < CALLBACK_PORT_SPAN * 4; index += 1) {
    const digest = crypto.createHash("sha256").update(`${sessionId}:${index}`).digest();
    add(CALLBACK_PORT_BASE + (digest.readUInt32BE(0) % CALLBACK_PORT_SPAN));
  }
  return candidates;
}
