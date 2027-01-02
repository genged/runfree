// The host half of `runfree mcp auth`, shared by both backends: it finds the
// sign-in URL in the login session's output, prints it on one line, and
// reports how the login ended.
//
// The session is untrusted, so nothing it writes reaches the terminal raw. A
// URL is printed only after it parsed as `https:` and is printed in its parsed
// form; other text is escaped and bounded. This proves nothing about where the
// URL leads: a session can print any URL today, so the sign-in host is named
// above it for the person to check. Runfree never opens it.

import { runfreeError } from "../warnings.ts";
import { type McpInventoryEntry, printable } from "./mcp.ts";

/** Longer than any login the agents wait for, so only a stuck one meets it. */
export const MCP_LOGIN_TIMEOUT_MS = 10 * 60_000;

const MAX_URL_LENGTH = 8 * 1024;
const TAIL_BYTES = 4 * 1024;
const TAIL_LINES = 8;
const TAIL_LINE_LENGTH = 300;

function isLoopbackCallback(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === "http:" && (url.hostname === "127.0.0.1" || url.hostname === "localhost");
  } catch {
    return false;
  }
}

/** The sign-in URL in one run of printable characters, or undefined for any other text or link. */
function signInUrl(run: string): URL | undefined {
  const start = run.indexOf("https://");
  if (start === -1) return undefined;
  let url: URL;
  try {
    url = new URL(run.slice(start));
  } catch {
    return undefined;
  }
  if (url.username !== "" || url.password !== "" || url.href.length > MAX_URL_LENGTH) return undefined;
  // What tells the sign-in page from any other link the login may print.
  const callbacks = url.searchParams.getAll("redirect_uri");
  return callbacks.length === 1 && isLoopbackCallback(callbacks[0] as string) ? url : undefined;
}

export type McpLoginOutput = Readonly<{
  push(chunk: Buffer): void;
  /** The last lines of the output, escaped for a terminal. */
  tail(): string[];
}>;

/** Reads the login's output in bounded memory and reports the first sign-in URL, once. */
export function createMcpLoginOutput(onUrl: (url: URL) => void): McpLoginOutput {
  let found = false;
  let run = "";
  let overlong = false;
  let tail = Buffer.alloc(0);

  const endRun = (): void => {
    const url = found || overlong ? undefined : signInUrl(run);
    run = "";
    overlong = false;
    if (!url) return;
    found = true;
    onUrl(url);
  };

  return Object.freeze({
    push(chunk: Buffer): void {
      tail = Buffer.concat([tail, chunk.subarray(-TAIL_BYTES)]).subarray(-TAIL_BYTES);
      if (found) return;
      // A URL counts only once the character after it arrived, so a chunk
      // boundary never shortens one.
      const parts = chunk.toString("latin1").split(/[^\x21-\x7e]/);
      for (const [index, part] of parts.entries()) {
        if (index > 0) endRun();
        if (found) return;
        if (run.length + part.length > MAX_URL_LENGTH) overlong = true;
        else run += part;
      }
    },
    tail(): string[] {
      return tail.toString("utf8")
        .replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, "")
        .replace(/\x1b\[[0-?]*[ -/]*[@-~]/g, "")
        .split(/[\r\n]+/)
        .map((line) => printable(line.trim()).slice(0, TAIL_LINE_LENGTH))
        .filter((line) => line !== "")
        .slice(-TAIL_LINES);
    },
  });
}

export type McpLoginLaunch = (session: Readonly<{
  /** Every stdout and stderr byte of the login. */
  onOutput(chunk: Buffer): void;
  /** Aborts when the login ran too long; the launch must then end the session. */
  deadline: AbortSignal;
}>) => Promise<Readonly<{ status: number; interrupted: boolean }>>;

/** Runs one login session and returns the command's exit code: 0 only when the agent's login succeeded. */
export async function runMcpLogin(
  entry: Pick<McpInventoryEntry, "agent" | "name">,
  launch: McpLoginLaunch,
  timeoutMs: number = MCP_LOGIN_TIMEOUT_MS,
): Promise<number> {
  let shown = false;
  const output = createMcpLoginOutput((url) => {
    shown = true;
    console.log(`Sign in to ${entry.name} at ${url.host}:\n\n${url.href}\n\nWaiting for sign-in... (Ctrl-C to cancel)`);
  });
  const deadline = new AbortController();
  const timer = setTimeout(() => deadline.abort(), timeoutMs);
  let ended: Awaited<ReturnType<McpLoginLaunch>>;
  try {
    ended = await launch({ onOutput: output.push, deadline: deadline.signal });
  } finally {
    clearTimeout(timer);
  }
  if (ended.interrupted) return ended.status;
  if (ended.status === 0 && shown) {
    console.log(`Login finished. ${entry.agent} sessions you start now can use ${entry.name}.`);
    return 0;
  }
  if (ended.status !== 0 && deadline.signal.aborted) {
    runfreeError(`the login for ${entry.name} was stopped after ${Math.round(timeoutMs / 60_000)} minutes; run the command again`);
    return 1;
  }
  runfreeError(shown
    ? `the login for ${entry.name} failed`
    : `the login for ${entry.name} ended without a sign-in link`);
  const lines = output.tail();
  if (lines.length > 0) console.error([`Last output of ${entry.agent}:`, ...lines.map((line) => `  | ${line}`)].join("\n"));
  return ended.status === 0 ? 1 : ended.status;
}
