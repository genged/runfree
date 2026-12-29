import path from "node:path";

const CONTROL_CHARACTER_PATTERN = /[\u0000-\u001f\u007f-\u009f]/u;
const MAX_LAUNCH_ARGUMENTS = 128;
const MAX_LAUNCH_ARGUMENT_BYTES = 16 * 1024;
const MAX_LAUNCH_TOTAL_BYTES = 64 * 1024;

declare const sessionLaunchTargetBrand: unique symbol;

export type SessionLaunchTarget = Readonly<{
  readonly [sessionLaunchTargetBrand]: true;
  version: 1;
  path: string;
  args: readonly string[];
  interactive: boolean;
  tty: boolean;
}>;

/**
 * The Runfree-owned entry program shipped in the base agent image
 * (`packages/agent-runtime/agent/session-entry.sh`).
 *
 * Every typed launch target minted for a per-session launch names this path
 * and carries the real agent launch as its argv, so the container's first
 * process waits for activation before the agent sends anything. The proof
 * pins `Path`/`Args` to the typed target exactly as before; only the target's
 * content changed.
 */
export const SESSION_ENTRY_PATH = "/usr/local/libexec/runfree/session-entry";

/**
 * The session entry's one option: `[--stdin-file <promptPath>] agentPath ...`.
 *
 * A headless run (headless-run spec §3.2) hands the agent its prompt as stdin,
 * never as argv. The host copies the prompt into the project inbox, mounted
 * read-only at `/runfree/inbox`, and names that copy here; the entry opens it
 * as the agent's stdin in its final `exec`.
 */
export const SESSION_ENTRY_STDIN_FILE_FLAG = "--stdin-file";

/**
 * The image's MCP login helper (`packages/agent-runtime/agent/mcp-login.sh`),
 * the inner launch of `runfree mcp auth`: `mcp-login <agent> <server>`.
 */
export const MCP_LOGIN_PATH = "/usr/local/libexec/runfree/mcp-login";

/**
 * Whether a session entry argv belongs to a headless session: a prompt file on
 * stdin, or an MCP login. Both run with no stdin and no terminal, so nobody in
 * the session can answer a held write.
 */
export function isHeadlessSessionEntryArgv(args: readonly string[]): boolean {
  return args[0] === SESSION_ENTRY_STDIN_FILE_FLAG || args[0] === MCP_LOGIN_PATH;
}

/**
 * The only prompt path a headless target may name: one host-minted run file
 * directly inside the read-only inbox mount (`run-<UTC stamp>-<8 hex>.prompt`).
 * No other directory, no nesting, and no traversal is representable.
 */
export const HEADLESS_PROMPT_CONTAINER_PATH_PATTERN = /^\/runfree\/inbox\/run-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}\.prompt$/;

const validatedLaunchTargets = new WeakSet<object>();

function utf8Bytes(value: string): number {
  return Buffer.byteLength(value, "utf8");
}

function isBoundedCanonicalAbsolutePath(value: unknown): value is string {
  return typeof value === "string"
    && value.startsWith("/")
    && path.posix.normalize(value) === value
    && !value.endsWith("/")
    && !CONTROL_CHARACTER_PATTERN.test(value)
    && utf8Bytes(value) <= 512;
}

export function createSessionLaunchTarget(input: {
  path: string;
  args: readonly string[];
  interactive: boolean;
  tty: boolean;
}): SessionLaunchTarget {
  if (!isBoundedCanonicalAbsolutePath(input.path)) {
    throw new Error("session launch path must be a bounded canonical absolute path");
  }
  if (!Array.isArray(input.args) || input.args.length > MAX_LAUNCH_ARGUMENTS) {
    throw new Error("session launch argument count is invalid");
  }
  let totalBytes = utf8Bytes(input.path);
  const args = input.args.map((argument) => {
    if (typeof argument !== "string"
      || CONTROL_CHARACTER_PATTERN.test(argument)
      || utf8Bytes(argument) > MAX_LAUNCH_ARGUMENT_BYTES) {
      throw new Error("session launch argument is invalid");
    }
    totalBytes += utf8Bytes(argument);
    return argument;
  });
  if (totalBytes > MAX_LAUNCH_TOTAL_BYTES) throw new Error("session launch argv is too large");
  // The entry execs `args[0]`, so a target that names the entry without a
  // bounded canonical absolute agent path would let the entry search PATH or
  // exec something it was never minted for. Refused here, at the one builder,
  // rather than in the entry script, which is cooperation and not proof.
  //
  // A headless entry target carries the prompt path first and the agent path
  // third. The prompt and a terminal are exclusive on the agent's stdin, so
  // such a target has neither `--interactive` nor `--tty` (spec §3.2): no
  // keystroke from the host's terminal can reach the agent.
  const headless = args[0] === SESSION_ENTRY_STDIN_FILE_FLAG;
  if (headless && input.path !== SESSION_ENTRY_PATH) {
    throw new Error("only the session entry accepts a prompt path");
  }
  if (headless && !HEADLESS_PROMPT_CONTAINER_PATH_PATTERN.test(args[1] ?? "")) {
    throw new Error("session entry prompt path must be one run file directly in /runfree/inbox");
  }
  const agentPathIndex = headless ? 2 : 0;
  if (input.path === SESSION_ENTRY_PATH && !isBoundedCanonicalAbsolutePath(args[agentPathIndex])) {
    throw new Error(`session entry launch requires a bounded canonical absolute agent path ${
      headless ? "after its prompt path" : "as its first argument"
    }`);
  }
  if (typeof input.interactive !== "boolean" || typeof input.tty !== "boolean") {
    throw new Error("session launch terminal contract is invalid");
  }
  if (input.path === SESSION_ENTRY_PATH && isHeadlessSessionEntryArgv(args) && (input.interactive || input.tty)) {
    throw new Error("headless session entry launch requires no stdin and no TTY");
  }
  if (input.tty && !input.interactive) {
    throw new Error("session launch TTY requires an interactive stdin contract");
  }
  const target = Object.freeze({
    version: 1 as const,
    path: input.path,
    args: Object.freeze([...args]),
    interactive: input.interactive,
    tty: input.tty,
  }) as SessionLaunchTarget;
  validatedLaunchTargets.add(target);
  return target;
}

export function assertSessionLaunchTarget(value: unknown): asserts value is SessionLaunchTarget {
  if (value === null || typeof value !== "object" || !validatedLaunchTargets.has(value)) {
    throw new Error("session launch target was not minted by the canonical launch builder");
  }
}
