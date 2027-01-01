// The envelope of a command's `--json` result, so a program can rely on one
// shape: `{ version, ok, ... }` on stdout for success and for a failure. The
// failure is also thrown, so stderr and the exit status stay as they are for
// every other command.

import { sanitizeForTerminal } from "../../../scripts/domain-diagnostics.ts";
import { CliError } from "./errors.ts";
import type { RuntimeIO } from "./runtime/types.ts";

export const JSON_RESULT_VERSION = 1;

/**
 * A refusal with a stable code for programs. `fields` go into the JSON result
 * beside the error; `status` is the exit status.
 */
export class JsonCommandError extends CliError {
  readonly code: string;
  readonly fields: Readonly<Record<string, unknown>>;

  constructor(
    code: string,
    message: string,
    options: ErrorOptions & { fields?: Readonly<Record<string, unknown>>; status?: number } = {},
  ) {
    super(message, options.status ?? 1);
    this.name = "JsonCommandError";
    this.code = code;
    this.fields = options.fields ?? {};
    if (options.cause !== undefined) this.cause = options.cause;
  }
}

export function printJsonResult(fields: Readonly<Record<string, unknown>>): void {
  console.log(JSON.stringify({ version: JSON_RESULT_VERSION, ok: true, ...fields }, null, 2));
}

/** An error message as plain text: no escape sequences or control bytes. */
export function plainMessage(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  return message.split("\n").map(sanitizeForTerminal).join("\n");
}

export function printJsonFailure(code: string, error: unknown, fields: Readonly<Record<string, unknown>> = {}): void {
  console.log(JSON.stringify({
    version: JSON_RESULT_VERSION,
    ok: false,
    ...fields,
    error: { code, message: plainMessage(error) },
  }, null, 2));
}

const reported = new WeakSet<object>();

/**
 * Runs a `--json` command body; a failure prints its JSON, then propagates.
 * Nested calls print one failure once.
 */
export async function withJsonFailure<T>(json: boolean, action: () => T | Promise<T>): Promise<T> {
  try {
    return await action();
  } catch (error) {
    const known = typeof error === "object" && error !== null;
    if (json && !(known && reported.has(error))) {
      if (known) reported.add(error);
      if (error instanceof JsonCommandError) printJsonFailure(error.code, error, error.fields);
      else printJsonFailure("failed", error);
    }
    throw error;
  }
}

/**
 * Runs `action` with everything it prints on stdout sent to stderr, so stdout
 * holds only the JSON result. A child process that inherits stdout is the
 * caller's to redirect (`withChildStdoutOnStderr`).
 */
export async function withStdoutOnStderr<T>(action: () => Promise<T>): Promise<T> {
  const original = process.stdout.write;
  process.stdout.write = ((...args: Parameters<typeof process.stderr.write>) =>
    process.stderr.write(...args)) as typeof process.stdout.write;
  try {
    return await action();
  } finally {
    process.stdout.write = original;
  }
}

/** The IO whose inherited child output goes to stderr. */
export function withChildStdoutOnStderr(io: RuntimeIO): RuntimeIO {
  return {
    ...io,
    run: (command, args, options) => {
      const stdio = options?.stdio ?? "inherit";
      const [stdin, stdout, stderr, ...rest] = Array.isArray(stdio) ? stdio : [stdio, stdio, stdio];
      const redirected = stdout === "inherit" || stdout === 1 ? 2 : stdout;
      return io.run(command, args, { ...options, stdio: [stdin, redirected, stderr, ...rest] });
    },
  };
}
