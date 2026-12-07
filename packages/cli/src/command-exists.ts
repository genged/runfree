// Probe for an executable on PATH without handing the name to a shell as code.
// `shell: true` with an argument array only joins the strings, so a name such
// as `x;id` would run `id`; Node also prints a DEP0190 warning for that form,
// which lands in logs that tests read. Here the name reaches `sh` as `$1`.

// Absolute, as Node's own `shell: true` uses: a caller's PATH may hold only stubs.
export const COMMAND_EXISTS_SHELL = "/bin/sh";
export const COMMAND_EXISTS_SCRIPT = 'command -v "$1"';

export function commandExistsArgv(command: string): [string, string[]] {
  return [COMMAND_EXISTS_SHELL, ["-c", COMMAND_EXISTS_SCRIPT, "sh", command]];
}

// The probed name when `command, args` is a commandExistsArgv call, else undefined.
export function commandExistsTarget(command: string, args: readonly string[]): string | undefined {
  return command === COMMAND_EXISTS_SHELL && args.length === 4 && args[0] === "-c" && args[1] === COMMAND_EXISTS_SCRIPT
    ? args[3]
    : undefined;
}
