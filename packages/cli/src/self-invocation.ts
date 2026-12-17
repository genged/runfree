// How this CLI runs itself again (a token watcher, the project daemon, the
// project daemon's sync one-shot): the compiled binary alone, or the runtime
// with its loader flags and the entry script when run from source or a bundle.

import fs from "node:fs";

export type RunfreeSelfInvocation = {
  args: string[];
  command: string;
};

export type RunfreeSelfInvocationInput = {
  argv: readonly string[];
  execArgv: readonly string[];
  execPath: string;
  existsSync: (filePath: string) => boolean;
  sameExistingFile: (left: string, right: string) => boolean;
};

function sameExistingFile(left: string, right: string): boolean {
  try {
    return fs.realpathSync(left) === fs.realpathSync(right);
  } catch {
    return false;
  }
}

function isBunVirtualEntrypoint(filePath: string): boolean {
  return filePath === "/$bunfs/root/runfree" || filePath.startsWith("/$bunfs/");
}

export function resolveRunfreeSelfInvocation(input: RunfreeSelfInvocationInput): RunfreeSelfInvocation {
  const scriptPath = input.argv[1];
  if (
    scriptPath
    && !isBunVirtualEntrypoint(scriptPath)
    && input.existsSync(scriptPath)
    && !input.sameExistingFile(scriptPath, input.execPath)
  ) {
    return { command: input.execPath, args: [...input.execArgv, scriptPath] };
  }
  return { command: input.execPath, args: [] };
}

/** This process's own invocation. */
export function currentRunfreeSelfInvocation(): RunfreeSelfInvocation {
  return resolveRunfreeSelfInvocation({
    argv: process.argv,
    execArgv: process.execArgv,
    execPath: process.execPath,
    existsSync: fs.existsSync,
    sameExistingFile,
  });
}
