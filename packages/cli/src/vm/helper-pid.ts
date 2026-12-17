// The pid of a helper rfconfine started (VM runtime spec VM-CF-3, D30).
//
//   projectd ─spawn─▶ rfconfine run (the waiter, our child) ─fork+exec─▶ QEMU (the helper)
//
// The netns proof must read the helper's own `/proc/<pid>/net/*`, not the
// waiter's: the waiter stays in the host's namespace. The helper is the
// waiter's child whose argv[0] is the helper binary; until it has exec'd, no
// child matches, so a proof can never run against a half-started helper.

import fs from "node:fs";

export type ProcFs = Readonly<{ readFile(file: string): string; readdir(dir: string): string[] }>;

export const DEFAULT_PROC_FS: ProcFs = Object.freeze({
  readFile: (file: string) => fs.readFileSync(file, "utf8"),
  readdir: (dir: string) => fs.readdirSync(dir),
});

/** The waiter's child running `argv0`, or undefined when there is none (yet). */
export function confinedHelperPid(waiterPid: number, argv0: string, proc: ProcFs = DEFAULT_PROC_FS): number | undefined {
  let tasks: string[];
  try {
    tasks = proc.readdir(`/proc/${waiterPid}/task`);
  } catch {
    return undefined;
  }
  for (const tid of tasks) {
    let children: string[];
    try {
      children = proc.readFile(`/proc/${waiterPid}/task/${tid}/children`).trim().split(/\s+/).filter((c) => /^[1-9]\d*$/.test(c));
    } catch {
      continue;
    }
    for (const child of children) {
      try {
        if (proc.readFile(`/proc/${child}/cmdline`).split("\0")[0] === argv0) return Number(child);
      } catch {
        // Gone already.
      }
    }
  }
  return undefined;
}
