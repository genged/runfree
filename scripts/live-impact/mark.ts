// Loaded only by the recording build. Appends the number of each function to
// the current live test's file the first time the process runs it. Written at
// once, not at exit: many live cases kill the process they record.

import fs from "node:fs";

export const LIVE_MARKS_ENV = "RUNFREE_LIVE_MARKS";

const seen = new Set<number>();
let file: string | undefined;

export function __liveMark(number: number): void {
  // One Vitest worker runs several live files, each with a file of its own.
  if (process.env[LIVE_MARKS_ENV] !== file) {
    file = process.env[LIVE_MARKS_ENV];
    seen.clear();
  }
  if (file === undefined || seen.has(number)) return;
  seen.add(number);
  fs.appendFileSync(file, `${number}\n`);
}
