// Runs in the worker before each live test file of a recording run: names the
// file its functions are recorded in. Child processes inherit the name.

import fs from "node:fs";
import path from "node:path";

import { expect } from "vitest";

import { LIVE_MARKS_ENV } from "./mark.ts";
import { LIVE_RECORD_ENV, marksFile } from "./vitest-recording.ts";

const folder = process.env[LIVE_RECORD_ENV];
const test = expect.getState().testPath;
if (folder && test) {
  const file = marksFile(folder, path.relative(path.resolve(import.meta.dirname, "../.."), test));
  fs.mkdirSync(path.dirname(file), { recursive: true });
  process.env[LIVE_MARKS_ENV] = file;
}
