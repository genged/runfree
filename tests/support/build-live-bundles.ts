// Vitest globalSetup for the `runtime-live` project: prebuilds the CLI and the
// session-admission runners the live fixture and tranches spawn, and stamps
// this invocation's run token into the environment. See
// `build-test-bundles.ts` (the unit-suite setup this shares its builder with)
// and `prebuilt-entry.ts` for the fallback when Bun is absent.

import childProcess from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import type { TestProject } from "vitest/node";

import { functionsFile, LIVE_RECORD_ENV } from "../../scripts/live-impact/vitest-recording.ts";
import { createBundleSetup, LIVE_BUNDLES, resolveDeclaredBun } from "./build-test-bundles.ts";
import { repoRoot } from "./prebuilt-entry.ts";
import { LIVE_RUN_ID_ENV, newLiveRunToken } from "../runtime/live/run-token.ts";

const buildBundles = createBundleSetup(LIVE_BUNDLES);

export default function setupLiveProject(project: TestProject): void {
  // Set before the first worker is forked, so every worker inherits the same
  // token and the fixture's leak guard can tell a sibling file's live runtime
  // from an earlier run's residue. Only this project's files read it, and a
  // caller that pinned one deliberately keeps it.
  process.env[LIVE_RUN_ID_ENV] ??= newLiveRunToken();
  const record = process.env[LIVE_RECORD_ENV];
  if (record) buildMarkedBundles(record);
  else buildBundles(project);
}

/** Builds the same programs, which also record the functions they run. */
function buildMarkedBundles(record: string): void {
  const bun = resolveDeclaredBun();
  // Never an earlier recording's programs.
  for (const { outfile } of LIVE_BUNDLES) fs.rmSync(outfile, { force: true });
  if ("unavailable" in bun) throw new Error(`recording live tests needs the declared Bun: ${bun.unavailable}`);
  const built = childProcess.spawnSync(bun.bun, [
    path.join(repoRoot, "scripts", "live-impact", "build-marked.ts"), functionsFile(record),
    ...LIVE_BUNDLES.map(({ entry, outfile }) => `${entry}=${outfile}`),
  ], { cwd: repoRoot, encoding: "utf8" });
  if (built.status !== 0) throw new Error(`the recording build failed:\n${built.stdout}${built.stderr}`);
}
