import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { statKind } from "../safe-fs.ts";
import { warn as defaultWarn } from "../warnings.ts";

// Before per-generation materializations, startup wrote the runtime straight
// into `<stateDir>/runtime/agent`. Nothing reads that tree now: the active
// runtime comes only from `runtime/effective.json` (`resolveActiveRuntime`).
// A stale copy is still harmful to keep, because it is easy to mistake for
// the live runtime, so startup retires it once a generation is selected.
//
// Fixed allowlist: every other entry under `runtime/` (`effective.json`,
// `materializations/`, `v2/`, temp files) is live and is never touched.
const LEGACY_RUNTIME_ENTRIES = ["agent"] as const;
const RETIRED_PREFIX = "retired-legacy.";

export type RetireLegacyRuntimeOptions = {
  /** Throws unless the caller holds the project lifecycle lock. */
  assertLockHeld: () => void;
  warn?: (message: string) => void;
};

function errorText(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function lstatIfPresent(target: string): fs.Stats | undefined {
  try {
    return fs.lstatSync(target);
  } catch (error) {
    if (error && typeof error === "object" && "code" in error && error.code === "ENOENT") return undefined;
    throw error;
  }
}

/** Why `stat` must not be renamed, or undefined when it may be. Never follows a link. */
function refusalReason(stat: fs.Stats): string | undefined {
  if (stat.isSymbolicLink()) return "it is a symlink";
  if (stat.isDirectory()) return undefined;
  if (!stat.isFile()) return `it is a ${statKind(stat)}`;
  if (stat.nlink !== 1) return "it is a hard-linked file";
  return undefined;
}

/**
 * Removes one `retired-legacy.*` entry. A symlink or other non-directory is
 * unlinked itself; a directory is removed recursively, which unlinks (never
 * follows) any symlink inside it.
 */
function removeRetired(target: string): void {
  const stat = lstatIfPresent(target);
  if (!stat) return;
  if (stat.isDirectory()) fs.rmSync(target, { recursive: true, force: true });
  else fs.rmSync(target, { force: true });
}

/**
 * Best-effort cleanup of pre-materialization runtime files, run by startup
 * under the project lifecycle lock after it selects the effective runtime
 * generation. It never throws: every failure is one warning, and anything
 * left behind is reclaimed by the next startup.
 *
 * 1. Reclaim: removes every `runtime/retired-legacy.*` entry an earlier run
 *    left behind (exact prefix only; ENOENT is ignored).
 * 2. Retire: renames `runtime/agent` to `runtime/retired-legacy.<random>`
 *    and deletes it. A symlink, hard-linked file, or special file there is
 *    refused and left in place.
 */
export function retireLegacyRuntimeFiles(stateDir: string, options: RetireLegacyRuntimeOptions): void {
  const warn = options.warn ?? defaultWarn;
  const runtimeDir = path.join(stateDir, "runtime");
  try {
    options.assertLockHeld();
    const runtimeStat = lstatIfPresent(runtimeDir);
    if (!runtimeStat) return;
    if (runtimeStat.isSymbolicLink() || !runtimeStat.isDirectory()) {
      warn(`legacy runtime files were not cleaned up: ${runtimeDir} is a ${statKind(runtimeStat)}, not a directory`);
      return;
    }
    for (const entry of fs.readdirSync(runtimeDir)) {
      if (!entry.startsWith(RETIRED_PREFIX)) continue;
      const retired = path.join(runtimeDir, entry);
      // One stuck leftover must not stop the retire step below.
      try {
        removeRetired(retired);
      } catch (error) {
        warn(`could not remove ${retired} (${errorText(error)}); Runfree no longer reads it and the next startup retries`);
      }
    }
    for (const entry of LEGACY_RUNTIME_ENTRIES) {
      const legacy = path.join(runtimeDir, entry);
      const stat = lstatIfPresent(legacy);
      if (!stat) continue;
      const refusal = refusalReason(stat);
      if (refusal) {
        warn(`legacy runtime path ${legacy} was left in place because ${refusal}; Runfree no longer reads it. Remove it by hand to stop this warning`);
        continue;
      }
      const retired = path.join(runtimeDir, `${RETIRED_PREFIX}${randomBytes(8).toString("hex")}`);
      fs.renameSync(legacy, retired);
      removeRetired(retired);
    }
  } catch (error) {
    warn(`legacy runtime files under ${runtimeDir} were not cleaned up (${errorText(error)}); Runfree no longer reads them and the next startup retries`);
  }
}
