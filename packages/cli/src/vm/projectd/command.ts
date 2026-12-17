// Hidden `runfree runtime projectd` (the daemon, plan D-2) and
// `runfree runtime projectd-call` (the sync wrapper's one-shot, plan D-3).
// Arguments are checked before any file, socket or process is touched. The
// daemon's state folder comes from the project hash and the host env
// (`XDG_STATE_HOME`), never from a path argument.

import { RUNFREE_VERSION } from "../../embedded-assets.generated.ts";
import { CliError } from "../../errors.ts";
import { assertVmBackendHost } from "../host-support.ts";
import { VM_PARTS_MANIFEST } from "../parts-manifest.generated.ts";
import { runProjectdCall } from "./client.ts";
import { PROJECTD_IDLE_MS, runProjectdProcess } from "./daemon.ts";
import { assertVmFolder, isProjectHash, projectdPaths } from "./state.ts";

/** This CLI's build label in `hello`. */
export const PROJECTD_BUILD = RUNFREE_VERSION;

const IDLE_SECONDS_MAX = 24 * 60 * 60;

function checkedHash(project: unknown): string {
  if (!isProjectHash(project)) throw new CliError(`--project must be a 12-hex project hash, not ${JSON.stringify(String(project)).slice(0, 40)}`);
  return project;
}

export async function runProjectdCommand(argv: Readonly<{ project?: unknown; idleSeconds?: unknown }>): Promise<number> {
  const hash = checkedHash(argv.project);
  let idleMs = PROJECTD_IDLE_MS;
  if (argv.idleSeconds !== undefined) {
    const n = argv.idleSeconds;
    if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 1 || n > IDLE_SECONDS_MAX) {
      throw new CliError(`--idle-seconds must be a whole number from 1 to ${IDLE_SECONDS_MAX}`);
    }
    idleMs = n * 1000;
  }
  assertVmBackendHost();
  return runProjectdProcess({ paths: projectdPaths(hash), build: PROJECTD_BUILD, idleMs, partsProxyBuild: VM_PARTS_MANIFEST?.proxyBuild ?? null });
}

export async function runProjectdCallCommand(argv: Readonly<{ project?: unknown }>): Promise<number> {
  const hash = checkedHash(argv.project);
  const paths = projectdPaths(hash);
  // SEC-12: a request may carry a real token; check the folder before connecting.
  assertVmFolder(paths.vmDir);
  return runProjectdCall(paths, PROJECTD_BUILD, process.stdin, process.stdout);
}
