// The CLI side of one VM session as its own process (plan WP3.3 live
// tests): the real `runVmSession` over `projectd.sock`, with this process's
// signals and stdio, so a test can signal it or SIGKILL it. Test-only glue:
// the launch target, template and image config come from a JSON file named
// by argv[2] (the CLI's run command builds them in phase 6).
//
//   node --import tsx session-cli.harness.ts <config.json>
//   exit: the session's exit code; stderr: the CLI's report lines

import fs from "node:fs";

import { createSessionLaunchTarget, SESSION_ENTRY_PATH } from "../../../packages/cli/src/runtime/session-launch.ts";
import { connectProjectd } from "../../../packages/cli/src/vm/projectd/client.ts";
import type { ProjectdPaths } from "../../../packages/cli/src/vm/projectd/state.ts";
import { parseImageConfig } from "../../../packages/cli/src/vm/session-env.ts";
import { projectdSessionDaemon, runVmSession, vmSessionEntry } from "../../../packages/cli/src/vm/session-run.ts";

export type SessionCliConfig = Readonly<{
  paths: ProjectdPaths;
  build: string;
  body: Record<string, unknown> & { vm: { disk: string; shares: never[] } };
  caPem: string;
  /** The agent argv after the entry path. */
  args: string[];
  sessionId: string;
  graceMs: number;
}>;

async function main(): Promise<number> {
  const config = JSON.parse(fs.readFileSync(process.argv[2] as string, "utf8")) as SessionCliConfig;
  const connect = async () => {
    const c = await connectProjectd(config.paths, config.build);
    if (c === undefined) throw new Error("no project daemon");
    return c;
  };
  const owner = await connect();
  const target = createSessionLaunchTarget({ path: SESSION_ENTRY_PATH, args: config.args, interactive: false, tty: false });
  const entry = vmSessionEntry(target, { environment: { RUNFREE_SESSION_ID: config.sessionId }, workingDirectory: "/workspace" }, parseImageConfig(`sha256:${"a".repeat(64)}`, { Env: [] }));
  const result = await runVmSession({
    daemon: projectdSessionDaemon(owner, connect),
    body: config.body,
    caPem: config.caPem,
    entry,
    io: { kind: "pipes", stdin: null, stdout: process.stdout, stderr: process.stderr },
    signals: process,
    report: (line) => process.stderr.write(`${line}\n`),
    graceMs: config.graceMs,
  });
  process.stderr.write(`outcome ${JSON.stringify(result.outcome)}\n`);
  return result.exitCode;
}

main().then(
  (code) => process.exit(code),
  (error: unknown) => {
    process.stderr.write(`refused: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(70);
  },
);
