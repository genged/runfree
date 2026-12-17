// The WP3.3 live daemon (session-run-live.ts) as its own process, so a test
// can SIGKILL it with a live session (VM-PD-4a, VM-PD-6). argv[2] is a JSON
// `SessionProjectLayout`. Prints `ready` once projectd.sock accepts.

import fs from "node:fs";

import { type SessionProjectLayout, startSessionDaemon } from "./session-run-live.ts";

const layout = JSON.parse(fs.readFileSync(process.argv[2] as string, "utf8")) as SessionProjectLayout;
startSessionDaemon(layout).then(
  (daemon) => {
    process.stdout.write("ready\n");
    void daemon.exited.then((code) => process.exit(code));
  },
  (error: unknown) => {
    process.stderr.write(`daemon failed: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(1);
  },
);
