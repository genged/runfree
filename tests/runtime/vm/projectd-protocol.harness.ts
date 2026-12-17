// Live-test harness for VM-PD-7 (daemon.vm.test.ts): the real `Projectd`
// speaking another API protocol (the test-only `protocol` option), standing
// in for a daemon left running by an older or newer runfree. It runs under
// the real `rfconfine lock vm/projectd.lock`, like `runfree runtime
// projectd`, with a session table whose proxy and agent VM are stand-ins
// (no VM boots), so a test client can hold a live session in it.
//
// usage: XDG_STATE_HOME=… node --import tsx projectd-protocol.harness.ts PROTOCOL HASH

import crypto from "node:crypto";

import { Projectd } from "../../../packages/cli/src/vm/projectd/daemon.ts";
import { holdsProjectdLock } from "../../../packages/cli/src/vm/projectd/lock.ts";
import { defaultSessionTableDeps, SessionTable } from "../../../packages/cli/src/vm/projectd/sessions.ts";
import { procStartTime, projectdPaths } from "../../../packages/cli/src/vm/projectd/state.ts";

const [protocolArg, hash] = process.argv.slice(2);
const protocol = Number(protocolArg);
if (!Number.isSafeInteger(protocol) || hash === undefined) throw new Error("usage: projectd-protocol.harness.ts PROTOCOL HASH");
process.umask(0o077);

const daemon = await Projectd.start(
  { paths: projectdPaths(hash), build: `runfree-other-protocol-${protocol}`, protocol, idleMs: 60 * 60_000 },
  {
    pid: process.pid,
    owner: { uid: process.getuid?.() ?? -1 },
    holdsLock: (lockFile, pid) => holdsProjectdLock(lockFile, pid),
    startTime: (pid) => procStartTime(pid),
    randomHex: () => crypto.randomBytes(4).toString("hex"),
    sessions: (log) =>
      new SessionTable(
        defaultSessionTableDeps(
          {
            proxy: {
              put: async () => undefined,
              remove: async () => undefined,
              open: () => {
                throw new Error("no proxy VM in this stand-in");
              },
              restart: async () => undefined,
            },
            launchAgentVm: async () => ({
              openCtl: () => {
                throw new Error("no agent VM in this stand-in");
              },
              kill: async () => undefined,
              exited: new Promise<string>(() => {}),
            }),
          },
          log,
          hash,
        ),
      ),
  },
);
for (const signal of ["SIGTERM", "SIGINT"] as const) process.on(signal, () => void daemon.stop(signal));
process.exit(await daemon.exited);
