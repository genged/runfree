// Live-test harness for VM-PD-6 (projectd.vm.test.ts): a stand-in daemon
// process that spawns one helper through the real `ProjectdChildren`
// (`rfconfine run <this pid> …`), prints the rfconfine waiter's pid, then
// waits to be killed. The test SIGKILLs it and checks the helper dies too.
//
// usage: node --import tsx projectd-children.harness.ts RFCONFINE PROBE

import path from "node:path";

import { ProjectdChildren } from "../../../packages/cli/src/vm/projectd/children.ts";

const [rfconfine, probe] = process.argv.slice(2);
if (rfconfine === undefined || probe === undefined) throw new Error("usage: projectd-children.harness.ts RFCONFINE PROBE");
const children = new ProjectdChildren();
const child = children.spawnConfined({ rfconfine, profile: { ro: [path.dirname(probe)], rw: [], dev: [], shares: [] }, command: [probe, "sleep"], stdio: ["ignore", "ignore", "inherit"] });
process.stdout.write(`${child.pid}\n`);
setInterval(() => {}, 1 << 30);
