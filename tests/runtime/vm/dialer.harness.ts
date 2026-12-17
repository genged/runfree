// Live-test harness for the confined dialer (dialer.vm.test.ts): the real
// dialer process entry, run as `rfconfine run … --net host -- node --import
// <tsx> dialer.harness.ts ARGS`. Production runs the same entry as the
// hidden `runfree runtime dialer ARGS` subcommand of the compiled binary.
//
// usage: node --import <tsx loader> dialer.harness.ts --socket PATH --dns-server IP...

import { dialerProcessMain } from "../../../packages/cli/src/vm/projectd/dialer-process.ts";

process.exitCode = await dialerProcessMain(process.argv.slice(2));
