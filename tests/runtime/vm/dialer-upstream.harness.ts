// Live-test harness: the real dialer process body (`runDialerProcess`, the
// same `Dialer` core, socket, control protocol and own-address check that
// `runfree runtime dialer` runs) with two test seams in its injected deps,
// so the suite needs no internet:
//
//   resolve4  ─ a fixed name → IPv4 table from `--test-dns NAME=IP`; any other
//               name fails like NXDOMAIN. Never the host resolver.
//   connect   ─ an address the dialer already checked, mapped by
//               `--test-route IP=LOOPBACK` to a local test upstream on the
//               same port (443). An unmapped address gets a socket that fails.
//
// Each call is logged first (`[harness] resolve NAME`, `[harness] connect
// IP:PORT`), so a test can prove a refusal came before DNS or connect.
// The address checks (public IPv4, not this host's) run unchanged on the
// table's answers. Production has neither flag: `parseDialerArgs` refuses them.
//
// usage: node --import <tsx loader> dialer-upstream.harness.ts [--test-dns N=IP]... [--test-route IP=IP]... --socket PATH [--dns-server IP]...

import net from "node:net";

import { type DialerDeps } from "../../../packages/cli/src/vm/projectd/dialer.ts";
import { parseDialerArgs, realDialerDeps, runDialerProcess } from "../../../packages/cli/src/vm/projectd/dialer-process.ts";

const dns = new Map<string, string>();
const routes = new Map<string, string>();
const rest: string[] = [];
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i += 1) {
  const flag = argv[i] as string;
  const table = flag === "--test-dns" ? dns : flag === "--test-route" ? routes : undefined;
  if (table === undefined) {
    rest.push(flag);
    continue;
  }
  const [key, value] = (argv[i + 1] ?? "").split("=");
  if (!key || !value) throw new Error(`bad ${flag} ${argv[i + 1]}`);
  table.set(key, value);
  i += 1;
}

const note = (line: string) => process.stderr.write(`[harness] ${line}\n`);
const { socketPath, dnsServers } = parseDialerArgs(rest);
const real = realDialerDeps({ dnsServers });
const deps: DialerDeps = {
  ...real,
  resolve4: async (host) => {
    note(`resolve ${host}`);
    const address = dns.get(host);
    if (address === undefined) throw Object.assign(new Error(`test dns: no answer for ${host}`), { code: "ENOTFOUND" });
    return [{ address, ttl: 30 }];
  },
  connect: (ip, port) => {
    note(`connect ${ip}:${port}`);
    const target = routes.get(ip);
    if (target !== undefined) return net.connect({ host: target, port, noDelay: true });
    const socket = new net.Socket();
    process.nextTick(() => socket.destroy(Object.assign(new Error(`test route: none for ${ip}`), { code: "ENETUNREACH" })));
    return socket;
  },
};

process.exitCode = await runDialerProcess(socketPath, { stdin: process.stdin, stdout: process.stdout, stderr: process.stderr }, deps);
