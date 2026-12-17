// Host-side proof that a helper's network namespace carries nothing (VM
// runtime spec VM-CF-3). Run before any token push or attach.
//
// Passes only when, for the helper's pid:
//   - every interface in `/proc/<pid>/net/dev` is `lo` or one of the kernel's
//     fixed fallback tunnel devices (added, down and addressless, to every new
//     namespace when the tunnel module is loaded);
//   - `/proc/<pid>/net/route` holds no route;
//   - `/proc/<pid>/net/if_inet6` holds no address.
// Interface flags are not readable from outside the namespace, so "down" is
// not part of this proof; it holds because the helper cannot change it
// (seccomp allows only AF_UNIX sockets, and no capability survives exec).
//
// Fails closed: an unreadable file, an unexpected header or a line it cannot
// parse fails the proof. A pid read before rfconfine entered its namespace
// shows the host's interfaces and fails too.

import fs from "node:fs";

import { CliError } from "../errors.ts";

export const KERNEL_FALLBACK_TUNNELS: readonly string[] = Object.freeze([
  "gre0",
  "gretap0",
  "erspan0",
  "tunl0",
  "sit0",
  "ip6tnl0",
  "ip6gre0",
  "ip_vti0",
  "ip6_vti0",
]);
const ALLOWED_INTERFACES = new Set(["lo", ...KERNEL_FALLBACK_TUNNELS]);

export type NetnsProofDeps = Readonly<{ readFile(path: string): string }>;

export const DEFAULT_NETNS_PROOF_DEPS: NetnsProofDeps = Object.freeze({
  readFile: (path: string) => fs.readFileSync(path, "utf8"),
});

function fail(pid: number, why: string): never {
  throw new CliError(`refusing to continue: the network namespace of helper process ${pid} is not empty (${why})`);
}

function read(pid: number, name: string, deps: NetnsProofDeps): string[] {
  const file = `/proc/${pid}/net/${name}`;
  let text: string;
  try {
    text = deps.readFile(file);
  } catch (error) {
    fail(pid, `cannot read ${file}: ${(error as Error).message}`);
  }
  return text.split("\n").filter((line) => line.trim() !== "");
}

function interfaces(pid: number, lines: string[]): string[] {
  const [h1, h2, ...rows] = lines;
  if (!h1?.startsWith("Inter-|") || !h2?.trimStart().startsWith("face |")) fail(pid, "unexpected /proc net/dev header");
  if (rows.length === 0) fail(pid, "no interface listed in net/dev");
  return rows.map((row) => {
    const colon = row.indexOf(":");
    const name = colon < 0 ? "" : row.slice(0, colon).trim();
    if (name === "" || /\s/.test(name)) fail(pid, `cannot parse net/dev line ${JSON.stringify(row.slice(0, 80))}`);
    return name;
  });
}

export function proveEmptyNetns(pid: number, deps: NetnsProofDeps = DEFAULT_NETNS_PROOF_DEPS): void {
  if (!Number.isSafeInteger(pid) || pid <= 0) fail(pid, "bad pid");
  for (const name of interfaces(pid, read(pid, "dev", deps))) {
    if (!ALLOWED_INTERFACES.has(name)) fail(pid, `interface ${JSON.stringify(name)}`);
  }
  // A namespace with no IPv4 address has no main FIB table, and the kernel
  // then prints nothing at all, not even the header: an empty file is "no
  // route". Any other content must start with the header and stop there.
  const route = read(pid, "route", deps);
  if (route.length > 0) {
    const [header, ...routes] = route;
    if (!header?.startsWith("Iface")) fail(pid, "unexpected /proc net/route header");
    if (routes.length > 0) fail(pid, `${routes.length} IPv4 route(s)`);
  }
  const v6 = read(pid, "if_inet6", deps);
  if (v6.length > 0) fail(pid, `${v6.length} IPv6 address(es)`);
}
