// The dialer's confinement on macOS (VM runtime spec D28, D41; plan phase M,
// M1): a Seatbelt profile run through `/usr/bin/sandbox-exec -p PROFILE`, the
// macOS counterpart of `rfconfine run --net host` with `dialerProfile`.
//
//   projectd ─spawn(env {})─▶ /usr/bin/sandbox-exec -p <profile> <runfree> runtime dialer --socket vm/dialer/dialer.sock ...
//                                 └─ applies the profile, then execs the dialer (same pid)
//
// What the profile allows, and nothing else (`(deny default)`):
//
//   network  outbound TCP (IPv4) to remote port 443 and 53, UDP (IPv4) to
//            remote port 53 (rfconfine: TCP connect 443/53, AF_INET only);
//            bind, listen and accept only on the dialer's own socket,
//            vm/dialer/dialer.sock; no other unix socket (so no
//            projectd.sock, no proxy VM socket: VM-CF-2), no TCP listen
//   sockets  AF_INET and AF_UNIX only (rfconfine: AF_INET TCP/UDP)
//   files    read: the runtime (the runfree binary, or node and the repo in
//            a dev build) and the system's loader and libraries
//            (`SEATBELT_SYSTEM_READ`, which also holds the system's ICU
//            data: the JavaScript engine of the Bun-built binary maps it
//            at start), /dev/null, /dev/urandom, the names in "/" (dyld
//            lists the root folder at start); metadata of those paths'
//            parent folders (path lookup); create and remove only the
//            socket itself; write only /dev/null
//   process  exec of the dialer command only (sandbox-exec execs it after
//            applying the profile), no fork; signals and process info of
//            itself only; sysctl reads (the host's own addresses come from
//            getifaddrs, a sysctl); its working folder is "/"
//            (`DIALER_SEATBELT_CWD`): the Bun runtime opens its working
//            folder at start, and "/" is the one folder whose names the
//            profile already lets it list
//
// No mach-lookup and no IPC: no system service is reachable (DNS goes to the
// servers projectd passes in argv, never mDNSResponder). The environment is
// empty, as on Linux (`DialerClient`'s spawn).
//
// The profile is checked before it is built: the input is a `dialerProfile`
// (so the authority-socket rule, VM-CF-2, has already run on its paths), and
// every path written into the profile must be absolute, normalized and free
// of characters SBPL quoting cannot carry safely (`"`, `\`, control
// characters). A refused path refuses the dialer: dialer streams stay refused
// and the supervisor's next start tries again (proxy-net.ts).
//
// `sandbox-exec` is marked deprecated by Apple but still ships in every
// macOS release this targets (spec D41 records the risk). It must be the
// root-owned system binary: anything else is refused before any spawn.

import fs from "node:fs";
import path from "node:path";

import { CliError } from "../errors.ts";
import { type ConfineProfile, DIALER_CONNECT_TCP, DIALER_HOST_PATHS, isNormalizedAbsolute } from "./confine.ts";

export const SANDBOX_EXEC = "/usr/bin/sandbox-exec";

/**
 * System paths every macOS process needs to start: the dynamic loader and
 * the system libraries (`/usr/lib`, which holds dyld), and the dyld shared
 * cache (in the OS cryptex since macOS 13, under /System/Library/dyld
 * before). And the system's ICU data (`/usr/share/icu/icudt<N>l.dat`, the
 * name changes with the macOS release): the Bun-built runfree binary's
 * JavaScript engine maps it at start and traps without it (M1, Mac bisect
 * at a55563e). It is Apple's read-only Unicode table on the sealed system
 * volume. Nothing under /Users, /private or /Library.
 */
export const SEATBELT_SYSTEM_READ: readonly string[] = Object.freeze([
  "/usr/lib",
  "/System/Library/dyld",
  "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
  "/System/Cryptexes/OS/System/Library/dyld",
  "/usr/share/icu",
]);
/**
 * The dialer's working folder under the profile. The Bun runtime opens its
 * working folder at start and exits 1 ("An unknown error occurred") when the
 * profile denies that; projectd's own working folder (a project, the user's
 * home) must stay unreadable. The names in "/" are already readable (dyld).
 */
export const DIALER_SEATBELT_CWD = "/";
const SEATBELT_DEVICES_READ = ["/dev/null", "/dev/urandom"];
/** The dialer's socket file name in its folder (state.ts DIALER_SOCKET). */
const DIALER_SOCKET_NAME = "dialer.sock";
/** UDP (IPv4) port the dialer may send to: DNS (rfconfine leaves UDP to the dialer's own DNS servers). */
const DIALER_UDP: readonly number[] = Object.freeze([53]);

function refuse(message: string): never {
  throw new CliError(`refusing to start the dialer: ${message}`);
}

/** One SBPL string literal; refuses what its quoting cannot carry safely. */
export function sbplPath(p: string): string {
  if (p !== "/" && !isNormalizedAbsolute(p)) refuse(`a sandbox profile path must be absolute and normalized: ${JSON.stringify(p)}`);
  if (/["\\\u0000-\u001f\u007f]/.test(p)) refuse(`a sandbox profile path holds a character the profile cannot quote: ${JSON.stringify(p)}`);
  return `"${p}"`;
}

/** Every parent folder of `p`, "/" first (path lookup needs their metadata). */
function parents(p: string): string[] {
  const out: string[] = [];
  for (let d = path.dirname(p); ; d = path.dirname(d)) {
    out.unshift(d);
    if (d === "/") return out;
  }
}

/**
 * The dialer's Seatbelt profile (SBPL), from the checked `dialerProfile`
 * (`helper: "dialer"`, `net: "host"`): its runtime paths (the profile's
 * read-only list without the Linux host paths) and its one socket folder.
 * `command` is the dialer's argv; its first word is the one exec allowed.
 */
export function dialerSeatbeltProfile(o: Readonly<{ profile: ConfineProfile; socketPath: string; command: readonly string[] }>): string {
  const { profile } = o;
  if (profile.helper !== "dialer" || profile.net !== "host") refuse("the sandbox profile is built only from the dialer profile (dialerProfile)");
  const sockDirs = profile.sock ?? [];
  if (sockDirs.length !== 1 || profile.rw.length !== 0 || profile.shares.length !== 0 || profile.scratch !== undefined) {
    refuse("the dialer profile must list exactly one socket folder and nothing writable");
  }
  const socketDir = sockDirs[0] as string;
  if (o.socketPath !== path.join(socketDir, DIALER_SOCKET_NAME)) refuse(`the dialer socket must be ${path.join(socketDir, DIALER_SOCKET_NAME)}: ${o.socketPath}`);
  const exec = o.command[0];
  if (exec === undefined) refuse("the dialer command is empty");
  const runtime = profile.ro.filter((p) => !DIALER_HOST_PATHS.includes(p));
  if (!runtime.some((p) => exec === p || exec.startsWith(`${p}/`))) refuse(`the dialer command ${exec} is not inside its runtime paths`);
  const reads = [...SEATBELT_SYSTEM_READ, ...runtime];
  const lookups = [...new Set([...reads, ...SEATBELT_DEVICES_READ, o.socketPath].flatMap(parents))].sort();
  const q = sbplPath;
  const lines = [
    "(version 1)",
    "(deny default)",
    `(allow process-exec (literal ${q(exec)}))`,
    "(allow process-info* (target self))",
    "(allow signal (target self))",
    "(allow sysctl-read)",
    `(allow file-read* ${reads.map((p) => `(subpath ${q(p)})`).join(" ")})`,
    `(allow file-read* ${SEATBELT_DEVICES_READ.map((p) => `(literal ${q(p)})`).join(" ")})`,
    // dyld reads the root folder itself at start (libignition, the OS-cryptex
    // lookup); without it the process aborts before main (M1, Mac run 896c4b2).
    // That is the list of names in "/", nothing below it.
    `(allow file-read-data (literal ${q("/")}))`,
    `(allow file-write-data (literal ${q("/dev/null")}))`,
    `(allow file-read-metadata ${lookups.map((p) => `(literal ${q(p)})`).join(" ")})`,
    `(allow file-read-metadata file-write-create file-write-unlink (literal ${q(o.socketPath)}))`,
    "(allow system-socket (socket-domain AF_INET) (socket-domain AF_UNIX))",
    `(allow network-bind network-inbound (local unix-socket (path-literal ${q(o.socketPath)})))`,
    `(allow network-outbound ${[...DIALER_CONNECT_TCP.map((p) => `(remote tcp4 "*:${p}")`), ...DIALER_UDP.map((p) => `(remote udp4 "*:${p}")`)].join(" ")})`,
  ];
  return `${lines.join("\n")}\n`;
}

/** `sandbox-exec -p PROFILE CMD ARG...`: the dialer's argv on macOS. */
export function seatbeltArgv(o: Readonly<{ sandboxExec: string; profile: string; command: readonly string[] }>): string[] {
  return [o.sandboxExec, "-p", o.profile, ...o.command];
}

export type SandboxExecStat = (p: string) => Pick<fs.Stats, "isFile" | "isSymbolicLink" | "uid" | "mode"> | undefined;

const defaultStat: SandboxExecStat = (p) => fs.lstatSync(p, { throwIfNoEntry: false });

/**
 * `sandbox-exec` is the root-owned system binary, not writable by group or
 * others, not a link. Anything else (missing, replaced) refuses the dialer;
 * the supervisor's next start checks again.
 */
export function assertSandboxExec(p: string = SANDBOX_EXEC, stat: SandboxExecStat = defaultStat): string {
  const st = stat(p);
  if (st === undefined) refuse(`${p} is missing; the dialer runs only under the macOS sandbox`);
  if (st.isSymbolicLink() || !st.isFile() || st.uid !== 0 || (st.mode & 0o022) !== 0) refuse(`${p} is not the root-owned system binary`);
  return p;
}
