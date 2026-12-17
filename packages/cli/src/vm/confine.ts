// What each host helper process (QEMU, virtiofsd, the dialer) may see on the
// host, and the `rfconfine run` command line that enforces it (VM runtime
// spec VM-CF-1, VM-CF-2, D28; plan "Authority sockets", review S1, S10).
//
// Landlock ABI 6 does not restrict `connect()` to a named unix socket. So for
// the authority sockets in the project's `vm/` folder (`projectd.sock`, the
// proxy VM's transport and dialer sockets, the host-service sockets) the path
// lists built here are the only control. Every profile is checked before it is
// returned:
//
//   agent side (a session's helpers):
//     - no listed path is the state folder, the `vm/` folder, the proxy
//       folder, or a parent of any of them (a parent would hold the sockets);
//     - a listed path inside `vm/` must be inside this session's own folder
//       (never the proxy folder, never another session).
//   proxy side (the proxy VM's helpers):
//     - the same parent rule; a listed path inside `vm/` must be inside the
//       proxy folder.
//   dialer (D28):
//     - the same parent rule; its own folder (the dialer socket's) is inside
//       `vm/`, never inside or above the proxy folder, which holds the proxy
//       VM's serial sockets (a connector there acts as the host).
//
// Only the dialer runs with `net: "host"` (the host's network, TCP connect
// to 443 and 53 only); every other helper gets a new, empty network
// namespace and the netns proof (VM-CF-3). The shape check refuses
// `net: "host"` on any profile whose helper is not the dialer.
//
// There is no test mode in a profile: no field skips or widens a layer (S10).
// Tests that need a wider view use a fixture build, not a flag here.

import path from "node:path";

import { BUILTIN_AGENT_DESCRIPTORS } from "../agents.ts";
import { CliError } from "../errors.ts";
import type { VmAccelerator } from "./accel.ts";
import { KVM_DEVICE } from "./accel.ts";
import { SESSION_CONTAINER_USER } from "../runtime/session-container-contract.ts";

/**
 * One planned share (D31): host folder `hostPath` bound by rfconfine at
 * `/share/<name>`, read-only on the host when `readOnly` (VM-AG-6). A single
 * file is shared through a Runfree-owned folder holding only it (VM-AG-5a).
 */
export type ConfineShare = Readonly<{ name: string; hostPath: string; readOnly: boolean }>;

export type ConfineHelper = "qemu" | "virtiofsd" | "dialer";

export type ConfineProfile = Readonly<{
  /** Set by the builders below; `net: "host"` is accepted only for `"dialer"`. */
  helper?: ConfineHelper;
  /** `"host"`: rfconfine `--net host` (dialer only). Default: a new, empty network namespace. */
  net?: "none" | "host";
  /**
   * rfconfine `--inner-id UID:GID` (virtiofsd only): the host user is this
   * id inside the helper's user namespace. virtiofsd creates files as the
   * guest's caller ids, which must be mapped there; the guest's session
   * user is 1000:1000, so that id stands for the host user (finding 1 of
   * WP3.3). Never 0. Default: the host ids themselves.
   */
  innerId?: Readonly<{ uid: number; gid: number }>;
  /** Read and execute only. */
  ro: readonly string[];
  /** Full access. */
  rw: readonly string[];
  /**
   * Folders of the sockets the helper serves: make and remove sockets only
   * (rfconfine `--sock`, review R1). Never `rw`: projectd connects to these
   * names, and a link put there would send it to another socket.
   */
  sock?: readonly string[];
  /** Character devices. */
  dev: readonly string[];
  /** Folders bound under `/share` (virtiofsd only). */
  shares: readonly ConfineShare[];
  /**
   * rfconfine `--scratch DIR` (a session's QEMU only): the session folder's
   * `scratch/`, bound at `/scratch` (TMPDIR) in place of the 256 MiB tmpfs,
   * so the `snapshot=on` layer lands on host disk, not in RAM (VM-AG-1, M1).
   * Every other helper keeps the tmpfs.
   */
  scratch?: string;
}>;

/** The session user, `1000:1000`, as Docker runs it (`--user`). */
const [SESSION_UID, SESSION_GID] = SESSION_CONTAINER_USER.split(":").map(Number) as [number, number];
const SESSION_IDS = Object.freeze({ uid: SESSION_UID, gid: SESSION_GID });

/** The project's folders that hold authority sockets. */
export type VmFolders = Readonly<{
  /** `~/.local/state/runfree/projects/<hash>` */
  stateDir: string;
  /** `<stateDir>/vm`: `projectd.sock` and every VM folder. */
  vmDir: string;
  /** The proxy VM's folder, inside `vmDir`. */
  proxyDir: string;
}>;

export type ConfineSide =
  | Readonly<{ kind: "session"; sessionDir: string }>
  | Readonly<{ kind: "proxy" }>
  | Readonly<{ kind: "dialer"; socketDir: string }>;

/** Top-level names the rfconfine root owns itself (rfconfine `args.rs`). */
const RFCONFINE_RESERVED = new Set(["proc", "scratch", "share"]);
/** Where rfconfine binds the shares; the one folder virtiofsd serves (D31). */
export const SHARE_ROOT = "/share";
/** rfconfine's share name rule: one plain path component. */
const SHARE_NAME = /^[a-z0-9-]{1,32}$/;

/** Host software QEMU needs: its binary, libraries and firmware, and the loader cache. */
export const QEMU_HOST_PATHS: readonly string[] = Object.freeze(["/usr", "/etc/ld.so.cache"]);
export const QEMU_BINARY = "/usr/bin/qemu-system-x86_64";
const QEMU_COMMON_DEVICES = ["/dev/null", "/dev/zero", "/dev/urandom"];
/** The only TCP ports the dialer may connect to: upstream HTTPS, and DNS over TCP (VM-DL-1). */
/** The dialer's own 0700 folder in `vm/`, holding `dialer.sock` only. */
export const DIALER_FOLDER = "dialer";
export const DIALER_CONNECT_TCP: readonly number[] = Object.freeze([443, 53]);
/** Host software a dynamically linked runfree (or node) needs: the C library and the loader cache. */
export const DIALER_HOST_PATHS: readonly string[] = Object.freeze(["/usr", "/etc/ld.so.cache"]);
const DIALER_DEVICES = ["/dev/null", "/dev/urandom"];

function refuse(message: string): never {
  throw new CliError(`refusing to start a VM helper: ${message}`);
}

/** Absolute and normalized, as rfconfine requires: no `.`, `..`, empty parts or trailing `/`. */
export function isNormalizedAbsolute(p: string): boolean {
  return p.length > 1 && p.startsWith("/") && !p.includes("\0") && p.slice(1).split("/").every((part) => part !== "" && part !== "." && part !== "..");
}

/** `inner` is `outer` or below it. Both normalized absolute. */
export function isSameOrInside(outer: string, inner: string): boolean {
  return inner === outer || inner.startsWith(`${outer}/`);
}

/** Every host path the helper sees, shares included (not the scratch folder). */
function listed(profile: ConfineProfile): string[] {
  return [...profile.ro, ...profile.rw, ...(profile.sock ?? []), ...profile.dev, ...profile.shares.map((s) => s.hostPath)];
}

/** The checks rfconfine also makes, done here so a bad profile fails before any spawn. */
export function assertProfileShape(profile: ConfineProfile): void {
  const net = profile.net ?? "none";
  if (net !== "none" && net !== "host") refuse(`unknown network mode ${JSON.stringify(net)}`);
  if (net === "host" && profile.helper !== "dialer") refuse(`only the dialer may use the host network, not ${profile.helper ?? "an unnamed helper"}`);
  if (profile.innerId !== undefined) {
    if (profile.helper !== "virtiofsd") refuse(`only virtiofsd takes an inner id, not ${profile.helper ?? "an unnamed helper"}`);
    const ok = (n: number) => Number.isSafeInteger(n) && n > 0 && n < 0xffffffff;
    if (!ok(profile.innerId.uid) || !ok(profile.innerId.gid)) refuse(`bad inner id ${profile.innerId.uid}:${profile.innerId.gid}`);
  }
  if (profile.helper === "dialer") {
    if (profile.shares.length > 0) refuse("the dialer takes no shares");
    for (const d of profile.dev) if (!DIALER_DEVICES.includes(d)) refuse(`the dialer takes no device ${d}`);
  }
  const names = new Set<string>();
  for (const { name } of profile.shares) {
    if (!SHARE_NAME.test(name)) refuse(`share name must match [a-z0-9-]{1,32}: ${JSON.stringify(name)}`);
    if (names.has(name)) refuse(`duplicate share name ${JSON.stringify(name)}`);
    names.add(name);
  }
  const paths = listed(profile);
  for (const p of paths) {
    if (!isNormalizedAbsolute(p)) refuse(`listed path must be absolute and normalized: ${JSON.stringify(p)}`);
    if (RFCONFINE_RESERVED.has(p.split("/")[1] ?? "")) refuse(`listed path is reserved inside the sandbox: ${p}`);
  }
  for (let i = 0; i < paths.length; i += 1) {
    for (let j = i + 1; j < paths.length; j += 1) {
      const a = paths[i] as string;
      const b = paths[j] as string;
      if (isSameOrInside(a, b) || isSameOrInside(b, a)) refuse(`listed paths overlap: ${a} and ${b}`);
    }
  }
  const scratch = profile.scratch;
  if (scratch !== undefined) {
    if (profile.helper !== "qemu" || net !== "none") refuse(`only the agent QEMU takes a scratch folder, not ${profile.helper ?? "an unnamed helper"}`);
    if (!isNormalizedAbsolute(scratch)) refuse(`listed path must be absolute and normalized: ${JSON.stringify(scratch)}`);
    if (RFCONFINE_RESERVED.has(scratch.split("/")[1] ?? "")) refuse(`listed path is reserved inside the sandbox: ${scratch}`);
    // rfconfine binds it at `/scratch`, never inside another bind: only a socket folder strictly above it may hold it.
    const sock = profile.sock ?? [];
    for (const p of paths) {
      const underSock = sock.includes(p) && p !== scratch && isSameOrInside(p, scratch);
      if ((isSameOrInside(p, scratch) || isSameOrInside(scratch, p)) && !underSock) refuse(`listed paths overlap: ${p} and the scratch folder ${scratch}`);
    }
  }
}

/** The authority-socket rule (S1, VM-CF-2) for one helper's profile. */
export function assertAuthoritySocketRule(profile: ConfineProfile, side: ConfineSide, folders: VmFolders): void {
  const own = authorityRuleOwnFolder(side, folders);
  if (profile.scratch !== undefined && side.kind !== "session") refuse("only a session's QEMU takes a scratch folder");
  for (const p of [...listed(profile), ...(profile.scratch === undefined ? [] : [profile.scratch])]) assertPathOutsideAuthority(p, side, own, folders);
  assertStateSharesAreRunfreeOwn(profile.shares.map((s) => s.hostPath), side, folders);
}

/**
 * The state folder's own shares, relative to it: every built-in agent's
 * state mounts (a folder mount as itself, a file mount by the folder that
 * holds it, as `claude-json/` for claude.json), the inbox and the CA's
 * public half. Taken from the agent registry so a new agent's state is
 * shareable without a second list. `mounts/<name>` and `vm-volumes/<name>`
 * are one level below their folder.
 */
const STATE_SHARES = new Set([
  ...BUILTIN_AGENT_DESCRIPTORS.flatMap((agent) =>
    agent.stateMounts.map((mount) => (mount.kind === "file" ? path.posix.dirname(mount.hostSubdir) : mount.hostSubdir)),
  ),
  "inbox",
  "proxy-ca/public",
]);
const STATE_SHARE_FOLDERS = new Set(["mounts", "vm-volumes"]);

/**
 * A share inside the state folder must be one of Runfree's own (above), or
 * inside the session's own folder (a read-only file's copy): never
 * `proxy-ca/private`, `control/`, `sessions/` or any other state file, even
 * when the path text passed every other check (S1, VM-CF-2).
 */
export function assertStateSharesAreRunfreeOwn(sharePaths: readonly string[], side: ConfineSide, folders: VmFolders): void {
  for (const p of sharePaths) {
    if (!isSameOrInside(folders.stateDir, p)) continue;
    if (side.kind === "session" && isSameOrInside(side.sessionDir, p)) continue;
    const rel = p.slice(folders.stateDir.length + 1);
    const parts = rel.split("/");
    if (STATE_SHARES.has(rel) || (parts.length === 2 && STATE_SHARE_FOLDERS.has(parts[0] as string))) continue;
    refuse(`${p} is inside the state folder ${folders.stateDir} but is not one of Runfree's own shares`);
  }
}

/**
 * The authority-socket rule (S1, VM-CF-2) over a plain path list: what a
 * helper without a confinement profile serves (macOS: rf-vz's shares and
 * session disk). The same folder checks and per-path refusals as
 * `assertAuthoritySocketRule`, which is built from the same two parts.
 */
export function assertPathsOutsideAuthority(paths: readonly string[], side: ConfineSide, folders: VmFolders): void {
  const own = authorityRuleOwnFolder(side, folders);
  for (const p of paths) assertPathOutsideAuthority(p, side, own, folders);
}

/** The rule's folder checks; returns the helper's own folder. */
function authorityRuleOwnFolder(side: ConfineSide, folders: VmFolders): string {
  for (const dir of [folders.stateDir, folders.vmDir, folders.proxyDir]) {
    if (!isNormalizedAbsolute(dir)) refuse(`project folder must be absolute and normalized: ${JSON.stringify(dir)}`);
  }
  if (!isSameOrInside(folders.stateDir, folders.vmDir) || !isSameOrInside(folders.vmDir, folders.proxyDir) || folders.proxyDir === folders.vmDir) {
    refuse("the proxy folder must be inside the vm folder, and the vm folder inside the state folder");
  }
  const own = side.kind === "proxy" ? folders.proxyDir : side.kind === "session" ? side.sessionDir : side.socketDir;
  if (!isNormalizedAbsolute(own) || !isSameOrInside(folders.vmDir, own) || own === folders.vmDir) {
    refuse(`the helper's own folder must be inside ${folders.vmDir}: ${JSON.stringify(own)}`);
  }
  if (side.kind === "dialer" && own !== path.join(folders.vmDir, DIALER_FOLDER)) refuse(`the dialer's folder must be ${path.join(folders.vmDir, DIALER_FOLDER)}: ${own}`);
  if (side.kind !== "proxy" && (isSameOrInside(folders.proxyDir, own) || isSameOrInside(own, folders.proxyDir))) {
    refuse(`a ${side.kind} folder must not be inside or above the proxy folder: ${own}`);
  }
  return own;
}

/** The rule for one path the helper sees. */
function assertPathOutsideAuthority(p: string, side: ConfineSide, own: string, folders: VmFolders): void {
  if (!isNormalizedAbsolute(p)) refuse(`listed path must be absolute and normalized: ${JSON.stringify(p)}`);
  for (const authority of [folders.stateDir, folders.vmDir, folders.proxyDir]) {
    if (!isSameOrInside(p, authority)) continue;
    // The proxy's own helpers may list the proxy folder itself, never a parent.
    if (side.kind === "proxy" && authority === folders.proxyDir && p === folders.proxyDir) continue;
    refuse(`${p} would expose ${authority} and its authority sockets to a helper`);
  }
  if (isSameOrInside(folders.vmDir, p) && !isSameOrInside(own, p)) {
    refuse(`${p} is inside ${folders.vmDir} but outside the helper's own folder ${own}`);
  }
}

/** Checked profile: shape and authority-socket rule. */
export function checkedProfile(profile: ConfineProfile, side: ConfineSide, folders: VmFolders): ConfineProfile {
  assertAuthoritySocketRule(profile, side, folders);
  assertProfileShape(profile);
  return Object.freeze({
    ...(profile.helper === undefined ? {} : { helper: profile.helper }),
    ...(profile.net === undefined ? {} : { net: profile.net }),
    ...(profile.innerId === undefined ? {} : { innerId: Object.freeze({ uid: profile.innerId.uid, gid: profile.innerId.gid }) }),
    ro: Object.freeze([...profile.ro]),
    rw: Object.freeze([...profile.rw]),
    sock: Object.freeze([...(profile.sock ?? [])]),
    dev: Object.freeze([...profile.dev]),
    shares: Object.freeze(profile.shares.map((s) => Object.freeze({ name: s.name, hostPath: s.hostPath, readOnly: s.readOnly }))),
    ...(profile.scratch === undefined ? {} : { scratch: profile.scratch }),
  });
}

/** `rfconfine run PARENT_PID [--scratch DIR] [--inner-id UID:GID] [--net host [--connect-tcp PORT]...] [--ro|--rw|--sock|--dev PATH | --share-ro|--share-rw NAME DIR]... -- /ABS/CMD [ARG]...` */
export function confineArgv(o: Readonly<{ rfconfine: string; parentPid: number; profile: ConfineProfile; command: readonly string[] }>): string[] {
  if (!isNormalizedAbsolute(o.rfconfine)) refuse(`rfconfine path must be absolute and normalized: ${JSON.stringify(o.rfconfine)}`);
  if (!Number.isSafeInteger(o.parentPid) || o.parentPid <= 0) refuse(`bad parent pid ${o.parentPid}`);
  const [cmd] = o.command;
  if (cmd === undefined || !path.isAbsolute(cmd)) refuse(`helper command must be an absolute path: ${JSON.stringify(cmd ?? "")}`);
  if (o.command.some((a) => a.includes("\0"))) refuse("NUL in a helper argument");
  assertProfileShape(o.profile);
  return [
    o.rfconfine,
    "run",
    String(o.parentPid),
    ...(o.profile.scratch === undefined ? [] : ["--scratch", o.profile.scratch]),
    ...(o.profile.innerId === undefined ? [] : ["--inner-id", `${o.profile.innerId.uid}:${o.profile.innerId.gid}`]),
    ...(o.profile.net === "host" ? ["--net", "host", ...DIALER_CONNECT_TCP.flatMap((p) => ["--connect-tcp", String(p)])] : []),
    ...o.profile.ro.flatMap((p) => ["--ro", p]),
    ...o.profile.rw.flatMap((p) => ["--rw", p]),
    ...(o.profile.sock ?? []).flatMap((p) => ["--sock", p]),
    ...o.profile.dev.flatMap((p) => ["--dev", p]),
    ...o.profile.shares.flatMap((s) => [s.readOnly ? "--share-ro" : "--share-rw", s.name, s.hostPath]),
    "--",
    ...o.command,
  ];
}

export function qemuDevices(accel: VmAccelerator): string[] {
  return accel === "kvm" ? [KVM_DEVICE, ...QEMU_COMMON_DEVICES] : [...QEMU_COMMON_DEVICES];
}

/**
 * QEMU: host QEMU install, the boot assets and disks read-only, its folders
 * of backend sockets read-only (connect needs no write). Writable: `rwDisks`,
 * the converter's output disk only. The transport folder, where QEMU creates
 * the chardev sockets it serves (VM-CF-3), is a socket folder (`sock`): QEMU
 * may make and remove sockets there and nothing else (review R1). The agent
 * QEMU alone takes `scratchDir` (`<session>/scratch`, inside that socket
 * folder): its `snapshot=on` layer then lives on host disk (VM-AG-1, M1).
 */
export function qemuProfile(
  o: Readonly<{
    side: ConfineSide;
    folders: VmFolders;
    accel: VmAccelerator;
    /** Kernel and initramfs files from the verified asset folder. */
    bootFiles: readonly string[];
    roDisks?: readonly string[];
    rwDisks?: readonly string[];
    /** Folders of the vhost-user sockets QEMU connects to. */
    socketDirs: readonly string[];
    /** The transport folder QEMU serves its chardev sockets in. */
    serverSocketDir?: string;
    /** The agent VM's session folder `scratch/`: rfconfine `--scratch` (VM-AG-1). */
    scratchDir?: string;
  }>,
): ConfineProfile {
  const serverDirs = o.serverSocketDir === undefined ? [] : [o.serverSocketDir];
  return checkedProfile(
    {
      helper: "qemu",
      ro: [...QEMU_HOST_PATHS, ...o.bootFiles, ...(o.roDisks ?? []), ...o.socketDirs],
      rw: [...(o.rwDisks ?? [])],
      sock: serverDirs,
      dev: qemuDevices(o.accel),
      shares: [],
      ...(o.scratchDir === undefined ? {} : { scratch: o.scratchDir }),
    },
    o.side,
    o.folders,
  );
}

/**
 * virtiofsd, one per VM (D31): only its own asset folder (binary, loader,
 * libraries) read-only, its socket folder, and every planned share bound
 * under `/share`, each read-only on the host when the share is read-only
 * (VM-AG-6). The shares are exactly `shares`, the share planner's output for
 * this VM. Nothing under host `/usr` or `/etc`. The guest's session user
 * (1000:1000) is the host user inside virtiofsd's namespace (`innerId`):
 * what the guest creates belongs to the host user, and a chown to any other
 * id fails there.
 */
export function virtiofsdProfile(
  o: Readonly<{ side: ConfineSide; folders: VmFolders; assetDir: string; socketDir: string; shares: readonly ConfineShare[] }>,
): ConfineProfile {
  return checkedProfile({ helper: "virtiofsd", innerId: SESSION_IDS, ro: [o.assetDir], rw: [o.socketDir], dev: ["/dev/null"], shares: o.shares }, o.side, o.folders);
}

/**
 * The dialer (D28): the host's network, TCP connect to 443 and 53 only, no
 * TCP bind, AF_INET TCP/UDP sockets only (rfconfine `--net host`). Sees the
 * host C library (`DIALER_HOST_PATHS`), `runtimePaths` read-only (the runfree
 * executable, or node and the CLI source in a dev build), and its own socket
 * folder as a socket folder (`sock`, review R1). No `/etc/resolv.conf`: projectd passes the DNS servers in argv
 * (`dialerArgs`). No netns proof applies: the host network is the point.
 */
export function dialerProfile(o: Readonly<{ folders: VmFolders; socketDir: string; runtimePaths: readonly string[] }>): ConfineProfile {
  const runtime = o.runtimePaths.filter((p) => !DIALER_HOST_PATHS.some((h) => isSameOrInside(h, p)));
  return checkedProfile(
    { helper: "dialer", net: "host", ro: [...DIALER_HOST_PATHS, ...runtime], rw: [], sock: [o.socketDir], dev: [...DIALER_DEVICES], shares: [] },
    { kind: "dialer", socketDir: o.socketDir },
    o.folders,
  );
}
