// VM parts on the host: guest kernel, agent initramfs, `rfconfine`, the
// proxy VM image, the `virtiofsd` folder (VM runtime spec VM-AST-2..4, SEC-18, D22; plan WP1.3,
// WP1.4).
//
// Nothing is built on the user's machine. One CI release job builds every
// part from pinned inputs and the release archive carries them in
// `libexec/runfree/<version>/` next to `bin/runfree`. The parts manifest
// (name → SHA-256) is compiled into the binary (`parts-manifest.generated.ts`),
// so a part is trusted only when its bytes match what the signed binary says.
//
//   locateVmParts   finds `<prefix>/libexec/runfree/<version>/` from the real
//                   path of the running binary (never PATH, never env), and
//                   refuses the folder when it, or a parent up to the install
//                   prefix, is a link, is owned by a user other than this one
//                   or root, or is world-writable. Group-writable is accepted
//                   (VM-AST-4: a member of the owner's group could swap a part
//                   between check and use; accepted by the user 2026-11-23).
//   verifyVmParts   before each use: hashes the named parts against the
//                   compiled-in manifest and repeats the folder checks. A
//                   folder part (`virtiofsd/`) must hold exactly its manifest
//                   entries, nothing else.
//
// Every refusal names the reclaim: reinstall runfree.

import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { CliError } from "../errors.ts";

export const VM_PART_RFCONFINE = "rfconfine";
export const VM_PART_KERNEL = "vmlinuz";
export const VM_PART_AGENT_INITRD = "agent-initrd.cpio.gz";
/** The image converter's initramfs (VM-IC-1): busybox, `vsockbridge converter`, its init. */
export const VM_PART_CONVERTER_INITRD = "converter-initrd.cpio.gz";
/**
 * The proxy VM's root (VM-PX-1, D23, D32): a read-only squashfs-zstd image
 * holding the same compiled proxy binary as the Docker proxy image. Booted
 * by the agent initramfs with `PROXY_VM_KERNEL_ARG` (VM-PX-11).
 */
export const VM_PART_PROXY_IMAGE = "proxy.squashfs";
/** Folder part: the Ubuntu `virtiofsd` with its own loader and libraries. */
export const VM_PART_VIRTIOFSD = "virtiofsd/";
/** `sha256sum` listing of the folder, read by the installer and release staging. Not a part. */
export const VM_PARTS_SUMS = "SHA256SUMS";
/** The Linux release target, the one the VM backend runs on today. */
export const VM_PARTS_TARGET = "linux-x64";
/**
 * Parts per release target (plan phase M seam): `linux-x64` ships today's
 * parts; `darwin-arm64` (phase M) carries the arm64 guest parts and proxy image.
 * A binary compiles in the manifest of its own target only.
 */
export const VM_PARTS_TARGETS = Object.freeze([VM_PARTS_TARGET, "darwin-arm64"] as const);
export type VmPartsTarget = (typeof VM_PARTS_TARGETS)[number];
/**
 * darwin-arm64: the guest kernel as the uncompressed arm64 `Image`
 * Virtualization.framework boots (its Linux boot loader takes no compressed
 * kernel); made from the same pinned Ubuntu kernel package, never patched.
 */
export const VM_PART_KERNEL_IMAGE = "Image";
/**
 * darwin-arm64: the proxy VM's OAuth disk as a blank 16 MiB ext4 image
 * (VM-PX-7). macOS ships no mkfs.ext4, so the parts build makes it once,
 * reproducibly (fixed UUID, hash seed and time, root owned), and the host
 * copies its verified bytes into a new disk (projectd/oauth-disk.ts).
 */
export const VM_PART_OAUTH_BLANK = "oauth-blank.ext4";
/**
 * The darwin-arm64 host helper, built and signed on a Mac (phase M): the
 * Swift Virtualization.framework launcher, which is also the project
 * daemon's `flock(2)` lock helper (`rf-vz lock`; user decision 2026-11-29,
 * no Rust on the Mac). Required in a darwin-arm64 manifest; the Linux parts
 * build cannot make it, so a macOS step adds it to its guest parts
 * (scripts/vm-parts-darwin-host.ts).
 */
export const VM_PART_VZ_LAUNCHER = "rf-vz";
/** Every linux-x64 manifest must hold these; the build refuses a parts folder without them. */
export const VM_REQUIRED_PARTS: readonly string[] = Object.freeze([
  VM_PART_RFCONFINE,
  VM_PART_KERNEL,
  VM_PART_AGENT_INITRD,
  VM_PART_CONVERTER_INITRD,
  VM_PART_PROXY_IMAGE,
  "virtiofsd/lib64/ld-linux-x86-64.so.2",
  "virtiofsd/usr/libexec/virtiofsd",
]);
/**
 * Parts of each target built on that target's own host, not by the Linux
 * parts build: a parts folder fresh from that build lacks them
 * (`withoutHostBuilt`), the manifest compiled into a binary never does.
 */
export const VM_HOST_BUILT_PARTS_BY_TARGET: Readonly<Record<VmPartsTarget, readonly string[]>> = Object.freeze({
  "linux-x64": Object.freeze([]),
  "darwin-arm64": Object.freeze([VM_PART_VZ_LAUNCHER]),
});
/**
 * The required parts of each target. darwin-arm64 has no `rfconfine` (no
 * sandbox for rf-vz, spec O9) and no `virtiofsd` (the framework serves
 * virtiofs itself); its proxy image carries the arm64 proxy binary, and its
 * host helper comes from the macOS step.
 */
export const VM_REQUIRED_PARTS_BY_TARGET: Readonly<Record<VmPartsTarget, readonly string[]>> = Object.freeze({
  "linux-x64": VM_REQUIRED_PARTS,
  "darwin-arm64": Object.freeze([
    VM_PART_KERNEL_IMAGE,
    VM_PART_AGENT_INITRD,
    VM_PART_CONVERTER_INITRD,
    VM_PART_PROXY_IMAGE,
    VM_PART_OAUTH_BLANK,
    ...VM_HOST_BUILT_PARTS_BY_TARGET["darwin-arm64"],
  ]),
});

/** `withoutHostBuilt`: the folder of the Linux parts build, before the target host adds its helpers. */
export type VmPartsCheckOptions = Readonly<{ withoutHostBuilt?: boolean }>;

export function isVmPartsTarget(value: unknown): value is VmPartsTarget {
  return typeof value === "string" && (VM_PARTS_TARGETS as readonly string[]).includes(value);
}

export const VM_PARTS_RECLAIM = "Reinstall runfree (scripts/install.sh or Homebrew) to restore its VM parts.";

export type VmPartsManifest = Readonly<{
  /** The runfree version the parts belong to; also the folder name. */
  version: string;
  target: VmPartsTarget;
  /** Path relative to the parts folder → lowercase hex SHA-256. */
  parts: Readonly<Record<string, string>>;
  /**
   * The build label of the proxy binary inside `proxy.squashfs`
   * (`sha256:<hex>`, what the proxy VM reports in its control `hello`): the
   * proxy this CLI contains (OLD-2, plan S4). Written by the parts build that
   * compiled the binary; absent when the manifest was made from a parts
   * folder alone, and then no running proxy counts as this CLI's build.
   */
  proxyBuild?: string;
}>;

export type VmParts = Readonly<{ dir: string; prefix: string; manifest: VmPartsManifest }>;

declare const VERIFIED: unique symbol;
/**
 * The absolute path of part `N` that `verifyVmParts` just hashed against the
 * compiled-in manifest. Only `verifyVmParts` makes one (the brand symbol is
 * not exported), so a helper argv that takes it cannot be given an
 * unchecked path, or a checked path of another part.
 */
export type VerifiedVmPart<N extends string = string> = string & { readonly [VERIFIED]: N };

export type VmPartsFs = Readonly<{
  realpath(p: string): string;
  lstat(p: string): fs.Stats | undefined;
  uid: number;
}>;

export const DEFAULT_VM_PARTS_FS: VmPartsFs = Object.freeze({
  realpath: (p: string) => fs.realpathSync(p),
  lstat: (p: string) => fs.lstatSync(p, { throwIfNoEntry: false }),
  uid: typeof process.getuid === "function" ? process.getuid() : -1,
});

function refuse(message: string): never {
  throw new CliError(`refusing to start a VM: ${message}. ${VM_PARTS_RECLAIM}`);
}

const SEGMENT = /^[A-Za-z0-9_+-][A-Za-z0-9._+-]*$/;
const VERSION = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$/;
const SHA256 = /^[0-9a-f]{64}$/;
const PROXY_BUILD = /^sha256:[0-9a-f]{64}$/;

export function isVmPartName(name: string): boolean {
  return name !== VM_PARTS_SUMS && name.split("/").every((s) => SEGMENT.test(s) && s !== "." && s !== "..");
}

/**
 * Checks a manifest's shape; used by the code generator and by tests. Throws
 * with `label` naming the source.
 */
export function parseVmPartsManifest(raw: unknown, label: string, options: VmPartsCheckOptions = {}): VmPartsManifest {
  const bad = (why: string): never => {
    throw new Error(`${label}: ${why}`);
  };
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) bad("not an object");
  const m = raw as Record<string, unknown>;
  for (const key of Object.keys(m)) if (!["version", "target", "parts", "proxyBuild"].includes(key)) bad(`unexpected field ${key}`);
  if (m.proxyBuild !== undefined && (typeof m.proxyBuild !== "string" || !PROXY_BUILD.test(m.proxyBuild))) bad("proxyBuild must be sha256:<64 hex>");
  if (typeof m.version !== "string" || !VERSION.test(m.version)) bad("version must be an exact x.y.z version");
  if (!isVmPartsTarget(m.target)) bad(`target must be one of ${VM_PARTS_TARGETS.join(", ")}`);
  const target = m.target as VmPartsTarget;
  if (typeof m.parts !== "object" || m.parts === null || Array.isArray(m.parts)) bad("parts must be an object");
  const parts: Record<string, string> = {};
  const names = Object.keys(m.parts as object);
  for (const name of names) {
    const sha = (m.parts as Record<string, unknown>)[name];
    if (!isVmPartName(name)) bad(`bad part name ${JSON.stringify(name)}`);
    if (typeof sha !== "string" || !SHA256.test(sha)) bad(`part ${name} needs a lowercase hex sha256`);
    // A name that is also a folder of another name cannot be both a file and a folder.
    if (names.some((other) => other.startsWith(`${name}/`))) bad(`part ${name} is also a folder`);
    parts[name] = sha as string;
  }
  const pending = options.withoutHostBuilt === true ? VM_HOST_BUILT_PARTS_BY_TARGET[target] : [];
  for (const required of VM_REQUIRED_PARTS_BY_TARGET[target]) if (parts[required] === undefined && !pending.includes(required)) bad(`missing required part ${required}`);
  if (target === VM_PARTS_TARGET && !Object.keys(parts).some((n) => n.startsWith("virtiofsd/lib/x86_64-linux-gnu/"))) bad("virtiofsd has no libraries");
  return { version: m.version as string, target, ...(m.proxyBuild === undefined ? {} : { proxyBuild: m.proxyBuild as string }), parts: Object.fromEntries(Object.entries(parts).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) };
}

/** `<prefix>/libexec/runfree/<version>` for a binary whose real path is `<prefix>/<bin>/runfree`. */
export function vmPartsDir(binaryRealPath: string, version: string): Readonly<{ prefix: string; dir: string }> {
  const prefix = path.dirname(path.dirname(binaryRealPath));
  return { prefix, dir: path.join(prefix, "libexec", "runfree", version) };
}

function assertSafeEntry(p: string, kind: "directory" | "file", fsDeps: VmPartsFs): fs.Stats {
  const st = fsDeps.lstat(p);
  if (st === undefined) refuse(`the VM part ${p} is missing`);
  if (st.isSymbolicLink()) refuse(`${p} is a symbolic link`);
  if (kind === "directory" ? !st.isDirectory() : !st.isFile()) refuse(`${p} is not a ${kind}`);
  if (st.uid !== fsDeps.uid && st.uid !== 0) refuse(`${p} is owned by another user (uid ${st.uid})`);
  // Group write is accepted (VM-AST-4); world write is not.
  if ((st.mode & 0o002) !== 0) refuse(`${p} is writable by every user (world-writable)`);
  return st;
}

/** The parts folder and every parent up to the install prefix. */
function assertSafeChain(parts: VmParts, fsDeps: VmPartsFs): void {
  let p = parts.dir;
  for (;;) {
    assertSafeEntry(p, "directory", fsDeps);
    if (p === parts.prefix) return;
    const parent = path.dirname(p);
    if (parent === p) return;
    p = parent;
  }
}

/**
 * Finds the parts of this build from the binary's real path. Refuses when
 * the build carries no parts or the folder is not safe; hashes nothing yet.
 */
export function locateVmParts(manifest: VmPartsManifest | null, execPath: string, fsDeps: VmPartsFs = DEFAULT_VM_PARTS_FS): VmParts {
  if (manifest === null) {
    refuse("this Runfree build carries no VM parts (only the linux-x64 release archive does)");
  }
  let real: string;
  try {
    real = fsDeps.realpath(execPath);
  } catch (error) {
    refuse(`cannot resolve the Runfree binary ${execPath}: ${(error as Error).message}`);
  }
  const { prefix, dir } = vmPartsDir(real, manifest.version);
  const parts: VmParts = { dir, prefix, manifest };
  assertSafeChain(parts, fsDeps);
  return parts;
}

function hashOpenFile(fd: number): string {
  const hash = createHash("sha256");
  const buffer = Buffer.allocUnsafe(1 << 20);
  for (;;) {
    const n = fs.readSync(fd, buffer, 0, buffer.length, null);
    if (n === 0) break;
    hash.update(buffer.subarray(0, n));
  }
  return hash.digest("hex");
}

function verifyFile(parts: VmParts, name: string, fsDeps: VmPartsFs): string {
  const want = parts.manifest.parts[name];
  if (want === undefined) refuse(`the VM part ${name} is not in this build's manifest`);
  // Every folder between the parts folder and the file: a link there would
  // send the open somewhere else.
  const segments = name.split("/");
  for (let i = 1; i < segments.length; i += 1) assertSafeEntry(path.join(parts.dir, ...segments.slice(0, i)), "directory", fsDeps);
  const abs = path.join(parts.dir, name);
  assertSafeEntry(abs, "file", fsDeps);
  let fd: number;
  try {
    fd = fs.openSync(abs, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  } catch (error) {
    refuse(`cannot open the VM part ${abs}: ${(error as Error).message}`);
  }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile() || (st.mode & 0o002) !== 0) refuse(`${abs} changed while it was checked`);
    if (hashOpenFile(fd) !== want) refuse(`the VM part ${name} does not match this build's manifest`);
  } finally {
    fs.closeSync(fd);
  }
  return abs;
}

/** Every entry under a folder part, never following a link. */
function walkFolder(parts: VmParts, folder: string, fsDeps: VmPartsFs): string[] {
  const found: string[] = [];
  const visit = (rel: string): void => {
    const abs = path.join(parts.dir, rel);
    assertSafeEntry(abs, "directory", fsDeps);
    for (const entry of fs.readdirSync(abs).sort()) {
      const childRel = `${rel}/${entry}`;
      const st = fsDeps.lstat(path.join(parts.dir, childRel));
      if (st?.isDirectory() === true) visit(childRel);
      else found.push(childRel);
    }
  };
  visit(folder);
  return found;
}

/**
 * Before each use: refuses unless every named part matches the compiled-in
 * manifest. A name ending in `/` is a folder part: every manifest entry under
 * it is checked, and the folder may hold nothing else. Returns absolute
 * paths in order (a folder part without its trailing `/`).
 */
export function verifyVmParts<const N extends readonly string[]>(
  parts: VmParts,
  names: N,
  fsDeps: VmPartsFs = DEFAULT_VM_PARTS_FS,
): { -readonly [K in keyof N]: VerifiedVmPart<N[K]> } {
  assertSafeChain(parts, fsDeps);
  const paths = names.map((name) => {
    if (!name.endsWith("/")) return verifyFile(parts, name, fsDeps);
    const folder = name.slice(0, -1);
    if (!isVmPartName(folder)) refuse(`bad VM part folder ${JSON.stringify(name)}`);
    const want = Object.keys(parts.manifest.parts).filter((n) => n.startsWith(name));
    if (want.length === 0) refuse(`the VM part folder ${name} is not in this build's manifest`);
    for (const entry of walkFolder(parts, folder, fsDeps)) {
      if (parts.manifest.parts[entry] === undefined) refuse(`the VM part folder ${name} holds an entry not in this build's manifest: ${entry}`);
    }
    for (const entry of want) verifyFile(parts, entry, fsDeps);
    return path.join(parts.dir, folder);
  });
  // The only place a VerifiedVmPart is made.
  return paths as { -readonly [K in keyof N]: VerifiedVmPart<N[K]> };
}
