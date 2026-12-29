// VM parts build inputs and outputs (VM runtime spec VM-AST-2, VM-AST-3, D22;
// plan WP1.3, review S6, S13). Build side only: the product never builds
// parts.
//
//   parseVmPartInputs      the `vm` section of runtime-inputs.lock.json
//   recordVmPartsFolder    walks a built parts folder: regular files and
//                          folders only, every file hashed
//   renderSha256Sums /     the `SHA256SUMS` listing inside the folder, which
//   parseSha256Sums        the installer and release staging check
//   checkVmPartsFolder     folder == listing, both ways, hash by hash
//   renderManifestModule   `parts-manifest.generated.ts`, compiled into runfree

import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { crc32, inflateRawSync } from "node:zlib";

import {
  isVmPartName,
  parseVmPartsManifest,
  VM_PARTS_SUMS,
  VM_PARTS_TARGET,
  type VmPartsCheckOptions,
  type VmPartsManifest,
  type VmPartsTarget,
} from "../packages/cli/src/vm/assets.ts";

export const VM_DEB_ROLES = [
  "kernelImage",
  "kernelModules",
  "busybox",
  "virtiofsd",
  "libc6",
  "libgccS1",
  "libseccomp2",
  "libcapNg0",
  "cpio",
  "zstd",
  "utilLinux",
  "squashfsTools",
  "liblzo2",
] as const;
export type VmDebRole = (typeof VM_DEB_ROLES)[number];

/** Fixed package per role; the kernel roles follow the kernel ABI. */
const FIXED_PACKAGE: Partial<Record<VmDebRole, string>> = {
  busybox: "busybox-static",
  virtiofsd: "virtiofsd",
  libc6: "libc6",
  libgccS1: "libgcc-s1",
  libseccomp2: "libseccomp2",
  libcapNg0: "libcap-ng0",
  cpio: "cpio",
  zstd: "zstd",
  utilLinux: "util-linux",
  squashfsTools: "squashfs-tools",
  liblzo2: "liblzo2-2",
};

/**
 * The packages whose bytes ship in a part (D35: each needs its Ubuntu
 * source package and a NOTICE entry from the cutover release on). The
 * others (`cpio`, `zstd`, `squashfs-tools`, `liblzo2-2`, the kernel
 * modules deb) are build tools or sources of one extracted module only.
 * Each has a `licenses/<package>.copyright` in the parts folder, except
 * libgcc-s1 (see the Dockerfile header).
 */
export const VM_SHIPPED_PACKAGE_ROLES = ["kernelImage", "busybox", "virtiofsd", "libc6", "libgccS1", "libseccomp2", "libcapNg0", "utilLinux"] as const satisfies readonly VmDebRole[];
const KERNEL_IMAGE = /^linux-image-(\d+\.\d+\.\d+-\d+)-generic$/;
const KERNEL_MODULES = /^linux-modules-(\d+\.\d+\.\d+-\d+)-generic$/;

/**
 * A dated snapshot of the Ubuntu archive, which holds every architecture. The
 * live archives drop a .deb once an update replaces it, and the parts build
 * would then fail on a pinned file.
 */
export const UBUNTU_SNAPSHOT_ARCHIVE = "https://snapshot.ubuntu.com/ubuntu";
const VM_UBUNTU_ARCHIVE = /^https:\/\/snapshot\.ubuntu\.com\/ubuntu\/\d{8}T\d{6}Z$/;
export const VM_UBUNTU_SUITES = ["noble", "noble-updates", "noble-security"] as const;
export const VM_UBUNTU_COMPONENTS = ["main", "universe"] as const;
/** S12: only flags that exist in virtiofsd 1.10 are passed; a newer upstream needs a review. */
export const VIRTIOFSD_UPSTREAM = "1.10.0";

export type VmDeb = Readonly<{ package: string; version: string; filename: string; sha256: string; url: string }>;
export type VmPartInputs = Readonly<{
  /** The BuildKit that runs the build (review F7): the official image by digest, not the host Docker's. */
  buildkitImage: string;
  /**
   * `images.bun.ref`, the Bun image of the Docker proxy image's build stage.
   * The proxy VM image compiles the proxy with the same stage and this same
   * image, so both carry one binary (D2, D25).
   */
  bunImage: string;
  rustImage: string;
  ubuntuImage: string;
  /** `6.8.0-151-generic`: the kernel release in file names inside the kernel debs. */
  kernelRelease: string;
  debs: Readonly<Record<VmDebRole, VmDeb>>;
}>;

const SHA256 = /^[0-9a-f]{64}$/;
const DEB_VERSION = /^(?:[0-9]+:)?[0-9][0-9A-Za-z.+~-]*$/;
const RUST_IMAGE = /^rust:\d+\.\d+\.\d+-alpine\d+\.\d+@sha256:[0-9a-f]{64}$/;
const UBUNTU_IMAGE = /^ubuntu:24\.04@sha256:[0-9a-f]{64}$/;
const BUILDKIT_IMAGE = /^moby\/buildkit:v\d+\.\d+\.\d+@sha256:[0-9a-f]{64}$/;
const BUN_IMAGE = /^oven\/bun:\d+\.\d+\.\d+-slim@sha256:[0-9a-f]{64}$/;

function fail(message: string): never {
  throw new Error(`runtime input lock vm: ${message}`);
}

function record(value: unknown, label: string, fields: readonly string[]): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) fail(`missing ${label}`);
  const object = value as Record<string, unknown>;
  for (const key of Object.keys(object)) if (!fields.includes(key)) fail(`unexpected ${label}.${key}`);
  for (const key of fields) if (object[key] === undefined) fail(`missing ${label}.${key}`);
  return object;
}

function exactList(value: unknown, label: string, expected: readonly string[]): void {
  if (!Array.isArray(value) || value.length !== expected.length || value.some((v, i) => v !== expected[i])) {
    fail(`${label} must be ${expected.join(" ")}`);
  }
}

function string(value: unknown, label: string, pattern: RegExp, what: string): string {
  if (typeof value !== "string" || !pattern.test(value)) fail(`${label} must be ${what}`);
  return value;
}

/** Version without its epoch, as it appears in a pool file name. */
export function debFileVersion(version: string): string {
  return version.replace(/^[0-9]+:/, "");
}

export function debPoolFilename(pkg: string, version: string, arch: "amd64" | "arm64" = "amd64"): RegExp {
  const literal = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`^pool/(?:main|universe)/[a-z0-9]+/[a-z0-9][a-z0-9.+-]*/${literal(pkg)}_${literal(debFileVersion(version))}_${arch}\\.deb$`);
}

export function parseVmPartInputs(lock: unknown): VmPartInputs {
  if (typeof lock !== "object" || lock === null) fail("lock is not an object");
  const vmRaw = (lock as Record<string, unknown>).vm;
  // `darwinArm64` is read by parseDarwinArm64Inputs; the linux-x64 build ignores it.
  const vm = record(vmRaw === null || typeof vmRaw !== "object" ? vmRaw : withoutKey(vmRaw as Record<string, unknown>, DARWIN_ARM64_KEY), "vm", ["images", "ubuntuArchive", "debs"]);
  const images = record(vm.images, "vm.images", ["buildkit", "rust", "ubuntu"]);
  const buildkitImage = string(record(images.buildkit, "vm.images.buildkit", ["ref"]).ref, "vm.images.buildkit.ref", BUILDKIT_IMAGE, "an official moby/buildkit:v<x.y.z>@sha256:<digest> ref");
  const rustImage = string(record(images.rust, "vm.images.rust", ["ref"]).ref, "vm.images.rust.ref", RUST_IMAGE, "an official rust:<x.y.z>-alpine<a.b>@sha256:<digest> ref");
  const ubuntuImage = string(record(images.ubuntu, "vm.images.ubuntu", ["ref"]).ref, "vm.images.ubuntu.ref", UBUNTU_IMAGE, "an official ubuntu:24.04@sha256:<digest> ref");
  const bun = (lock as Record<string, unknown>).images;
  const bunRef = typeof bun === "object" && bun !== null ? ((bun as Record<string, unknown>).bun as Record<string, unknown> | undefined)?.ref : undefined;
  if (typeof bunRef !== "string" || !BUN_IMAGE.test(bunRef)) throw new Error("runtime input lock: images.bun.ref must be an official oven/bun:<x.y.z>-slim@sha256:<digest> ref");
  const archive = record(vm.ubuntuArchive, "vm.ubuntuArchive", ["url", "suites", "components"]);
  const archiveUrl = string(archive.url, "vm.ubuntuArchive.url", VM_UBUNTU_ARCHIVE, `${UBUNTU_SNAPSHOT_ARCHIVE}/<YYYYMMDDTHHMMSSZ>`);
  exactList(archive.suites, "vm.ubuntuArchive.suites", VM_UBUNTU_SUITES);
  exactList(archive.components, "vm.ubuntuArchive.components", VM_UBUNTU_COMPONENTS);
  const debsRaw = record(vm.debs, "vm.debs", VM_DEB_ROLES);
  const debs = {} as Record<VmDebRole, VmDeb>;
  for (const role of VM_DEB_ROLES) {
    const label = `vm.debs.${role}`;
    const d = record(debsRaw[role], label, ["package", "version", "filename", "sha256"]);
    const pkg = string(d.package, `${label}.package`, /^[a-z0-9][a-z0-9.+-]*$/, "a package name");
    const version = string(d.version, `${label}.version`, DEB_VERSION, "an exact package version");
    const fixed = FIXED_PACKAGE[role];
    if (fixed !== undefined && pkg !== fixed) fail(`${label}.package must be ${fixed}`);
    if (role === "kernelImage" && !KERNEL_IMAGE.test(pkg)) fail(`${label}.package must be linux-image-<abi>-generic`);
    if (role === "kernelModules" && !KERNEL_MODULES.test(pkg)) fail(`${label}.package must be linux-modules-<abi>-generic`);
    const filename = string(d.filename, `${label}.filename`, debPoolFilename(pkg, version), `the archive pool file of ${pkg} ${version}`);
    const sha256 = string(d.sha256, `${label}.sha256`, SHA256, "a 64-character lowercase sha256");
    debs[role] = { package: pkg, version, filename, sha256, url: `${archiveUrl}/${filename}` };
  }
  const abi = KERNEL_IMAGE.exec(debs.kernelImage.package)?.[1] as string;
  if (KERNEL_MODULES.exec(debs.kernelModules.package)?.[1] !== abi) fail("vm.debs.kernelModules must be the same kernel ABI as vm.debs.kernelImage");
  if (debs.kernelModules.version !== debs.kernelImage.version) fail("vm.debs.kernelModules.version must equal vm.debs.kernelImage.version");
  if (!debs.kernelImage.version.startsWith(`${abi}.`)) fail(`vm.debs.kernelImage.version must be ${abi}.<upload>`);
  if (!debs.virtiofsd.version.startsWith(`${VIRTIOFSD_UPSTREAM}-`)) fail(`vm.debs.virtiofsd.version must be an Ubuntu revision of ${VIRTIOFSD_UPSTREAM} (review S12)`);
  return { buildkitImage, bunImage: bunRef, rustImage, ubuntuImage, kernelRelease: `${abi}-generic`, debs };
}

// ---------------------------------------------------------------------------
// darwin-arm64 guest parts (plan phase M, M0; spec §18, D22).
//
// Built on the same amd64 builder as linux-x64: the guest kernel and busybox
// are Ubuntu 24.04 arm64 debs from a snapshot of the Ubuntu archive, and `vsockbridge` is cross-compiled for
// aarch64-unknown-linux-musl with the pinned Rust image plus that exact
// toolchain's `rust-std` for the target, pinned by SHA-256 from the Rust
// channel manifest. The build tools (cpio, zstd) stay the amd64 debs of the
// linux-x64 inputs: they run on the builder, never in a guest.

export const DARWIN_ARM64_KEY = "darwinArm64";
/**
 * Beside a parts build's `libexec/` (not a part): the build label of the
 * proxy binary in its proxy image, which packaging compiles in as
 * `proxyBuild` (OLD-2; `vm-parts-manifest.ts module ... --proxy-build`).
 */
export const PROXY_BUILD_FILE = "proxy-build";

/** `sha256:<64 hex>` and a newline, nothing else. */
export function parseProxyBuildLabel(text: string, label: string): string {
  const match = /^(sha256:[0-9a-f]{64})\n$/.exec(text);
  if (match === null) throw new Error(`${label}: not a proxy build label (sha256:<64 hex> and a newline)`);
  return match[1] as string;
}
export const DARWIN_ARM64_RUST_TARGET = "aarch64-unknown-linux-musl";
/**
 * The arm64 debs. libc6, libcap-ng0 and util-linux (for `setpriv`) go into
 * the arm64 proxy image, as their amd64 twins do on linux-x64. e2fsprogs
 * (`mke2fs` and its `/etc/mke2fs.conf`) with its libraries (libext2fs2t64,
 * libcom-err2, libblkid1, libuuid1) and libc6 go into the darwin-arm64
 * converter initramfs only: macOS has no mkfs.ext4, so the converter guest
 * formats its own output disk (`rf.format=1`, initramfs/converter/init).
 */
export const DARWIN_ARM64_DEB_ROLES = [
  "kernelImage",
  "kernelModules",
  "busybox",
  "libc6",
  "libcapNg0",
  "utilLinux",
  "e2fsprogs",
  "libext2fs2",
  "libcomErr2",
  "libblkid1",
  "libuuid1",
] as const;
export type DarwinArm64DebRole = (typeof DARWIN_ARM64_DEB_ROLES)[number];
/** Build tools from the linux-x64 inputs the darwin-arm64 build runs on its amd64 builder. */
export const DARWIN_ARM64_TOOL_ROLES = ["cpio", "zstd", "squashfsTools", "liblzo2"] as const satisfies readonly VmDebRole[];
/** The packages whose bytes ship in a darwin-arm64 part (D35 source assets from the cutover release on). */
export const DARWIN_ARM64_SHIPPED_PACKAGE_ROLES = [
  "kernelImage",
  "busybox",
  "libc6",
  "libcapNg0",
  "utilLinux",
  "e2fsprogs",
  "libext2fs2",
  "libcomErr2",
  "libblkid1",
  "libuuid1",
] as const satisfies readonly DarwinArm64DebRole[];
/** Fixed package per arm64 role; the kernel roles follow the kernel ABI. */
const DARWIN_ARM64_FIXED_PACKAGE: Partial<Record<DarwinArm64DebRole, string>> = {
  busybox: "busybox-static",
  libc6: "libc6",
  libcapNg0: "libcap-ng0",
  utilLinux: "util-linux",
  e2fsprogs: "e2fsprogs",
  libext2fs2: "libext2fs2t64",
  libcomErr2: "libcom-err2",
  libblkid1: "libblkid1",
  libuuid1: "libuuid1",
};

export type RustStd = Readonly<{ target: string; version: string; url: string; sha256: string }>;
/**
 * The official Bun linux-aarch64 release zip of the same Bun release as
 * `images.bun`: the runtime `bun build --compile --target=bun-linux-arm64`
 * embeds the arm64 proxy into, passed with `--compile-executable-path` so the
 * compile fetches nothing (Bun would otherwise download it).
 */
export type BunRuntime = Readonly<{ target: string; version: string; url: string; sha256: string }>;
export type DarwinArm64Inputs = Readonly<{
  /** The linux-x64 inputs this build shares: images, the builder and the amd64 build-tool debs. */
  base: VmPartInputs;
  kernelRelease: string;
  debs: Readonly<Record<DarwinArm64DebRole, VmDeb>>;
  rustStd: RustStd;
  bun: BunRuntime;
}>;
export const DARWIN_ARM64_BUN_TARGET = "linux-aarch64";
/** The one file the build takes from the Bun release zip. */
export const DARWIN_ARM64_BUN_ZIP_MEMBER = `bun-${DARWIN_ARM64_BUN_TARGET}/bun`;
const BUN_RUNTIME_URL = /^https:\/\/github\.com\/oven-sh\/bun\/releases\/download\/bun-v(\d+\.\d+\.\d+)\/bun-linux-aarch64\.zip$/;

/** The official release zip of one Bun version for linux-aarch64. */
export function bunRuntimeUrl(version: string): string {
  return `https://github.com/oven-sh/bun/releases/download/bun-v${version}/bun-${DARWIN_ARM64_BUN_TARGET}.zip`;
}

/** `1.4.4` from `oven/bun:1.4.4-slim@sha256:…`. */
export function bunImageVersion(bunImage: string): string {
  const version = /^oven\/bun:(\d+\.\d+\.\d+)-slim@/.exec(bunImage)?.[1];
  if (version === undefined) throw new Error("runtime input lock: images.bun.ref has no x.y.z Bun version");
  return version;
}

function withoutKey(object: Record<string, unknown>, key: string): Record<string, unknown> {
  const { [key]: _dropped, ...rest } = object;
  return rest;
}

/** `1.100.0` from `rust:1.100.0-alpine3.24@sha256:…`. */
export function rustImageVersion(rustImage: string): string {
  const version = /^rust:(\d+\.\d+\.\d+)-alpine/.exec(rustImage)?.[1];
  if (version === undefined) fail("vm.images.rust.ref has no x.y.z Rust version");
  return version;
}

/** The `rust-std` tarball of one exact Rust release for `target`, as the channel manifest names it. */
export function rustStdUrl(version: string, date: string, target: string): string {
  return `https://static.rust-lang.org/dist/${date}/rust-std-${version}-${target}.tar.gz`;
}
const RUST_STD_URL = /^https:\/\/static\.rust-lang\.org\/dist\/(\d{4}-\d{2}-\d{2})\/rust-std-(\d+\.\d+\.\d+)-([a-z0-9_-]+)\.tar\.gz$/;

export function parseDarwinArm64Inputs(lock: unknown): DarwinArm64Inputs {
  const base = parseVmPartInputs(lock);
  const vm = (lock as Record<string, Record<string, unknown>>).vm as Record<string, unknown>;
  const d = record(vm[DARWIN_ARM64_KEY], `vm.${DARWIN_ARM64_KEY}`, ["ubuntuArchive", "rustStd", "bun", "debs"]);
  const label = `vm.${DARWIN_ARM64_KEY}`;
  const archive = record(d.ubuntuArchive, `${label}.ubuntuArchive`, ["url", "suites", "components"]);
  const archiveUrl = string(archive.url, `${label}.ubuntuArchive.url`, VM_UBUNTU_ARCHIVE, `${UBUNTU_SNAPSHOT_ARCHIVE}/<YYYYMMDDTHHMMSSZ>`);
  exactList(archive.suites, `${label}.ubuntuArchive.suites`, VM_UBUNTU_SUITES);
  exactList(archive.components, `${label}.ubuntuArchive.components`, VM_UBUNTU_COMPONENTS);
  const std = record(d.rustStd, `${label}.rustStd`, ["target", "url", "sha256"]);
  if (std.target !== DARWIN_ARM64_RUST_TARGET) fail(`${label}.rustStd.target must be ${DARWIN_ARM64_RUST_TARGET}`);
  const url = string(std.url, `${label}.rustStd.url`, RUST_STD_URL, "a static.rust-lang.org rust-std .tar.gz url");
  const [, , stdVersion, stdTarget] = RUST_STD_URL.exec(url) as unknown as [string, string, string, string];
  const toolchain = rustImageVersion(base.rustImage);
  // The std must be the exact release of the pinned compiler, or rustc refuses it (or worse, mixes).
  if (stdVersion !== toolchain) fail(`${label}.rustStd.url is Rust ${stdVersion}, but vm.images.rust is Rust ${toolchain}; refresh both together`);
  if (stdTarget !== DARWIN_ARM64_RUST_TARGET) fail(`${label}.rustStd.url is for ${stdTarget}, not ${DARWIN_ARM64_RUST_TARGET}`);
  const rustStd: RustStd = {
    target: DARWIN_ARM64_RUST_TARGET,
    version: stdVersion,
    url,
    sha256: string(std.sha256, `${label}.rustStd.sha256`, SHA256, "a 64-character lowercase sha256"),
  };
  const b = record(d.bun, `${label}.bun`, ["target", "url", "sha256"]);
  if (b.target !== DARWIN_ARM64_BUN_TARGET) fail(`${label}.bun.target must be ${DARWIN_ARM64_BUN_TARGET}`);
  const bunUrl = string(b.url, `${label}.bun.url`, BUN_RUNTIME_URL, "the official github.com/oven-sh/bun release bun-linux-aarch64.zip url");
  const bunVersion = (BUN_RUNTIME_URL.exec(bunUrl) as RegExpExecArray)[1] as string;
  // The compile runs in the images.bun image: its bun must be the same release as the embedded runtime.
  const imageBun = bunImageVersion(base.bunImage);
  if (bunVersion !== imageBun) fail(`${label}.bun.url is Bun ${bunVersion}, but images.bun is Bun ${imageBun}; refresh both together`);
  const bun: BunRuntime = {
    target: DARWIN_ARM64_BUN_TARGET,
    version: bunVersion,
    url: bunUrl,
    sha256: string(b.sha256, `${label}.bun.sha256`, SHA256, "a 64-character lowercase sha256"),
  };
  const debsRaw = record(d.debs, `${label}.debs`, DARWIN_ARM64_DEB_ROLES);
  const debs = {} as Record<DarwinArm64DebRole, VmDeb>;
  for (const role of DARWIN_ARM64_DEB_ROLES) {
    const l = `${label}.debs.${role}`;
    const e = record(debsRaw[role], l, ["package", "version", "filename", "sha256"]);
    const pkg = string(e.package, `${l}.package`, /^[a-z0-9][a-z0-9.+-]*$/, "a package name");
    const version = string(e.version, `${l}.version`, DEB_VERSION, "an exact package version");
    const fixed = DARWIN_ARM64_FIXED_PACKAGE[role];
    if (fixed !== undefined && pkg !== fixed) fail(`${l}.package must be ${fixed}`);
    if (role === "kernelImage" && !KERNEL_IMAGE.test(pkg)) fail(`${l}.package must be linux-image-<abi>-generic`);
    if (role === "kernelModules" && !KERNEL_MODULES.test(pkg)) fail(`${l}.package must be linux-modules-<abi>-generic`);
    const filename = string(e.filename, `${l}.filename`, debPoolFilename(pkg, version, "arm64"), `the arm64 pool file of ${pkg} ${version}`);
    const sha256 = string(e.sha256, `${l}.sha256`, SHA256, "a 64-character lowercase sha256");
    debs[role] = { package: pkg, version, filename, sha256, url: `${archiveUrl}/${filename}` };
  }
  const abi = KERNEL_IMAGE.exec(debs.kernelImage.package)?.[1] as string;
  if (KERNEL_MODULES.exec(debs.kernelModules.package)?.[1] !== abi) fail(`${label}.debs.kernelModules must be the same kernel ABI as ${label}.debs.kernelImage`);
  if (debs.kernelModules.version !== debs.kernelImage.version) fail(`${label}.debs.kernelModules.version must equal ${label}.debs.kernelImage.version`);
  if (!debs.kernelImage.version.startsWith(`${abi}.`)) fail(`${label}.debs.kernelImage.version must be ${abi}.<upload>`);
  return { base, kernelRelease: `${abi}-generic`, debs, rustStd, bun };
}

/**
 * Kernel options the darwin-arm64 guest needs built in (`=y`): the
 * framework's devices are virtio PCI (console ports, block, balloon), the
 * console is `hvc0`, virtiofs needs FUSE (its virtiofs module ships in the
 * initramfs, as on linux-x64), and the lock needs the lockdown LSM. A
 * module is refused: the guest disables module loading before anything
 * else runs (VM-AG-4). The squashfs options (D32) are checked too, so a
 * later arm64 proxy image boots on the same kernel.
 */
export const DARWIN_ARM64_KERNEL_OPTIONS = [
  "CONFIG_VIRTIO_PCI",
  "CONFIG_VIRTIO_CONSOLE",
  "CONFIG_HVC_DRIVER",
  "CONFIG_VIRTIO_BLK",
  "CONFIG_FUSE_FS",
  "CONFIG_EXT4_FS",
  "CONFIG_DEVTMPFS",
  "CONFIG_BLK_DEV_INITRD",
  "CONFIG_RD_GZIP",
  "CONFIG_SECURITY_LOCKDOWN_LSM",
  "CONFIG_MAGIC_SYSRQ",
  "CONFIG_SQUASHFS",
  "CONFIG_SQUASHFS_ZSTD",
] as const;

/** The same rule as `checkKernelConfig`, for the darwin-arm64 list. */
export function checkDarwinArm64KernelConfig(config: string, label: string): void {
  const set = new Set(config.split("\n").map((line) => line.trim()));
  const missing = DARWIN_ARM64_KERNEL_OPTIONS.filter((option) => !set.has(`${option}=y`));
  if (missing.length > 0) {
    throw new Error(`${label}: the pinned arm64 kernel lacks ${missing.map((o) => `${o}=y`).join(", ")}; the darwin-arm64 guest cannot boot on Virtualization.framework devices. Nothing was built; pin a kernel that has them built in`);
  }
}

/**
 * One regular file from a zip (the Bun release zip, already checked against
 * its pinned SHA-256). Reads the central directory, refuses a missing,
 * duplicated, encrypted or zip64 entry, a method other than stored or
 * deflate, and a size or CRC-32 that does not match the directory.
 */
export function readZipMember(zip: Buffer, member: string, label: string): Buffer {
  const bad = (why: string): never => {
    throw new Error(`${label}: ${why}`);
  };
  // End of central directory: 22 bytes plus a comment of at most 65535.
  let eocd = -1;
  for (let i = zip.length - 22; i >= Math.max(0, zip.length - 22 - 0xffff); i -= 1) {
    if (zip.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) bad("not a zip (no end of central directory)");
  const entries = zip.readUInt16LE(eocd + 10);
  let at = zip.readUInt32LE(eocd + 16);
  if (entries === 0xffff || at === 0xffffffff) bad("zip64 is not supported");
  let found: Readonly<{ method: number; crc: number; csize: number; usize: number; local: number; mode: number }> | undefined;
  for (let n = 0; n < entries; n += 1) {
    if (at + 46 > zip.length || zip.readUInt32LE(at) !== 0x02014b50) bad("broken central directory");
    const nameLength = zip.readUInt16LE(at + 28);
    const name = zip.subarray(at + 46, at + 46 + nameLength).toString("utf8");
    if (name === member) {
      if (found !== undefined) bad(`${member} appears twice`);
      if ((zip.readUInt16LE(at + 8) & 1) !== 0) bad(`${member} is encrypted`);
      found = {
        method: zip.readUInt16LE(at + 10),
        crc: zip.readUInt32LE(at + 16),
        csize: zip.readUInt32LE(at + 20),
        usize: zip.readUInt32LE(at + 24),
        local: zip.readUInt32LE(at + 42),
        mode: zip.readUInt32LE(at + 38) >>> 16,
      };
    }
    at += 46 + nameLength + zip.readUInt16LE(at + 30) + zip.readUInt16LE(at + 32);
  }
  if (found === undefined) return bad(`has no ${member}`);
  if (found.csize === 0xffffffff || found.usize === 0xffffffff || found.local === 0xffffffff) bad("zip64 is not supported");
  if ((found.mode & 0o170000) !== 0o100000) bad(`${member} is not a regular file`);
  const local = found.local;
  if (local + 30 > zip.length || zip.readUInt32LE(local) !== 0x04034b50) bad(`${member}: broken local header`);
  const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
  if (start + found.csize > zip.length) bad(`${member}: data runs past the end of the zip`);
  const data = zip.subarray(start, start + found.csize);
  const out = found.method === 0 ? Buffer.from(data) : found.method === 8 ? inflateRawSync(data) : bad(`${member}: compression method ${found.method} is not supported`);
  if (out.length !== found.usize) bad(`${member}: ${out.length} bytes, the directory says ${found.usize}`);
  if (crc32(out) !== found.crc) bad(`${member}: CRC-32 does not match the directory`);
  return out;
}

export function sha256File(file: string): string {
  return createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

/**
 * Every file under a built parts folder, by relative name. Refuses links,
 * special files and names outside the part-name rule; `SHA256SUMS` is the
 * listing, not a part.
 */
export function recordVmPartsFolder(dir: string, version: string, target: VmPartsTarget = VM_PARTS_TARGET, options: VmPartsCheckOptions = {}): VmPartsManifest {
  const parts: Record<string, string> = {};
  const visit = (rel: string): void => {
    const abs = rel === "" ? dir : path.join(dir, rel);
    const st = fs.lstatSync(abs);
    if (!st.isDirectory() || st.isSymbolicLink()) throw new Error(`VM parts folder entry ${abs} is not a plain folder`);
    for (const name of fs.readdirSync(abs).sort()) {
      const childRel = rel === "" ? name : `${rel}/${name}`;
      if (childRel === VM_PARTS_SUMS) continue;
      const child = fs.lstatSync(path.join(dir, childRel));
      if (child.isDirectory()) visit(childRel);
      else if (child.isFile()) {
        if (!isVmPartName(childRel)) throw new Error(`VM parts folder holds a badly named file: ${childRel}`);
        parts[childRel] = sha256File(path.join(dir, childRel));
      } else throw new Error(`VM parts folder holds a link or special file: ${childRel}`);
    }
  };
  visit("");
  return parseVmPartsManifest({ version, target, parts }, `VM parts folder ${dir}`, options);
}

/** `sha256sum` format, sorted by name. */
export function renderSha256Sums(manifest: VmPartsManifest): string {
  return Object.entries(manifest.parts).map(([name, sha]) => `${sha}  ${name}\n`).join("");
}

export function parseSha256Sums(text: string, version: string, label: string, target: VmPartsTarget = VM_PARTS_TARGET, options: VmPartsCheckOptions = {}): VmPartsManifest {
  const parts: Record<string, string> = {};
  const lines = text.split("\n");
  if (lines.pop() !== "") throw new Error(`${label}: must end with a newline`);
  for (const line of lines) {
    const match = /^([0-9a-f]{64})  (\S+)$/.exec(line);
    if (match === null) throw new Error(`${label}: malformed line ${JSON.stringify(line)}`);
    const [, sha, name] = match as unknown as [string, string, string];
    if (parts[name] !== undefined) throw new Error(`${label}: ${name} is listed twice`);
    parts[name] = sha;
  }
  return parseVmPartsManifest({ version, target, parts }, label, options);
}

/**
 * Refuses unless the folder holds exactly what its `SHA256SUMS` lists, with
 * the same hashes. Returns the manifest. Release staging and
 * `make vm-parts` call it before the manifest is compiled in.
 */
export function checkVmPartsFolder(dir: string, version: string, target: VmPartsTarget = VM_PARTS_TARGET, options: VmPartsCheckOptions = {}): VmPartsManifest {
  const sumsPath = path.join(dir, VM_PARTS_SUMS);
  const sumsStat = fs.lstatSync(sumsPath, { throwIfNoEntry: false });
  if (sumsStat === undefined || !sumsStat.isFile()) throw new Error(`VM parts folder ${dir} has no ${VM_PARTS_SUMS} file`);
  const listed = parseSha256Sums(fs.readFileSync(sumsPath, "utf8"), version, sumsPath, target, options);
  const actual = recordVmPartsFolder(dir, version, target, options);
  const drift: string[] = [];
  for (const [name, sha] of Object.entries(listed.parts)) {
    if (actual.parts[name] === undefined) drift.push(`missing ${name}`);
    else if (actual.parts[name] !== sha) drift.push(`changed ${name}`);
  }
  for (const name of Object.keys(actual.parts)) if (listed.parts[name] === undefined) drift.push(`not listed ${name}`);
  if (drift.length > 0) throw new Error(`VM parts folder ${dir} does not match its ${VM_PARTS_SUMS}: ${drift.join(", ")}`);
  return listed;
}

export function renderManifestModule(manifest: VmPartsManifest | null): string {
  const value = manifest === null ? "null" : JSON.stringify(manifest, null, 2);
  return [
    "// Generated by scripts/vm-parts-manifest.ts. Do not edit.",
    "//",
    "// The VM parts manifest compiled into this build (VM runtime spec VM-AST-3,",
    "// D22). `null`: this build carries no VM parts. The release job and",
    "// `make vm-parts` regenerate this file from the parts they built; the",
    "// committed copy stays `null`.",
    "",
    'import type { VmPartsManifest } from "./assets.ts";',
    "",
    `export const VM_PARTS_MANIFEST: VmPartsManifest | null = ${value};`,
    "",
  ].join("\n");
}

export const MANIFEST_MODULE_PATH = path.resolve(new URL("..", import.meta.url).pathname, "packages/cli/src/vm/parts-manifest.generated.ts");

// ---------------------------------------------------------------------------
// Proxy VM image (spec VM-PX-1, VM-PX-11, D2, D32; plan WP2.8).

/** Kernel options the proxy VM boot needs built in (D32): the squashfs root and its zstd decompressor. */
export const PROXY_IMAGE_KERNEL_OPTIONS = ["CONFIG_SQUASHFS", "CONFIG_SQUASHFS_ZSTD"] as const;

/**
 * Refuses unless every option in `PROXY_IMAGE_KERNEL_OPTIONS` is `=y` in the
 * kernel config. A module (`=m`) is refused too: the guest disables module
 * loading before it mounts the image (VM-AG-4), so the boot would fail.
 */
export function checkKernelConfig(config: string, label: string): void {
  const set = new Set(config.split("\n").map((line) => line.trim()));
  const missing = PROXY_IMAGE_KERNEL_OPTIONS.filter((option) => !set.has(`${option}=y`));
  if (missing.length > 0) {
    throw new Error(`${label}: the pinned kernel lacks ${missing.map((o) => `${o}=y`).join(", ")}; the proxy VM image (squashfs-zstd, D32) cannot boot on it. Nothing was built; pin a kernel that has them built in`);
  }
}

/** The kernel config file inside the `linux-modules-<abi>-generic` deb. */
export function kernelConfigMember(kernelRelease: string): string {
  return `./boot/config-${kernelRelease}`;
}

/**
 * One regular file from a `.deb`'s `data.tar`, or undefined when it is not
 * there. Ubuntu 24.04 kernel debs carry an uncompressed `data.tar`; a
 * compressed one is refused rather than guessed.
 */
export function readDebDataMember(deb: Buffer, member: string, label: string): Buffer | undefined {
  if (deb.subarray(0, 8).toString("latin1") !== "!<arch>\n") throw new Error(`${label}: not a deb (no ar header)`);
  let offset = 8;
  while (offset + 60 <= deb.length) {
    const name = deb.subarray(offset, offset + 16).toString("latin1").trim().replace(/\/$/, "");
    const size = Number.parseInt(deb.subarray(offset + 48, offset + 58).toString("latin1").trim(), 10);
    if (!Number.isSafeInteger(size) || size < 0 || offset + 60 + size > deb.length) throw new Error(`${label}: malformed ar member ${JSON.stringify(name)}`);
    const body = deb.subarray(offset + 60, offset + 60 + size);
    if (name.startsWith("data.tar")) {
      if (name !== "data.tar") throw new Error(`${label}: ${name} is compressed; only an uncompressed data.tar is read`);
      return readTarMember(body, member, label);
    }
    offset += 60 + size + (size % 2);
  }
  throw new Error(`${label}: no data.tar member`);
}

function readTarMember(tar: Buffer, member: string, label: string): Buffer | undefined {
  const want = member.replace(/^\.\//, "");
  let offset = 0;
  let longName: string | undefined;
  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) return undefined;
    const field = (start: number, length: number) => header.subarray(start, start + length).toString("latin1").replace(/\0.*$/s, "");
    const size = Number.parseInt(field(124, 12).trim() || "0", 8);
    if (!Number.isSafeInteger(size) || size < 0) throw new Error(`${label}: malformed tar header at ${offset}`);
    const type = field(156, 1);
    const prefix = field(345, 155);
    const body = tar.subarray(offset + 512, offset + 512 + size);
    const name = (longName ?? (prefix === "" ? field(0, 100) : `${prefix}/${field(0, 100)}`)).replace(/^\.\//, "");
    longName = undefined;
    if (type === "L") longName = body.toString("latin1").replace(/\0.*$/s, "");
    else if (type === "x") longName = /(?:^|\n)\d+ path=([^\n]*)\n/.exec(body.toString("utf8"))?.[1];
    else if (name === want) {
      if (type !== "0" && type !== "") throw new Error(`${label}: ${member} is not a regular file`);
      return Buffer.from(body);
    }
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  return undefined;
}

type DockerStage = { name: string; from: string; runs: string[] };

/** Stages of a Dockerfile with continuation lines joined; comments dropped. */
export function dockerfileStages(dockerfile: string): DockerStage[] {
  const stages: DockerStage[] = [];
  const instructions = dockerfile
    .replace(/\\\n/g, " ")
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l !== "" && !l.startsWith("#"));
  for (const i of instructions) {
    const from = /^FROM\s+(\S+)(?:\s+AS\s+(\S+))?$/i.exec(i);
    if (from) stages.push({ from: from[1] as string, name: from[2] ?? "", runs: [] });
    else if (/^RUN\s/i.test(i)) {
      const stage = stages.at(-1);
      if (stage === undefined) throw new Error("RUN before any FROM");
      stage.runs.push(i);
    }
  }
  return stages;
}

/**
 * Review S6: only the named fetch stages may reach the network; every other
 * RUN must carry `--network=none`, so no compile, link or image step can
 * fetch anything. A `# syntax=` line is refused too: it would pull an
 * unpinned Dockerfile frontend image. Throws before any build starts.
 */
export function assertOfflineDockerfile(dockerfile: string, label: string, fetchStages: readonly string[]): void {
  if (/^#\s*syntax\s*=/im.test(dockerfile)) throw new Error(`${label}: a "# syntax=" line would pull an unpinned frontend image; refusing`);
  const stages = dockerfileStages(dockerfile);
  for (const name of fetchStages) if (!stages.some((s) => s.name === name)) throw new Error(`${label}: no fetch stage ${name}`);
  for (const stage of stages) {
    if (fetchStages.includes(stage.name)) continue;
    for (const run of stage.runs) {
      if (!/^RUN --network=none\s/.test(run)) throw new Error(`${label}: stage ${stage.name || "<unnamed>"} runs with network: ${run.slice(0, 120)}; every RUN outside ${fetchStages.join(", ")} needs --network=none`);
    }
  }
}

/** The Docker proxy image's build stage (packages/proxy/Dockerfile), named there `proxy-build`. */
export const PROXY_BUILD_STAGE = "proxy-build";
/** Its only network step: `bun install` of the locked dependencies (the compile has --network=none). */
export const PROXY_FETCH_STAGE = "proxy-deps";

/**
 * The Dockerfile that builds the proxy binary for the proxy VM image, made
 * from the Docker proxy image's own Dockerfile (D2: one proxy). It takes the
 * `proxy-build` stage verbatim, instruction for instruction, and adds a
 * `scratch` stage that exports only `/out/runfree-proxy`. The `# syntax=`
 * line is dropped: the pinned BuildKit's built-in frontend runs the stage.
 * The fetch step (`bun install`) is split into its own stage so the offline
 * rule can check every later RUN.
 */
export function proxyBinaryDockerfile(proxyDockerfile: string): string {
  const lines = proxyDockerfile.split("\n");
  const start = lines.findIndex((l) => /^FROM \$\{RUNFREE_BUN_IMAGE\} AS proxy-build$/.test(l));
  if (start < 0) throw new Error("packages/proxy/Dockerfile: no `FROM ${RUNFREE_BUN_IMAGE} AS proxy-build` stage");
  const end = lines.findIndex((l, i) => i > start && /^FROM\s/.test(l));
  if (end < 0) throw new Error("packages/proxy/Dockerfile: the proxy-build stage is not followed by the runtime stage");
  const stage = lines.slice(start + 1, end);
  const install = stage.findIndex((l) => /^RUN bun install /.test(l));
  if (install < 0) throw new Error("packages/proxy/Dockerfile: the proxy-build stage has no `RUN bun install` step");
  return [
    "# Generated by scripts/build-vm-parts.ts from packages/proxy/Dockerfile's",
    "# proxy-build stage (spec D2, D25: one proxy binary). Do not edit.",
    "ARG RUNFREE_BUN_IMAGE",
    `FROM \${RUNFREE_BUN_IMAGE} AS ${PROXY_FETCH_STAGE}`,
    ...stage.slice(0, install + 1),
    `FROM ${PROXY_FETCH_STAGE} AS ${PROXY_BUILD_STAGE}`,
    ...stage.slice(install + 1),
    "FROM scratch AS proxy-binary",
    "COPY --from=proxy-build /out/runfree-proxy /runfree-proxy",
    "",
  ].join("\n");
}

/** The arm64 proxy binary's stages and its export target (plan phase M, M1). */
export const PROXY_BUILD_ARM64_STAGE = "proxy-build-linux-arm64";
export const PROXY_BINARY_ARM64_TARGET = "proxy-binary-linux-arm64";
/** Where build-vm-parts.ts puts the checked Bun linux-aarch64 runtime in the proxy build context. */
export const PROXY_CONTEXT_BUN_ARM64 = "bun-linux-aarch64/bun";

/**
 * `proxyBinaryDockerfile` plus the arm64 proxy binary for the darwin-arm64
 * proxy VM image. The arm64 compile starts from the `proxy-build` stage
 * itself (the same sources, the same installed dependencies, the same Bun)
 * and repeats the Docker image's own `bun build --compile` flags, read from
 * packages/proxy/Dockerfile, adding only `--target=bun-linux-arm64` and
 * `--compile-executable-path` to the checked Bun linux-aarch64 runtime, so
 * it runs with `--network=none` and fetches nothing. Like the Docker image's
 * compile, it compiles twice and refuses two different binaries, and it
 * refuses an output that is not an AArch64 ELF.
 */
export function proxyBinaryDockerfileLinuxArm64(proxyDockerfile: string): string {
  const compile = /^\s*(?:&&\s*)?bun build --compile (.+) main\.js --outfile \/out\/runfree-proxy\s*\\?$/m.exec(proxyDockerfile);
  if (compile === null) throw new Error("packages/proxy/Dockerfile: no `bun build --compile … main.js --outfile /out/runfree-proxy` step to repeat for arm64");
  const flags = (compile[1] as string).trim();
  if (/--target|--compile-executable-path|--outfile/.test(flags)) throw new Error(`packages/proxy/Dockerfile: the proxy compile already sets ${flags}; the arm64 build cannot add its target`);
  const build = (out: string) => `bun build --compile --target=bun-linux-arm64 --compile-executable-path /${PROXY_CONTEXT_BUN_ARM64} ${flags} main.js --outfile ${out}/runfree-proxy`;
  return [
    proxyBinaryDockerfile(proxyDockerfile).trimEnd(),
    `FROM ${PROXY_BUILD_STAGE} AS ${PROXY_BUILD_ARM64_STAGE}`,
    `COPY ${PROXY_CONTEXT_BUN_ARM64} /${PROXY_CONTEXT_BUN_ARM64}`,
    "RUN --network=none set -eu \\",
    " && mkdir -p /out-arm64 /check-arm64 \\",
    ` && ${build("/out-arm64")} \\`,
    ` && ${build("/check-arm64")} \\`,
    " && cmp /out-arm64/runfree-proxy /check-arm64/runfree-proxy \\",
    " && rm -rf /check-arm64 \\",
    // ELF e_machine 0xb7 (EM_AARCH64), little-endian, at offset 18.
    ' && test "$(od -An -tx1 -j18 -N2 /out-arm64/runfree-proxy | tr -d \' \\n\')" = "b700"',
    `FROM scratch AS ${PROXY_BINARY_ARM64_TARGET}`,
    `COPY --from=${PROXY_BUILD_ARM64_STAGE} /out-arm64/runfree-proxy /runfree-proxy`,
    "",
  ].join("\n");
}
