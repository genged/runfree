// Builds the VM parts (VM runtime spec VM-AST-2, VM-AST-5, D22; plan WP1.3).
// The CI release job and `make vm-parts` run this; runfree never does.
//
//   1. reads the `vm` inputs (and `images.bun`) from runtime-inputs.lock.json
//   2. fetches each pinned Ubuntu .deb and checks its SHA-256 before the file
//      is written anywhere (a cache under dist/ keeps checked files)
//   3. refuses, before any build, a Dockerfile that runs a compile step with
//      network (review S6) and a pinned kernel whose config lacks
//      CONFIG_SQUASHFS=y or CONFIG_SQUASHFS_ZSTD=y (D32)
//   4. compiles the proxy binary (D2, D25: one proxy): `build-runtime.ts`
//      writes dist/runtime/proxy, the Docker proxy image's build context, and
//      the Docker proxy image's own `proxy-build` stage compiles it there
//      with the same Bun image (`proxyBinaryDockerfile`)
//   5. `docker buildx build` of packages/vm-runtime/Dockerfile from a fresh
//      context (crates without target/, initramfs, the checked debs); only the
//      vendor stage has network. The builder is pinned (review F7): a
//      `docker-container` builder running the official `moby/buildkit` image
//      by the digest in the lock (`vm.images.buildkit`), named after that
//      digest, so the host's Docker version does not choose the BuildKit (or
//      its built-in Dockerfile frontend) that builds the parts
//   6. checks the output (regular files and folders only, every required
//      part), writes SHA256SUMS, and moves it to
//      <out>/libexec/runfree/<version>/
//   7. writes packages/cli/src/vm/parts-manifest.generated.ts (unless
//      --no-module)
//
// --reproducible builds a second time with --no-cache and fails unless every
// part is byte-identical (plan WP1.3: a second build compares bytes).
//
// --target darwin-arm64 (plan phase M, M0; spec §18, D22) builds the arm64 guest
// parts instead, from `vm.darwinArm64` in the lock: the
// `parts-darwin-arm64` stage, into dist/vm-parts-darwin-arm64/ by default.
// It never writes the compiled-in manifest module: its folder still lacks
// the Mac-built rf-vz, which scripts/vm-parts-darwin-host.ts adds
// on a Mac before `vm-parts-manifest.ts module <folder> <version>
// darwin-arm64 --proxy-build <label>` writes it. Both builds write the proxy
// binary's label to `proxy-build` beside `libexec/`. Its proxy binary is the same
// proxy-build stage compiled for linux-arm64 (`proxyBinaryDockerfileLinuxArm64`)
// against the Bun linux-aarch64 runtime pinned in `vm.darwinArm64.bun`,
// checked by SHA-256 before its zip is written anywhere.

import childProcess from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { VM_PART_PROXY_IMAGE, VM_PARTS_TARGET, type VmPartsManifest, type VmPartsTarget } from "../packages/cli/src/vm/assets.ts";
import { buildRuntime } from "./build-runtime.ts";
import {
  assertOfflineDockerfile,
  type BunRuntime,
  DARWIN_ARM64_BUN_ZIP_MEMBER,
  PROXY_BUILD_FILE,
  checkDarwinArm64KernelConfig,
  checkKernelConfig,
  DARWIN_ARM64_DEB_ROLES,
  DARWIN_ARM64_TOOL_ROLES,
  type DarwinArm64DebRole,
  type DarwinArm64Inputs,
  parseDarwinArm64Inputs,
  type RustStd,
  kernelConfigMember,
  MANIFEST_MODULE_PATH,
  proxyBinaryDockerfile,
  proxyBinaryDockerfileLinuxArm64,
  PROXY_BINARY_ARM64_TARGET,
  PROXY_CONTEXT_BUN_ARM64,
  PROXY_FETCH_STAGE,
  readZipMember,
  readDebDataMember,
  parseVmPartInputs,
  recordVmPartsFolder,
  renderManifestModule,
  renderSha256Sums,
  VM_DEB_ROLES,
  type VmDeb,
  type VmDebRole,
  type VmPartInputs,
} from "./vm-parts.ts";

const repoRoot = path.resolve(new URL("..", import.meta.url).pathname);
const lockPath = path.join(repoRoot, "packages/agent-runtime/runtime-inputs.lock.json");
const vmRuntimeRoot = path.join(repoRoot, "packages/vm-runtime");

export type Fetcher = (url: string) => Promise<{ ok: boolean; status: number; arrayBuffer(): Promise<ArrayBuffer> }>;

/**
 * Returns the cached file for `deb`, fetching it first when the cache has no
 * checked copy. The download is hashed in memory: a mismatch refuses before
 * any file is written.
 */
export async function fetchCheckedDeb(deb: VmDeb, cacheDir: string, fetcher: Fetcher = fetch): Promise<string> {
  return fetchCheckedFile({ url: deb.url, sha256: deb.sha256, label: `${deb.package} ${deb.version}`, extension: "deb" }, cacheDir, fetcher);
}

/** The same check for the darwin-arm64 build's pinned Bun linux-aarch64 release zip. */
export async function fetchCheckedBunRuntime(bun: BunRuntime, cacheDir: string, fetcher: Fetcher = fetch): Promise<string> {
  return fetchCheckedFile({ url: bun.url, sha256: bun.sha256, label: `Bun ${bun.version} ${bun.target}`, extension: "zip" }, cacheDir, fetcher);
}

/** The same check for the darwin-arm64 build's pinned `rust-std` tarball. */
export async function fetchCheckedRustStd(std: RustStd, cacheDir: string, fetcher: Fetcher = fetch): Promise<string> {
  return fetchCheckedFile({ url: std.url, sha256: std.sha256, label: `rust-std ${std.version} ${std.target}`, extension: "tar.gz" }, cacheDir, fetcher);
}

async function fetchCheckedFile(
  want: Readonly<{ url: string; sha256: string; label: string; extension: string }>,
  cacheDir: string,
  fetcher: Fetcher,
): Promise<string> {
  const deb = { url: want.url, sha256: want.sha256 };
  const file = path.join(cacheDir, `${want.sha256}.${want.extension}`);
  const cached = fs.lstatSync(file, { throwIfNoEntry: false });
  if (cached?.isFile() === true) {
    const got = createHash("sha256").update(fs.readFileSync(file)).digest("hex");
    if (got === deb.sha256) return file;
    fs.rmSync(file);
  } else if (cached !== undefined) {
    throw new Error(`deb cache entry ${file} is not a regular file`);
  }
  const response = await fetcher(deb.url);
  if (!response.ok) throw new Error(`download failed for ${deb.url}: HTTP ${response.status}`);
  const bytes = Buffer.from(await response.arrayBuffer());
  const got = createHash("sha256").update(bytes).digest("hex");
  if (got !== deb.sha256) throw new Error(`sha256 mismatch for ${want.label}: lock ${deb.sha256}, download ${got}; nothing was written`);
  fs.mkdirSync(cacheDir, { recursive: true });
  const tmp = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, bytes, { flag: "wx", mode: 0o644 });
  fs.renameSync(tmp, file);
  return file;
}

/** The Docker build context: nothing from the tree but what the Dockerfile reads. */
export function writeBuildContext(context: string, debFiles: Readonly<Record<VmDebRole, string>>, proxyBinary: string): void {
  fs.mkdirSync(path.join(context, "debs"), { recursive: true });
  fs.mkdirSync(path.join(context, "proxy"), { recursive: true });
  fs.copyFileSync(proxyBinary, path.join(context, "proxy", "runfree-proxy"));
  fs.copyFileSync(path.join(vmRuntimeRoot, "Dockerfile"), path.join(context, "Dockerfile"));
  fs.cpSync(path.join(vmRuntimeRoot, "initramfs"), path.join(context, "initramfs"), { recursive: true });
  const crates = path.join(vmRuntimeRoot, "crates");
  fs.cpSync(crates, path.join(context, "crates"), {
    recursive: true,
    filter: (src) => {
      const rel = path.relative(crates, src).split(path.sep);
      return !rel.includes("target") && !rel.includes(".cargo");
    },
  });
  for (const role of VM_DEB_ROLES) fs.copyFileSync(debFiles[role], path.join(context, "debs", `${role}.deb`));
}

/**
 * The darwin-arm64 build context: crates, initramfs, the amd64 build-tool
 * debs (`debs/`), the arm64 debs (`debs-arm64/`), the checked rust-std
 * tarball and the arm64 proxy binary (`proxy-arm64/`).
 */
export function writeDarwinArm64BuildContext(
  context: string,
  files: Readonly<{
    tools: Readonly<Record<(typeof DARWIN_ARM64_TOOL_ROLES)[number], string>>;
    arm64: Readonly<Record<DarwinArm64DebRole, string>>;
    rustStd: string;
    proxyBinary: string;
  }>,
): void {
  for (const dir of ["debs", "debs-arm64", "rust-std", "proxy-arm64"]) fs.mkdirSync(path.join(context, dir), { recursive: true });
  fs.copyFileSync(files.proxyBinary, path.join(context, "proxy-arm64", "runfree-proxy"));
  fs.copyFileSync(path.join(vmRuntimeRoot, "Dockerfile"), path.join(context, "Dockerfile"));
  fs.cpSync(path.join(vmRuntimeRoot, "initramfs"), path.join(context, "initramfs"), { recursive: true });
  const crates = path.join(vmRuntimeRoot, "crates");
  fs.cpSync(crates, path.join(context, "crates"), {
    recursive: true,
    filter: (src) => {
      const rel = path.relative(crates, src).split(path.sep);
      return !rel.includes("target") && !rel.includes(".cargo");
    },
  });
  for (const role of DARWIN_ARM64_TOOL_ROLES) fs.copyFileSync(files.tools[role], path.join(context, "debs", `${role}.deb`));
  for (const role of DARWIN_ARM64_DEB_ROLES) fs.copyFileSync(files.arm64[role], path.join(context, "debs-arm64", `${role}.deb`));
  fs.copyFileSync(files.rustStd, path.join(context, "rust-std", "rust-std.tar.gz"));
}

/**
 * The darwin-arm64 preflight: the same offline rule for the parts and the
 * arm64 proxy binary Dockerfiles, and the arm64 kernel's built-in options.
 * Returns the arm64 proxy binary Dockerfile.
 */
export function preflightDarwinArm64Parts(inputs: DarwinArm64Inputs, files: Readonly<{ vmDockerfile: string; proxyDockerfile: string; kernelModulesDeb: Buffer }>): string {
  assertOfflineDockerfile(files.vmDockerfile, "packages/vm-runtime/Dockerfile", VM_FETCH_STAGES);
  const proxyDockerfile = proxyBinaryDockerfileLinuxArm64(files.proxyDockerfile);
  assertOfflineDockerfile(proxyDockerfile, "the arm64 proxy binary Dockerfile (from packages/proxy/Dockerfile)", [PROXY_FETCH_STAGE]);
  const member = kernelConfigMember(inputs.kernelRelease);
  const label = `${inputs.debs.kernelModules.package} ${inputs.debs.kernelModules.version} (arm64)`;
  const config = readDebDataMember(files.kernelModulesDeb, member, label);
  if (config === undefined) throw new Error(`${label}: has no ${member}; cannot check the kernel config. Nothing was built`);
  checkDarwinArm64KernelConfig(config.toString("utf8"), `${label} ${member}`);
  return proxyDockerfile;
}

export function darwinArm64DockerBuildArgv(inputs: DarwinArm64Inputs, context: string, out: string, noCache: boolean): string[] {
  return [
    "buildx",
    "build",
    "--builder",
    vmPartsBuilderName(inputs.base),
    "--platform",
    "linux/amd64",
    ...(noCache ? ["--no-cache"] : []),
    "--build-arg",
    `RUNFREE_VM_RUST_IMAGE=${inputs.base.rustImage}`,
    "--build-arg",
    `RUNFREE_VM_UBUNTU_IMAGE=${inputs.base.ubuntuImage}`,
    "--build-arg",
    `RUNFREE_VM_KERNEL_RELEASE=${inputs.kernelRelease}`,
    "--target",
    "parts-darwin-arm64",
    "--output",
    `type=local,dest=${out}`,
    context,
  ];
}

/** The stages of packages/vm-runtime/Dockerfile allowed to reach the network: only the crate fetch. */
export const VM_FETCH_STAGES = ["vendor"] as const;

/**
 * Every check that must pass before anything is built (review S6, D32):
 * the parts Dockerfile and the proxy binary Dockerfile run no compile step
 * with network, and the pinned kernel has squashfs and zstd built in.
 * Returns the proxy binary Dockerfile.
 */
export function preflightVmParts(
  inputs: VmPartInputs,
  files: Readonly<{ vmDockerfile: string; proxyDockerfile: string; kernelModulesDeb: Buffer }>,
): string {
  assertOfflineDockerfile(files.vmDockerfile, "packages/vm-runtime/Dockerfile", VM_FETCH_STAGES);
  const proxyDockerfile = proxyBinaryDockerfile(files.proxyDockerfile);
  assertOfflineDockerfile(proxyDockerfile, "the proxy binary Dockerfile (from packages/proxy/Dockerfile)", [PROXY_FETCH_STAGE]);
  const member = kernelConfigMember(inputs.kernelRelease);
  const label = `${inputs.debs.kernelModules.package} ${inputs.debs.kernelModules.version}`;
  const config = readDebDataMember(files.kernelModulesDeb, member, label);
  if (config === undefined) throw new Error(`${label}: has no ${member}; cannot check the kernel config (D32). Nothing was built`);
  checkKernelConfig(config.toString("utf8"), `${label} ${member}`);
  return proxyDockerfile;
}

/**
 * Builds only the proxy binary, from the Docker proxy image's build stage,
 * into `<out>/runfree-proxy`: the linux-x64 one, or with
 * `PROXY_BINARY_ARM64_TARGET` the linux-arm64 one. The builder platform is
 * linux/amd64 either way: the arm64 binary is a cross-compile, not emulation.
 */
export function proxyBinaryBuildArgv(inputs: VmPartInputs, context: string, out: string, noCache: boolean, target = "proxy-binary"): string[] {
  return [
    "buildx",
    "build",
    "--builder",
    vmPartsBuilderName(inputs),
    "--platform",
    "linux/amd64",
    ...(noCache ? ["--no-cache"] : []),
    "--build-arg",
    `RUNFREE_BUN_IMAGE=${inputs.bunImage}`,
    "--target",
    target,
    "--output",
    `type=local,dest=${out}`,
    context,
  ];
}

/** One builder per pinned BuildKit digest: a changed pin gets a new builder, never a reused one. */
export function vmPartsBuilderName(inputs: VmPartInputs): string {
  return `runfree-vm-parts-${(inputs.buildkitImage.split("@sha256:")[1] ?? "").slice(0, 16)}`;
}

export function builderCreateArgv(inputs: VmPartInputs): string[] {
  return ["buildx", "create", "--name", vmPartsBuilderName(inputs), "--driver", "docker-container", "--driver-opt", `image=${inputs.buildkitImage}`, "--bootstrap"];
}

export function ensureBuilder(inputs: VmPartInputs): void {
  const name = vmPartsBuilderName(inputs);
  if (childProcess.spawnSync("docker", ["buildx", "inspect", name], { stdio: "ignore" }).status === 0) return;
  const result = childProcess.spawnSync("docker", builderCreateArgv(inputs), { stdio: "inherit" });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`creating the pinned BuildKit builder ${name} failed (exit ${result.status})`);
}

export function dockerBuildArgv(inputs: VmPartInputs, context: string, out: string, noCache: boolean): string[] {
  return [
    "buildx",
    "build",
    "--builder",
    vmPartsBuilderName(inputs),
    "--platform",
    "linux/amd64",
    ...(noCache ? ["--no-cache"] : []),
    "--build-arg",
    `RUNFREE_VM_RUST_IMAGE=${inputs.rustImage}`,
    "--build-arg",
    `RUNFREE_VM_UBUNTU_IMAGE=${inputs.ubuntuImage}`,
    "--build-arg",
    `RUNFREE_VM_KERNEL_RELEASE=${inputs.kernelRelease}`,
    "--target",
    "parts",
    "--output",
    `type=local,dest=${out}`,
    context,
  ];
}

function readVersion(): string {
  return (JSON.parse(fs.readFileSync(path.join(repoRoot, "package.json"), "utf8")) as { version: string }).version;
}

function buildProxyBinary(
  inputs: VmPartInputs,
  proxyDockerfile: string,
  work: string,
  noCache: boolean,
  arm64?: Readonly<{ bunRuntime: Buffer }>,
): string {
  const context = fs.mkdtempSync(path.join(work, "proxy-context-"));
  const out = fs.mkdtempSync(path.join(work, "proxy-out-"));
  fs.cpSync(path.join(repoRoot, "dist/runtime/proxy"), context, { recursive: true });
  fs.writeFileSync(path.join(context, "Dockerfile"), proxyDockerfile);
  if (arm64 !== undefined) {
    const bun = path.join(context, PROXY_CONTEXT_BUN_ARM64);
    fs.mkdirSync(path.dirname(bun), { recursive: true });
    fs.writeFileSync(bun, arm64.bunRuntime, { mode: 0o755 });
  }
  const argv = proxyBinaryBuildArgv(inputs, context, out, noCache, arm64 === undefined ? "proxy-binary" : PROXY_BINARY_ARM64_TARGET);
  const result = childProcess.spawnSync("docker", argv, { stdio: "inherit" });
  fs.rmSync(context, { recursive: true, force: true });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`docker build of the proxy binary failed (exit ${result.status})`);
  const binary = path.join(out, "runfree-proxy");
  if (fs.lstatSync(binary, { throwIfNoEntry: false })?.isFile() !== true) throw new Error("the proxy binary build wrote no runfree-proxy");
  return binary;
}

async function buildOnce(
  inputs: VmPartInputs,
  debFiles: Record<VmDebRole, string>,
  proxyDockerfile: string,
  work: string,
  noCache: boolean,
  version: string,
): Promise<{ dir: string; manifest: VmPartsManifest; proxyBinarySha256: string }> {
  const proxyBinary = buildProxyBinary(inputs, proxyDockerfile, work, noCache);
  const proxyBinarySha256 = createHash("sha256").update(fs.readFileSync(proxyBinary)).digest("hex");
  const context = fs.mkdtempSync(path.join(work, "context-"));
  const out = fs.mkdtempSync(path.join(work, "out-"));
  writeBuildContext(context, debFiles, proxyBinary);
  const result = childProcess.spawnSync("docker", dockerBuildArgv(inputs, context, out, noCache), { stdio: "inherit" });
  fs.rmSync(context, { recursive: true, force: true });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(`docker build of the VM parts failed (exit ${result.status})`);
  childProcess.execFileSync("chmod", ["-R", "go-w", out]);
  const manifest = recordVmPartsFolder(out, version);
  fs.writeFileSync(path.join(out, "SHA256SUMS"), renderSha256Sums(manifest), { mode: 0o644 });
  return { dir: out, manifest, proxyBinarySha256 };
}

function compare(a: VmPartsManifest, b: VmPartsManifest): string[] {
  const names = [...new Set([...Object.keys(a.parts), ...Object.keys(b.parts)])].sort();
  return names.filter((n) => a.parts[n] !== b.parts[n]);
}

function sizeReport(dir: string, manifest: VmPartsManifest): string {
  const sizes = new Map<string, number>();
  for (const name of Object.keys(manifest.parts)) {
    const top = name.includes("/") ? `${name.split("/")[0]}/` : name;
    sizes.set(top, (sizes.get(top) ?? 0) + fs.statSync(path.join(dir, name)).size);
  }
  return [...sizes].map(([n, s]) => `  ${n.padEnd(24)} ${(s / 1048576).toFixed(2)} MiB`).join("\n");
}

async function main(argv: readonly string[]): Promise<number> {
  let out: string | undefined;
  let reproducible = false;
  let writeModule = true;
  let target: VmPartsTarget = VM_PARTS_TARGET;
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--out" && argv[i + 1] !== undefined) out = path.resolve(argv[++i] as string);
    else if (a === "--reproducible") reproducible = true;
    else if (a === "--no-module") writeModule = false;
    else if (a === "--target" && (argv[i + 1] === "linux-x64" || argv[i + 1] === "darwin-arm64")) target = argv[++i] as VmPartsTarget;
    else {
      console.error("usage: build-vm-parts.ts [--target linux-x64|darwin-arm64] [--out <dir>] [--reproducible] [--no-module]");
      return 2;
    }
  }
  const version = readVersion();
  if (target === "darwin-arm64") return buildDarwinArm64(out ?? path.join(repoRoot, "dist/vm-parts-darwin-arm64"), reproducible, version);
  out ??= path.join(repoRoot, "dist/vm-parts");
  const inputs = parseVmPartInputs(JSON.parse(fs.readFileSync(lockPath, "utf8")));
  const cacheDir = path.join(repoRoot, "dist/vm-parts-cache/debs");
  const debFiles = {} as Record<VmDebRole, string>;
  for (const role of VM_DEB_ROLES) debFiles[role] = await fetchCheckedDeb(inputs.debs[role], cacheDir);
  const proxyDockerfile = preflightVmParts(inputs, {
    vmDockerfile: fs.readFileSync(path.join(vmRuntimeRoot, "Dockerfile"), "utf8"),
    proxyDockerfile: fs.readFileSync(path.join(repoRoot, "packages/proxy/Dockerfile"), "utf8"),
    kernelModulesDeb: fs.readFileSync(debFiles.kernelModules),
  });

  // dist/runtime/proxy: the context the Docker proxy image is built from.
  buildRuntime();
  ensureBuilder(inputs);
  fs.mkdirSync(out, { recursive: true });
  const work = fs.mkdtempSync(path.join(out, ".work-"));
  try {
    const first = await buildOnce(inputs, debFiles, proxyDockerfile, work, false, version);
    if (reproducible) {
      const second = await buildOnce(inputs, debFiles, proxyDockerfile, work, true, version);
      const differ = compare(first.manifest, second.manifest);
      if (first.proxyBinarySha256 !== second.proxyBinarySha256) differ.push("the proxy binary");
      if (differ.length > 0) {
        console.error(`VM parts build is not reproducible; these parts differ between two builds: ${differ.join(", ")}`);
        return 1;
      }
      console.log(`VM parts build reproducible: ${Object.keys(first.manifest.parts).length} files byte-identical across two builds`);
    }
    const dest = path.join(out, "libexec/runfree", version);
    fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o755 });
    const old = `${dest}.old-${process.pid}`;
    if (fs.existsSync(dest)) fs.renameSync(dest, old);
    fs.chmodSync(first.dir, 0o755);
    fs.renameSync(first.dir, dest);
    fs.rmSync(old, { recursive: true, force: true });
    // OLD-2 (plan S4): the proxy this CLI contains, compared with the proxy
    // VM's `hello` build label before a policy change applies.
    if (writeModule) fs.writeFileSync(MANIFEST_MODULE_PATH, renderManifestModule({ ...first.manifest, proxyBuild: `sha256:${first.proxyBinarySha256}` }));
    // The same label for release packaging (RUNFREE_VM_PROXY_BUILD), beside libexec/.
    fs.writeFileSync(path.join(out, PROXY_BUILD_FILE), `sha256:${first.proxyBinarySha256}\n`, { mode: 0o644 });
    console.log(`VM parts for ${version} in ${dest}:\n${sizeReport(dest, first.manifest)}`);
    console.log(`proxy binary in ${VM_PART_PROXY_IMAGE}: sha256:${first.proxyBinarySha256} (the Docker proxy image carries the same, D2)`);
    if (writeModule) console.log(`compiled-in manifest written: ${path.relative(repoRoot, MANIFEST_MODULE_PATH)} (do not commit; \`make vm-parts-clean\` restores it)`);
    return 0;
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

async function buildDarwinArm64(out: string, reproducible: boolean, version: string): Promise<number> {
  const inputs = parseDarwinArm64Inputs(JSON.parse(fs.readFileSync(lockPath, "utf8")));
  const cacheDir = path.join(repoRoot, "dist/vm-parts-cache/debs");
  const tools = {} as Record<(typeof DARWIN_ARM64_TOOL_ROLES)[number], string>;
  for (const role of DARWIN_ARM64_TOOL_ROLES) tools[role] = await fetchCheckedDeb(inputs.base.debs[role], cacheDir);
  const arm64 = {} as Record<DarwinArm64DebRole, string>;
  for (const role of DARWIN_ARM64_DEB_ROLES) arm64[role] = await fetchCheckedDeb(inputs.debs[role], cacheDir);
  const rustStd = await fetchCheckedRustStd(inputs.rustStd, path.join(repoRoot, "dist/vm-parts-cache/rust-std"));
  const bunZip = await fetchCheckedBunRuntime(inputs.bun, path.join(repoRoot, "dist/vm-parts-cache/bun"));
  const bunRuntime = readZipMember(fs.readFileSync(bunZip), DARWIN_ARM64_BUN_ZIP_MEMBER, `Bun ${inputs.bun.version} ${inputs.bun.target} zip`);
  const proxyDockerfile = preflightDarwinArm64Parts(inputs, {
    vmDockerfile: fs.readFileSync(path.join(vmRuntimeRoot, "Dockerfile"), "utf8"),
    proxyDockerfile: fs.readFileSync(path.join(repoRoot, "packages/proxy/Dockerfile"), "utf8"),
    kernelModulesDeb: fs.readFileSync(arm64.kernelModules),
  });
  // dist/runtime/proxy: the context the Docker proxy image is built from.
  buildRuntime();
  ensureBuilder(inputs.base);
  fs.mkdirSync(out, { recursive: true });
  const work = fs.mkdtempSync(path.join(out, ".work-"));
  const once = (noCache: boolean): { dir: string; manifest: VmPartsManifest; proxyBinarySha256: string } => {
    const proxyBinary = buildProxyBinary(inputs.base, proxyDockerfile, work, noCache, { bunRuntime });
    const proxyBinarySha256 = createHash("sha256").update(fs.readFileSync(proxyBinary)).digest("hex");
    const context = fs.mkdtempSync(path.join(work, "context-"));
    const dir = fs.mkdtempSync(path.join(work, "out-"));
    writeDarwinArm64BuildContext(context, { tools, arm64, rustStd, proxyBinary });
    const result = childProcess.spawnSync("docker", darwinArm64DockerBuildArgv(inputs, context, dir, noCache), { stdio: "inherit" });
    fs.rmSync(context, { recursive: true, force: true });
    if (result.error) throw result.error;
    if (result.status !== 0) throw new Error(`docker build of the darwin-arm64 VM parts failed (exit ${result.status})`);
    childProcess.execFileSync("chmod", ["-R", "go-w", dir]);
    // rf-vz is added on a Mac (scripts/vm-parts-darwin-host.ts).
    const manifest = recordVmPartsFolder(dir, version, "darwin-arm64", { withoutHostBuilt: true });
    fs.writeFileSync(path.join(dir, "SHA256SUMS"), renderSha256Sums(manifest), { mode: 0o644 });
    return { dir, manifest, proxyBinarySha256 };
  };
  try {
    const first = once(false);
    if (reproducible) {
      const second = once(true);
      const differ = compare(first.manifest, second.manifest);
      if (first.proxyBinarySha256 !== second.proxyBinarySha256) differ.push("the arm64 proxy binary");
      if (differ.length > 0) {
        console.error(`darwin-arm64 VM parts build is not reproducible; these parts differ between two builds: ${differ.join(", ")}`);
        return 1;
      }
      console.log(`darwin-arm64 VM parts build reproducible: ${Object.keys(first.manifest.parts).length} files byte-identical across two builds`);
    }
    const dest = path.join(out, "libexec/runfree", version);
    fs.mkdirSync(path.dirname(dest), { recursive: true, mode: 0o755 });
    const old = `${dest}.old-${process.pid}`;
    if (fs.existsSync(dest)) fs.renameSync(dest, old);
    fs.chmodSync(first.dir, 0o755);
    fs.renameSync(first.dir, dest);
    fs.rmSync(old, { recursive: true, force: true });
    // The label the macOS step compiles in (`vm-parts-manifest.ts module ... --proxy-build`).
    fs.writeFileSync(path.join(out, PROXY_BUILD_FILE), `sha256:${first.proxyBinarySha256}\n`, { mode: 0o644 });
    console.log(`darwin-arm64 VM parts for ${version} in ${dest}:\n${sizeReport(dest, first.manifest)}`);
    console.log(`arm64 proxy binary in ${VM_PART_PROXY_IMAGE}: sha256:${first.proxyBinarySha256} (the proxyBuild label a darwin-arm64 manifest carries; also in ${path.join(out, PROXY_BUILD_FILE)})`);
    console.log("compiled-in manifest not written: a Mac adds rf-vz first (scripts/vm-parts-darwin-host.ts)");
    return 0;
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

if (process.argv[1] !== undefined && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (error: unknown) => {
      console.error(error instanceof Error ? error.message : String(error));
      process.exitCode = 1;
    },
  );
}
