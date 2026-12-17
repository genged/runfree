// The macOS step of the darwin-arm64 VM parts (plan phase M, M1; spec D22,
// D39, D40). The Linux parts build (`make vm-parts-darwin-arm64`) makes the
// guest parts and the arm64 proxy image; it cannot make the host helper,
// rf-vz, which needs the macOS SDK. This adds it, on an Apple Silicon Mac:
//
//   add-helpers <parts-folder> <version>
//
//   1. refuses unless this is darwin/arm64 and the folder matches its
//      SHA256SUMS as the Linux build left it (no rf-vz yet; a folder that
//      already has it is refused, never overwritten)
//   2. builds the release rf-vz (packages/vm-runtime/macos/rf-vz/build.sh
//      with RF_VZ_SPIKE=0: no probe mode, review S10), ad-hoc signed with
//      rf-vz.entitlements (only com.apple.security.virtualization, O9, O10;
//      Developer ID and notarization are decided before release, D40).
//      rf-vz is also the project daemon's lock helper (`rf-vz lock`): no
//      Rust is built on the Mac (user decision 2026-11-29)
//   3. refuses the output unless it is a single-architecture arm64 Mach-O
//      executable
//   4. copies it into the folder (never over a file), rewrites SHA256SUMS,
//      and checks the folder again as a complete darwin-arm64 folder
//
// Then `vm-parts-manifest.ts module <folder> <version> darwin-arm64
// --proxy-build "$(cat <out>/proxy-build)"` compiles it into the darwin-arm64
// binary. Until the cutover (vm_release_layout=0) the release job checks this
// and discards the result, as it does the linux-x64 parts.

import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { VM_PART_VZ_LAUNCHER, VM_PARTS_SUMS } from "../packages/cli/src/vm/assets.ts";
import { checkVmPartsFolder, recordVmPartsFolder, renderSha256Sums } from "./vm-parts.ts";

const repoRoot = path.resolve(new URL("..", import.meta.url).pathname);

export type RunResult = Readonly<{ status: number | null; stdout: string; stderr: string }>;
export type Run = (command: string, args: readonly string[], options: Readonly<{ cwd: string; env: NodeJS.ProcessEnv }>) => RunResult;

export type HostDeps = Readonly<{
  platform: NodeJS.Platform;
  arch: string;
  run: Run;
  /** A fresh folder for build outputs; removed by the caller. */
  workDir: string;
  repoRoot: string;
  env: NodeJS.ProcessEnv;
}>;

const MH_MAGIC_64 = 0xfeedfacf;
const MH_EXECUTE = 2;
const CPU_TYPE_ARM64 = 0x0100000c;

/** Refuses anything but a thin (single-architecture) arm64 Mach-O executable. */
export function assertArm64MachOExecutable(bytes: Buffer, label: string): void {
  if (bytes.length < 32) throw new Error(`${label}: too short for a Mach-O header`);
  if (bytes.readUInt32LE(0) !== MH_MAGIC_64) throw new Error(`${label}: not a thin 64-bit little-endian Mach-O file`);
  if (bytes.readUInt32LE(4) !== CPU_TYPE_ARM64) throw new Error(`${label}: not an arm64 Mach-O file`);
  if (bytes.readUInt32LE(12) !== MH_EXECUTE) throw new Error(`${label}: not a Mach-O executable`);
}

function runChecked(deps: HostDeps, what: string, command: string, args: readonly string[], cwd: string, env: NodeJS.ProcessEnv): void {
  const r = deps.run(command, args, { cwd, env });
  if (r.status !== 0) {
    const tail = `${r.stdout}\n${r.stderr}`.trim().split("\n").slice(-5).join("\n");
    throw new Error(`${what} failed (${r.status === null ? "did not run to the end" : `exit ${r.status}`}):\n${tail}`);
  }
}

/** The environment the builds see: what the tools need, nothing else (no RF_VZ_SPIKE from the caller). */
function buildEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const keep = ["PATH", "HOME", "TMPDIR", "DEVELOPER_DIR"];
  const out: NodeJS.ProcessEnv = { LC_ALL: "C" };
  for (const key of keep) if (env[key] !== undefined) out[key] = env[key];
  return out;
}

export function addHelpers(folder: string, version: string, deps: HostDeps): Readonly<Record<string, string>> {
  if (deps.platform !== "darwin" || deps.arch !== "arm64") throw new Error(`add-helpers runs on an Apple Silicon Mac (darwin/arm64), not ${deps.platform}/${deps.arch}`);
  const before = checkVmPartsFolder(folder, version, "darwin-arm64", { withoutHostBuilt: true });
  for (const name of [VM_PART_VZ_LAUNCHER]) {
    if (before.parts[name] !== undefined || fs.lstatSync(path.join(folder, name), { throwIfNoEntry: false }) !== undefined) {
      throw new Error(`${folder} already has ${name}; add-helpers never replaces a part (start from the Linux build's folder)`);
    }
  }
  const env = buildEnv(deps.env);
  const vzOut = path.join(deps.workDir, "rf-vz");
  const vzSource = path.join(deps.repoRoot, "packages/vm-runtime/macos/rf-vz");
  runChecked(deps, "rf-vz release build", path.join(vzSource, "build.sh"), [vzOut, path.join(vzSource, "rf-vz.entitlements")], deps.repoRoot, { ...env, RF_VZ_SPIKE: "0" });
  const built: Record<string, string> = { [VM_PART_VZ_LAUNCHER]: path.join(vzOut, "rf-vz") };
  for (const [name, file] of Object.entries(built)) {
    const st = fs.lstatSync(file, { throwIfNoEntry: false });
    if (st === undefined || !st.isFile()) throw new Error(`the ${name} build left no regular file at ${file}`);
    assertArm64MachOExecutable(fs.readFileSync(file), `${name} (${file})`);
  }
  for (const [name, file] of Object.entries(built)) {
    const dest = path.join(folder, name);
    fs.copyFileSync(file, dest, fs.constants.COPYFILE_EXCL);
    fs.chmodSync(dest, 0o755);
  }
  const complete = recordVmPartsFolder(folder, version, "darwin-arm64");
  const sums = path.join(folder, VM_PARTS_SUMS);
  const tmp = `${sums}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, renderSha256Sums(complete), { mode: 0o644, flag: "wx" });
  fs.renameSync(tmp, sums);
  const checked = checkVmPartsFolder(folder, version, "darwin-arm64");
  return { [VM_PART_VZ_LAUNCHER]: checked.parts[VM_PART_VZ_LAUNCHER] as string };
}

const defaultRun: Run = (command, args, options) => {
  const r = childProcess.spawnSync(command, [...args], { cwd: options.cwd, env: options.env, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  return { status: r.error ? null : r.status, stdout: r.stdout ?? "", stderr: r.error ? String(r.error) : (r.stderr ?? "") };
};

function main(argv: readonly string[]): number {
  const [command, folder, version] = argv;
  if (command !== "add-helpers" || folder === undefined || version === undefined || argv.length !== 3) {
    console.error("usage: vm-parts-darwin-host.ts add-helpers <darwin-arm64 parts folder> <version>");
    return 2;
  }
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "rf-darwin-host-"));
  try {
    const hashes = addHelpers(path.resolve(folder), version, {
      platform: process.platform,
      arch: process.arch,
      run: defaultRun,
      workDir,
      repoRoot,
      env: process.env,
    });
    for (const [name, sha] of Object.entries(hashes)) console.log(`${name}: ${sha}`);
    console.log(`darwin-arm64 VM parts complete in ${folder}; SHA256SUMS rewritten`);
    return 0;
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
}

if (process.argv[1] !== undefined && /vm-parts-darwin-host\.ts$/.test(process.argv[1])) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
