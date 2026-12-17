// Project agent image → VM disk (VM runtime spec VM-IC-1..5, SEC-10, D6, D23;
// plan WP2.2, review S8, S14).
//
// Only the project agent image is converted; the proxy VM image is a CI part
// (D23). In this order:
//
//   1. the image ID is a full `sha256:<64 hex>` (never a tag: the cache key is
//      exactly what is exported, S14)
//   2. cache hit (`<state>/vm-images/<hex>.ext4`) → done
//   3. reclaim: temp files and converter folders of a dead converter run, and
//      the `runfree.image-converter` containers whose owner process is gone
//   4. `docker image inspect` of that ID: its size and its config (env,
//      user, working folder; session-env.ts refuses a malformed one, VM-EX-5);
//      then free disk must be at least size × 2 + 1 GiB (VM-IC-4). A refusal
//      leaves no VM and no file.
//   5. `.convert-<id>.pid` (owner record), an empty ext4 under the temp name
//      `.convert-<id>.ext4` (`mkfs.ext4`; macOS has none, so there the file
//      stays sparse and the converter guest formats it, `rf.format=1`), and a
//      container created from the image ID (`docker create`, never started;
//      its image is checked)
//   6. the converter VM (converter-vm.ts) extracts `docker export` into the
//      disk; sync; unmount; stop
//   7. write the config to `<hex>.config.json`, then rename the temp disk to
//      `<hex>.ext4`, only when every step succeeded. A disk without a
//      readable config is not a cache hit: it is converted again.
//
// Steps 5..7 have one time limit (VM-IC-5, 10 min): at the limit the VM is
// killed and the temp disk deleted, so the cache never holds a partial disk
// (VM-IC-3). A crash leaves only temp files, which step 3 of a later run
// removes once their owner process is gone.
//
//   8. asset gc (disk-cache.ts, plan WP4.1): every other entry of this
//      project's cache is removed. A failed gc never fails the conversion;
//      the next conversion, `rebuild` or `destroy` removes what it left.

import childProcess from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { Readable } from "node:stream";

import { CliError } from "../errors.ts";
import { dockerClientEnvironment } from "../runtime/env.ts";
import { imageConverterDocker } from "../runtime/images.ts";
import { failClosedSpawnStatus } from "../runtime/spawn-status.ts";
import type { CaptureResult } from "../runtime/types.ts";
import type { VmAccelerator } from "./accel.ts";
import type { VmParts } from "./assets.ts";
import type { VmFolders } from "./confine.ts";
import { ConverterVm, type ConverterVmStart, converterFolderName, isConverterFolderName } from "./converter-vm.ts";
import { gcImageDisks } from "./disk-cache.ts";
import { procStartTime, readPidFile, writePidFile } from "./projectd/state.ts";
import { imageConfigPath, parseImageConfig, readImageConfig, type VmImageConfig, writeImageConfig } from "./session-env.ts";

/**
 * Not `images`: that is the legacy image inbox name, which inbox.ts moves into
 * `<state>/inbox` (shared into the agent at /runfree/inbox).
 */
export const IMAGES_FOLDER = "vm-images";
/** VM-IC-5: the proposed limit. */
export const CONVERTER_TIME_LIMIT_MS = 10 * 60_000;
const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;
/** VM-IC-4: free disk ≥ image size × 2 + this. */
export const CONVERT_FREE_HEADROOM_BYTES = GIB;
const IMAGE_ID = /^sha256:([0-9a-f]{64})$/;
const TEMP_PREFIX = ".convert-";
const TEMP_NAME = /^\.convert-([0-9a-f]{6})\.(?:pid|ext4|console|config)$/;
const DOCKER_TIMEOUT_MS = 60_000;
const DESTROY_RECLAIM = "Free disk space, or run `runfree destroy` in a project you no longer use, then run \`runfree\` again.";

function refuse(message: string): never {
  throw new CliError(`refusing to convert the project image: ${message}`);
}

/** The 64 hex digits of a full image ID; anything else (a tag, a short ID, a digest reference) is refused. */
export function parseImageId(imageId: string): string {
  const match = IMAGE_ID.exec(imageId);
  if (!match) refuse(`${JSON.stringify(imageId)} is not a full image ID (sha256:<64 hex>); a tag or name can point at another image later`);
  return match[1] as string;
}

export function imagesDir(stateDir: string): string {
  return path.join(stateDir, IMAGES_FOLDER);
}

export function convertedDiskPath(stateDir: string, imageId: string): string {
  return path.join(imagesDir(stateDir), `${parseImageId(imageId)}.ext4`);
}

/** VM-IC-4. */
export function requiredFreeBytes(imageSize: number): number {
  return imageSize * 2 + CONVERT_FREE_HEADROOM_BYTES;
}

/** Apparent size of the (sparse) output disk: room for the image twice, plus 1 GiB, whole MiB. */
export function outputDiskBytes(imageSize: number): number {
  return Math.ceil((imageSize * 2 + GIB) / MIB) * MIB;
}

function formatBytes(n: number): string {
  return n >= GIB ? `${(n / GIB).toFixed(1)} GiB` : `${Math.ceil(n / MIB)} MiB`;
}

// ---------------------------------------------------------------- deps

/** A container labelled `runfree.image-converter`; `owner` is its owner label (`<pid>:<start time>`), "" when absent. */
export type ConverterContainer = Readonly<{ id: string; owner: string }>;

/** Built in runtime/images.ts, the module that reaches Docker for images (review S5). */
export type ConverterDocker = Readonly<{
  /**
   * `docker image inspect` of the ID: its ID as Docker reports it, its size
   * in bytes, and its `Config` as parsed JSON (unchecked; absent or null is
   * an image with no config).
   */
  inspectImage(imageId: string): { id: string; size: number; config?: unknown };
  /** A container created (never started) from the image ID, labelled with its owner; its ID. */
  createContainer(imageId: string, owner: string): string;
  /** The image ID the container was created from. */
  containerImage(containerId: string): string;
  /**
   * `docker export` of the container: its bytes, and `done`, which settles
   * when the export ends and rejects unless it exited 0 (a failed export can
   * end on a tar block boundary and look complete). Destroying `stream`
   * stops the export.
   */
  exportContainer(containerId: string): ImageExport;
  removeContainer(containerId: string): void;
  /** Every container labelled `runfree.image-converter`, stopped ones included. */
  listConverterContainers(): ConverterContainer[];
}>;

export type ImageExport = Readonly<{ stream: Readable; done: Promise<void> }>;

export type ConverterVmHandle = Pick<ConverterVm, "extract" | "finish" | "stop">;

export type ImageConvertDeps = Readonly<{
  docker: ConverterDocker;
  /** Bytes free for this user on the file system holding `dir`. */
  freeBytes(dir: string): number;
  /** Writes an empty ext4 into the existing file `file`. */
  mkfs(file: string): void;
  bootConverter(o: ConverterVmStart): Promise<ConverterVmHandle>;
  /** Six hex digits. */
  randomId(): string;
  pid: number;
  /** Start time of a live process, undefined when it is gone. */
  procStartTime(pid: number): string | undefined;
  /** Step 8; default `gcImageDisks`. */
  gc?(stateDir: string, keepImageId: string): void;
  /** Default `process.platform`. */
  platform?: NodeJS.Platform;
}>;

function nodeCapture(command: string, args: string[], options: childProcess.SpawnSyncOptions = {}): CaptureResult {
  const r = childProcess.spawnSync(command, args, { encoding: "utf8", ...options });
  return {
    ...failClosedSpawnStatus(r),
    stdout: typeof r.stdout === "string" ? r.stdout : "",
    stderr: typeof r.stderr === "string" ? r.stderr : "",
  };
}

export const DEFAULT_CONVERTER_DOCKER: ConverterDocker = imageConverterDocker({ capture: nodeCapture }, () => ({
  env: dockerClientEnvironment(),
  timeout: DOCKER_TIMEOUT_MS,
  maxBuffer: 1024 * 1024,
}));

function defaultMkfs(file: string): void {
  // root_owner: the disk's root folder is root's, not the host user's.
  const r = childProcess.spawnSync("mkfs.ext4", ["-q", "-F", "-E", "root_owner=0:0", file], { encoding: "utf8", timeout: DOCKER_TIMEOUT_MS });
  if (r.error) throw new CliError(`mkfs.ext4 failed: ${r.error.message}. Install e2fsprogs (mkfs.ext4).`);
  if (r.status !== 0) throw new CliError(`mkfs.ext4 failed (exit ${r.status}): ${r.stderr.trim().slice(0, 500)}`);
}

export const DEFAULT_IMAGE_CONVERT_DEPS: ImageConvertDeps = Object.freeze({
  docker: DEFAULT_CONVERTER_DOCKER,
  freeBytes: (dir: string) => {
    const s = fs.statfsSync(dir);
    return s.bavail * s.bsize;
  },
  mkfs: defaultMkfs,
  bootConverter: (o: ConverterVmStart) => ConverterVm.boot(o),
  randomId: () => randomBytes(3).toString("hex"),
  pid: process.pid,
  procStartTime: (pid: number) => procStartTime(pid),
});

// ---------------------------------------------------------------- reclaim

/**
 * Removes the temp files (`.convert-<id>.*`) and converter folders
 * (`vm/c-<id>`) whose owner record (`.convert-<id>.pid`, written before
 * any other file of a run) names a process that is gone, or is missing. Never
 * follows a link: entries are matched by name and removed as they are.
 */
export function reclaimStaleConversions(folders: VmFolders, deps: Pick<ImageConvertDeps, "procStartTime">): void {
  const dir = imagesDir(folders.stateDir);
  const ids = new Set<string>();
  for (const name of safeList(dir)) {
    const m = TEMP_NAME.exec(name);
    if (m) ids.add(m[1] as string);
  }
  for (const name of safeList(folders.vmDir)) if (isConverterFolderName(name)) ids.add(name.slice(2));
  for (const id of ids) {
    const owner = readPidFile(path.join(dir, `${TEMP_PREFIX}${id}.pid`));
    if (owner !== undefined && deps.procStartTime(owner.pid) === owner.startTime) continue;
    for (const ext of ["ext4", "console", "config"]) fs.rmSync(path.join(dir, `${TEMP_PREFIX}${id}.${ext}`), { force: true });
    fs.rmSync(path.join(folders.vmDir, converterFolderName(id)), { recursive: true, force: true });
    // The owner record last: until it is gone, a crash here is retried.
    fs.rmSync(path.join(dir, `${TEMP_PREFIX}${id}.pid`), { force: true });
  }
}

/** `<pid>:<start time>` of a converting process, as its containers' owner label carries it. */
export function converterOwner(pid: number, startTime: string): string {
  return `${pid}:${startTime}`;
}

const OWNER = /^([1-9][0-9]{0,9}):([0-9]{1,20})$/;

/**
 * Removes the `runfree.image-converter` containers left by a converter run
 * that died before its own cleanup (a crash, a kill, a failed `rm`). A
 * container whose owner process still runs (another conversion, in this
 * project or another) is kept; one without a readable owner label is a
 * leftover. A failed removal is retried by the next run: these containers
 * were never started and hold no secret, so a leftover only costs disk.
 */
export function reclaimConverterContainers(deps: Readonly<{ docker: ConverterDocker; procStartTime: ImageConvertDeps["procStartTime"] }>): string[] {
  const removed: string[] = [];
  for (const c of deps.docker.listConverterContainers()) {
    const owner = OWNER.exec(c.owner);
    if (owner && deps.procStartTime(Number(owner[1])) === owner[2]) continue;
    try {
      deps.docker.removeContainer(c.id);
      removed.push(c.id);
    } catch {
      // Retried by the next conversion.
    }
  }
  return removed;
}

function safeList(dir: string): string[] {
  try {
    return fs.readdirSync(dir);
  } catch {
    return [];
  }
}

/** `<state>/vm-images`, 0700, a real folder owned by this user. */
function ensureImagesDir(stateDir: string): string {
  const dir = imagesDir(stateDir);
  try {
    fs.mkdirSync(dir, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }
  const st = fs.lstatSync(dir);
  const uid = typeof process.getuid === "function" ? process.getuid() : -1;
  if (st.isSymbolicLink() || !st.isDirectory() || st.uid !== uid || (st.mode & 0o077) !== 0) {
    refuse(`${dir} is not a private folder of this user (a link, another file, another owner, or open to others). Remove it and run \`runfree\` again.`);
  }
  return dir;
}

/** A cached disk: a regular file, never a link. */
function cachedDisk(file: string): boolean {
  const st = fs.lstatSync(file, { throwIfNoEntry: false });
  if (st === undefined) return false;
  if (!st.isFile()) refuse(`${file} is not a regular file. Remove it and run \`runfree\` again.`);
  return true;
}

/** A new empty sparse file of `bytes`, never through a link. */
function createSparse(file: string, bytes: number): void {
  const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try {
    fs.ftruncateSync(fd, bytes);
  } finally {
    fs.closeSync(fd);
  }
}

// ---------------------------------------------------------------- convert

export type ImageConvertOptions = Readonly<{
  /** `sha256:<64 hex>` from the build, never a tag. */
  imageId: string;
  folders: VmFolders;
  parts: VmParts;
  /**
   * QEMU's accelerator (Linux); a function is called only when a converter
   * VM boots. Absent on macOS: rf-vz takes none.
   */
  accel?: VmAccelerator | (() => VmAccelerator);
  timeLimitMs?: number;
}>;

export type ImageConvertResult = Readonly<{ disk: string; converted: boolean; config: VmImageConfig }>;

export class ConverterTimeLimitError extends CliError {}

/** Converts the image to `<state>/vm-images/<hex>.ext4`, or returns the cached disk. */
export async function convertImage(o: ImageConvertOptions, deps: ImageConvertDeps = DEFAULT_IMAGE_CONVERT_DEPS): Promise<ImageConvertResult> {
  const hex = parseImageId(o.imageId);
  const timeLimitMs = o.timeLimitMs ?? CONVERTER_TIME_LIMIT_MS;
  if (!Number.isSafeInteger(timeLimitMs) || timeLimitMs <= 0 || timeLimitMs > CONVERTER_TIME_LIMIT_MS) {
    throw new RangeError(`converter time limit must be 1..${CONVERTER_TIME_LIMIT_MS} ms`);
  }
  const dir = imagesDir(o.folders.stateDir);
  const target = path.join(dir, `${hex}.ext4`);
  const configFile = imageConfigPath(dir, o.imageId);
  if (cachedDisk(target)) {
    const cachedConfig = readImageConfig(configFile, o.imageId);
    if (cachedConfig !== undefined) return { disk: target, converted: false, config: cachedConfig };
  }
  // macOS has no mkfs.ext4: the converter guest formats the sparse file (step 5).
  const formatInGuest = (deps.platform ?? process.platform) === "darwin";
  reclaimStaleConversions(o.folders, deps);
  reclaimConverterContainers(deps);

  const image = deps.docker.inspectImage(o.imageId);
  if (image.id !== o.imageId) refuse(`Docker reports image ${JSON.stringify(image.id)} for ${o.imageId}`);
  if (!Number.isSafeInteger(image.size) || image.size <= 0) refuse(`Docker reports a bad size for ${o.imageId}: ${image.size}`);
  const config = parseImageConfig(o.imageId, image.config);
  const need = requiredFreeBytes(image.size);
  const free = deps.freeBytes(o.folders.stateDir);
  if (free < need) {
    refuse(`only ${formatBytes(free)} of disk is free for ${o.folders.stateDir}; converting this ${formatBytes(image.size)} image needs ${formatBytes(need)} (image size × 2 + 1 GiB). ${DESTROY_RECLAIM}`);
  }

  ensureImagesDir(o.folders.stateDir);
  const id = deps.randomId();
  converterFolderName(id);
  const ownerFile = path.join(dir, `${TEMP_PREFIX}${id}.pid`);
  const temp = path.join(dir, `${TEMP_PREFIX}${id}.ext4`);
  const consolePath = path.join(dir, `${TEMP_PREFIX}${id}.console`);
  const tempConfig = path.join(dir, `${TEMP_PREFIX}${id}.config`);
  const startTime = deps.procStartTime(deps.pid);
  if (startTime === undefined) refuse("cannot read this process's start time from /proc");
  if (fs.existsSync(ownerFile)) refuse(`a converter run with id ${id} already exists`);
  writePidFile(ownerFile, { pid: deps.pid, startTime });

  let vm: ConverterVmHandle | undefined;
  let containerId: string | undefined;
  let exported: ImageExport | undefined;
  let timedOut = false;
  let renamed = false;
  let timer: NodeJS.Timeout | undefined;

  const work = async (): Promise<void> => {
    createSparse(temp, outputDiskBytes(image.size));
    if (!formatInGuest) deps.mkfs(temp);
    containerId = deps.docker.createContainer(o.imageId, converterOwner(deps.pid, startTime));
    const from = deps.docker.containerImage(containerId);
    if (from !== o.imageId) refuse(`the export container was created from ${JSON.stringify(from)}, not ${o.imageId}`);
    if (timedOut) return;
    const accel = typeof o.accel === "function" ? o.accel() : o.accel;
    vm = await deps.bootConverter({ folders: o.folders, parts: o.parts, ...(accel === undefined ? {} : { accel }), disk: temp, id, consolePath, ...(formatInGuest ? { formatInGuest } : {}) });
    if (timedOut) return;
    exported = deps.docker.exportContainer(containerId);
    const r = await vm.extract(exported.stream);
    if (timedOut) return;
    if (r.status !== 0) {
      throw new CliError(`the image converter could not unpack the image (${r.status === undefined ? r.reason ?? "no exit status" : `tar exit ${r.status}`})${r.stderr === "" ? "" : `: ${r.stderr}`}`);
    }
    await exported.done;
    await vm.finish();
    await vm.stop();
    // Checked and done in one synchronous step: no rename after the limit.
    if (timedOut) return;
    writeImageConfig(configFile, tempConfig, config);
    fs.renameSync(temp, target);
    renamed = true;
  };

  const running = work();
  try {
    await Promise.race([
      running,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          timedOut = true;
          reject(new ConverterTimeLimitError(`refusing to use the project image: converting it took longer than ${Math.round(timeLimitMs / 1000)} s; the converter VM was stopped and its disk deleted. Run \`runfree\` again; if it happens again, check that Docker and the disk are not busy.`));
        }, timeLimitMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
    // Stop what is still running, then let the work settle before deleting anything.
    exported?.stream.destroy();
    await vm?.stop();
    await running.catch(() => undefined);
    exported?.stream.destroy();
    await vm?.stop();
    if (containerId !== undefined) {
      try {
        deps.docker.removeContainer(containerId);
      } catch {
        // Left with its owner label; the next conversion removes it (reclaimConverterContainers).
      }
    }
    if (!renamed) fs.rmSync(temp, { force: true });
    fs.rmSync(consolePath, { force: true });
    fs.rmSync(tempConfig, { force: true });
    fs.rmSync(ownerFile, { force: true });
  }
  try {
    (deps.gc ?? gcImageDisks)(o.folders.stateDir, o.imageId);
  } catch {
    // Retried by the next conversion; `rebuild` and `destroy` remove every entry.
  }
  return { disk: target, converted: true, config };
}

