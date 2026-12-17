// The converted-disk cache of one project (VM runtime spec VM-IC-3, §14
// `rebuild`/`destroy`; plan WP4.1).
//
//   <state root>/runfree/projects/<12 hex>/vm-images/   one folder per project, 0700
//     <64 hex>.ext4           a cache entry: the converted disk of image sha256:<64 hex>
//     <64 hex>.config.json    its config sidecar (session-env.ts)
//     .convert-<6 hex>.*      a conversion's temp files (image-convert.ts)
//
// Two removals:
//
//   removeProjectImageDisks   `rebuild` and `destroy`: every entry of this
//                             project, and the temp files of dead conversions
//   gcImageDisks              after a new build converts: every entry but the
//                             new image's (image-convert.ts calls it)
//
// Only names of the shapes above, only in this project's own folder: another
// project's cache is another folder, and a name of any other shape is never
// touched. An entry is removed with one `unlink` of its exact name: that
// never follows a link (a link is removed as itself) and never opens the
// file. Anything that `unlink` would not remove as a plain name (a folder) is
// kept and reported.
//
// In use: an agent VM's QEMU opens its disk once at start (`snapshot=on`,
// agent-vm.ts) and keeps that open file. Unlinking the name removes only the
// name; the running VM goes on reading the same bytes, and the space is freed
// when the VM ends. A session that resolved a name just before it was removed
// is refused by the launch check (agent-vm.ts `checkSources`, a missing disk);
// its reclaim is to run `runfree` again, which converts the current image.
//
// The folder itself must be a real folder of this user, mode 0700, as
// image-convert.ts makes it; a link or anything else in its place is refused
// before any listing (a listing would follow the link).

import fs from "node:fs";
import path from "node:path";

import { CliError } from "../errors.ts";
import type { VmFolders } from "./confine.ts";
import { imagesDir, parseImageId, reclaimStaleConversions } from "./image-convert.ts";
import { procStartTime } from "./projectd/state.ts";

/** A cache entry's name: the image ID's 64 hex digits, then the disk or its config. */
const CACHE_ENTRY = /^([0-9a-f]{64})\.(?:ext4|config\.json)$/;

export type DiskCacheFs = Readonly<{
  lstat(file: string): fs.Stats | undefined;
  readdir(dir: string): string[];
  unlink(file: string): void;
}>;

export type DiskCacheDeps = Readonly<{
  fs: DiskCacheFs;
  /** This user's uid; the folder must be owned by it. */
  uid: number;
  procStartTime(pid: number): string | undefined;
}>;

export const DEFAULT_DISK_CACHE_DEPS: DiskCacheDeps = Object.freeze({
  fs: Object.freeze({
    lstat: (file: string) => fs.lstatSync(file, { throwIfNoEntry: false }),
    readdir: (dir: string) => fs.readdirSync(dir),
    unlink: (file: string) => fs.unlinkSync(file),
  }),
  uid: typeof process.getuid === "function" ? process.getuid() : -1,
  procStartTime: (pid: number) => procStartTime(pid),
});

export type DiskCacheRemoval = Readonly<{
  /** Entry names removed. */
  removed: readonly string[];
  /** Entry names kept because they are not a file or a link (a folder in an entry's place). */
  kept: readonly string[];
}>;

function refuse(dir: string, why: string): never {
  throw new CliError(`refusing to clean the converted image cache: ${dir} ${why}. Remove it yourself, then run the command again.`);
}

/**
 * The cache folder when it exists and is a real 0700 folder of this user;
 * undefined when it does not exist. Anything else is refused before a listing.
 */
function cacheFolder(stateDir: string, deps: DiskCacheDeps): string | undefined {
  const dir = imagesDir(stateDir);
  const st = deps.fs.lstat(dir);
  if (st === undefined) return undefined;
  if (st.isSymbolicLink()) refuse(dir, "is a link");
  if (!st.isDirectory()) refuse(dir, "is not a folder");
  if (st.uid !== deps.uid) refuse(dir, `is owned by uid ${st.uid}, not by this user`);
  if ((st.mode & 0o077) !== 0) refuse(dir, "is open to other users");
  return dir;
}

/**
 * `destroy` and `rebuild`'s refusal gate, before any teardown (plan Phase 4
 * hand-off): the cache folder is absent or a real 0700 folder of this user.
 * The removal checks it again.
 */
export function assertImageCacheFolder(stateDir: string, deps: DiskCacheDeps = DEFAULT_DISK_CACHE_DEPS): void {
  cacheFolder(stateDir, deps);
}

export type ImageDiskUsage = Readonly<{ disks: number; bytes: number }>;

/** `status` and `resources` (spec §14): the cached disks of this project and the space they take. lstat only. */
export function imageDiskUsage(stateDir: string, deps: DiskCacheDeps = DEFAULT_DISK_CACHE_DEPS): ImageDiskUsage {
  const dir = cacheFolder(stateDir, deps);
  if (dir === undefined) return Object.freeze({ disks: 0, bytes: 0 });
  let disks = 0;
  let bytes = 0;
  for (const name of deps.fs.readdir(dir)) {
    if (!CACHE_ENTRY.test(name)) continue;
    const st = deps.fs.lstat(path.join(dir, name));
    if (st === undefined || !st.isFile()) continue;
    if (name.endsWith(".ext4")) disks += 1;
    // Allocated, not apparent: a converted disk is sparse.
    bytes += st.blocks * 512;
  }
  return Object.freeze({ disks, bytes });
}

/** Unlinks every entry whose image hex `drop` accepts; never follows a link, never removes a folder. */
function removeEntries(dir: string, drop: (hex: string) => boolean, deps: DiskCacheDeps): DiskCacheRemoval {
  const removed: string[] = [];
  const kept: string[] = [];
  for (const name of deps.fs.readdir(dir).sort()) {
    const m = CACHE_ENTRY.exec(name);
    if (!m || !drop(m[1] as string)) continue;
    const file = path.join(dir, name);
    const st = deps.fs.lstat(file);
    if (st === undefined) continue;
    if (!st.isFile() && !st.isSymbolicLink()) {
      kept.push(name);
      continue;
    }
    try {
      deps.fs.unlink(file);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") continue;
      throw error;
    }
    removed.push(name);
  }
  return Object.freeze({ removed: Object.freeze(removed), kept: Object.freeze(kept) });
}

/**
 * `rebuild` and `destroy` (spec §14): removes every cache entry of this
 * project and the temp files of conversions whose process is gone. A live
 * conversion's temp files are left to it. Callers stop the project's VMs
 * first; a VM still running keeps its open disk (see the header).
 */
export function removeProjectImageDisks(folders: VmFolders, deps: DiskCacheDeps = DEFAULT_DISK_CACHE_DEPS): DiskCacheRemoval {
  const dir = cacheFolder(folders.stateDir, deps);
  if (dir === undefined) return Object.freeze({ removed: [], kept: [] });
  const result = removeEntries(dir, () => true, deps);
  reclaimStaleConversions(folders, deps);
  return result;
}

/**
 * Asset gc (VM-IC-3): once `keepImageId` is converted, every other entry of
 * this project is removed. The ID is checked before any file is read.
 */
export function gcImageDisks(stateDir: string, keepImageId: string, deps: DiskCacheDeps = DEFAULT_DISK_CACHE_DEPS): DiskCacheRemoval {
  const keep = parseImageId(keepImageId);
  const dir = cacheFolder(stateDir, deps);
  if (dir === undefined) return Object.freeze({ removed: [], kept: [] });
  return removeEntries(dir, (hex) => hex !== keep, deps);
}
