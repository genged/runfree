// One agent VM's folder in the project's `vm/` folder (VM runtime spec
// VM-PD-1a, VM-PD-6, VM-CF-2, D30; plan WP3.1, review S1).
//
//   vm/                       0700, checked by projectd at start (SEC-12)
//     s-<slot>-<6 hex>/       0700, one per agent VM: made here, one mkdir
//       ctl net qmp           QEMU's chardev sockets (VM-PD-1a)
//       fs/                   virtiofsd's own socket folder (fs/s)
//       f/<share>/<file>      single-file shares (VM-AG-5a): a folder holding only that file
//       console               this boot's console file
//       scratch/              0700, the agent QEMU's `/scratch` (rfconfine
//                             `--scratch`): its snapshot=on layer, a `vl.*`
//                             file QEMU unlinks at once (VM-AG-1, M1); on
//                             macOS the image's APFS clone `disk-<n>.img`
//                             (vz-launcher.ts), removed when rf-vz exits
//
// The folder is always a direct child of `vm/` with a name that cannot be the
// proxy folder (`proxy`), the dialer folder or `projectd.sock`, so a session
// folder is never inside the proxy folder or above any authority socket (S1).
// It is made with one `mkdir` (never reused: an existing name is a refusal),
// and its device and inode are kept. Removal checks them again: a folder
// replaced since (a link, another folder) is refused and left alone, so the
// removal never deletes through a link or someone else's folder. The reclaim
// is gc: it renames every dead `s-*` entry to `.trash-*` and removes it
// without following links (a link is unlinked, its target untouched), and it
// never touches a live folder. A fresh daemon gc's with no live folder at all,
// since no VM outlives its daemon (VM-PD-6).

import fs from "node:fs";
import path from "node:path";

import { CliError } from "../errors.ts";
import { sessionVmFolderName } from "./sockets.ts";

/** `s-<slot>-<6 hex>` (sockets.ts names it) and the trash names gc leaves behind. */
export const SESSION_FOLDER_PATTERN = /^s-[1-9]\d{0,3}-[0-9a-f]{6}$/;
const TRASH_PATTERN = /^\.trash-[0-9a-f]{1,32}$/;
/** Single-file shares, inside the session folder (VM-AG-5a). */
export const FILE_SHARES_FOLDER = "f";
export const SESSION_CONSOLE_FILE = "console";
/** The agent QEMU's scratch folder (its TMPDIR, rfconfine `--scratch`), inside the session folder (VM-AG-1). */
export const SESSION_SCRATCH_FOLDER = "scratch";

export type SessionFolder = Readonly<{ name: string; path: string; dev: number; ino: number }>;

export type SessionFolderDeps = Readonly<{
  uid: number;
  randomBytes(size: number): Buffer;
  log(line: string): void;
}>;

function refuse(message: string): never {
  throw new CliError(`refusing to start the agent VM: ${message}`);
}

/**
 * Entries one removal may visit. A session folder holds guest-written trees
 * (a read-write file share is a writable folder), so removal is bounded: what
 * is left over the budget stays as `.trash-*` for the next gc, and projectd's
 * event loop is never held for an unbounded walk (VM-AG-5b, LIFE-3).
 */
export const REMOVE_ENTRY_BUDGET = 50_000;

/**
 * Removes `root` and everything under it without following a link (`lstat`,
 * `unlink` of the link itself). A folder the guest made unreadable (`000`) is
 * made `0700` first, only when this user owns it. The budget counts removals,
 * so every call makes progress. Never throws; returns false when anything is
 * left (budget spent, or an entry that would not go), for the next gc.
 */
export function removeTree(root: string, budget = REMOVE_ENTRY_BUDGET): boolean {
  const CHUNK = 256;
  const uid = process.getuid?.();
  /** Entries that would not go; skipped from then on, so the walk always ends. */
  const stuck = new Set<string>();
  const stack: string[] = [root];
  let left = budget;
  while (stack.length > 0) {
    if (left <= 0) return false;
    const p = stack[stack.length - 1] as string;
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(p);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") stuck.add(p);
      stack.pop();
      continue;
    }
    if (!stat.isDirectory()) {
      stack.pop();
      left -= 1;
      try {
        fs.unlinkSync(p);
      } catch {
        stuck.add(p);
      }
      continue;
    }
    // A few names at a time, never a whole (guest-sized) listing.
    const names: string[] = [];
    try {
      if (stat.uid === uid && (stat.mode & 0o700) !== 0o700) fs.chmodSync(p, 0o700);
      const dir = fs.opendirSync(p);
      try {
        for (let e = dir.readSync(); e !== null && names.length < CHUNK; e = dir.readSync()) {
          const child = path.join(p, e.name);
          if (!stuck.has(child)) names.push(child);
        }
      } finally {
        dir.closeSync();
      }
    } catch {
      stuck.add(p);
      stack.pop();
      continue;
    }
    if (names.length > 0) {
      stack.push(...names);
      continue;
    }
    stack.pop();
    left -= 1;
    try {
      fs.rmdirSync(p);
    } catch {
      stuck.add(p);
    }
  }
  return stuck.size === 0;
}

/**
 * Removes one dead entry of `vm/` by renaming it to `.trash-*` first, so a
 * half-done removal leaves only trash, which the next gc continues.
 */
function removeEntry(vmDir: string, name: string, randomHex: () => string): boolean {
  const from = path.join(vmDir, name);
  const stat = fs.lstatSync(from);
  if (!stat.isDirectory()) {
    fs.unlinkSync(from);
    return true;
  }
  const trash = TRASH_PATTERN.test(name) ? from : path.join(vmDir, `.trash-${randomHex()}`);
  if (trash !== from) fs.renameSync(from, trash);
  return removeTree(trash);
}

/**
 * Every `s-*` and `.trash-*` entry of `vmDir` except the live ones, removed
 * without following links. Never throws: an entry that will not go (fully)
 * is reported in `kept` and left for the next gc. Returns the names removed.
 */
export function gcSessionFolders(vmDir: string, live: ReadonlySet<string>, randomHex: () => string, kept: string[] = []): string[] {
  const removed: string[] = [];
  let names: string[];
  try {
    names = fs.readdirSync(vmDir).sort();
  } catch (error) {
    kept.push(`${vmDir}: ${(error as Error).message}`);
    return removed;
  }
  for (const name of names) {
    if (live.has(name)) continue;
    if (!SESSION_FOLDER_PATTERN.test(name) && !TRASH_PATTERN.test(name)) continue;
    try {
      if (removeEntry(vmDir, name, randomHex)) removed.push(name);
      else kept.push(`${name}: not all of it could be removed yet`);
    } catch (error) {
      kept.push(`${name}: ${(error as Error).message}`);
    }
  }
  return removed;
}

/** VM-PD-6: a fresh daemon has no live VM, so every `s-*` folder it finds is dead. Never throws. */
export function sweepSessionFolders(vmDir: string, randomHex: () => string, kept: string[] = []): string[] {
  return gcSessionFolders(vmDir, new Set(), randomHex, kept);
}

/** The session folders one daemon made and has not removed yet. */
export class SessionFolders {
  readonly vmDir: string;
  readonly #d: SessionFolderDeps;
  readonly #live = new Map<string, SessionFolder>();

  constructor(vmDir: string, deps: SessionFolderDeps) {
    if (!path.isAbsolute(vmDir) || path.normalize(vmDir) !== vmDir) refuse(`the VM folder must be an absolute, normalized path: ${JSON.stringify(vmDir)}`);
    this.vmDir = vmDir;
    this.#d = deps;
  }

  #trashHex = (): string => this.#d.randomBytes(8).toString("hex");

  get live(): ReadonlySet<string> {
    return new Set(this.#live.keys());
  }

  /** One `mkdir` of a fresh `s-<slot>-<6 hex>` (0700) and its `fs/`, `f/` and `scratch/` folders; an existing name refuses. */
  claim(slot: number): SessionFolder {
    const name = sessionVmFolderName(slot, this.#d.randomBytes(3).toString("hex"));
    const dir = path.join(this.vmDir, name);
    try {
      fs.mkdirSync(dir, { mode: 0o700 });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") refuse(`${dir} already exists; a session folder is never reused`);
      throw error;
    }
    const stat = fs.lstatSync(dir);
    if (!stat.isDirectory() || stat.uid !== this.#d.uid || (stat.mode & 0o7777) !== 0o700) {
      refuse(`${dir} was not made as a private folder of this user`);
    }
    const folder: SessionFolder = Object.freeze({ name, path: dir, dev: stat.dev, ino: stat.ino });
    this.#live.set(name, folder);
    try {
      for (const sub of ["fs", FILE_SHARES_FOLDER, SESSION_SCRATCH_FOLDER]) fs.mkdirSync(path.join(dir, sub), { mode: 0o700 });
    } catch (error) {
      this.release(folder);
      throw error;
    }
    return folder;
  }

  /** The folder is still the one `claim` made: same device and inode, a real folder of this user, 0700. */
  check(folder: SessionFolder): void {
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(folder.path);
    } catch (error) {
      refuse(`cannot read the session folder ${folder.path}: ${(error as Error).message}`);
    }
    if (stat.isSymbolicLink() || !stat.isDirectory() || stat.dev !== folder.dev || stat.ino !== folder.ino) {
      refuse(`the session folder ${folder.path} was replaced (a link or another folder is in its place)`);
    }
    if (stat.uid !== this.#d.uid || (stat.mode & 0o7777) !== 0o700) refuse(`the session folder ${folder.path} is no longer a private folder of this user`);
  }

  /**
   * Removes the folder once its VM is gone. A replaced folder is refused and
   * left in place (logged); gc removes it later as a dead entry. Never throws.
   */
  release(folder: SessionFolder): "removed" | "refused" {
    if (this.#live.get(folder.name) !== folder) return "refused";
    this.#live.delete(folder.name);
    try {
      this.check(folder);
    } catch (error) {
      this.#d.log(`left ${folder.name} in place: ${(error as Error).message}`);
      return "refused";
    }
    try {
      const trash = path.join(this.vmDir, `.trash-${this.#trashHex()}`);
      fs.renameSync(folder.path, trash);
      const moved = fs.lstatSync(trash);
      // Swapped between the check and the rename: leave the trash for gc, do not walk it now.
      if (moved.isSymbolicLink() || !moved.isDirectory() || moved.dev !== folder.dev || moved.ino !== folder.ino) {
        this.#d.log(`left ${trash} for gc: ${folder.name} changed while it was removed`);
        return "refused";
      }
      if (removeTree(trash)) return "removed";
      this.#d.log(`left part of ${trash} for gc: it could not all be removed now`);
      return "refused";
    } catch (error) {
      this.#d.log(`could not remove ${folder.name}, gc removes it later: ${(error as Error).message}`);
      return "refused";
    }
  }

  /** Removes every dead `s-*` and `.trash-*` entry; never a live folder. Never throws. */
  gc(): string[] {
    try {
      const kept: string[] = [];
      const removed = gcSessionFolders(this.vmDir, this.live, this.#trashHex, kept);
      if (removed.length > 0) this.#d.log(`removed dead session folders: ${removed.join(" ")}`);
      for (const k of kept) this.#d.log(`gc left ${k}`);
      return removed;
    } catch (error) {
      this.#d.log(`session folder gc failed: ${(error as Error).message}`);
      return [];
    }
  }
}
