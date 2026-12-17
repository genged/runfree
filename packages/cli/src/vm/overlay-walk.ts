// Walks of the agent-writable dependency overlay folders (VM runtime spec
// VM-AG-5b, FILE-3, LIFE-12; plan WP6.4).
//
//   <state>/vm-volumes/<volume name>/...   agent-writable: the guest holds it
//                                          read-write through virtiofsd
//
// Guest root can put anything there: links to host files, fifos, sockets,
// millions of names, deep trees. Host code that walks it:
//
//   measureTree   `runfree resources`: lstat only, never opens or follows an
//                 entry; a special file (fifo, socket, device) refuses the
//                 measurement; entry and time budgets
//   removeTree    `runfree destroy`: post-order unlink and rmdir by name; a
//                 link is removed as itself, a special file is removed as a
//                 name and never opened; a folder of this user the guest
//                 closed (`chmod 0`, Go's 0555 module cache) is opened to
//                 0700 first; an entry that will not go is skipped, so it
//                 cannot stop the run; entry and time budgets. What is left
//                 is reported, and the next `runfree destroy` goes on
//
// Both walks are iterative (no recursion depth limit to hit), read a folder
// a few names at a time (one folder of millions of names is never held whole)
// and check the budgets per entry. Neither follows a link: a folder is
// entered only after `lstat` says it is a folder. `lstat` then `opendir` (or
// `chmod`) by path is not atomic, so a writer that swaps a folder for a link
// between the two could point the walk elsewhere. The control is that the
// removal runs only once no VM helper of the project lives (vm-lifecycle.ts);
// a measurement only reads sizes for the user's own terminal. Every reason
// these walks return is printable: guest-chosen names are escaped.

import fs from "node:fs";
import path from "node:path";

export type TreeBudget = Readonly<{
  /** Most entries (files, links, folders) one walk visits. */
  maxEntries: number;
  /** Wall-clock limit of one walk (LIFE-12). */
  maxMs: number;
}>;

/** `resources`: a measurement is a report; keep it quick. */
export const MEASURE_BUDGET: TreeBudget = Object.freeze({ maxEntries: 200_000, maxMs: 10_000 });
/** `destroy`: one run removes at most this much; the next run goes on. */
export const REMOVE_BUDGET: TreeBudget = Object.freeze({ maxEntries: 1_000_000, maxMs: 120_000 });

/** Names read from one folder before the walk goes deeper or checks a budget again. */
const CHUNK = 256;

export type TreeDir = Readonly<{ read(): string | null; close(): void }>;

export type TreeFs = Readonly<{
  lstat(file: string): fs.Stats | undefined;
  /** A folder's names, read a few at a time. */
  opendir(dir: string): TreeDir;
  unlink(file: string): void;
  rmdir(dir: string): void;
  chmod(dir: string, mode: number): void;
}>;

export const DEFAULT_TREE_FS: TreeFs = Object.freeze({
  lstat: (file: string) => fs.lstatSync(file, { throwIfNoEntry: false }),
  opendir: (dir: string): TreeDir => {
    const handle = fs.opendirSync(dir);
    return { read: () => handle.readSync()?.name ?? null, close: () => handle.closeSync() };
  },
  unlink: (file: string) => fs.unlinkSync(file),
  rmdir: (dir: string) => fs.rmdirSync(dir),
  chmod: (dir: string, mode: number) => fs.chmodSync(dir, mode),
});

export type TreeWalkDeps = Readonly<{ fs: TreeFs; now(): number; uid?: number }>;
export const DEFAULT_TREE_WALK_DEPS: TreeWalkDeps = Object.freeze({ fs: DEFAULT_TREE_FS, now: () => Date.now() });

export type TreeMeasure =
  | Readonly<{ kind: "measured"; bytes: number; entries: number }>
  /** `reason` names why the walk stopped; the counts are what it saw before. */
  | Readonly<{ kind: "refused"; reason: string; bytes: number; entries: number }>;

function isSpecial(st: fs.Stats): boolean {
  return st.isFIFO() || st.isSocket() || st.isCharacterDevice() || st.isBlockDevice();
}

/** A path inside the tree for a terminal: C0 and C1 controls escaped, length capped. */
export function shownPath(root: string, file: string): string {
  const rel = path.relative(root, file) || ".";
  const cut = rel.length > 120 ? `${rel.slice(0, 120)}…` : rel;
  return JSON.stringify(cut).replace(/[\u007f-\u009f]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

function errorCode(error: unknown): string {
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" && /^[A-Z0-9_]{1,32}$/.test(code) ? code : "error";
}

/** Up to CHUNK names of `dir` not in `skip`. */
function readChunk(dir: string, deps: TreeWalkDeps, skip?: Readonly<{ has(file: string): boolean }>): string[] {
  const names: string[] = [];
  const handle = deps.fs.opendir(dir);
  try {
    for (let name = handle.read(); name !== null && names.length < CHUNK; name = handle.read()) {
      const child = path.join(dir, name);
      if (!skip?.has(child)) names.push(child);
    }
  } finally {
    handle.close();
  }
  return names;
}

/**
 * The bytes and entries under `root` (a real folder). Never opens a file and
 * never enters a link. A special file, a root that is not a folder, or a
 * spent budget refuses the measurement.
 */
export function measureTree(root: string, budget: TreeBudget = MEASURE_BUDGET, deps: TreeWalkDeps = DEFAULT_TREE_WALK_DEPS): TreeMeasure {
  const start = deps.now();
  let bytes = 0;
  let entries = 0;
  const refused = (reason: string): TreeMeasure => Object.freeze({ kind: "refused", reason, bytes, entries });
  const top = deps.fs.lstat(root);
  if (top === undefined) return Object.freeze({ kind: "measured", bytes: 0, entries: 0 });
  if (!top.isDirectory()) return refused("it is not a folder");
  const folders = [root];
  while (folders.length > 0) {
    const dir = folders.pop() as string;
    let handle: TreeDir;
    try {
      handle = deps.fs.opendir(dir);
    } catch (error) {
      return refused(`cannot list ${shownPath(root, dir)}: ${errorCode(error)}`);
    }
    try {
      for (let name = handle.read(); name !== null; name = handle.read()) {
        entries += 1;
        if (entries > budget.maxEntries) return refused(`it holds over ${budget.maxEntries} entries`);
        if (deps.now() - start > budget.maxMs) return refused(`measuring took over ${budget.maxMs / 1000} s`);
        const file = path.join(dir, name);
        const st = deps.fs.lstat(file);
        if (st === undefined) continue;
        if (isSpecial(st)) return refused(`it holds a special file ${shownPath(root, file)}`);
        if (st.isDirectory()) folders.push(file);
        else if (st.isFile()) bytes += st.size;
        // A link counts as an entry; its target is never read.
      }
    } catch (error) {
      return refused(`cannot list ${shownPath(root, dir)}: ${errorCode(error)}`);
    } finally {
      handle.close();
    }
  }
  return Object.freeze({ kind: "measured", bytes, entries });
}

export type TreeRemoval =
  | Readonly<{ kind: "removed"; entries: number }>
  /** Stopped at a budget, or some entries would not go; `root` (or part of it) is left. */
  | Readonly<{ kind: "partial"; reason: string; entries: number }>;

/**
 * Removes `root` and everything under it, deepest first, a chunk of names at
 * a time (session-folder.ts `removeTree`, with time and printable reasons).
 * Each entry goes by one `unlink` or `rmdir` of its name: a link is removed
 * as itself (its target is untouched), a special file is never opened. A
 * folder of this user without full owner access is made 0700 before it is
 * read (the caller proved no VM helper lives). An entry that will not go is
 * recorded and skipped, so it never stops the run. A root that is a link or
 * a file is removed as that one name.
 */
export function removeTree(root: string, budget: TreeBudget = REMOVE_BUDGET, deps: TreeWalkDeps = DEFAULT_TREE_WALK_DEPS): TreeRemoval {
  const start = deps.now();
  const uid = deps.uid ?? process.getuid?.();
  let entries = 0;
  /** Entries that would not go, with the first reason; skipped from then on. */
  const stuck = new Map<string, string>();
  const stick = (file: string, error: unknown): void => {
    if (!stuck.has(file)) stuck.set(file, `${errorCode(error)} at ${shownPath(path.dirname(root), file)}`);
  };
  const stack: string[] = [root];
  while (stack.length > 0) {
    if (entries >= budget.maxEntries) return Object.freeze({ kind: "partial", reason: `over ${budget.maxEntries} entries in one run`, entries });
    if (deps.now() - start > budget.maxMs) return Object.freeze({ kind: "partial", reason: `over ${budget.maxMs / 1000} s in one run`, entries });
    const p = stack[stack.length - 1] as string;
    const st = deps.fs.lstat(p);
    if (st === undefined) {
      stack.pop();
      continue;
    }
    if (!st.isDirectory()) {
      stack.pop();
      entries += 1;
      try {
        deps.fs.unlink(p);
      } catch (error) {
        stick(p, error);
      }
      continue;
    }
    let names: string[];
    try {
      if (st.uid === uid && (st.mode & 0o700) !== 0o700) deps.fs.chmod(p, 0o700);
      names = readChunk(p, deps, stuck);
    } catch (error) {
      stick(p, error);
      stack.pop();
      continue;
    }
    if (names.length > 0) {
      stack.push(...names);
      continue;
    }
    stack.pop();
    entries += 1;
    try {
      deps.fs.rmdir(p);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") stick(p, error);
    }
  }
  if (stuck.size === 0) return Object.freeze({ kind: "removed", entries });
  // The folders above a stuck entry stay too (ENOTEMPTY); name the deepest cause.
  const causes = [...stuck.values()].filter((reason) => !reason.startsWith("ENOTEMPTY"));
  const first = causes[0] ?? [...stuck.values()][0] as string;
  return Object.freeze({ kind: "partial", reason: `${causes.length || stuck.size} entr${(causes.length || stuck.size) === 1 ? "y" : "ies"} would not go (first: ${first})`, entries });
}
