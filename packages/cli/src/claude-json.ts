// Claude Code's `~/.claude.json` for one project (security rules FILE-1,
// FILE-3; VM runtime spec VM-AG-5a).
//
//   <state>/claude-json/          0700, Runfree-owned, holds only the file
//     claude.json                 0600, the agent's read-write ~/.claude.json
//   <state>/claude-json-refused/  entries Runfree moved aside (never read again;
//                                 removed on the next launch or by destroy)
//
// Docker binds the file; the VM shares the folder and the guest binds the
// file into place, so the agent's writes persist on both backends. In the VM,
// guest root can put anything in the folder (a link, a hard link, a FIFO,
// other names), and a live session can do it while the host reads. So every
// host access goes through one descriptor opened without following a link and
// without blocking, checked by `fstat` (regular, one link, bounded) before a
// byte is read or written. The folder itself is the share root (guest root
// cannot replace it) and sits in the host-only state folder.
//
// Reclaim: `ensureClaudeJson` runs before every launch. A refused file and
// any other name in the folder are moved aside by `rename` (which never
// follows a link), and a fresh `{}` takes the file's place.
//
// The moved-aside entries (Phase 7.1 L1): the next launch removes them,
// before it moves new ones, at most a budget per launch (entries and time).
// Each is one name in `claude-json-refused/`, a host-only folder: `lstat`,
// then `unlink` of a non-folder (a link goes as itself, never followed) or
// `rmdir` of an empty folder. A non-empty folder is never walked here: a
// live VM session's virtiofsd may still hold a handle inside it (it was in
// the share) and could swap a subfolder for a link mid-walk (FILE-3). It is
// left for `runfree destroy`, which removes the whole folder by budgeted
// walk once no VM helper of the project lives (vm-lifecycle.ts).
//
// Migration from `<state>/claude.json` (before this folder existed), in this
// order, each step safe to repeat after a crash:
//   1. the folder exists (one mkdir, link-refusing)
//   2. the new file absent: the legacy bytes (same checks) land in a
//      temporary file in the folder, renamed into place
//   3. the legacy file goes: unlinked when the new file holds the same bytes,
//      else moved aside (it never overwrites the new file)

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { ensureSafeProjectDir, safeReplaceProjectFile } from "./safe-fs.ts";

export const CLAUDE_JSON_DIR = "claude-json";
export const CLAUDE_JSON_NAME = "claude.json";
/** `<state>/claude-json/claude.json`, relative to the state folder. */
export const CLAUDE_JSON_SUBPATH = `${CLAUDE_JSON_DIR}/${CLAUDE_JSON_NAME}`;
/** Where the file lived before (directly in the state folder). */
export const LEGACY_CLAUDE_JSON_NAME = "claude.json";
export const CLAUDE_JSON_ASIDE_DIR = "claude-json-refused";
export const CLAUDE_JSON_MAX_BYTES = 16 * 1024 * 1024;
const FILE_MODE = 0o600;
/** Names moved aside per launch; the rest go on the next one. */
const ASIDE_BUDGET = 256;
/** Moved-aside entries one launch removes, and its time limit (LIFE-12); the rest go on the next one. */
const ASIDE_RECLAIM_BUDGET = Object.freeze({ maxEntries: 512, maxMs: 2_000 });
const EMPTY = "{}\n";

export function claudeJsonPath(stateDir: string): string {
  return path.join(stateDir, CLAUDE_JSON_DIR, CLAUDE_JSON_NAME);
}

export class UnsafeClaudeJsonError extends Error {
  constructor(filePath: string, detail: string) {
    super(`refusing to use ${filePath}: ${detail}; the next \`runfree\` launch moves it aside and starts a fresh one`);
    this.name = "UnsafeClaudeJsonError";
  }
}

function errorCode(error: unknown): string | undefined {
  return error && typeof error === "object" && "code" in error ? String((error as { code: unknown }).code) : undefined;
}

function kind(stat: fs.Stats): string {
  if (stat.isFile()) return stat.nlink !== 1 ? `a hard link (links=${stat.nlink})` : `${stat.size} bytes, over the ${CLAUDE_JSON_MAX_BYTES}-byte limit`;
  if (stat.isDirectory()) return "a folder";
  if (stat.isFIFO()) return "a FIFO";
  if (stat.isSocket()) return "a socket";
  return "a special file";
}

/**
 * One descriptor on `filePath`, never through a link and never blocking (a
 * FIFO opens at once and is refused); `undefined` when it does not exist.
 */
function openChecked(filePath: string, access: number): { fd: number; stat: fs.Stats } | undefined {
  let fd: number;
  try {
    fd = fs.openSync(filePath, access | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  } catch (error) {
    const code = errorCode(error);
    if (code === "ENOENT") return undefined;
    // O_NOFOLLOW on a link: ELOOP. A FIFO opened for writing with no reader: ENXIO.
    if (code === "ELOOP") throw new UnsafeClaudeJsonError(filePath, "it is a symbolic link");
    if (code === "ENXIO" || code === "EISDIR") throw new UnsafeClaudeJsonError(filePath, "it is not a regular file");
    throw error;
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > CLAUDE_JSON_MAX_BYTES) throw new UnsafeClaudeJsonError(filePath, `it is ${kind(stat)}`);
    return { fd, stat };
  } catch (error) {
    fs.closeSync(fd);
    throw error;
  }
}

/** Reads the whole file through `fd`, never more than the limit. */
function readFd(fd: number, filePath: string): string {
  const chunks: Buffer[] = [];
  let total = 0;
  const chunk = Buffer.alloc(64 * 1024);
  for (;;) {
    const n = fs.readSync(fd, chunk, 0, chunk.length, total);
    if (n === 0) break;
    total += n;
    if (total > CLAUDE_JSON_MAX_BYTES) throw new UnsafeClaudeJsonError(filePath, `it grew over the ${CLAUDE_JSON_MAX_BYTES}-byte limit`);
    chunks.push(Buffer.from(chunk.subarray(0, n)));
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** The file's text, or `undefined` when it is missing. Throws `UnsafeClaudeJsonError` for anything but a bounded single-link regular file. */
export function readClaudeJson(filePath: string): string | undefined {
  const opened = openChecked(filePath, fs.constants.O_RDONLY);
  if (opened === undefined) return undefined;
  try {
    return readFd(opened.fd, filePath);
  } finally {
    fs.closeSync(opened.fd);
  }
}

/**
 * Read, change and write back through one descriptor, in place: a Docker
 * session's file bind keeps seeing the same inode. `update` returns
 * `undefined` to leave the file as it is. A missing file is left missing.
 */
export function updateClaudeJson(filePath: string, update: (current: string) => string | undefined): "updated" | "unchanged" | "missing" {
  const opened = openChecked(filePath, fs.constants.O_RDWR);
  if (opened === undefined) return "missing";
  try {
    const current = readFd(opened.fd, filePath);
    const next = update(current);
    if (next === undefined || next === current) return "unchanged";
    const bytes = Buffer.from(next);
    if (bytes.length > CLAUDE_JSON_MAX_BYTES) throw new UnsafeClaudeJsonError(filePath, `the new contents are over the ${CLAUDE_JSON_MAX_BYTES}-byte limit`);
    fs.ftruncateSync(opened.fd, 0);
    fs.writeSync(opened.fd, bytes, 0, bytes.length, 0);
    fs.fsyncSync(opened.fd);
    return "updated";
  } finally {
    fs.closeSync(opened.fd);
  }
}

/** Moves one entry of `dir` aside by `rename` (a link moves as a link; nothing is followed or opened). */
function moveAside(stateDir: string, dir: string, name: string): string {
  const aside = path.join(stateDir, CLAUDE_JSON_ASIDE_DIR);
  ensureSafeProjectDir(stateDir, aside, 0o700);
  const to = path.join(aside, `${Date.now()}-${crypto.randomBytes(6).toString("hex")}`);
  fs.renameSync(path.join(dir, name), to);
  return to;
}

/**
 * Removes what earlier launches moved aside (L1): non-folders and empty
 * folders, one name at a time, never following a link and never walking
 * into a folder. Never throws: whatever is left goes on the next launch, or
 * with `runfree destroy`.
 */
export function reclaimClaudeJsonAside(stateDir: string, log: (line: string) => void, budget = ASIDE_RECLAIM_BUDGET, now: () => number = Date.now): void {
  const aside = path.join(stateDir, CLAUDE_JSON_ASIDE_DIR);
  let st: fs.Stats | undefined;
  try {
    st = fs.lstatSync(aside, { throwIfNoEntry: false });
  } catch (error) {
    log(`could not read ${aside}: ${(error as Error).message}`);
    return;
  }
  if (st === undefined) return;
  if (!st.isDirectory()) {
    log(`${aside} is not a folder; left for \`runfree destroy\``);
    return;
  }
  const end = now() + budget.maxMs;
  let removed = 0;
  let keptFolders = 0;
  let listing: fs.Dir;
  try {
    listing = fs.opendirSync(aside);
  } catch (error) {
    log(`could not list ${aside}: ${(error as Error).message}`);
    return;
  }
  try {
    for (let seen = 0, e = listing.readSync(); e !== null && seen < budget.maxEntries && now() <= end; seen += 1, e = listing.readSync()) {
      const entry = path.join(aside, e.name);
      try {
        const est = fs.lstatSync(entry, { throwIfNoEntry: false });
        if (est === undefined) continue;
        if (!est.isDirectory()) fs.unlinkSync(entry);
        else fs.rmdirSync(entry);
        removed += 1;
      } catch (error) {
        const code = (error as NodeJS.ErrnoException).code;
        if (code === "ENOTEMPTY" || code === "EEXIST") keptFolders += 1;
      }
    }
  } finally {
    listing.closeSync();
  }
  if (removed > 0) log(`removed ${removed} moved-aside entries from ${aside}`);
  if (keptFolders > 0) log(`kept ${keptFolders} moved-aside folder(s) in ${aside}: \`runfree destroy\` removes them`);
}

/** Creates the file with `{}` (never through a link, never over an existing name). */
function createEmpty(filePath: string): void {
  let fd: number;
  try {
    fd = fs.openSync(filePath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, FILE_MODE);
  } catch (error) {
    // Made meanwhile (a live session writing it): checked on the next launch.
    if (errorCode(error) === "EEXIST") return;
    throw error;
  }
  try {
    fs.writeSync(fd, EMPTY);
    fs.fchmodSync(fd, FILE_MODE);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function migrateLegacy(stateDir: string, filePath: string, log: (line: string) => void): void {
  const legacy = path.join(stateDir, LEGACY_CLAUDE_JSON_NAME);
  let legacyText: string | undefined;
  try {
    legacyText = readClaudeJson(legacy);
  } catch (error) {
    if (!(error instanceof UnsafeClaudeJsonError)) throw error;
    const to = moveAside(stateDir, stateDir, LEGACY_CLAUDE_JSON_NAME);
    log(`moved the old ${legacy} aside to ${to}: ${error.message}`);
    return;
  }
  if (legacyText === undefined) return;
  let current: string | undefined;
  try {
    current = readClaudeJson(filePath);
  } catch (error) {
    if (!(error instanceof UnsafeClaudeJsonError)) throw error;
    // The new file is reclaimed below; keep the legacy one until then.
    return;
  }
  if (current === undefined) {
    safeReplaceProjectFile(stateDir, filePath, legacyText, FILE_MODE);
    current = legacyText;
  }
  if (current === legacyText) {
    fs.unlinkSync(legacy);
    return;
  }
  const to = moveAside(stateDir, stateDir, LEGACY_CLAUDE_JSON_NAME);
  log(`kept ${filePath}; the old ${legacy} held other contents and was moved to ${to}`);
}

/**
 * Before every launch, on both backends: the folder, the migration, then the
 * file checked (or made) and every other name moved aside. Throws only when
 * the state folder itself is unsafe (host-side tampering, not the agent).
 */
export function ensureClaudeJson(stateDir: string, log: (line: string) => void): void {
  const filePath = claudeJsonPath(stateDir);
  const dir = path.dirname(filePath);
  ensureSafeProjectDir(stateDir, dir, 0o700);
  fs.chmodSync(dir, 0o700);
  reclaimClaudeJsonAside(stateDir, log);
  migrateLegacy(stateDir, filePath, log);

  let opened: ReturnType<typeof openChecked>;
  try {
    opened = openChecked(filePath, fs.constants.O_RDONLY);
  } catch (error) {
    if (!(error instanceof UnsafeClaudeJsonError)) throw error;
    const to = moveAside(stateDir, dir, CLAUDE_JSON_NAME);
    log(`moved ${filePath} aside to ${to} and started a fresh one: ${error.message}`);
    opened = undefined;
  }
  if (opened === undefined) {
    createEmpty(filePath);
  } else {
    try {
      if ((opened.stat.mode & 0o777) !== FILE_MODE) fs.fchmodSync(opened.fd, FILE_MODE);
    } finally {
      fs.closeSync(opened.fd);
    }
  }

  // Only the file belongs here (VM-AG-5a: projectd refuses a folder holding anything else).
  const extra: string[] = [];
  const listing = fs.opendirSync(dir);
  try {
    for (let e = listing.readSync(); e !== null && extra.length < ASIDE_BUDGET; e = listing.readSync()) {
      if (e.name !== CLAUDE_JSON_NAME) extra.push(e.name);
    }
  } finally {
    listing.closeSync();
  }
  for (const name of extra) {
    const to = moveAside(stateDir, dir, name);
    log(`moved ${JSON.stringify(name.slice(0, 64))} out of ${dir} to ${to}: only ${CLAUDE_JSON_NAME} belongs there`);
  }
}
