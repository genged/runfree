// Bounded Claude transcript reader for `runfree resume` rows.
//
// A resume row names a Claude conversation id. Claude writes that
// conversation to `<CLAUDE_CONFIG_DIR>/projects/<cwd-dir>/<id>.jsonl` only
// after the first message, and `/clear` or `/resume` moves a tab to another
// id. So a row can name an id that has no saved conversation, and
// `claude --resume <id>` then fails. The same file carries the title Claude
// shows in its own `/resume` list (`custom-title`, else `ai-title`).
//
// The Claude home (`<stateDir>/claude`) is agent-writable: entries can be
// symlinks, FIFOs, hard links, huge files, or junk names. This reader runs
// on the host during `runfree resume` and `runfree sessions`; it never
// follows a link out of the walked tree, never blocks on a FIFO, and reads
// under fixed bounds. What it returns is agent-written: an existence verdict
// the agent could already change by deleting its own conversation, and a
// title the caller must sanitize and label as agent-reported.
import fs from "node:fs";
import path from "node:path";

import { entryResolvesInsideDirectory, verifiedDirectoryIdentity, type DirectoryIdentity } from "./recovery.ts";
import { isRecord } from "../strict-primitives.ts";

export const CLAUDE_TRANSCRIPT_LIMITS = {
  maxProjectDirs: 64,
  maxEntriesTotal: 16_384,
  maxTitleReads: 64,
  maxTailBytes: 262_144,
  deadlineMs: 2_000,
} as const;

const TRANSCRIPT_RE = /^([0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.jsonl$/i;

type TranscriptFile = Readonly<{ filePath: string; dir: string; dirIdentity: DirectoryIdentity }>;

// `complete: false` means some part of the tree could not be listed within
// the bounds, so a missing id proves nothing and the caller must not hide
// the row for it.
export type ClaudeTranscriptIndex = Readonly<{ complete: boolean; files: ReadonlyMap<string, TranscriptFile> }>;

function isMissing(error: unknown): boolean {
  return Boolean(error && typeof error === "object" && "code" in error && error.code === "ENOENT");
}

/** Lists `<stateDir>/claude/projects/*\/<uuid>.jsonl` names. Reads no file content. */
export function indexClaudeTranscripts(stateDir: string): ClaudeTranscriptIndex {
  const projectsDir = path.join(stateDir, "claude", "projects");
  try {
    fs.lstatSync(projectsDir);
  } catch (error) {
    // No projects folder: Claude never saved a conversation for this project.
    return { complete: isMissing(error), files: new Map() };
  }
  const projectsIdentity = verifiedDirectoryIdentity(stateDir, projectsDir);
  if (!projectsIdentity) return { complete: false, files: new Map() };

  const deadlineAt = Date.now() + CLAUDE_TRANSCRIPT_LIMITS.deadlineMs;
  const files = new Map<string, TranscriptFile>();
  let complete = true;
  let entries = 0;
  const subdirs: string[] = [];
  let projects: fs.Dir | undefined;
  try {
    projects = fs.opendirSync(projectsDir);
    while (true) {
      const entry = projects.readSync();
      if (!entry) break;
      entries += 1;
      if (entries > CLAUDE_TRANSCRIPT_LIMITS.maxEntriesTotal || Date.now() >= deadlineAt) {
        complete = false;
        break;
      }
      if (!entry.isDirectory()) continue;
      if (subdirs.length >= CLAUDE_TRANSCRIPT_LIMITS.maxProjectDirs) {
        complete = false;
        break;
      }
      subdirs.push(entry.name);
    }
  } catch {
    return { complete: false, files: new Map() };
  } finally {
    projects?.closeSync();
  }

  for (const name of subdirs.sort()) {
    if (!complete) break;
    const dir = path.join(projectsDir, name);
    const dirIdentity = verifiedDirectoryIdentity(stateDir, dir);
    if (!dirIdentity) {
      complete = false;
      break;
    }
    let directory: fs.Dir | undefined;
    try {
      directory = fs.opendirSync(dir);
      while (true) {
        const entry = directory.readSync();
        if (!entry) break;
        entries += 1;
        if (entries > CLAUDE_TRANSCRIPT_LIMITS.maxEntriesTotal || Date.now() >= deadlineAt) {
          complete = false;
          break;
        }
        const match = TRANSCRIPT_RE.exec(entry.name);
        if (!match?.[1] || !entry.isFile()) continue;
        const id = match[1].toLowerCase();
        if (!files.has(id)) files.set(id, { filePath: path.join(dir, entry.name), dir, dirIdentity });
      }
    } catch {
      complete = false;
    } finally {
      directory?.closeSync();
    }
  }
  return { complete, files };
}

// Test-only seam: runs between the open (fd pinned, proved a regular file
// with one link) and the containment re-check, so a test can prove the
// re-check rejects a directory swapped under an open file.
let afterOpenForTest: (() => void) | undefined;
export function setClaudeTranscriptAfterOpenHookForTest(hook: (() => void) | undefined): void {
  afterOpenForTest = hook;
}

/**
 * The newest title in the last `maxTailBytes` of the transcript: a
 * `custom-title` (`/rename`) wins over an `ai-title`. Raw agent text;
 * the caller sanitizes it.
 */
export function readClaudeTranscriptTitle(file: TranscriptFile): string | undefined {
  let fd: number | undefined;
  try {
    // O_NONBLOCK: a FIFO planted by the agent must not stall the listing.
    fd = fs.openSync(file.filePath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1) return undefined;
    afterOpenForTest?.();
    if (!entryResolvesInsideDirectory(file.dir, file.filePath, file.dirIdentity, stat)) return undefined;
    const want = Math.min(stat.size, CLAUDE_TRANSCRIPT_LIMITS.maxTailBytes);
    if (want <= 0) return undefined;
    const offset = stat.size - want;
    const buffer = Buffer.alloc(want);
    let total = 0;
    while (total < want) {
      const read = fs.readSync(fd, buffer, total, want - total, offset + total);
      if (read === 0) break;
      total += read;
    }
    const rawLines = buffer.subarray(0, total).toString("utf8").split("\n");
    // A tail that starts mid-file starts mid-line: drop that partial line.
    const lines = offset > 0 ? rawLines.slice(1) : rawLines;
    let customTitle: string | undefined;
    let aiTitle: string | undefined;
    for (const line of lines) {
      if (!line.includes("-title\"")) continue;
      let value: unknown;
      try {
        value = JSON.parse(line);
      } catch {
        continue;
      }
      if (!isRecord(value)) continue;
      if (value.type === "custom-title" && typeof value.customTitle === "string") customTitle = value.customTitle;
      if (value.type === "ai-title" && typeof value.aiTitle === "string") aiTitle = value.aiTitle;
    }
    const title = (customTitle ?? aiTitle)?.trim();
    return title ? title : undefined;
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}
