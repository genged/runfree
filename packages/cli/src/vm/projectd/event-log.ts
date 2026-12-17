// The proxy event log (VM runtime spec VM-PX-8, VM-PX-9; plan WP2.4).
//
//   proxy VM console (QEMU stdout) ─┬─▶ BootConsole: this boot's file, capped at 4 MiB (VM-PX-9)
//                                   └─▶ ProxyEventLog: lines that start with "[proxy] ",
//                                       prefix cut, stamped with host receive time,
//                                       vm/proxy-events.log(.1), two files of 8 MiB
//
// Console bytes are guest output. Lines are joined across reads and split on
// newlines; a line longer than the event limit is cut and the rest of it is
// dropped up to its newline, so a guest cannot grow host memory. C0 control
// bytes (escape sequences) are replaced, so a reader that prints a line
// cannot be driven by it. Kernel and init lines stay console-only. The log
// outlives each boot: it is the history `logs` reads; the console is not.

import fs from "node:fs";

import { PROXY_EVENT_LINE_PREFIX, PROXY_EVENT_MAX_LINE_BYTES } from "@runfree/runtime-contracts/vm-control";

import { type LogClock, RotatingLog } from "./log.ts";

export const EVENT_LOG_CAP_BYTES = 8 * 1024 * 1024;
/** A stamped line: the event, cut marker and stamp fit. */
const EVENT_LINE_MAX = PROXY_EVENT_MAX_LINE_BYTES + 64;
/** Bytes kept of one unfinished console line before it is cut. */
const PENDING_MAX = PROXY_EVENT_LINE_PREFIX.length + PROXY_EVENT_MAX_LINE_BYTES;

// C0 controls except tab, DEL, and C1 controls (8-bit CSI and friends).
const CONTROL = /[\u0000-\u0008\u000a-\u001f\u007f-\u009f]/g;

export class ProxyEventLog {
  readonly file: string;
  readonly #log: RotatingLog;
  #pending = "";
  #dropping = false;

  constructor(file: string, options: Readonly<{ cap?: number; clock?: LogClock }> = {}) {
    this.file = file;
    this.#log = new RotatingLog(file, { cap: options.cap ?? EVENT_LOG_CAP_BYTES, lineMax: EVENT_LINE_MAX, ...(options.clock ? { clock: options.clock } : {}) });
  }

  /** Raw console bytes of the current boot. */
  push(chunk: Buffer): void {
    let text = this.#pending + chunk.toString("latin1");
    for (let nl = text.indexOf("\n"); nl >= 0; nl = text.indexOf("\n")) {
      const line = text.slice(0, nl);
      text = text.slice(nl + 1);
      if (this.#dropping) this.#dropping = false;
      else this.#line(line);
    }
    if (this.#dropping) {
      this.#pending = "";
      return;
    }
    if (text.length > PENDING_MAX) {
      this.#line(`${text.slice(0, PENDING_MAX)} [line cut]`);
      this.#dropping = true;
      text = "";
    }
    this.#pending = text;
  }

  /** A boot ended: its unfinished line, if any, is written as is. */
  endBoot(): void {
    if (!this.#dropping && this.#pending !== "") this.#line(this.#pending);
    this.#pending = "";
    this.#dropping = false;
  }

  /** A host note in the log's own stream (boots, restarts), marked as such. */
  note(text: string): void {
    this.#log.write(`[host] ${text.replace(CONTROL, "?")}`);
  }

  close(): void {
    this.endBoot();
    this.#log.close();
  }

  #line(raw: string): void {
    const line = raw.replace(/\r$/, "");
    if (!line.startsWith(PROXY_EVENT_LINE_PREFIX)) return;
    // latin1 keeps every byte; UTF-8 text is restored for the reader.
    const event = Buffer.from(line.slice(PROXY_EVENT_LINE_PREFIX.length), "latin1").toString("utf8").replace(CONTROL, "?");
    this.#log.write(event);
  }
}

export type EventLogQuery = Readonly<{
  /** Last N lines (after `since` and `match`). */
  tail?: number;
  /** Only lines stamped at or after this time (ISO 8601). */
  since?: string;
  /** Only lines containing this text. */
  match?: string;
}>;

export const EVENT_LOG_QUERY_MAX_LINES = 5_000;

/** The file's text (its last cap bytes); `whole` false when its head was cut; `present` false when there is no file. */
function readCappedFile(file: string): Readonly<{ text: string; whole: boolean; present: boolean }> {
  let fd: number | undefined;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) return { text: "", whole: false, present: true };
    const size = Math.min(stat.size, EVENT_LOG_CAP_BYTES + EVENT_LINE_MAX * 2);
    const buffer = Buffer.alloc(size);
    const read = fs.readSync(fd, buffer, 0, size, Math.max(0, stat.size - size));
    return { text: buffer.subarray(0, read).toString("utf8"), whole: size === stat.size && read === size, present: true };
  } catch (error) {
    return { text: "", whole: (error as NodeJS.ErrnoException).code === "ENOENT", present: false };
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function readCapped(file: string): string {
  return readCappedFile(file).text;
}

/**
 * `readEventLog`, plus whether the answer is every line the query names
 * (plan WP6.5 review M2). It is not when lines were cut by the line bound or
 * the read cap, or when the log has rotated (`.1` exists) and its oldest
 * retained line is after `since`: an earlier `.1` that held lines from after
 * `since` may have been dropped. A log that never rotated holds every line
 * it was ever given.
 */
export function readEventLogResult(file: string, query: EventLogQuery = {}): Readonly<{ lines: string[]; complete: boolean }> {
  const older = readCappedFile(`${file}.1`);
  const current = readCappedFile(file);
  const all = [older.text, current.text].flatMap((text) => text.split("\n")).filter((line) => line !== "");
  const lines = readEventLog(file, query);
  let complete = older.whole && current.whole;
  const since = query.since === undefined ? undefined : Date.parse(query.since);
  if (older.present && since !== undefined) {
    const oldest = all[0] === undefined ? Number.NaN : Date.parse(all[0].slice(0, all[0].indexOf(" ")));
    if (!(oldest <= since)) complete = false;
  }
  if (lines.length >= Math.min(query.tail ?? EVENT_LOG_QUERY_MAX_LINES, EVENT_LOG_QUERY_MAX_LINES) && query.tail === undefined) complete = false;
  return { lines, complete };
}

/** Reads both files, oldest first, filtered; at most `EVENT_LOG_QUERY_MAX_LINES` lines. */
export function readEventLog(file: string, query: EventLogQuery = {}): string[] {
  const since = query.since === undefined ? undefined : Date.parse(query.since);
  let lines = [readCapped(`${file}.1`), readCapped(file)].flatMap((text) => text.split("\n")).filter((line) => line !== "");
  if (since !== undefined && Number.isFinite(since)) lines = lines.filter((line) => Date.parse(line.slice(0, line.indexOf(" "))) >= since);
  if (query.match !== undefined) lines = lines.filter((line) => line.includes(query.match as string));
  const tail = Math.min(query.tail ?? EVENT_LOG_QUERY_MAX_LINES, EVENT_LOG_QUERY_MAX_LINES);
  return lines.slice(-tail);
}
