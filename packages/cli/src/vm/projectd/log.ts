// projectd.log, capped and rotated (VM runtime spec VM-PD-9): like the event
// log, two files of at most `cap` bytes each. When a line would take the
// current file over the cap, it becomes `projectd.log.1` (replacing the old
// one) and a fresh file starts. Lines are cut at `PROJECTD_LOG_LINE_MAX`, so
// one huge message cannot defeat the cap. Opened without following links.

import fs from "node:fs";

export const PROJECTD_LOG_CAP_BYTES = 8 * 1024 * 1024;
export const PROJECTD_LOG_LINE_MAX = 4096;

export type LogClock = Readonly<{ now(): Date }>;

export class RotatingLog {
  readonly file: string;
  readonly cap: number;
  readonly lineMax: number;
  readonly #clock: LogClock;
  #fd: number | undefined;
  #size = 0;

  constructor(file: string, options: Readonly<{ cap?: number; clock?: LogClock; lineMax?: number }> = {}) {
    this.file = file;
    this.cap = options.cap ?? PROJECTD_LOG_CAP_BYTES;
    this.lineMax = options.lineMax ?? PROJECTD_LOG_LINE_MAX;
    this.#clock = options.clock ?? { now: () => new Date() };
    this.#open();
  }

  #open(): void {
    const fd = fs.openSync(this.file, fs.constants.O_WRONLY | fs.constants.O_APPEND | fs.constants.O_CREAT | fs.constants.O_NOFOLLOW, 0o600);
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      fs.closeSync(fd);
      throw new Error(`${this.file} is not a regular file`);
    }
    this.#fd = fd;
    this.#size = stat.size;
  }

  /** One line, time-stamped. Never throws: a log failure must not stop the daemon. */
  write(message: string): void {
    if (this.#fd === undefined) return;
    const flat = message.replace(/\r?\n$/, "").replace(/[\r\n]/g, "\\n");
    const cut = flat.length > this.lineMax ? `${flat.slice(0, this.lineMax)}…[cut]` : flat;
    const line = Buffer.from(`${this.#clock.now().toISOString()} ${cut}\n`);
    try {
      if (this.#size > 0 && this.#size + line.length > this.cap) this.#rotate();
      fs.writeSync(this.#fd, line);
      this.#size += line.length;
    } catch {
      // Disk full or the file vanished: drop the line.
    }
  }

  #rotate(): void {
    if (this.#fd !== undefined) fs.closeSync(this.#fd);
    this.#fd = undefined;
    fs.renameSync(this.file, `${this.file}.1`);
    this.#open();
  }

  close(): void {
    if (this.#fd !== undefined) fs.closeSync(this.#fd);
    this.#fd = undefined;
  }
}
