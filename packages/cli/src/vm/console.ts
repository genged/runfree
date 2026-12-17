// One VM boot's serial console (VM runtime spec VM-PX-9, VM-AG-4, VM-AG-8,
// SEC-9; plan WP1.4).
//
// Console bytes are hostile guest output. They are written as is to a file
// created new for this boot (never appended to an older boot's file), capped
// at 4 MiB; the rest is dropped. The boot proof is read from this boot's
// stream as it arrives, never from a file on disk, and only the first line
// that starts with `[init] ` counts: the agent initramfs prints it before any
// image file runs, so a later `[init] LOCKED` (printed by image code after a
// failed or skipped lock) is ignored. A guest reset, power-off or panic line
// ends the VM at once (handover N3): with `-no-reboot` QEMU exits by itself,
// but only after a long vhost-user teardown. A guest can print such a line
// on purpose; that only ends its own VM, which it can already do.
//
// A second boot ends it too: any `[init] ` line after the boot proof. On VZ
// (macOS) a guest reset reboots the VM in place (no -no-reboot; Mac spike
// M0), and a reset that prints no end line would otherwise go unseen. The
// initramfs prints `[init] ` only before the image runs, plus
// `[init] BOOT-FAILED <step>` just before its own reset; image code that
// prints such a line ends only its own VM. On QEMU (-no-reboot) a second
// boot never happens.

import fs from "node:fs";

import { CliError } from "../errors.ts";

export const CONSOLE_CAP_BYTES = 4 * 1024 * 1024;
export const CONSOLE_CAP_MARKER = "\n[host] console cap reached; rest dropped\n";
const INIT_PREFIX = "[init] ";
/** Longest line kept for the boot-proof check; a longer first `[init]` line is not a proof. */
const MAX_LINE_BYTES = 4096;
/** Bytes kept across chunks for the end-of-guest check. */
const END_TAIL_BYTES = 512;
const GUEST_END = /sysrq: Resetting|reboot: (?:Restarting system|Power down|System halted)|Kernel panic - not syncing/;

export type BootProof = "pending" | "locked" | "not-locked";

export type ConsoleFileDeps = Readonly<{
  /** Opens a new file for writing; fails if the path exists. */
  createNew(path: string): number;
  write(fd: number, data: Buffer): void;
  close(fd: number): void;
  /** Removes an older boot's file if present (no error when missing). */
  removeOld(path: string): void;
}>;

export const DEFAULT_CONSOLE_FILE_DEPS: ConsoleFileDeps = Object.freeze({
  createNew: (path: string) =>
    fs.openSync(path, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600),
  write: (fd: number, data: Buffer) => {
    let offset = 0;
    while (offset < data.length) offset += fs.writeSync(fd, data, offset);
  },
  close: (fd: number) => fs.closeSync(fd),
  removeOld: (path: string) => fs.rmSync(path, { force: true }),
});

export class BootConsole {
  readonly #deps: ConsoleFileDeps;
  #fd: number | undefined;
  #left = CONSOLE_CAP_BYTES;
  #line = "";
  #lineTooLong = false;
  #proof: BootProof = "pending";
  #proofLine: string | undefined;
  #tail = "";
  #ended = false;
  /** After the proof: the current line's first characters while they still spell `[init] `; undefined once they cannot. */
  #againHead: string | undefined;
  readonly #onGuestEnd: (line: string) => void;

  private constructor(fd: number, deps: ConsoleFileDeps, onGuestEnd: (line: string) => void) {
    this.#fd = fd;
    this.#deps = deps;
    this.#onGuestEnd = onGuestEnd;
  }

  /**
   * A new console file for one boot. An older boot's file at the same path is
   * removed first, then the file is created exclusively without following a
   * link, so no earlier content can ever be read as this boot's.
   */
  static create(path: string, onGuestEnd: (line: string) => void, deps: ConsoleFileDeps = DEFAULT_CONSOLE_FILE_DEPS): BootConsole {
    deps.removeOld(path);
    let fd: number;
    try {
      fd = deps.createNew(path);
    } catch (error) {
      throw new CliError(`could not create the VM console file ${path}: ${(error as Error).message}`);
    }
    return new BootConsole(fd, deps, onGuestEnd);
  }

  /** The boot proof so far: the first `[init]` line of this boot. */
  get proof(): BootProof {
    return this.#proof;
  }

  /** The first `[init]` line as received (for error messages), if any. */
  get proofLine(): string | undefined {
    return this.#proofLine;
  }

  get capReached(): boolean {
    return this.#left <= 0;
  }

  /** Feed raw console bytes. */
  push(chunk: Buffer): void {
    let afterProof = this.#proof === "pending" ? "" : chunk.toString("latin1");
    if (this.#left > 0 && this.#fd !== undefined) {
      const part = chunk.subarray(0, this.#left);
      this.#left -= part.length;
      this.#deps.write(this.#fd, part);
      if (this.#proof === "pending") {
        const text = chunk.toString("latin1");
        const used = this.#readProof(part.toString("latin1"));
        if (this.#proof !== "pending") afterProof = text.slice(used);
      }
      if (this.#left <= 0) this.#deps.write(this.#fd, Buffer.from(CONSOLE_CAP_MARKER, "latin1"));
    }
    // Watched past the cap too: a flood must not hide a reset, panic or second boot.
    if (!this.#ended) {
      this.#tail = (this.#tail + chunk.toString("latin1")).slice(-END_TAIL_BYTES);
      const match = GUEST_END.exec(this.#tail);
      if (match) {
        this.#ended = true;
        this.#onGuestEnd(match[0]);
      }
    }
    if (!this.#ended && afterProof !== "") this.#watchSecondBoot(afterProof);
  }

  close(): void {
    if (this.#fd === undefined) return;
    const fd = this.#fd;
    this.#fd = undefined;
    this.#deps.close(fd);
  }

  /** Reads the proof from `text`; returns how many characters of it were read (all, unless the proof line ended inside it). */
  #readProof(text: string): number {
    if (this.#proof !== "pending") return 0;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i] as string;
      if (ch === "\r") continue;
      if (ch === "\n") {
        const line = this.#line;
        const tooLong = this.#lineTooLong;
        this.#line = "";
        this.#lineTooLong = false;
        if (line.startsWith(INIT_PREFIX)) {
          this.#proofLine = line.slice(0, MAX_LINE_BYTES);
          this.#proof = !tooLong && line === `${INIT_PREFIX}LOCKED` ? "locked" : "not-locked";
          this.#againHead = "";
          return i + 1;
        }
        continue;
      }
      if (this.#line.length < MAX_LINE_BYTES) this.#line += ch;
      else this.#lineTooLong = true;
    }
    return text.length;
  }

  /** Ends the VM on a line that starts with `[init] ` after the proof (a second boot). */
  #watchSecondBoot(text: string): void {
    for (const ch of text) {
      if (ch === "\r") continue;
      if (ch === "\n") {
        this.#againHead = "";
        continue;
      }
      if (this.#againHead === undefined) continue;
      this.#againHead += ch;
      if (this.#againHead === INIT_PREFIX) {
        this.#ended = true;
        this.#onGuestEnd(`${INIT_PREFIX}(a second [init] line after the boot proof)`);
        return;
      }
      if (!INIT_PREFIX.startsWith(this.#againHead)) this.#againHead = undefined;
    }
  }
}
