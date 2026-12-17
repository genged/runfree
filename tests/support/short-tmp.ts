import fs from "node:fs";
import os from "node:os";
import path from "node:path";

// macOS puts $TMPDIR under /var/folders/<2>/<30>/T/, which leaves too few of
// the 103 `sun_path` bytes for the VM socket paths (VM-PD-1a refuses). Tests
// that bind unix sockets under a temp folder make it here instead: under a
// long $TMPDIR on any platform, /tmp (on macOS its real path, /private/tmp).
const SHORT_ROOT_MAX = 20;

/** A short, real (symlink-free) folder for temp dirs that hold unix sockets. */
export function shortTmpRoot(): string {
  const tmp = fs.realpathSync(os.tmpdir());
  if (Buffer.byteLength(tmp) > SHORT_ROOT_MAX) return fs.realpathSync("/tmp");
  return tmp;
}

/** `fs.mkdtempSync` under `shortTmpRoot()`; returns the real path. */
export function mkShortTmp(prefix: string): string {
  return fs.realpathSync(fs.mkdtempSync(path.join(shortTmpRoot(), prefix)));
}
