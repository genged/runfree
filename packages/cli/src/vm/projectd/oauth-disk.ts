// The proxy VM's OAuth disk (VM runtime spec VM-PX-7; plan WP2.4).
//
//   <state>/proxy-oauth.ext4    16 MiB, made empty by the host (mkfs.ext4;
//                                on macOS, which has none, the bytes of the
//                                verified `oauth-blank.ext4` part), attached
//                                read-write with serial `rf-oauth`; only the
//                                proxy VM mounts it, never the host
//
// The disk sits in the project's state folder, outside `vm/`, so QEMU's
// profile can list this one file read-write without seeing `vm/` or any
// socket (VM-CF-2). It is made under a temp name and renamed into place, so
// a crash never leaves a half-made disk. The host never reads its content.
//
// Reclaim (WP2.1 note): if the proxy VM cannot mount it, vm-entry powers the
// VM off before the request proxy starts. The host then moves the disk aside
// as `proxy-oauth.ext4.broken` (one kept, so nothing is lost silently) and
// the next boot gets a fresh empty disk. MCP OAuth logins then start over,
// which is what a fresh project does too. `destroy` deletes both files.

import childProcess from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { CliError } from "../../errors.ts";
import { VM_PART_OAUTH_BLANK, type VmParts, verifyVmParts } from "../assets.ts";

export const OAUTH_DISK_FILE = "proxy-oauth.ext4";
export const OAUTH_DISK_BYTES = 16 * 1024 * 1024;
export const OAUTH_DISK_BROKEN_SUFFIX = ".broken";
/** vm-entry's boot-failure line when the mount fails (packages/proxy/src/vm-entry.ts `mountOAuthDisk`). */
export const OAUTH_MOUNT_FAILED_EVENT = "vm-entry: vm-entry failed at boot: mounting the OAuth disk";

export type OAuthDiskDeps = Readonly<{
  uid: number;
  lstat(file: string): fs.Stats | undefined;
  /** O_CREAT|O_EXCL|O_NOFOLLOW 0600, sized to `bytes`. */
  createSized(file: string, bytes: number): void;
  /** Makes the sized temp file an empty ext4 (Linux: mkfs.ext4; macOS: `blankImageFormat`). */
  format(file: string): void;
  rename(from: string, to: string): void;
  remove(file: string): void;
  randomHex(): string;
}>;

export const DEFAULT_OAUTH_DISK_DEPS: OAuthDiskDeps = Object.freeze({
  uid: typeof process.getuid === "function" ? process.getuid() : -1,
  lstat: (file: string) => {
    try {
      return fs.lstatSync(file);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
      throw error;
    }
  },
  createSized: (file: string, bytes: number) => {
    const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    try {
      fs.ftruncateSync(fd, bytes);
    } finally {
      fs.closeSync(fd);
    }
  },
  format: (file: string) => {
    // root_owner: the host's uid never shows up inside the guest file system.
    const r = childProcess.spawnSync("mkfs.ext4", ["-q", "-F", "-E", "root_owner=0:0", file], { encoding: "utf8", timeout: 60_000, env: { PATH: "/usr/sbin:/usr/bin:/sbin:/bin" } });
    if (r.error) throw new CliError(`mkfs.ext4 failed: ${r.error.message}. Install e2fsprogs (mkfs.ext4).`);
    if (r.status !== 0) throw new CliError(`mkfs.ext4 failed (exit ${r.status}): ${r.stderr.trim().slice(0, 500)}`);
  },
  rename: (from: string, to: string) => fs.renameSync(from, to),
  remove: (file: string) => fs.rmSync(file, { force: true }),
  randomHex: () => Math.floor(Math.random() * 0xffffffff).toString(16),
});

/**
 * The verified blank image's bytes (macOS). The part is hashed against the
 * manifest by `verifyVmParts`, then read once through a no-follow fd and
 * hashed again in memory, so the bytes written are the bytes checked.
 */
export function readOAuthBlank(parts: VmParts): Buffer {
  const [file] = verifyVmParts(parts, [VM_PART_OAUTH_BLANK]);
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  let bytes: Buffer;
  try {
    if (!fs.fstatSync(fd).isFile()) throw new CliError(`refusing to make the OAuth disk: ${file} is not a regular file`);
    bytes = fs.readFileSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  if (bytes.length !== OAUTH_DISK_BYTES) throw new CliError(`refusing to make the OAuth disk: ${file} is ${bytes.length} bytes, not ${OAUTH_DISK_BYTES}`);
  if (createHash("sha256").update(bytes).digest("hex") !== parts.manifest.parts[VM_PART_OAUTH_BLANK]) {
    throw new CliError(`refusing to make the OAuth disk: ${file} changed after its hash check`);
  }
  return bytes;
}

/**
 * macOS `format`: writes the blank image into the temp file `createSized`
 * just made (O_EXCL, 0600), through an fd opened without following a link.
 */
export function blankImageFormat(blank: () => Buffer): (file: string) => void {
  return (file) => {
    const bytes = blank();
    const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_NOFOLLOW);
    try {
      let done = 0;
      while (done < bytes.length) done += fs.writeSync(fd, bytes, done, bytes.length - done, done);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  };
}

export class OAuthDisk {
  readonly file: string;
  readonly #deps: OAuthDiskDeps;

  constructor(stateDir: string, deps: OAuthDiskDeps = DEFAULT_OAUTH_DISK_DEPS) {
    this.file = path.join(stateDir, OAUTH_DISK_FILE);
    this.#deps = deps;
  }

  /** The disk, made empty when absent. A file in its place that is not ours is a refusal; nothing is changed. */
  ensure(): string {
    const stat = this.#deps.lstat(this.file);
    if (stat !== undefined) {
      if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || stat.uid !== this.#deps.uid || stat.size !== OAUTH_DISK_BYTES) {
        throw new CliError(
          `refusing to start the proxy VM: ${this.file} is not the 16 MiB OAuth disk Runfree made (a link, another file, or another size). Remove it and run \`runfree\` again (MCP OAuth logins start over).`,
        );
      }
      return this.file;
    }
    const temp = `${this.file}.tmp-${this.#deps.randomHex()}`;
    try {
      this.#deps.createSized(temp, OAUTH_DISK_BYTES);
      this.#deps.format(temp);
      this.#deps.rename(temp, this.file);
    } catch (error) {
      this.#deps.remove(temp);
      throw error;
    }
    return this.file;
  }

  /** Reclaim after a failed mount: the disk moves aside (replacing an older broken one); `ensure` makes a fresh one. */
  quarantine(): string {
    const broken = `${this.file}${OAUTH_DISK_BROKEN_SUFFIX}`;
    if (this.#deps.lstat(this.file) !== undefined) this.#deps.rename(this.file, broken);
    return broken;
  }
}
