// The exact `virtiofsd` command line (VM runtime spec VM-AG-5, VM-AG-6; plan
// WP1.3, review S12). The binary is the official Ubuntu 24.04 package
// `virtiofsd 1.10.0-1ubuntu0.1`, extracted with the `.deb`s of its shared
// libraries into one asset folder, and started through that folder's own
// loader, so no host library or host `/usr` is used. Only flags that exist in
// 1.10 are passed.
//
// `--inhibit-cache` (a glibc loader option): the loader never reads the host's
// `/etc/ld.so.cache`, so a library missing from the folder fails the start
// instead of resolving to a host copy.
//
// One virtiofsd per VM (D31) serves rfconfine's `/share` folder, which holds
// each planned share as its own bind mount (`/share/<name>`); the guest
// mounts the one tag and bind-mounts the subfolders into place.
//
// `--sandbox none`: virtiofsd's own sandbox (namespace or chroot) needs
// `mount()`/`chroot()`, which `rfconfine` denies. `rfconfine` already gives it
// the same view: a root holding only its asset folder, its socket folder and
// the shares. Read-only shares are read-only binds in that root (VM-AG-6), so
// virtiofsd's newer `--readonly` flag is not needed.
//
// No `--xattr`: the guest gets no extended attributes (no security labels or
// capabilities set from the guest onto host files).

import { CliError } from "../errors.ts";
import { type VerifiedVmPart, VM_PART_VIRTIOFSD } from "./assets.ts";
import { isNormalizedAbsolute, SHARE_ROOT } from "./confine.ts";

export const VIRTIOFSD_LOADER = "lib64/ld-linux-x86-64.so.2";
export const VIRTIOFSD_LIBRARY_DIR = "lib/x86_64-linux-gnu";
export const VIRTIOFSD_BINARY = "usr/libexec/virtiofsd";

export type VirtiofsdArgs = Readonly<{
  /** The virtiofsd folder as `verifyVmParts` returned it, checked before this start. */
  assetDir: VerifiedVmPart<typeof VM_PART_VIRTIOFSD>;
  /** Socket QEMU connects to, inside the helper's socket folder. */
  socketPath: string;
}>;

export function virtiofsdArgv(o: VirtiofsdArgs): string[] {
  for (const [label, p] of [
    ["asset folder", o.assetDir],
    ["socket path", o.socketPath],
  ] as const) {
    if (!isNormalizedAbsolute(p)) throw new CliError(`refusing to start virtiofsd: ${label} must be absolute and normalized: ${JSON.stringify(p)}`);
  }
  return [
    `${o.assetDir}/${VIRTIOFSD_LOADER}`,
    "--inhibit-cache",
    "--library-path",
    `${o.assetDir}/${VIRTIOFSD_LIBRARY_DIR}`,
    `${o.assetDir}/${VIRTIOFSD_BINARY}`,
    "--socket-path",
    o.socketPath,
    "--shared-dir",
    SHARE_ROOT,
    "--sandbox",
    "none",
  ];
}
