// Unix socket layout of the VM runtime (VM runtime spec VM-PD-1a, VM-CF-2,
// VM-CF-3, VM-MX-7).
//
//   <state root>/runfree/projects/<12 hex>/vm/      0700, projectd's folder
//     projectd.sock                                  CLI ↔ projectd
//     proxy/ and s-<slot>-<6 hex>/                   one folder per VM
//       ctl  net                                     the two muxed virtio-serial ports
//       qmp                                          QMP events (VM-MX-10)
//       fs/s                                         virtiofsd's vhost-user socket (Linux)
//
// `fs` is a folder, not the socket itself: virtiofsd binds its socket, so it
// needs write access to the socket's folder, and VM-CF-2 keeps a VM's
// chardev sockets (`ctl`, `net`, `qmp`) out of every helper's view except
// that VM's QEMU. A folder of its own gives virtiofsd `fs/` and nothing else.
//
// `sun_path` holds 108 bytes with the NUL on Linux and 104 on macOS. The
// worst-case path is checked before the lock, the socket bind or any spawn
// (`assertVmSocketBudget`); `qemu.ts` repeats the check for its own sockets.

import path from "node:path";

import { CliError } from "../errors.ts";

/** projectd's socket in the `vm/` folder. */
export const PROJECTD_SOCKET = "projectd.sock";
/** The proxy VM's folder in the `vm/` folder. */
export const PROXY_VM_FOLDER = "proxy";
/** The chardev sockets QEMU serves in each VM folder. */
export const VM_CTL_SOCKET = "ctl";
export const VM_NET_SOCKET = "net";
export const VM_QMP_SOCKET = "qmp";
/** virtiofsd's folder in each VM folder, and its socket inside it. */
export const VIRTIOFSD_FOLDER = "fs";
export const VIRTIOFSD_SOCKET = `${VIRTIOFSD_FOLDER}/s`;

/** Session slots 1..4096 (VM-BR-5). */
export const VM_SESSION_SLOT_MAX = 4096;
const SESSION_ID = /^[0-9a-f]{6}$/;

/** Longest unix socket path the platform accepts, without the NUL. */
export function unixSocketPathMax(platform: NodeJS.Platform): number {
  if (platform === "linux") return 107;
  if (platform === "darwin") return 103;
  throw new CliError(`refusing to start a VM: no unix socket path limit is known for ${platform}`);
}

/** `s-<slot>-<6 hex>`: one agent VM's folder name. */
export function sessionVmFolderName(slot: number, id: string): string {
  if (!Number.isSafeInteger(slot) || slot < 1 || slot > VM_SESSION_SLOT_MAX) {
    throw new CliError(`refusing to start a VM: bad session slot ${slot}`);
  }
  if (!SESSION_ID.test(id)) throw new CliError(`refusing to start a VM: bad session folder id ${JSON.stringify(id)}`);
  return `s-${slot}-${id}`;
}

/** Every socket a VM folder holds on this platform, relative to that folder. virtiofsd is Linux only. */
export function vmFolderSockets(platform: NodeJS.Platform): readonly string[] {
  const chardevs = [VM_CTL_SOCKET, VM_NET_SOCKET, VM_QMP_SOCKET];
  return platform === "linux" ? [...chardevs, VIRTIOFSD_SOCKET] : chardevs;
}

/** The longest socket path the runtime will use under `vmDir`. */
export function worstCaseVmSocketPath(vmDir: string, platform: NodeJS.Platform): string {
  const folder = path.join(vmDir, sessionVmFolderName(VM_SESSION_SLOT_MAX, "ffffff"));
  const candidates = [path.join(vmDir, PROJECTD_SOCKET), ...vmFolderSockets(platform).map((s) => path.join(folder, s))];
  return candidates.reduce((a, b) => (Buffer.byteLength(b) > Buffer.byteLength(a) ? b : a));
}

/**
 * VM-PD-1a: refuses when the longest socket path under `vmDir` is over the
 * platform limit. Pure: it runs before the lock, the socket bind or any
 * spawn, so a refusal leaves nothing behind. The reclaim is a shorter
 * `XDG_STATE_HOME` (`paths.ts` `stateRoot`).
 */
export function assertVmSocketBudget(vmDir: string, platform: NodeJS.Platform = process.platform): void {
  if (!path.isAbsolute(vmDir) || path.normalize(vmDir) !== vmDir) {
    throw new CliError(`refusing to start a VM: the VM folder must be an absolute, normalized path: ${JSON.stringify(vmDir)}`);
  }
  const max = unixSocketPathMax(platform);
  const longest = worstCaseVmSocketPath(vmDir, platform);
  const bytes = Buffer.byteLength(longest);
  if (bytes <= max) return;
  throw new CliError(
    `refusing to start a VM: the VM folder ${vmDir} is too deep for unix sockets: its longest socket path is ${bytes} bytes, over the ${max}-byte limit on ${platform} (by ${bytes - max}). ` +
      "Set XDG_STATE_HOME to a shorter folder (Runfree keeps its state in $XDG_STATE_HOME/runfree) and run `runfree` again.",
  );
}
