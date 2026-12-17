// The agent VM launch spec: what the CLI sends in `addSession` so projectd
// can start the session's VM (VM runtime spec D30, D31, VM-AG-1, VM-AG-5,
// VM-AG-5a, VM-AG-6; plan WP3.1, review S7).
//
//   today's planner (git-layout.ts, agent state, MCP, inbox, overlays)
//     └─▶ createSessionContainerTemplate(..).mounts       the Docker mount list
//           ├─▶ Docker: `docker create --mount ...`
//           └─▶ VM:     agentVmSharesForMounts()         one share per mount
//
// One planner feeds both backends (S7): the VM side never plans a mount, it
// only maps each planned one to a share, with the same host path and the
// same read-only flag. Each share is served by the VM's one virtiofsd under
// `/share/<name>` (D31), read-only on the host when the mount is (VM-AG-6).
// The mapping, by mount kind:
//
//   bind of a folder        → `dir` share of that folder
//   bind of a regular file  → `file` share (VM-AG-5a). Read-only: projectd
//                             copies the file into a Runfree-owned folder
//                             holding only it, never the file's own parent
//                             (the state folder, which holds control/,
//                             proxy-ca/private, sessions). Read-write: the
//                             file's own folder, which must hold only that
//                             file (`<state>/claude-json/`), so writes persist
//   named volume            → `volume` share: a host folder projectd keeps
//                             under <state>/vm-volumes/<volume name> (VM-AG-5b)
//   bind at /etc/proxy-ca   → none: the guest writes the CA itself (VM-AG-3,
//                             session-env.ts); the one documented difference
//
// Anything else (a link, a missing source, a special file) is refused before
// projectd is asked. projectd parses the spec again (`parseAgentVmSpec`)
// before any slot, write or spawn.

import fs from "node:fs";
import path from "node:path";

import { type ProjectdError, projectdError } from "@runfree/runtime-contracts/projectd-api";

import { CliError } from "../errors.ts";
import type { SessionContainerMount } from "../runtime/session-container-contract.ts";
import { createSessionContainerTemplate, SESSION_CONTAINER_MAX_MOUNTS, type SessionContainerTemplateInput } from "../runtime/session-container-template.ts";
import { isNormalizedAbsolute } from "./confine.ts";
import { GUEST_PROXY_CA_DIR } from "./session-env.ts";

export type AgentVmShareKind = "dir" | "file" | "volume";

export type AgentVmShare = Readonly<{
  /** `/share/<name>` in virtiofsd's root; `m<index>`. */
  name: string;
  kind: AgentVmShareKind;
  /** `dir` / `file`: the host path the Docker mount names. `volume`: the Docker volume name. */
  source: string;
  /** Where the guest mounts it (WP3.3). */
  target: string;
  readOnly: boolean;
}>;

export type AgentVmSpec = Readonly<{
  /** The converted project image (phase 4); attached `snapshot=on` (VM-AG-1). */
  disk: string;
  shares: readonly AgentVmShare[];
}>;

/**
 * A file share's file name inside its share folder (VM-AG-5a): a read-only
 * one is projectd's copy, named like its target; a read-write one is the
 * file itself in its own folder (`claude-json/claude.json`). The guest binds
 * `<share root>/<name>/<this>` onto the target. Undefined for a folder share.
 */
export function guestShareFile(share: Pick<AgentVmShare, "kind" | "source" | "target" | "readOnly">): string | undefined {
  if (share.kind !== "file") return undefined;
  return share.readOnly ? path.posix.basename(share.target) : path.basename(share.source);
}

/** Docker mount targets the agent VM does not take as a share; the guest makes them itself. */
export const VM_GUEST_OWNED_TARGETS: readonly string[] = Object.freeze([GUEST_PROXY_CA_DIR]);

const SHARE_NAME = /^m(?:0|[1-9]\d{0,2})$/;
/** Docker's volume name rule, bounded so the host folder name stays short. */
const VOLUME_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
const MAX_PATH_BYTES = 4096;
/** A file share's name in the guest: one plain path component. */
const FILE_NAME = /^[A-Za-z0-9._-]{1,128}$/;

function refuse(message: string): never {
  throw new CliError(`refusing to start the agent VM: ${message}`);
}

/** The share kind of a bind source, by `lstat` (a link is never followed). */
function bindKind(source: string): "dir" | "file" {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(source);
  } catch (error) {
    refuse(`the mount source ${source} cannot be read: ${(error as Error).message}`);
  }
  if (stat.isDirectory()) return "dir";
  if (stat.isFile()) return "file";
  refuse(`the mount source ${source} is not a folder or a regular file`);
}

/** S7: each planned mount as a share, in the planner's order. */
export function agentVmSharesForMounts(mounts: readonly SessionContainerMount[]): AgentVmShare[] {
  const shares: AgentVmShare[] = [];
  for (const mount of mounts) {
    if (VM_GUEST_OWNED_TARGETS.includes(mount.target)) continue;
    const kind: AgentVmShareKind = mount.type === "volume" ? "volume" : bindKind(mount.source);
    shares.push(Object.freeze({ name: `m${shares.length}`, kind, source: mount.source, target: mount.target, readOnly: mount.readOnly }));
  }
  return shares;
}

/** The share list for one session: today's planner, then the mapping. */
export function planAgentVmShares(input: SessionContainerTemplateInput): AgentVmShare[] {
  return agentVmSharesForMounts(createSessionContainerTemplate(input).mounts);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  const own = Object.keys(value);
  return own.length === keys.length && keys.every((k) => Object.hasOwn(value, k));
}

function isPath(value: unknown): value is string {
  return typeof value === "string" && Buffer.byteLength(value) <= MAX_PATH_BYTES && isNormalizedAbsolute(value) && !/[\n,]/.test(value);
}

/**
 * projectd's check of the `vm` field of `addSession`, before any slot, write
 * or spawn. Shape only; the host paths are checked again when the VM starts.
 */
export function parseAgentVmSpec(value: unknown): AgentVmSpec | ProjectdError {
  const bad = (detail: string) => projectdError("bad-request", `addSession vm: ${detail}`);
  if (!isRecord(value) || !exactKeys(value, ["disk", "shares"])) return bad("needs exactly disk and shares");
  const { disk, shares } = value;
  if (!isPath(disk)) return bad("disk must be an absolute, normalized path without commas");
  if (!Array.isArray(shares) || shares.length > SESSION_CONTAINER_MAX_MOUNTS) return bad(`shares must be a list of at most ${SESSION_CONTAINER_MAX_MOUNTS}`);
  const names = new Set<string>();
  const targets = new Set<string>();
  const out: AgentVmShare[] = [];
  for (const [i, share] of shares.entries()) {
    if (!isRecord(share) || !exactKeys(share, ["name", "kind", "source", "target", "readOnly"])) return bad(`share ${i} needs exactly name, kind, source, target and readOnly`);
    const { name, kind, source, target, readOnly } = share;
    if (typeof name !== "string" || !SHARE_NAME.test(name) || names.has(name)) return bad(`share ${i} has a bad or repeated name`);
    if (kind !== "dir" && kind !== "file" && kind !== "volume") return bad(`share ${i} has an unknown kind`);
    if (kind === "volume" ? typeof source !== "string" || !VOLUME_NAME.test(source) : !isPath(source)) return bad(`share ${i} has a bad source`);
    if (!isPath(target) || target === "/" || targets.has(target)) return bad(`share ${i} has a bad or repeated target`);
    if (kind === "file" && !FILE_NAME.test(path.posix.basename(target))) return bad(`share ${i} is a file with a bad target name`);
    if (typeof readOnly !== "boolean") return bad(`share ${i} readOnly must be true or false`);
    // A read-write file is shared through its own folder under its own name (VM-AG-5a).
    if (kind === "file" && !readOnly && !FILE_NAME.test(path.posix.basename(source as string))) return bad(`share ${i} is a read-write file with a bad source name`);
    if (VM_GUEST_OWNED_TARGETS.includes(target)) return bad(`share ${i} targets ${target}, which the guest makes itself`);
    names.add(name);
    targets.add(target);
    out.push(Object.freeze({ name, kind, source: source as string, target, readOnly }));
  }
  return Object.freeze({ disk, shares: Object.freeze(out) });
}
