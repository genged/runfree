// The uid and gid the agent runs as.
//
//   host user            Linux, Docker           macOS, or the VM backend
//   uid 1000             1000:1000               1000:1000
//   any other uid        the user's uid:gid      1000:1000
//   uid 0, or gid 0      refused before Docker   1000:1000
//
// Docker Engine on Linux translates no ids: the project is a bind mount, so
// the kernel compares the agent's uid with the owner of the host's files.
// Docker Desktop on macOS maps ownership itself, and the VM backend maps the
// guest's 1000:1000 to the host user (`vm/confine.ts` `innerId`).
//
// The decision keys on the platform, not on `docker info`: it is part of the
// image identity, which is planned before any Docker call, and Docker Engine
// is the only supported backend on Linux.

import { die } from "./errors.ts";

export type AgentUser = `${number}:${number}`;

/** The user the agent image is built for unless the host user needs another. */
export const DEFAULT_AGENT_USER = "1000:1000" satisfies AgentUser;

/** The facts about the host that decide the agent's user. */
export type AgentUserHost = Readonly<{
  platform: NodeJS.Platform;
  uid: number;
  gid: number;
  vmBackend: boolean;
}>;

// Linux ids are unsigned 32-bit, and the highest value means "no id".
const AGENT_USER_PATTERN = /^([1-9][0-9]{0,9}):([1-9][0-9]{0,9})$/u;
const MAX_ID = 2 ** 32 - 2;

/** A canonical non-root `uid:gid`. */
export function isAgentUser(value: unknown): value is AgentUser {
  if (typeof value !== "string") return false;
  const match = AGENT_USER_PATTERN.exec(value);
  return match !== null && Number(match[1]) <= MAX_ID && Number(match[2]) <= MAX_ID;
}

let hostForTest: AgentUserHost | undefined;

/** Test seam: the host facts `agentUser` reads; undefined restores the real ones. */
export function setAgentUserHostForTest(host: AgentUserHost | undefined): void {
  hostForTest = host;
}

function currentHost(): AgentUserHost {
  return hostForTest ?? {
    platform: process.platform,
    uid: process.getuid?.() ?? 1000,
    gid: process.getgid?.() ?? 1000,
    // `runtime/backend.ts` validates this variable before any command runs.
    vmBackend: process.env.RUNFREE_BACKEND === "vm",
  };
}

function mapsHostUser(host: AgentUserHost): boolean {
  // uid 1000 keeps gid 1000 whatever the user's group is: it owns its files
  // already, and its image and sessions stay as they were.
  return host.platform === "linux" && !host.vmBackend && host.uid !== 1000;
}

/** Why this host user cannot start an agent, or undefined. */
export function agentUserRefusal(host: AgentUserHost = currentHost()): string | undefined {
  if (!mapsHostUser(host) || (host.uid !== 0 && host.gid !== 0)) return undefined;
  const who = host.uid === 0 ? "root (uid 0)" : `a user whose primary group is root (uid ${host.uid}, gid 0)`;
  return `cannot start an agent for ${who}: on Linux the agent runs with your user and group id, and it must not run as root. `
    + "Run runfree as a normal user that owns the project";
}

/** Refuses a host user the agent must not run as. Call before any Docker effect. */
export function assertAgentUserSupported(): void {
  const refusal = agentUserRefusal();
  if (refusal !== undefined) die(refusal);
}

/**
 * The agent's `uid:gid` for this host. A refused user gets the default, never
 * root: commands that only read or clean up still work for them.
 */
export function agentUser(host: AgentUserHost = currentHost()): AgentUser {
  if (!mapsHostUser(host) || agentUserRefusal(host) !== undefined) return DEFAULT_AGENT_USER;
  return `${host.uid}:${host.gid}`;
}
