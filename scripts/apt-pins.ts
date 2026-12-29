#!/usr/bin/env node

// Keeps the Docker images' apt pins in runtime-inputs.lock.json current. See
// CONTRIBUTING.md "Ubuntu package pins".
//
//   tsx scripts/apt-pins.ts refresh
//
// The images install from a dated snapshot of the Ubuntu archive
// (`apt.snapshot`), because the live archive drops a package version as soon
// as an update replaces it. The snapshot and the pins move together, so the
// pinned versions always exist in the pinned snapshot: refresh moves the
// snapshot to about an hour ago, and every pin to the newest version that
// snapshot has for both amd64 and arm64.
//
// Trust is the archive signature, checked against the pinned Ubuntu key by
// loadIndex (vm-input-refresh.ts), not TLS.

import fs from "node:fs";
import path from "node:path";

import {
  compareDebVersions,
  type Fetch,
  gpgvInReleaseVerifier,
  type IndexEntry,
  type InReleaseVerifier,
  loadIndex,
} from "./vm-input-refresh.ts";

const LOCK_PATH = path.resolve(import.meta.dirname, "..", "packages", "agent-runtime", "runtime-inputs.lock.json");
const SNAPSHOT_ARCHIVE = "https://snapshot.ubuntu.com/ubuntu";
const ARCHES = ["amd64", "arm64"] as const;

type AptSource = { suites: string[]; components: string[] };
export type LockWithApt = {
  apt: {
    snapshot: string;
    sources: { ubuntu: AptSource; ubuntuSecurity: AptSource };
    packages: Record<string, string>;
  };
};

/** The snapshot ID (`YYYYMMDDTHHMMSSZ`) of the last full hour that ended at least an hour ago. */
export function aptSnapshotId(now: Date): string {
  const hour = 3_600_000;
  const at = new Date((Math.floor(now.getTime() / hour) - 1) * hour);
  return at.toISOString().replace(/\.\d{3}Z$/, "Z").replace(/[-:]/g, "");
}

/** The newest version that every architecture has; the images build on both. */
function newestCommonVersion(name: string, indexes: readonly Map<string, IndexEntry[]>[]): string | undefined {
  const [first = [], ...others] = indexes.map((index) => (index.get(name) ?? []).map((entry) => entry.version));
  return first.filter((version) => others.every((versions) => versions.includes(version))).sort(compareDebVersions).at(-1);
}

/**
 * Moves `lock.apt.snapshot` and `lock.apt.packages` in place and returns what
 * changed. Refuses (throws) before changing the lock when a package is missing
 * or would move back to a lower version.
 */
export async function refreshAptPins(
  lock: LockWithApt,
  fetcher: Fetch,
  verify: InReleaseVerifier = gpgvInReleaseVerifier(),
  now: Date = new Date(),
): Promise<string[]> {
  const snapshot = aptSnapshotId(now);
  const { ubuntu, ubuntuSecurity } = lock.apt.sources;
  const indexes: Map<string, IndexEntry[]>[] = [];
  for (const arch of ARCHES) {
    indexes.push(await loadIndex(fetcher, verify, now, {
      archive: `${SNAPSHOT_ARCHIVE}/${snapshot}`,
      arch,
      suites: [...ubuntu.suites, ...ubuntuSecurity.suites],
      components: ubuntu.components,
    }));
  }
  const packages: Record<string, string> = {};
  const changed: string[] = [];
  for (const [name, was] of Object.entries(lock.apt.packages)) {
    const version = newestCommonVersion(name, indexes);
    if (version === undefined) throw new Error(`Ubuntu snapshot ${snapshot} has no ${name} for both ${ARCHES.join(" and ")}`);
    if (compareDebVersions(version, was) < 0) {
      throw new Error(`apt package ${name} would move back from ${was} to ${version} (a replayed older index?); refusing`);
    }
    packages[name] = version;
    if (version !== was) changed.push(`${name} ${was} -> ${version}`);
  }
  lock.apt.snapshot = snapshot;
  lock.apt.packages = packages;
  return changed;
}

async function main(args: readonly string[]): Promise<void> {
  const lock = JSON.parse(fs.readFileSync(LOCK_PATH, "utf8")) as LockWithApt;
  if (args.length === 1 && args[0] === "refresh") {
    const changed = await refreshAptPins(lock, fetch);
    fs.writeFileSync(LOCK_PATH, `${JSON.stringify(lock, null, 2)}\n`);
    console.log(`apt snapshot: ${lock.apt.snapshot}`);
    console.log(`changed: ${changed.join(", ") || "none"}`);
    return;
  }
  throw new Error("usage: apt-pins.ts refresh");
}

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(import.meta.filename)) {
  main(process.argv.slice(2)).catch((error: unknown) => {
    console.error(`apt-pins: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  });
}
