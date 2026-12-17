// The Mac dialer stand-ins as one plain JavaScript file each, built before
// the sandbox starts. Under the dialer's Seatbelt profile node may not fork,
// so the tsx loader (which runs esbuild as a child process and caches in
// /tmp) cannot start there; the release dialer is the Bun-built runfree
// binary and has neither. The bundle's folder becomes the profile's runtime
// path in place of the whole repository.

import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";

const REPO_ROOT = path.resolve(import.meta.dirname, "../../../..");

type EsbuildBuildSync = (options: Record<string, unknown>) => { errors: unknown[] };

/** esbuild as tsx ships it (not a direct dependency of this repo). */
function esbuildBuildSync(): EsbuildBuildSync {
  const fromTsx = createRequire(path.join(REPO_ROOT, "node_modules/tsx/package.json"));
  return (fromTsx("esbuild") as { buildSync: EsbuildBuildSync }).buildSync;
}

/** Bundles `entry` (TypeScript) into `<outDir>/<name>.mjs` and returns its path. */
export function bundleForSandbox(entry: string, outDir: string): string {
  fs.mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const outfile = path.join(outDir, `${path.basename(entry, ".ts")}.mjs`);
  esbuildBuildSync()({
    entryPoints: [entry],
    outfile,
    bundle: true,
    platform: "node",
    format: "esm",
    target: "node22",
    logLevel: "error",
    // Bundled CommonJS dependencies call require; give the ESM output one.
    banner: { js: 'import { createRequire as __rfCreateRequire } from "node:module"; const require = __rfCreateRequire(import.meta.url);' },
  });
  return outfile;
}

/**
 * The real runfree binary for macOS (`RUNFREE_VM_MAC_RUNFREE`; scripts/mac-spike.sh
 * vm-suite ships it, built with the release settings and signed ad hoc): the
 * dialer tests run `runfree runtime dialer` with it, as projectd does
 * (proxy-net.ts defaultDialerLauncher). Required: a missing binary fails the
 * test rather than fall back to a stand-in.
 */
export function macRunfreeBinary(): string {
  const bin = process.env.RUNFREE_VM_MAC_RUNFREE;
  if (!bin) throw new Error("RUNFREE_VM_MAC_RUNFREE is not set: the dialer tests run the real runfree binary (scripts/mac-spike.sh vm-suite ships one)");
  return fs.realpathSync.native(bin);
}
