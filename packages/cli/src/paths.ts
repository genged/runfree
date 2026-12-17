import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { die } from "./errors.ts";

export function dataRoot(env: NodeJS.ProcessEnv = process.env): string {
  const xdgDataHome = env.XDG_DATA_HOME;
  return path.resolve(xdgDataHome && xdgDataHome.trim() !== ""
    ? xdgDataHome
    : path.join(os.homedir(), ".local", "share"));
}

export function runfreeDataRoot(env: NodeJS.ProcessEnv = process.env): string {
  return path.join(dataRoot(env), "runfree");
}

export function stateRoot(env: NodeJS.ProcessEnv = process.env): string {
  const xdgStateHome = env.XDG_STATE_HOME;
  return path.resolve(xdgStateHome && xdgStateHome.trim() !== ""
    ? xdgStateHome
    : path.join(os.homedir(), ".local", "state"));
}

export function runfreeStateRoot(env: NodeJS.ProcessEnv = process.env): string {
  return path.join(stateRoot(env), "runfree");
}

export function configRoot(env: NodeJS.ProcessEnv = process.env): string {
  const xdgConfigHome = env.XDG_CONFIG_HOME;
  return path.resolve(xdgConfigHome && xdgConfigHome.trim() !== ""
    ? xdgConfigHome
    : path.join(os.homedir(), ".config"));
}

export function runfreeConfigRoot(env: NodeJS.ProcessEnv = process.env): string {
  return path.join(configRoot(env), "runfree");
}

/** `p` with its longest existing prefix replaced by that prefix's real path. */
function realPathOfExistingPrefix(p: string): string {
  const resolved = path.resolve(p);
  for (let prefix = resolved; ; prefix = path.dirname(prefix)) {
    try {
      return path.join(fs.realpathSync(prefix), path.relative(prefix, resolved));
    } catch {
      if (prefix === path.dirname(prefix)) return resolved;
    }
  }
}

/**
 * A host folder a session shares with the agent (the canonical project root,
 * the Git common dir) must not be Runfree's own state, config or data root or
 * inside one: reached through a link above it, a project there would hand the
 * agent the project CA key, the control files or another project's state.
 * The same roots the dependency-overlay scan ignores (runtime/plan.ts).
 * `source` is taken at its real path (a link anywhere above it followed);
 * each root is compared as given and as its real path.
 */
export function assertOutsideRunfreeRoots(label: string, sourceInput: string, env: NodeJS.ProcessEnv = process.env): void {
  const source = realPathOfExistingPrefix(sourceInput);
  const inside = (outer: string): boolean => source === outer || source.startsWith(`${outer}${path.sep}`);
  for (const root of [runfreeStateRoot(env), runfreeConfigRoot(env), runfreeDataRoot(env)]) {
    for (const outer of new Set([root, realPathOfExistingPrefix(root)])) {
      if (inside(outer)) die(`refusing to share ${label} ${source}: it is inside Runfree's own folder ${outer}; move the project out of it`);
    }
  }
}

export function resolveProjectPath(projectRoot: string, relativePath: string): string {
  const resolved = path.resolve(projectRoot, relativePath);
  if (resolved !== projectRoot && !resolved.startsWith(`${projectRoot}${path.sep}`)) {
    die(`path escapes project root: ${relativePath}`);
  }
  return resolved;
}
