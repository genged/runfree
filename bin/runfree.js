#!/usr/bin/env node

import childProcess from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const packageRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const cliPath = path.join(packageRoot, "src", "cli.ts");
const invocationCwd = process.cwd();

function formatRunfreeLog(message) {
  return `${new Date().toISOString()} runfree: ${message}`;
}

const options = {
  cwd: packageRoot,
  env: {
    ...process.env,
    RUNFREE_INVOCATION_CWD: invocationCwd,
    RUNFREE_PROJECT_ROOT: process.env.RUNFREE_PROJECT_ROOT ?? invocationCwd,
  },
  stdio: "inherit",
};

// The working tree's TypeScript runs on the Bun the release binary is
// compiled with (`.bun-version`, through `bunw`): Bun runs TypeScript
// directly, about three times faster per command than Node with tsx. When
// `bunw` cannot provide that Bun (offline with an empty cache), Node with tsx
// runs the same sources.
function declaredBunBinDir() {
  const probe = childProcess.spawnSync(path.join(packageRoot, "bunw"), ["--print-bin-dir"], { encoding: "utf8" });
  const binDir = probe.status === 0 ? probe.stdout.trim() : "";
  return binDir === "" ? undefined : binDir;
}

const bunBinDir = declaredBunBinDir();
const result = bunBinDir
  ? childProcess.spawnSync(path.join(bunBinDir, "bun"), [cliPath, ...process.argv.slice(2)], options)
  : childProcess.spawnSync(process.execPath, ["--import", "tsx", cliPath, ...process.argv.slice(2)], options);

if (result.error) {
  console.error(formatRunfreeLog(result.error.message));
  process.exit(1);
}

process.exit(result.status ?? 1);
