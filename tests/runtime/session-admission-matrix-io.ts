// The `RuntimeIO` the internal admission runners hand to the driver.
//
// Extracted so the nominal matrix and the crash runner share one execution
// seam. The crash runner wraps this to observe the driver's real Docker command
// stream, which is how it injects a crash at an exact transition without any
// fault-injection hook in production code.
//
// It refuses admin mutation outright: these runners prove admission, and an
// admission proof that could reconfigure the runtime it is measuring would not
// be evidence about the runtime a maintainer actually has.

import childProcess from "node:child_process";

import { commandExistsArgv } from "../../packages/cli/src/command-exists.ts";
import { captureAsync } from "../../packages/cli/src/runtime/async-capture.ts";
import { spawnSyncLinked } from "../../packages/cli/src/runtime/docker-link.ts";
import { failClosedSpawnStatus } from "../../packages/cli/src/runtime/spawn-status.ts";
import { runtimeValidationMarkerStatus } from "../../packages/cli/src/runtime/state.ts";
import type { RuntimeContext, RuntimeIO } from "../../packages/cli/src/runtime/types.ts";

const CAPTURE_MAX_BYTES = 32 * 1024 * 1024;

export function createMatrixRuntimeIO(): RuntimeIO {
  return {
    run(command, args, options = {}) {
      const result = childProcess.spawnSync(command, args, { stdio: "inherit", ...options });
      if (result.error) throw result.error;
      return result.status ?? 1;
    },
    capture(command, args, options = {}) {
      const result = spawnSyncLinked(command, args, {
        encoding: "utf8",
        maxBuffer: CAPTURE_MAX_BYTES,
        ...options,
      });
      // Mapped the way the production capture maps it (`runtime.ts`), never
      // thrown: the driver reads a timed-out bounded observation as status 124
      // and classifies it as unavailable. Throwing here turned one slow
      // `docker` call under suite load into a raw "spawnSync docker
      // ETIMEDOUT" launch failure the product would have survived.
      return {
        ...failClosedSpawnStatus(result),
        stdout: typeof result.stdout === "string" ? result.stdout : "",
        stderr: typeof result.stderr === "string" ? result.stderr : "",
      };
    },
    // The production async capture, so a runner that overlaps Docker calls
    // runs the real thing. Its failures are fail-closed statuses (124/125/
    // 128+signal) rather than the throw `capture` above uses.
    captureAsync(command, args, options = {}) {
      return captureAsync(command, args, { maxBuffer: CAPTURE_MAX_BYTES, ...options });
    },
    commandExists(command, options = {}) {
      const [shell, args] = commandExistsArgv(command);
      return childProcess.spawnSync(shell, args, {
        stdio: "ignore",
        ...options,
      }).status === 0;
    },
    confirm: () => false,
    isInteractive: () => false,
    async admin() {
      throw new Error("internal session admission runners refuse runtime admin mutation");
    },
  };
}

/**
 * The runners' read of the proxy's validation marker, retried once when the
 * read itself failed (todo 193). Under a loaded daemon one `docker exec cat`
 * can fail without saying anything about the file. A missing or stale marker
 * is an answer, not a failed read, and is returned at once.
 */
export function readRuntimeValidationMarkerForRunner(
  context: RuntimeContext,
  io: RuntimeIO,
  options: Readonly<{ contractHash?: string }>,
): ReturnType<typeof runtimeValidationMarkerStatus> {
  const first = runtimeValidationMarkerStatus(context, io, options);
  if (!first.issue?.startsWith("could not read runtime validation marker")) return first;
  process.stderr.write(`runtime validation marker read failed, retrying once: ${first.issue}\n`);
  return runtimeValidationMarkerStatus(context, io, options);
}
