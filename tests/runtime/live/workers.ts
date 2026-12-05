import childProcess from "node:child_process";

export const LIVE_RUNTIME_WORKERS_ENV = "TEST_RUNTIME_WORKERS";

const GIB = 1024 ** 3;
// Each concurrent live file holds a proxy, its sessions, and the host-side
// vitest and runfree processes driving them. On a 3.8 GiB Docker Engine VM
// with no swap, four files plus ~1 GiB of unrelated load ran out of memory
// (2026-12-03): the kernel's table showed ~3.3 GiB across ~50 Node processes.
export const LIVE_WORKER_MEMORY_BYTES = 1.5 * GIB;
// The daemon, containerd, and whatever else the host runs.
export const LIVE_HOST_RESERVE_BYTES = 1 * GIB;

export type LiveRuntimeWorkers = Readonly<{
  workers: number;
  /** Set when Docker's memory lowered the count below the tier default. */
  memoryLimited?: Readonly<{ dockerMemoryBytes: number | undefined; tierDefault: number }>;
}>;

/**
 * An explicit setting always wins. Without one, the tier default is capped
 * by what the Docker daemon's memory can hold, because a memory kill many
 * minutes in costs more than a serial run. Unknown memory means one worker.
 */
export function liveRuntimeWorkers(input: Readonly<{
  configured: string | undefined;
  tierDefault: number;
  dockerMemoryBytes: () => number | undefined;
}>): LiveRuntimeWorkers {
  const { configured, tierDefault } = input;
  if (configured !== undefined && configured !== "") {
    // Refused rather than defaulted: a typo would otherwise run a loaded host
    // at the setting its author was trying to avoid.
    if (!/^[1-9][0-9]*$/u.test(configured)) {
      throw new Error(`${LIVE_RUNTIME_WORKERS_ENV} must be a positive integer, got ${JSON.stringify(configured)}`);
    }
    return { workers: Number(configured) };
  }
  const dockerMemoryBytes = input.dockerMemoryBytes();
  const fit = dockerMemoryBytes === undefined
    ? 1
    : Math.max(1, Math.floor((dockerMemoryBytes - LIVE_HOST_RESERVE_BYTES) / LIVE_WORKER_MEMORY_BYTES));
  if (fit >= tierDefault) return { workers: tierDefault };
  return { workers: fit, memoryLimited: { dockerMemoryBytes, tierDefault } };
}

/** The memory of the daemon the live suite will use, or undefined if Docker does not answer cleanly. */
export function readDockerMemoryBytes(): number | undefined {
  const result = childProcess.spawnSync("docker", ["info", "--format", "{{json .MemTotal}}"], {
    encoding: "utf8",
    timeout: 15_000,
  });
  if (result.status !== 0) return undefined;
  const bytes = Number(result.stdout.trim());
  return Number.isSafeInteger(bytes) && bytes > 0 ? bytes : undefined;
}

export function describeMemoryLimit(result: LiveRuntimeWorkers): string | undefined {
  if (!result.memoryLimited) return undefined;
  const { dockerMemoryBytes, tierDefault } = result.memoryLimited;
  const memory = dockerMemoryBytes === undefined ? "Docker memory is unknown" : `Docker has ${(dockerMemoryBytes / GIB).toFixed(1)} GiB`;
  return `runtime-live: ${result.workers} file(s) at a time instead of ${tierDefault} (${memory}); set ${LIVE_RUNTIME_WORKERS_ENV} to override`;
}
