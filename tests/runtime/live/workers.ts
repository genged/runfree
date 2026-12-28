import childProcess from "node:child_process";

export const LIVE_RUNTIME_WORKERS_ENV = "TEST_RUNTIME_WORKERS";

const GIB = 1024 ** 3;
// Each concurrent live file holds a proxy, its sessions, and the host-side
// vitest and runfree processes driving them. Measured on a 3.8 GiB Docker
// Engine VM with no swap (2026-12-26): two files left 1.5 GiB available at the
// lowest, four left 0.9 GiB, and all 178 cases passed. The earlier 1.5 GiB
// came from a memory kill (2026-12-03) with ~50 Node processes, before the
// CLI reused its Docker clients.
export const LIVE_WORKER_MEMORY_BYTES = 0.65 * GIB;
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

export const LAUNCH_PEER_STRESS_ENV = "LAUNCH_PEER_STRESS";
/** Set to `1` by `make test-runtime-stress`: the full-scale default below. */
export const LAUNCH_PEER_FULL_SCALE_ENV = "LAUNCH_PEER_FULL_SCALE";
/** The scale run's stress count, capped by memory. */
export const DEFAULT_LAUNCH_PEER_STRESS = 24;
/**
 * The gate's stress count. What the gate asserts is the path each launch
 * takes beside held peers, with one peer churning between launches; that needs
 * several peers, not a large count. The large count is a measurement and runs
 * by hand (`make test-runtime-stress`).
 */
export const GATE_LAUNCH_PEER_STRESS = 4;
// Each held peer is a session container, its host-side runfree process, and
// a Docker client: ~155 MiB at the 2026-12-05 memory kill on a 3.8 GiB VM,
// which happened with ~21 peers held. The reserve covers the proxy, the
// daemon, and the test process itself.
export const LAUNCH_PEER_MEMORY_BYTES = 200 * 1024 ** 2;
export const LAUNCH_PEER_RESERVE_BYTES = 1.5 * GIB;

/**
 * How many peers the peer-scaling stress step holds. An explicit setting
 * wins; otherwise the default is capped by the Docker daemon's memory, since
 * one case holding more peers than memory allows kills unrelated processes
 * on the host. Unknown memory keeps the default: a failed read here is not
 * the memory pressure this guards against.
 */
export function launchPeerStress(input: Readonly<{
  configured: string | undefined;
  /** The scale run (`LAUNCH_PEER_FULL_SCALE=1`) rather than the gate. */
  fullScale?: boolean;
  dockerMemoryBytes: () => number | undefined;
}>): Readonly<{ stress: number; note?: string }> {
  const { configured } = input;
  const preferred = input.fullScale === true ? DEFAULT_LAUNCH_PEER_STRESS : GATE_LAUNCH_PEER_STRESS;
  if (configured !== undefined && configured !== "") {
    if (!/^(0|[1-9][0-9]*)$/u.test(configured)) {
      throw new Error(`${LAUNCH_PEER_STRESS_ENV} must be a non-negative integer, got ${JSON.stringify(configured)}`);
    }
    return { stress: Number(configured) };
  }
  const memory = input.dockerMemoryBytes();
  if (memory === undefined) return { stress: preferred };
  const fit = Math.max(0, Math.floor((memory - LAUNCH_PEER_RESERVE_BYTES) / LAUNCH_PEER_MEMORY_BYTES));
  if (fit >= preferred) return { stress: preferred };
  return {
    stress: fit,
    note: `launch-latency: peer stress holds ${fit} peers instead of ${preferred} (Docker has ${(memory / GIB).toFixed(1)} GiB); set ${LAUNCH_PEER_STRESS_ENV} to override`,
  };
}
