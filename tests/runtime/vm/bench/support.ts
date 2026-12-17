// Shared helpers for the VM measurement benches (`make bench-vm`; VM runtime
// plan WP7.3, spec D18, O2, O3). Not a test suite: each bench records
// numbers, with the method and the host state, and asserts only what a
// number is meaningless without (a transfer that completed, a cap that was
// reached). Results go to stdout and to `local/bench/vm-measurements.jsonl`
// (gitignored) as one JSON line per measurement.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { REPO_ROOT } from "../fixture.ts";

export const MIB = 1024 * 1024;

const OUT_FILE = path.join(REPO_ROOT, "local/bench/vm-measurements.jsonl");

/** Bench-level deadlines: a lost bench, not a budget. */
export const BENCH_DEADLINE_MS = 20 * 60_000;

export type Measurement = Readonly<{
  /** `proxy-memory`, `proxy-vm`, `mux`, `cli`. */
  bench: string;
  /** The item on plan row 7.3 this number is for. */
  item: string;
  /** The number(s). */
  value: Record<string, unknown>;
  /** How it was measured, one sentence. */
  method: string;
}>;

/** Appends one measurement; prints it too, so a run without the file still shows its numbers. */
export function record(m: Measurement): void {
  const line = JSON.stringify({ at: new Date().toISOString(), host: hostSnapshot(), ...m });
  fs.mkdirSync(path.dirname(OUT_FILE), { recursive: true });
  fs.appendFileSync(OUT_FILE, `${line}\n`);
  console.log(`[bench] ${m.bench} ${m.item}: ${JSON.stringify(m.value)}`);
}

/** `VmRSS` of a process in MiB (0 once it is gone). */
export function rssMiB(pid: number): number {
  try {
    const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
    return Number(/VmRSS:\s+(\d+)/.exec(status)?.[1] ?? 0) / 1024;
  } catch {
    return 0;
  }
}

/** `RssShmem` of a process in MiB: for QEMU with a shared memfd backend, the guest RAM resident on the host. */
export function rssShmemMiB(pid: number): number {
  try {
    const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
    return Number(/RssShmem:\s+(\d+)/.exec(status)?.[1] ?? 0) / 1024;
  } catch {
    return 0;
  }
}

export const r1 = (x: number): number => Math.round(x * 10) / 10;

/**
 * Samples one or more pids' RSS on an interval and keeps the peak per pid
 * and of the sum. `stop()` returns the peaks in MiB.
 */
export class RssSampler {
  readonly #pids: readonly number[];
  readonly #timer: NodeJS.Timeout;
  readonly #peak: number[];
  #peakSum = 0;
  #samples = 0;

  constructor(pids: readonly number[], intervalMs = 20) {
    this.#pids = pids;
    this.#peak = pids.map(() => 0);
    const sample = (): void => {
      let sum = 0;
      pids.forEach((pid, i) => {
        const now = rssMiB(pid);
        sum += now;
        if (now > (this.#peak[i] as number)) this.#peak[i] = now;
      });
      if (sum > this.#peakSum) this.#peakSum = sum;
      this.#samples += 1;
    };
    sample();
    this.#timer = setInterval(sample, intervalMs);
  }

  stop(): { peakMiB: number[]; peakSumMiB: number; samples: number } {
    clearInterval(this.#timer);
    return { peakMiB: this.#peak.map(r1), peakSumMiB: r1(this.#peakSum), samples: this.#samples };
  }

  get pids(): readonly number[] {
    return this.#pids;
  }
}

export type HostSnapshot = Readonly<{
  loadavg: [number, number, number];
  cpus: number;
  memTotalMiB: number;
  memAvailableMiB: number;
  /** Processes above 1% CPU or 50 MiB RSS, besides this one: what else the host was doing. */
  busy: string[];
}>;

/** The host's state at the time of a measurement ("how quiet the host actually was", O2). */
export function hostSnapshot(): HostSnapshot {
  const meminfo = fs.readFileSync("/proc/meminfo", "utf8");
  const kib = (key: string): number => Number(new RegExp(`^${key}:\\s+(\\d+)`, "m").exec(meminfo)?.[1] ?? 0);
  const busy: string[] = [];
  for (const entry of fs.readdirSync("/proc")) {
    if (!/^\d+$/.test(entry) || Number(entry) === process.pid) continue;
    try {
      const stat = fs.readFileSync(`/proc/${entry}/stat`, "utf8");
      const name = stat.slice(stat.indexOf("(") + 1, stat.lastIndexOf(")"));
      const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
      // utime + stime in clock ticks over the process lifetime, as a rough % of one core.
      const ticks = Number(fields[11]) + Number(fields[12]);
      const startTicks = Number(fields[19]);
      const uptime = Number(fs.readFileSync("/proc/uptime", "utf8").split(" ")[0]);
      const lifeS = Math.max(1, uptime - startTicks / 100);
      const cpuPct = (ticks / 100 / lifeS) * 100;
      const rss = rssMiB(Number(entry));
      if (cpuPct >= 1 || rss >= 50) busy.push(`${name}[${entry}] cpu=${r1(cpuPct)}% rss=${Math.round(rss)}MiB`);
    } catch {
      // Gone.
    }
  }
  return {
    loadavg: os.loadavg().map(r1) as [number, number, number],
    cpus: os.cpus().length,
    memTotalMiB: Math.round(kib("MemTotal") / 1024),
    memAvailableMiB: Math.round(kib("MemAvailable") / 1024),
    busy: busy.sort(),
  };
}

export async function sleep(ms: number): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

/** Milliseconds since `t0` (performance.now()), rounded. */
export const since = (t0: number): number => Math.round(performance.now() - t0);

export function pct(xs: readonly number[], p: number): number {
  const sorted = [...xs].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.floor(p * sorted.length))] ?? 0;
}
