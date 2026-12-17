// Agent VM boot and the mux under load, live (VM runtime spec VM-MX-9,
// VM-BR-3, VM-AG-10, O2; plan WP7.3): boot-to-ready of an agent VM through
// the fixture's production steps, exec round trip, bulk throughput through
// the guest bridge and the host mux for 1, 8 and 64 streams under the 32 MiB
// credit budget and the 256 KiB window, the relay's 64-per-session cap, and
// the budget a session at the cap holds.
//
//   guest `dd | nc 127.0.0.1:61080` ─▶ bridge ─▶ rf.net ─▶ HostMux ─▶ EgressRelay ─▶ stand-in proxy (sink or source)
//
// The proxy side is a stand-in Duplex: it counts an upload and answers
// `ok:<bytes>` after the guest's FIN, or streams a download of a given size.
// Rates are host-side wall time over the guest command, so they include the
// exec round trip (a few ms).

import { Duplex } from "node:stream";

import { afterAll, beforeAll, describe, test } from "vitest";

import { MUX_MEMORY_BUDGET_BYTES, MUX_MAX_WINDOW_BYTES } from "@runfree/runtime-contracts/vm-mux-frames";

import type { MuxStream } from "../../../../packages/cli/src/vm/mux.ts";
import { EgressRelay, RELAY_SESSION_MAX_STREAMS, type RelayRefusal } from "../../../../packages/cli/src/vm/projectd/relay.ts";
import { type AgentVm, leftoverFixtureState, VmFixture, waitFor } from "../fixture.ts";
import { BENCH_DEADLINE_MS, MIB, pct, r1, record, rssMiB, rssShmemMiB, since, sleep } from "./support.ts";

const BENCH = "mux";

type Mode = { kind: "sink" } | { kind: "source"; bytes: number } | { kind: "hold" };
let mode: Mode = { kind: "sink" };
const held: Duplex[] = [];

/** The proxy VM side of the relay, by the current `mode`. */
const standInProxy = {
  open(): Duplex {
    const m = mode;
    if (m.kind === "sink") {
      let got = 0;
      const d: Duplex = new Duplex({
        read() {},
        write(chunk: Buffer, _enc, cb) {
          got += chunk.length;
          cb();
        },
        final(cb) {
          d.push(`ok:${got}\n`);
          d.push(null);
          cb();
        },
      });
      return d;
    }
    if (m.kind === "source") {
      let left = m.bytes;
      const chunk = Buffer.alloc(64 * 1024, 7);
      return new Duplex({
        read() {
          while (left > 0) {
            const n = Math.min(left, chunk.length);
            left -= n;
            if (!this.push(n === chunk.length ? chunk : chunk.subarray(0, n))) return;
          }
          this.push(null);
        },
        write(_chunk, _enc, cb) {
          cb();
        },
      });
    }
    const d = new Duplex({
      read() {},
      write(_chunk, _enc, cb) {
        cb();
      },
    });
    held.push(d);
    return d;
  },
};

const fixture = VmFixture.create();
const refused: RelayRefusal[] = [];
const relay = new EgressRelay({ proxy: standInProxy, onRefused: (_slot, reason) => refused.push(reason) });
let session: ReturnType<EgressRelay["attach"]> | undefined;
let vm: AgentVm;

beforeAll(async () => {
  const t0 = performance.now();
  vm = await fixture.boot({ onNetOpen: (s: MuxStream) => session?.onGuestOpen(s) });
  const bootMs = since(t0);
  session = relay.attach(vm.slot);
  const execMs: number[] = [];
  for (let i = 0; i < 20; i += 1) {
    const t = performance.now();
    await vm.sh("true");
    execMs.push(since(t));
  }
  await sleep(2_000);
  const qemu = vm.qemu.helperPid as number;
  record({
    bench: BENCH,
    item: "agent VM boot-to-ready (fixture)",
    value: { bootMs, execP50Ms: pct(execMs, 0.5), execP95Ms: pct(execMs, 0.95), idleGuestRamMiB: r1(rssShmemMiB(qemu)), idleQemuRssMiB: r1(rssMiB(qemu)), virtiofsdRssMiB: r1(rssMiB(vm.virtiofsd.helperPid as number)) },
    method: "wall time of VmFixture.boot (virtiofsd + QEMU spawn under rfconfine, [init] LOCKED, netns proofs, rf.ctl and rf.net mux sync) on the fixture's small ext4 image; 20 `true` execs; QEMU RssShmem 2 s later",
  });
}, BENCH_DEADLINE_MS);

afterAll(async () => {
  for (const d of held) d.destroy();
  await fixture.dispose();
  if (leftoverFixtureState().length > 0) throw new Error(`leftover fixture state: ${leftoverFixtureState().join(", ")}`);
}, BENCH_DEADLINE_MS);

/** Guest shell script that runs `n` uploads of `mib` MiB each at once; prints each `ok:<bytes>` line. */
const uploadScript = (n: number, mib: number): string =>
  `for i in $(seq ${n}); do (dd if=/dev/zero bs=1M count=${mib} 2>/dev/null | nc 127.0.0.1 61080) & done; wait`;
/** Guest shell script that runs `n` downloads at once; prints each byte count. */
const downloadScript = (n: number): string => `for i in $(seq ${n}); do (nc 127.0.0.1 61080 </dev/null | wc -c) & done; wait`;

async function bulk(label: string, streams: number, mibEach: number, direction: "upload" | "download"): Promise<void> {
  mode = direction === "upload" ? { kind: "sink" } : { kind: "source", bytes: mibEach * MIB };
  const script = direction === "upload" ? uploadScript(streams, mibEach) : downloadScript(streams);
  let peakBudget = 0;
  const sampler = setInterval(() => {
    peakBudget = Math.max(peakBudget, vm.netMux?.budgetUsed ?? 0);
  }, 5);
  const t0 = performance.now();
  const r = await vm.sh(script, { timeoutMs: 120_000 });
  const ms = since(t0);
  clearInterval(sampler);
  const lines = r.stdout.toString().trim().split("\n");
  const bytes = lines.map((l) => Number(l.replace(/^ok:/, "").trim())).filter((n) => Number.isFinite(n));
  const total = bytes.reduce((a, b) => a + b, 0);
  const expected = streams * mibEach * MIB;
  await waitFor("the relayed streams to close", () => relay.live === 0);
  record({
    bench: BENCH,
    item: label,
    value: { streams, mibEach, direction, totalMiBps: r1(total / MIB / (ms / 1000)), perStreamMiBps: r1(total / MIB / (ms / 1000) / streams), s: r1(ms / 1000), complete: total === expected, peakBudgetUsedMiB: r1(peakBudget / MIB), budgetMiB: MUX_MEMORY_BUDGET_BYTES / MIB },
    method: `guest \`dd | nc\` (upload) or \`nc | wc -c\` (download) × ${streams} at once through bridge, rf.net mux and EgressRelay to a stand-in proxy; host wall time of the guest command; HostMux.budgetUsed sampled every 5 ms`,
  });
  if (total !== expected) throw new Error(`${label}: ${total} of ${expected} bytes: ${r.stdout.toString().slice(0, 200)} ${r.stderr.toString().slice(0, 200)}`);
}

describe("mux throughput under the credit budget (VM-MX-9)", () => {
  test(
    "1 × 200 MiB, 8 × 50 MiB and 64 × 8 MiB, upload and download",
    async () => {
      await bulk("bulk upload 1 × 200 MiB", 1, 200, "upload");
      await bulk("bulk download 1 × 200 MiB", 1, 200, "download");
      await bulk("bulk upload 8 × 50 MiB", 8, 50, "upload");
      await bulk("bulk download 8 × 50 MiB", 8, 50, "download");
      await bulk("bulk upload 64 × 8 MiB (the per-session cap)", 64, 8, "upload");
      await bulk("bulk download 64 × 8 MiB (the per-session cap)", 64, 8, "download");
      // Latency on a second stream while one bulk download runs (head-of-line check).
      mode = { kind: "source", bytes: 400 * MIB };
      const bulkRun = vm.sh("nc 127.0.0.1 61080 </dev/null | wc -c", { timeoutMs: 120_000 });
      await sleep(300);
      const rt: number[] = [];
      for (let i = 0; i < 20; i += 1) {
        const t = performance.now();
        await vm.sh("true");
        rt.push(since(t));
      }
      const done = await bulkRun;
      record({
        bench: BENCH,
        item: "exec round trip (rf.ctl) during a 400 MiB download on rf.net",
        value: { p50Ms: pct(rt, 0.5), p95Ms: pct(rt, 0.95), downloadComplete: done.stdout.toString().trim() === String(400 * MIB) },
        method: "20 `true` execs on rf.ctl while one guest download streams on rf.net",
      });
    },
    BENCH_DEADLINE_MS,
  );
});

describe("per-session stream cap and the budget it holds (VM-MX-9, VM-BR-3)", () => {
  test(
    `${RELAY_SESSION_MAX_STREAMS} held streams per session; the next is refused by the relay; budget used at the cap`,
    async () => {
      mode = { kind: "hold" };
      refused.length = 0;
      // Each held stream: the guest sends 1 MiB and keeps the connection open (the stand-in never reads past its window).
      const r = vm.sh(`for i in $(seq ${RELAY_SESSION_MAX_STREAMS + 1}); do (dd if=/dev/zero bs=1M count=1 2>/dev/null; sleep 30) | nc 127.0.0.1 61080 & done; sleep 3; echo spawned`, { timeoutMs: 60_000 });
      await waitFor("the relay to hold the cap", () => session?.live === RELAY_SESSION_MAX_STREAMS && refused.length >= 1, 30_000);
      await sleep(1_000);
      record({
        bench: BENCH,
        item: "relay per-session cap",
        value: {
          liveAtCap: session?.live,
          refused: [...refused],
          muxLiveStreams: vm.netMux?.liveStreams,
          budgetUsedMiB: r1((vm.netMux?.budgetUsed ?? 0) / MIB),
          budgetMiB: MUX_MEMORY_BUDGET_BYTES / MIB,
          windowKiB: MUX_MAX_WINDOW_BYTES / 1024,
          inboxBytesMiB: r1(held.reduce((a, d) => a + ((d as Duplex & { readableLength: number }).readableLength ?? 0), 0) / MIB),
        },
        method: `${RELAY_SESSION_MAX_STREAMS + 1} guest connections each writing 1 MiB and staying open against a stand-in that never consumes; relay live count, refusals, HostMux.budgetUsed`,
      });
      for (const d of held.splice(0)) d.destroy();
      await r;
      await waitFor("the held streams to close", () => relay.live === 0, 60_000);
    },
    BENCH_DEADLINE_MS,
  );
});
