// A guest bridge crash in a session VM, live (VM runtime spec VM-MX-9,
// VM-MX-10, VM-MX-11, VM-PD-4a; Phase 7.1 L3).
//
// In the agent VM the bridge is PID 1, so it cannot restart: guest root
// ptraces it and continues it with SIGKILL (`guest_bridge_kill`), the guest
// kernel panics, `panic=-1` reboots and `-no-reboot` ends QEMU. The host side:
//
//   session A: exec streams + one relayed egress stream ─▶ all end with an error
//              mux budget and relay slots freed ─▶ session ended, folder gone
//   session B: untouched, its long exec stream and new streams still work

import { Duplex } from "node:stream";

import { afterAll, afterEach, describe, expect, test } from "vitest";

import type { ExecOutcome } from "../../../packages/cli/src/vm/exec-client.ts";
import { type LiveSessions, liveSessions } from "./agent-session-live.ts";
import { leftoverFixtureState, VmFixture, waitFor } from "./fixture.ts";

const fixture = VmFixture.create();
const tables: LiveSessions[] = [];
afterEach(async () => {
  await Promise.all(tables.splice(0).map((s) => s.table.stopAll("test end")));
});
afterAll(async () => {
  await fixture.dispose();
  expect(leftoverFixtureState()).toEqual([]);
});

/** The proxy VM's session stream stand-in: holds every stream open until the other side ends it. */
function holdingProxy() {
  const open: Duplex[] = [];
  return {
    open,
    proxyOpen: (): Duplex => {
      const d = new Duplex({
        read() {},
        write(_chunk, _enc, cb) {
          cb();
        },
      });
      open.push(d);
      return d;
    },
  };
}

const settled = (p: Promise<ExecOutcome>) => {
  let v: ExecOutcome | undefined;
  void p.then((o) => (v = o));
  return () => v;
};

describe("guest bridge crash (VM-MX-10, VM-MX-11)", () => {
  test("guest root kills the bridge (PID 1): that session's streams end, its budget is freed, the session ends; another session is untouched", async () => {
    const proxy = holdingProxy();
    const s = liveSessions(fixture, proxy.proxyOpen);
    tables.push(s);
    const a = await s.add(1);
    const b = await s.add(2);

    // Live host streams on both sessions: a long exec each, and one relayed egress stream in A.
    const longA = s.start(a, ["/run/rf/busybox", "sleep", "600"]);
    const longB = s.start(b, ["/run/rf/busybox", "sleep", "600"]);
    const egressA = s.start(a, ["/run/rf/busybox", "sh", "-c", "/run/rf/busybox sleep 600 | /run/rf/busybox nc 127.0.0.1 61080"]);
    await waitFor("A's egress stream to be relayed", () => s.table.relayed === 1 || undefined, 30_000);
    const exitA = settled(longA.exit);
    const exitEgress = settled(egressA.exit);
    const exitB = settled(longB.exit);

    const kill = await s.run(a, ["/rftest/guest_bridge_kill"]).catch((error: Error) => error);
    // The exec that killed the bridge never gets an exit status: its stream ends with the link.
    expect(kill).toBeInstanceOf(Error);

    await waitFor("A's streams to end", () => (exitA() !== undefined && exitEgress() !== undefined) || undefined, 30_000);
    expect(exitA()?.kind).toBe("lost");
    expect(exitEgress()?.kind).toBe("lost");
    // Budget freed: the relayed stream and its proxy side are gone, and A left the table.
    await waitFor("A's relay slot to be freed", () => s.table.relayed === 0 || undefined, 30_000);
    await waitFor("session A to end", () => (s.table.liveSession(a) === undefined && s.table.size === 1) || undefined, 30_000);
    expect(proxy.open.every((d) => d.destroyed || d.writableEnded)).toBe(true);
    expect(s.logs.some((l) => /violation/.test(l))).toBe(false);

    // B: its long stream still runs, a new stream works.
    expect(exitB()).toBeUndefined();
    expect(s.table.liveSession(b)).toBeDefined();
    const r = await s.run(b, ["/run/rf/busybox", "echo", "still-here"]);
    expect(r.stdout.toString()).toBe("still-here\n");
    longB.kill();
  }, 180_000);
});
