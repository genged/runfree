// Host mux against the real guest bridge, live (VM runtime spec §7,
// VM-MX-5, VM-MX-7, VM-BR-4, SEC-1; plan WP1.6, WP1.7).
//
//   guest 127.0.0.1:61080 ─▶ bridge ─▶ rf.net egress (8080) ─▶ host mux ─▶ EgressRelay ─▶ proxy session stream
//   guest root, any other open on rf.ctl or rf.net ─▶ host mux RST, before any forward
//
// The relay here is the production `EgressRelay`; only its proxy side (the
// proxy VM's rf.net mux, phase 2) is a recording stand-in.
//
// One file for both hosts (host-fixture.ts): the agent VM boots through
// QEMU on Linux and through rf-vz on macOS; the bridge and the host mux are
// the same code on both.

import { Duplex } from "node:stream";

import { MUX_SERVICES, type MuxVerdict, sessionService } from "@runfree/runtime-contracts/vm-mux-frames";
import { afterAll, describe, expect, test } from "vitest";

import type { MuxStream } from "../../../packages/cli/src/vm/mux.ts";
import { EgressRelay } from "../../../packages/cli/src/vm/projectd/relay.ts";
import { waitFor } from "./fixture.ts";
import { createHostVmFixture, leftoverHostFixtureState } from "./host-fixture.ts";

const fixture = createHostVmFixture();
afterAll(async () => {
  await fixture.dispose();
  expect(leftoverHostFixtureState()).toEqual([]);
});

const ROOT = { uid: 0, gid: 0 } as const;
const HOST_SERVICE_5432 = MUX_SERVICES.hostServiceBase + 5432;
/** Every service id a guest might try, except egress. */
const FORBIDDEN = [MUX_SERVICES.exec, MUX_SERVICES.ingress, MUX_SERVICES.control, MUX_SERVICES.dialer, sessionService(1), HOST_SERVICE_5432];

/** The proxy VM side of the relay: records each session-stream open; replies `pong:<what it got>`, then ends. */
function recordingProxy() {
  const opened: number[] = [];
  return {
    opened,
    proxy: {
      open(service: number): Duplex {
        opened.push(service);
        let got = "";
        const d: Duplex = new Duplex({
          read() {},
          write(chunk: Buffer, _enc, cb) {
            got += chunk.toString("utf8");
            cb();
          },
          final(cb) {
            d.push(`pong:${got}`);
            d.push(null);
            cb();
          },
        });
        return d;
      },
    },
  };
}

type Refusal = { port: "rf.ctl" | "rf.net"; service: number; reason: string };

describe("egress (VM-MX-7, VM-BR-4)", () => {
  test("a guest TCP connect to 61080 becomes one egress stream that the relay forwards to this slot's session stream, with half-close both ways", async () => {
    const { opened, proxy } = recordingProxy();
    const relay = new EgressRelay({ proxy });
    let session: ReturnType<EgressRelay["attach"]> | undefined;
    const vm = await fixture.boot({ onNetOpen: (s) => session?.onGuestOpen(s) });
    session = relay.attach(vm.slot);
    try {
      // nc half-closes after stdin; the proxy stand-in answers only after that FIN.
      const r = await vm.sh("printf ping | nc 127.0.0.1 61080");
      expect(r.status).toBe(0);
      expect(r.stdout.toString()).toBe("pong:ping");
      expect(opened).toEqual([sessionService(vm.slot)]);
      await waitFor("the relayed stream to close", () => relay.live === 0);
    } finally {
      await vm.stop();
    }
  });
});

describe("guest root cannot open any stream but egress (SEC-1, VM-MX-5)", () => {
  test("opens written by guest root on the bridge's own ports are reset before any forward; the VM keeps running", async () => {
    const { opened, proxy } = recordingProxy();
    const relay = new EgressRelay({ proxy });
    let session: ReturnType<EgressRelay["attach"]> | undefined;
    const netOpens: MuxStream[] = [];
    const ctlOpens: number[] = [];
    const refused: Refusal[] = [];
    const vm = await fixture.boot({
      onNetOpen: (s) => {
        netOpens.push(s);
        session?.onGuestOpen(s);
      },
      onCtlOpen: (s) => {
        ctlOpens.push(s.service);
        s.destroy();
      },
      onRefused: (port, verdict: Extract<MuxVerdict, { kind: "refuse" }>, service) => refused.push({ port, service, reason: verdict.reason }),
    });
    session = relay.attach(vm.slot);
    try {
      // rf.ctl: the guest may open nothing (VM-MX-7), egress included.
      const ctlServices = [...FORBIDDEN, MUX_SERVICES.egress];
      const ctl = await vm.exec(["/rftest/guest_mux_open", "rf.ctl", "1000001", ...ctlServices.map(String)], ROOT);
      expect(ctl.stderr.toString()).toBe("");
      expect(ctl.stdout.toString()).toMatch(/\nsent\n$/);
      // rf.net: egress first (the positive control: the same tool's open is accepted), then every other id.
      const netServices = [MUX_SERVICES.egress, ...FORBIDDEN];
      const net = await vm.exec(["/rftest/guest_mux_open", "rf.net", "1000001", ...netServices.map(String)], ROOT);
      expect(net.stdout.toString()).toMatch(/\nsent\n$/);

      await waitFor("every forbidden guest open to be refused", () => refused.length >= ctlServices.length + FORBIDDEN.length);
      expect(refused.filter((r) => r.port === "rf.ctl").map((r) => r.service)).toEqual(ctlServices);
      expect(refused.filter((r) => r.port === "rf.net").map((r) => r.service)).toEqual(FORBIDDEN);
      expect(new Set(refused.map((r) => r.reason))).toEqual(new Set(["forbidden"]));
      // Nothing forbidden reached a handler, the relay, or the proxy side.
      expect(ctlOpens).toEqual([]);
      expect(netOpens.map((s) => [s.service, s.opener])).toEqual([[MUX_SERVICES.egress, "guest"]]);
      expect(opened).toEqual([sessionService(vm.slot)]);
      // A refusal is not a violation: both muxes stay up and exec still works.
      expect(vm.violations).toEqual([]);
      expect([vm.ctl?.state, vm.netMux?.state]).toEqual(["ready", "ready"]);
      expect((await vm.sh("echo still-here")).stdout.toString()).toBe("still-here\n");
    } finally {
      await vm.stop();
    }
  });

  test("guest root has no network: only `lo`, no route, no address but loopback; TCP, UDP, DNS and an IP literal fail", async () => {
    const vm = await fixture.boot();
    try {
      const r = await vm.sh(
        [
          "ls /sys/class/net",
          "echo routes:$(ip route | wc -l):$(ip -6 route | wc -l)",
          "ip route get 1.1.1.1 2>&1 | head -1",
          "nc -w 2 1.1.1.1 443 </dev/null >/dev/null 2>&1; echo tcp:$?",
          "printf x | nc -u -w 2 1.1.1.1 53 >/dev/null 2>&1; echo udp:$?",
          "nslookup example.com >/dev/null 2>&1; echo dns:$?",
        ].join("; "),
        ROOT,
      );
      const out = r.stdout.toString().split("\n");
      expect(out[0]).toBe("lo");
      expect(out[1]).toBe("routes:0:0");
      expect(out[2]).toMatch(/Network is unreachable/);
      expect(out.slice(3, 6)).toEqual([expect.stringMatching(/^tcp:[1-9]/), expect.stringMatching(/^udp:[1-9]/), expect.stringMatching(/^dns:[1-9]/)]);
    } finally {
      await vm.stop();
    }
  });
});
