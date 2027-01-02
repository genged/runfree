// Sessions in the daemon's session table with real agent VMs on macOS, live
// (VM runtime spec VM-PD-3, VM-PD-4a, VM-BR-4, SESS-8, D30; plan phase M,
// M1): sessions.vm.test.ts's assertions with rf-vz in place of QEMU and
// virtiofsd.
//
//   guest nc 127.0.0.1:61080 ─▶ rf.net egress ─▶ SessionTable relay ─▶ proxy session stream 100000+slot
//   endOwner (connection closed) ─▶ relay cut ─▶ rf-vz gone ─▶ session file deleted
//
// The session table, relay and slot allocator are production code. The agent
// VM boot is the fixture's (MacVmFixture.boot, through VzLauncher) and the
// proxy VM is a recording stand-in, as in the Linux file.

import { Duplex } from "node:stream";

import { SESSION_ELIGIBILITY_PATH, sessionFilePath } from "@runfree/runtime-contracts/session-file";
import { sessionService } from "@runfree/runtime-contracts/vm-mux-frames";
import { afterAll, describe, expect, test } from "vitest";

import { defaultSessionTableDeps, ipReusePath, SessionTable } from "../../../../packages/cli/src/vm/projectd/sessions.ts";
import { processAlive } from "../../../../packages/cli/src/vm/projectd/state.ts";
import { waitFor } from "../fixture.ts";
import { leftoverMacFixtureState, type MacAgentVm, MacVmFixture } from "./mac-fixture.ts";

const fixture = MacVmFixture.create();
afterAll(async () => {
  await fixture.disposeVms();
  expect(leftoverMacFixtureState()).toEqual([]);
});

const DIGEST = `sha256:${"b".repeat(64)}`;
const BODY = {
  agent: "claude",
  projectId: "0123456789ab",
  sessionId: "rf-20261129-abcdef",
  selectedAgentImageId: DIGEST,
  sessionAgentGenerationDigest: DIGEST,
  controlPlaneGenerationDigest: DIGEST,
  admissionContractEpoch: 1,
  launchMode: "interactive",
  name: "live",
  command: "claude",
  startedAt: "2026-11-29T10:00:00.000Z",
  vm: { disk: "/nonexistent/agent.img", shares: [] },
};

const alive = (vm: MacAgentVm) => !vm.rfvz.exited && processAlive(vm.rfvz.pid);

function harness() {
  const events: string[] = [];
  const files = new Map<string, string>();
  const vms: MacAgentVm[] = [];
  const table = new SessionTable(
    defaultSessionTableDeps(
      {
        proxy: {
          put: async (p, data) => {
            events.push(`put ${p}`);
            files.set(p, data);
          },
          remove: async (p) => {
            events.push(`remove ${p} vms-alive=${vms.filter(alive).length}`);
            files.delete(p);
          },
          // The proxy VM's session stream: answers `pong<service>:<what it got>` after the agent's FIN.
          open: (service) => {
            events.push(`open ${service}`);
            let got = "";
            const d: Duplex = new Duplex({
              read() {},
              write(chunk: Buffer, _e, cb) {
                got += chunk.toString();
                cb();
              },
              final(cb) {
                d.push(`pong${service}:${got}`);
                d.push(null);
                cb();
              },
            });
            return d;
          },
          restart: async () => undefined,
        },
        launchAgentVm: async (launch) => {
          const vm = await fixture.boot({ onNetOpen: (s) => launch.onNetOpen(s) });
          vms.push(vm);
          const exited = vm.exited.then(() => "rf-vz exited");
          return {
            openCtl: (service) => {
              if (vm.ctl === undefined) throw new Error("no rf.ctl mux");
              return vm.ctl.open(service);
            },
            kill: () => vm.stop(),
            exited,
          };
        },
      },
      () => undefined,
      BODY.projectId,
    ),
  );
  return { table, events, files, vms };
}

describe("sessions with real agent VMs on macOS", () => {
  test("each session's egress reaches only its own slot's session stream; the connection closing kills the VM before the file goes", async () => {
    const h = harness();
    const mine = {};
    const other = {};
    const a = await h.table.add(mine, BODY);
    const b = await h.table.add(other, { ...BODY, launchMode: "headless", credentials: [], mcpServers: [] });
    if (!a.ok || !b.ok) throw new Error(`addSession refused: ${JSON.stringify([a, b])}`);
    expect([a.slot, b.slot]).toEqual([1, 2]);
    // F1: eligibility first, then the binding, then the file.
    expect(h.events.slice(0, 3)).toEqual([`put ${SESSION_ELIGIBILITY_PATH}`, `put ${ipReusePath("127.1.0.1")}`, `put ${sessionFilePath(a.key)}`]);
    const [vmA, vmB] = h.vms as [MacAgentVm, MacAgentVm];

    const ra = await vmA.sh("printf ping-a | nc 127.0.0.1 61080");
    const rb = await vmB.sh("printf ping-b | nc 127.0.0.1 61080");
    expect(ra.stdout.toString()).toBe(`pong${sessionService(1)}:ping-a`);
    expect(rb.stdout.toString()).toBe(`pong${sessionService(2)}:ping-b`);
    await waitFor("relayed streams to close", () => h.table.relayed === 0);

    await h.table.endOwner(mine, "connection closed");
    expect(alive(vmA)).toBe(false);
    // At the delete, only b's VM was alive: a's was gone first (SESS-8 order).
    expect(h.events).toContain(`remove ${sessionFilePath(a.key)} vms-alive=1`);
    expect(h.files.has(sessionFilePath(a.key))).toBe(false);
    expect(h.files.has(sessionFilePath(b.key))).toBe(true);

    // b still served after a's teardown.
    const rb2 = await vmB.sh("printf again | nc 127.0.0.1 61080");
    expect(rb2.stdout.toString()).toBe(`pong${sessionService(2)}:again`);

    // openStream exec on the live session, through the session table.
    const exec = h.table.openStream({ key: b.key, service: "exec" });
    expect(exec).toBeInstanceOf(Duplex);
    (exec as Duplex).destroy();

    await h.table.stopAll("test end");
    expect(h.table.size).toBe(0);
    expect(alive(vmB)).toBe(false);
  });

  test("the agent VM dying by itself ends its session (helper died)", async () => {
    const h = harness();
    const r = await h.table.add({}, BODY);
    if (!r.ok) throw new Error(`addSession refused: ${r.code} ${r.message}`);
    const vm = h.vms[0] as MacAgentVm;
    process.kill(vm.rfvz.pid, "SIGKILL");
    await waitFor("the session to end after its rf-vz died", () => h.table.size === 0);
    expect(h.files.has(sessionFilePath(r.key))).toBe(false);
  });
});
