// The agent VM launch by projectd inside addSession, live (VM runtime spec
// D30, D31, VM-PD-1a, VM-PD-4a, VM-AG-5a, VM-AG-10; plan WP3.1).
//
//   SessionTable.add ─▶ eligibility, ip-reuse, session file (recording proxy stand-in)
//     ─▶ AgentVmLauncher: session folder, file-share copies, virtiofsd + QEMU under rfconfine
//     ─▶ attach (test-only stand-in: the boot and netns proofs, nothing attached; the
//        last test runs the production attach, session-run.vm.test.ts the whole session)
//   removeSession / connection closed ─▶ helpers gone ─▶ folder gone ─▶ file and eligibility deleted
//
// A launch and teardown check only: the guest side of the shares (mounts,
// read-only after a remount, nothing else visible) is shares.vm.test.ts.

import fs from "node:fs";
import path from "node:path";

import { SESSION_ELIGIBILITY_PATH } from "@runfree/runtime-contracts/session-file";
import { afterAll, afterEach, describe, expect, test } from "vitest";

import { type AgentVmAttach, AgentVmLauncher, createAgentVmAttach, defaultAgentVmAttachDeps, defaultAgentVmDeps } from "../../../packages/cli/src/vm/agent-vm.ts";
import { captureExec } from "../../../packages/cli/src/vm/exec-client.ts";
import { QEMU_BINARY } from "../../../packages/cli/src/vm/confine.ts";
import { confinedHelperPid } from "../../../packages/cli/src/vm/helper-pid.ts";
import { proveEmptyNetns } from "../../../packages/cli/src/vm/netns-proof.ts";
import { ProjectdChildren } from "../../../packages/cli/src/vm/projectd/children.ts";
import { defaultSessionTableDeps, SessionTable } from "../../../packages/cli/src/vm/projectd/sessions.ts";
import { projectdPathsForVmDir } from "../../../packages/cli/src/vm/projectd/state.ts";
import { cmdline, leftoverFixtureState, processAlive, VmFixture, waitFor } from "./fixture.ts";

const fixture = VmFixture.create();
/** Every table a test made: a failed test's VMs end here, so one failure does not leak into the next test. */
const tables: SessionTable[] = [];
afterEach(async () => {
  await Promise.all(tables.splice(0).map((t) => t.stopAll("test end")));
});
afterAll(async () => {
  await fixture.dispose();
  expect(leftoverFixtureState()).toEqual([]);
});

const DIGEST = `sha256:${"b".repeat(64)}`;
const PROJECT = "0123456789ab";
const paths = projectdPathsForVmDir(fixture.folders.stateDir, fixture.folders.vmDir);
const uid = process.getuid?.() ?? -1;

type Seen = { folder: string; qemu: number; virtiofsd: number };

/** Test-only stand-in for the attach: the boot proof, and the netns proof of both helpers (VM-CF-3), nothing attached. */
function proofOnlyAttach(seen: Seen[]): AgentVmAttach {
  return async (vm) => {
    await waitFor("the agent VM's boot proof", () => vm.console().proof !== "pending" || undefined, 60_000);
    if (vm.console().proof !== "locked") throw new Error(`did not lock: ${vm.console().proofLine}`);
    const qemu = await waitFor("QEMU under rfconfine", () => confinedHelperPid(vm.qemuWaiterPid, QEMU_BINARY));
    const virtiofsd = await waitFor("virtiofsd under rfconfine", () => confinedHelperPid(vm.virtiofsdWaiterPid, vm.virtiofsdArgv0));
    proveEmptyNetns(qemu);
    proveEmptyNetns(virtiofsd);
    seen.push({ folder: vm.folder.path, qemu, virtiofsd });
    return {
      openCtl: () => {
        throw new Error("no attach in the WP3.1 live check");
      },
      close: () => {},
    };
  };
}

function harness(attach: AgentVmAttach) {
  const events: string[] = [];
  const logs: string[] = [];
  const children = new ProjectdChildren();
  const launcher = new AgentVmLauncher(defaultAgentVmDeps({ paths, uid, children, log: (l) => logs.push(l), execPath: fixture.execPath, manifest: fixture.manifest, attach }));
  const table = new SessionTable(
    defaultSessionTableDeps(
      {
        proxy: {
          put: async (p) => {
            events.push(`put ${p === SESSION_ELIGIBILITY_PATH ? "eligibility" : p.includes("/ip-reuse/") ? "ip-reuse" : "file"}`);
          },
          remove: async (p) => {
            events.push(`remove ${p === SESSION_ELIGIBILITY_PATH ? "eligibility" : "file"}`);
          },
          open: () => {
            throw new Error("no proxy VM here");
          },
          restart: async () => undefined,
        },
        launchAgentVm: (launch) => launcher.launch(launch),
      },
      (l) => logs.push(l),
      PROJECT,
    ),
  );
  tables.push(table);
  return { table, events, logs, children };
}

function shares() {
  const [work] = fixture.makeShares([{ name: "work", readOnly: false }]);
  const gitconfig = path.join(fixture.folders.stateDir, "gitconfig");
  fs.writeFileSync(gitconfig, "[user]\n\tname = agent\n", { mode: 0o600 });
  return [
    { name: "m0", kind: "dir", source: work?.hostPath as string, target: "/workspace", readOnly: false },
    { name: "m1", kind: "file", source: gitconfig, target: "/home/agent/.gitconfig", readOnly: true },
    { name: "m2", kind: "volume", source: "runfree-0123456789ab_deps", target: "/workspace/node_modules", readOnly: false },
  ];
}

function body(n: number) {
  return {
    agent: "claude",
    projectId: PROJECT,
    sessionId: `rf-20261124-00000${n}`,
    selectedAgentImageId: DIGEST,
    sessionAgentGenerationDigest: DIGEST,
    controlPlaneGenerationDigest: DIGEST,
    admissionContractEpoch: 1,
    launchMode: "interactive",
    name: `live-${n}`,
    command: "claude",
    startedAt: "2026-11-24T10:00:00.000Z",
    vm: { disk: fixture.imagePath, shares: shares() },
  };
}

const sessionEntries = () => fs.readdirSync(fixture.folders.vmDir).filter((n) => n.startsWith("s-") || n.startsWith(".trash-"));

describe("agent VM launch inside addSession (WP3.1)", () => {
  test("addSession launches the VM in its own session folder; removeSession kills both helpers and removes the folder", async () => {
    const seen: Seen[] = [];
    const h = harness(proofOnlyAttach(seen));
    const owner = {};
    const reply = await h.table.add(owner, body(1));
    if (!reply.ok) throw new Error(`addSession refused: ${reply.code} ${reply.message} ${h.logs.join(" | ")}`);
    const [vm] = seen as [Seen];
    expect(path.dirname(vm.folder)).toBe(fixture.folders.vmDir);
    expect(path.basename(vm.folder)).toMatch(new RegExp(`^s-${reply.slot}-[0-9a-f]{6}$`));
    // VM-PD-1a: QEMU's three chardev sockets in the session folder; virtiofsd's
    // folder `fs/` beside them. virtiofsd serves one client: once QEMU has
    // connected it closes and unlinks its listening socket `fs/s`.
    for (const sock of ["ctl", "net", "qmp"]) expect(fs.lstatSync(path.join(vm.folder, sock)).isSocket()).toBe(true);
    expect(fs.lstatSync(path.join(vm.folder, "fs")).isDirectory()).toBe(true);
    expect(fs.existsSync(path.join(vm.folder, "fs", "s"))).toBe(false);
    // VM-AG-5a: the file share is a folder holding only a copy of that file.
    expect(fs.readdirSync(path.join(vm.folder, "f", "m1"))).toEqual([".gitconfig"]);
    // VM-AG-10 and VM-AG-1: the running QEMU has 2 GiB, 2 vCPUs and the disk snapshot=on.
    const argv = cmdline(vm.qemu) ?? [];
    expect(argv[argv.indexOf("-m") + 1]).toBe("2048");
    expect(argv[argv.indexOf("-smp") + 1]).toBe("2");
    expect(argv.some((a) => a.startsWith(`id=image,file=${fixture.imagePath},`) && a.includes(",snapshot=on,"))).toBe(true);
    expect(fs.lstatSync(path.join(fixture.folders.stateDir, "vm-volumes", "runfree-0123456789ab_deps")).isDirectory()).toBe(true);
    // F1: eligibility before the binding and the file.
    expect(h.events).toEqual(["put eligibility", "put ip-reuse", "put file"]);

    h.events.length = 0;
    expect(await h.table.remove(owner, { key: reply.key })).toEqual({ ok: true, removed: true });
    expect(processAlive(vm.qemu) || processAlive(vm.virtiofsd)).toBe(false);
    expect(fs.existsSync(vm.folder)).toBe(false);
    expect(sessionEntries()).toEqual([]);
    expect(h.events).toEqual(["remove file", "remove eligibility"]);
    expect(h.children.size).toBe(0);
  });

  test("the connection closing (VM-PD-4a) and the daemon stopping each end their VMs and folders", async () => {
    const seen: Seen[] = [];
    const h = harness(proofOnlyAttach(seen));
    const a = await h.table.add({}, body(2));
    const owner = {};
    const b = await h.table.add(owner, body(3));
    expect([a.ok, b.ok]).toEqual([true, true]);
    expect(sessionEntries()).toHaveLength(2);
    await h.table.endOwner(owner, "its connection closed");
    expect(processAlive((seen[1] as Seen).qemu)).toBe(false);
    expect(processAlive((seen[0] as Seen).qemu)).toBe(true);
    expect(sessionEntries()).toEqual([path.basename((seen[0] as Seen).folder)]);
    await h.table.stopAll("projectd stopping");
    expect(seen.some((v) => processAlive(v.qemu) || processAlive(v.virtiofsd))).toBe(false);
    expect(sessionEntries()).toEqual([]);
  });

  test("the production attach (WP3.3): boot proof, netns proofs and muxes, so an exec over openStream runs in the VM", async () => {
    const h = harness(createAgentVmAttach(defaultAgentVmAttachDeps(() => undefined)));
    const reply = await h.table.add({}, body(4));
    if (!reply.ok) throw new Error(`addSession refused: ${reply.code} ${reply.message}`);
    const stream = h.table.openStream({ key: reply.key, service: "exec" });
    if ("ok" in stream) throw new Error(`openStream refused: ${stream.message}`);
    const r = await captureExec(stream, { argv: ["/run/rf/busybox", "id", "-u"], uid: 1000, gid: 1000, cwd: "/", env: { PATH: "/run/rf" } }, { label: "id", timeoutMs: 20_000 });
    expect(r.stdout.toString()).toBe("1000\n");
    await h.table.stopAll("test end");
    expect(sessionEntries()).toEqual([]);
  });
});
