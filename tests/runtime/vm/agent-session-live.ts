// Live agent-VM sessions through the production launch and attach (VM
// runtime spec D30, VM-PD-3; plan WP3.1, WP3.3): SessionTable.add ─▶
// AgentVmLauncher (session folder, virtiofsd + QEMU under rfconfine) ─▶
// createAgentVmAttach (boot and netns proofs, both muxes, QMP). Only the
// proxy VM is a stand-in. Shared by root-disk.vm.test.ts and
// bridge-crash.vm.test.ts.

import fs from "node:fs";
import type { Duplex } from "node:stream";

import { AgentVmLauncher, createAgentVmAttach, defaultAgentVmAttachDeps, defaultAgentVmDeps } from "../../../packages/cli/src/vm/agent-vm.ts";
import { captureExec, type CapturedExec, type ExecChannel, openExec } from "../../../packages/cli/src/vm/exec-client.ts";
import { ProjectdChildren } from "../../../packages/cli/src/vm/projectd/children.ts";
import { defaultSessionTableDeps, SessionTable } from "../../../packages/cli/src/vm/projectd/sessions.ts";
import { projectdPathsForVmDir } from "../../../packages/cli/src/vm/projectd/state.ts";
import type { VmFixture } from "./fixture.ts";

const DIGEST = `sha256:${"c".repeat(64)}`;
const PROJECT = "0123456789ab";
export const ROOT_IDS = { uid: 0, gid: 0 } as const;
const GUEST_ENV = { PATH: "/run/rf:/rftest" } as const;

export type LiveSessions = Readonly<{
  table: SessionTable;
  logs: string[];
  /** addSession with the given image disk (default: the fixture's); returns the session key. */
  add(n: number, disk?: string): Promise<string>;
  /** One exec stream through openStream, captured. */
  run(key: string, argv: readonly string[], ids?: Readonly<{ uid: number; gid: number }>, timeoutMs?: number): Promise<CapturedExec>;
  /** One exec stream through openStream, left running. */
  start(key: string, argv: readonly string[]): ExecChannel;
}>;

export function liveSessions(fixture: VmFixture, proxyOpen: (service: number) => Duplex = () => {
  throw new Error("no proxy VM here");
}): LiveSessions {
  const logs: string[] = [];
  const paths = projectdPathsForVmDir(fixture.folders.stateDir, fixture.folders.vmDir);
  const children = new ProjectdChildren();
  const attach = createAgentVmAttach(defaultAgentVmAttachDeps((l) => logs.push(l)));
  const launcher = new AgentVmLauncher(
    defaultAgentVmDeps({ paths, uid: process.getuid?.() ?? -1, children, log: (l) => logs.push(l), execPath: fixture.execPath, manifest: fixture.manifest, attach }),
  );
  const table = new SessionTable(
    defaultSessionTableDeps(
      {
        proxy: { put: async () => undefined, remove: async () => undefined, open: proxyOpen, restart: async () => undefined },
        launchAgentVm: (launch) => launcher.launch(launch),
      },
      (l) => logs.push(l),
      PROJECT,
    ),
  );
  const stream = (key: string): Duplex => {
    const s = table.openStream({ key, service: "exec" });
    if ("ok" in s) throw new Error(`openStream refused: ${s.message}`);
    return s;
  };
  return {
    table,
    logs,
    async add(n, disk = fixture.imagePath) {
      if (!fs.existsSync(disk)) throw new Error(`no image disk ${disk}`);
      const reply = await table.add({}, {
        agent: "claude",
        projectId: PROJECT,
        sessionId: `rf-20261125-00000${n}`,
        selectedAgentImageId: DIGEST,
        sessionAgentGenerationDigest: DIGEST,
        controlPlaneGenerationDigest: DIGEST,
        admissionContractEpoch: 1,
        launchMode: "interactive",
        name: `live-${n}`,
        command: "claude",
        startedAt: "2026-11-25T10:00:00.000Z",
        vm: { disk, shares: [] },
      });
      if (!reply.ok) throw new Error(`addSession refused: ${reply.code} ${reply.message} ${logs.join(" | ")}`);
      return reply.key;
    },
    run: (key, argv, ids = ROOT_IDS, timeoutMs = 60_000) =>
      captureExec(stream(key), { argv, ...ids, cwd: "/", env: GUEST_ENV }, { label: argv.join(" "), timeoutMs }),
    start: (key, argv) => openExec(stream(key), { argv, ...ROOT_IDS, cwd: "/", env: GUEST_ENV }, { tty: false, stdout: { write: () => true }, stderr: { write: () => true } }),
  };
}
