// A project daemon of another Runfree build, met by this build's CLI (OLD-2
// on the VM path; spec VM-PD-7, plan S4, VM-T-2 "upgrade mismatch"; VM
// runtime plan WP6.6). Through the real built CLIs (`RUNFREE_BACKEND=vm`):
//
//   other build's `runfree up` ─▶ its daemon and proxy VM run this project
//   a session lives on that daemon
//     this CLI's policy change ─▶ saved, not applied; names `runfree stop`;
//                                 the daemon, its proxy and the session go on
//   the session ends
//     this CLI's next apply ─▶ the other daemon is stopped, this build's is
//                              started, then the change applies
//
// Test-only glue: the other build is this tree compiled with another version
// label (`buildOtherCli`), installed with its own copy of the parts. The
// session on the other daemon is added on a held projectd connection, as its
// CLI would add it (the other build's own launch would build and convert a
// second agent image, which this proof does not need); it boots the disk this
// project's CLI converted.

import fs from "node:fs";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { imagesDir } from "../../../packages/cli/src/vm/image-convert.ts";
import { connectProjectd, type ProjectdConnection } from "../../../packages/cli/src/vm/projectd/client.ts";
import { buildOtherCli, CliProject, installCli, shown } from "./cli-live.ts";
import { leftoverFixtureState, processAlive, waitFor } from "./fixture.ts";

const OTHER_VERSION = "0.6.99-rfvm-other";
const DIGEST = `sha256:${"b".repeat(64)}`;

let project: CliProject;
let other: string;
let owner: ProjectdConnection | undefined;

beforeAll(() => {
  project = CliProject.create();
  other = installCli(path.join(project.root, "other"), buildOtherCli(path.join(project.root, "other-build"), OTHER_VERSION), OTHER_VERSION);
  // This build converts the agent image once (the session below boots it), then stops.
  const ran = project.run(["run", "claude", "--prompt-file", project.prompt("noop", "true\n")]);
  if (ran.status !== 0) throw new Error(`the first run failed: ${shown(ran)}`);
  project.ok(["stop"]);
}, 15 * 60_000);

afterAll(() => {
  owner?.close();
  project?.dispose();
  expect(leftoverFixtureState()).toEqual([]);
}, 10 * 60_000);

function daemonLine(): string {
  return /project daemon: .*/.exec(project.status())?.[0] ?? "(no daemon line)";
}

/** The effective generation the running proxy VM serves, from `runfree status`. */
function servedGeneration(): string | undefined {
  return /proxy VM: ready \(boot [0-9a-f-]+, effective policy generation (sha256:[0-9a-f]+)/.exec(project.status())?.[1];
}

describe("OLD-2: a daemon of another build", () => {
  test("with a live session: this CLI's policy change is saved, not applied, and names runfree stop; the daemon, its proxy VM and the session go on", async () => {
    const up = project.run(["up"], { bin: other });
    expect(up.status, shown(up)).toBe(0);
    expect(daemonLine()).toContain(`build ${OTHER_VERSION}`);
    const otherPid = project.daemonPid() as number;
    const served = servedGeneration();
    expect(served).toBeDefined();

    const disk = fs.readdirSync(imagesDir(project.stateDir)).find((n) => n.endsWith(".ext4"));
    expect(disk).toBeDefined();
    owner = await connectProjectd(project.paths, OTHER_VERSION);
    const added = await owner?.request({
      op: "addSession",
      agent: "claude",
      projectId: project.hash,
      sessionId: "rf-20261125-0ld2aa",
      selectedAgentImageId: DIGEST,
      sessionAgentGenerationDigest: DIGEST,
      controlPlaneGenerationDigest: DIGEST,
      admissionContractEpoch: 1,
      launchMode: "interactive",
      name: "other build",
      command: "claude",
      startedAt: new Date().toISOString(),
      vm: { disk: path.join(imagesDir(project.stateDir), disk as string), shares: [{ name: "m0", kind: "dir", source: project.projectRoot, target: "/workspace", readOnly: false }] },
    }, 5 * 60_000);
    expect(added, JSON.stringify(added)).toMatchObject({ ok: true });
    expect(project.status()).toMatch(/agent sessions: 1 live/);

    const change = project.run(["host", "add", "old2-waiting.rfvm.invalid"]);
    expect(change.output, shown(change)).toMatch(/another Runfree build/);
    expect(change.output).toMatch(/runfree stop/);
    expect(project.daemonPid()).toBe(otherPid);
    expect(daemonLine()).toContain(`build ${OTHER_VERSION}`);
    expect(servedGeneration()).toBe(served);
    expect(project.status()).toMatch(/agent sessions: 1 live/);
  }, 15 * 60_000);

  test("with no session: this CLI replaces the daemon with its own build, then applies the change", async () => {
    const otherPid = project.daemonPid() as number;
    const served = servedGeneration();
    owner?.close();
    owner = undefined;
    await waitFor("the other daemon to end the session", () => /agent sessions: 0 live/.test(project.status()), 60_000);

    const applied = project.run(["policy", "use-approved"]);
    expect(applied.status, shown(applied)).toBe(0);
    expect(applied.output).toMatch(/replaced/);
    expect(processAlive(otherPid)).toBe(false);
    expect(daemonLine()).toContain(`build ${project.run(["version"]).stdout.trim()}`);
    const now = servedGeneration();
    expect(now).toBeDefined();
    expect(now).not.toBe(served);
  }, 15 * 60_000);
});
