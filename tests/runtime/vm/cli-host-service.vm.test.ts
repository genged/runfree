// A host-service download on the VM backend, end to end through the real
// built CLI and its compiled parts (`RUNFREE_BACKEND=vm`; spec VM-HS-1,
// VM-PX-13): the agent VM's curl, reading at a fixed rate, downloads from a
// host listener that closes right after sending, and must get the exact size
// and SHA-256 the host sent.
//
//   agent VM curl 127.0.0.1:P ─▶ in-guest host-service relay ─▶ egress stream
//     ─▶ projectd relay ─▶ proxy VM (guard, host-service tunnel) ─▶ host-service
//     stream ─▶ projectd ─▶ host 127.0.0.1:P (tests/support/host-download.ts)
//
// The host's side closes while most of the body is still queued toward the
// slow reader, so every hop sees a clean upstream close with bytes still owed
// to its client: a hop that destroys instead of draining delivers a short or
// reset body here, under the compiled binaries' runtime (Bun), not only under
// the Node unit tests.

import fs from "node:fs";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import {
  concurrentDownloadProbe,
  concurrentDownloadResults,
  type HostDownloadServer,
  startHostDownloadServer,
  wholeConcurrentDownloads,
} from "../../support/host-download.ts";
import { CliProject, shown } from "./cli-live.ts";
import { leftoverFixtureState } from "./fixture.ts";

/** Modest, so the gate stays fast: six at once, the slowest about 16 s (TAIL_CHECK_RATES). */
const TOTAL = 32 * 1024 * 1024 + 13;

let project: CliProject;
let host: HostDownloadServer;

beforeAll(async () => {
  host = await startHostDownloadServer();
  project = CliProject.create();
}, 10 * 60_000);

afterAll(() => {
  project?.dispose();
  host?.stop();
  expect(leftoverFixtureState()).toEqual([]);
}, 10 * 60_000);

describe("host-service download tail (VM-HS-1, VM-PX-13)", () => {
  test("downloads from a host service that closes right after sending reach slow readers in the agent VM whole (exact size and digest)", () => {
    const added = project.ok(["host-service", "add", "bulk", "--port", String(host.port)]);
    expect(added.output).toMatch(new RegExp(`approved host service bulk: 127\\.0\\.0\\.1:${host.port}`));
    const probe = project.prompt("download", concurrentDownloadProbe(host.port, TOTAL));
    const ran = project.run(["run", "claude", "--prompt-file", probe]);
    expect(ran.status, shown(ran)).toBe(0);
    const out = fs.readFileSync(path.join(project.workspace, "run.out"), "utf8");
    expect(concurrentDownloadResults(out)).toEqual(wholeConcurrentDownloads(TOTAL));
  }, 15 * 60_000);
});
