// POL-4 on the VM backend (plan WP6.5): a control capture never runs beside
// a live agent VM session, which the project daemon alone knows about; a
// daemon that does not answer counts as live (R-2). The VM view is faked.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

const seams = vi.hoisted(() => ({ vm: { kind: "none" } as { kind: "none" } | { kind: "live"; count: number } | { kind: "unknown"; reason: string; hung: boolean } }));
vi.mock("../runtime/live-sessions.ts", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../runtime/live-sessions.ts")>()),
  vmLiveSessions: async () => seams.vm,
}));

import { projectInfo } from "../config.ts";
import type { RuntimeContext, RuntimeIO } from "../runtime/types.ts";
import { LivePerSessionAgentsError, ProjectQuiesceError, withQuiescedProject } from "./quiesce.ts";

let root: string;
let context: RuntimeContext;
const io = { run: () => 0, confirm: () => false, admin: async () => 0 } as unknown as RuntimeIO;

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-quiesce-vm-"));
  const projectRoot = path.join(root, "project");
  fs.mkdirSync(path.join(projectRoot, ".runfree"), { recursive: true });
  const env = { XDG_STATE_HOME: path.join(root, "state"), XDG_CONFIG_HOME: path.join(root, "config") };
  context = { projectRoot, project: projectInfo(projectRoot, env), runtimeRoot: path.join(root, "runtime"), env } as unknown as RuntimeContext;
});
afterEach(() => {
  seams.vm = { kind: "none" };
  fs.rmSync(root, { recursive: true });
});

describe("withQuiescedProject beside VM sessions", () => {
  test("a live agent VM session refuses the capture before the action runs", async () => {
    seams.vm = { kind: "live", count: 2 };
    const action = vi.fn(() => "captured");
    const error = await withQuiescedProject(context, io, action).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(LivePerSessionAgentsError);
    expect((error as Error).message).toMatch(/2 agent VM sessions are running; end the sessions, then retry the control change/);
    expect(action).not.toHaveBeenCalled();
    // Reclaim: once they end, the capture runs.
    seams.vm = { kind: "none" };
    await expect(withQuiescedProject(context, io, action)).resolves.toBe("captured");
  });

  test("a daemon that does not answer refuses too, naming `runfree stop --force`", async () => {
    seams.vm = { kind: "unknown", reason: "the project daemon holds its lock but does not answer", hung: true };
    const action = vi.fn(() => "captured");
    const error = await withQuiescedProject(context, io, action).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ProjectQuiesceError);
    expect((error as Error).message).toContain("`runfree stop --force`");
    expect(action).not.toHaveBeenCalled();
  });

  test("review L3: an unsafe vm/ folder refuses with the folder's own fix, not `runfree stop --force` (which meets the same check)", async () => {
    seams.vm = { kind: "unknown", reason: "refusing to use the project daemon: /s/vm has mode 0755, not 0700. Run chmod 700 /s/vm and run `runfree` again.", hung: false };
    const error = await withQuiescedProject(context, io, () => "x").catch((e: unknown) => e);
    expect((error as Error).message).toContain("Run chmod 700 /s/vm");
    expect((error as Error).message).not.toContain("stop --force");
  });

  test("a typed mutation that opts in to live sessions still runs beside them", async () => {
    seams.vm = { kind: "live", count: 1 };
    await expect(withQuiescedProject(context, io, () => "mutated", { allowLiveSessions: true })).resolves.toBe("mutated");
  });
});
