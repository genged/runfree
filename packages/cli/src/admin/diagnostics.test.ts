import { afterEach, describe, expect, test, vi } from "vitest";

const seams = vi.hoisted(() => ({ backend: "docker" as "docker" | "vm", calls: [] as string[] }));

vi.mock("../runtime/backend.ts", () => ({
  runtimeBackendName: () => seams.backend,
  runtimeBackend: () => ({
    logs: () => {
      seams.calls.push("logs");
      return { ok: false, message: "no proxy" };
    },
  }),
}));
vi.mock("../vm/host-support.ts", () => ({
  vmHostPrerequisiteReport: () => {
    seams.calls.push("vm-checks");
    return ["VM host checks (RUNFREE_BACKEND=vm):", "  ok   host: Linux x86_64"];
  },
}));
vi.mock("./admin-core.ts", async (importOriginal) => ({
  ...await importOriginal<typeof import("./admin-core.ts")>(),
  loadPolicy: () => ({ raw: { hosts: [], tokens: {} } }),
  currentAdminState: () => ({ projectRoot: "/nonexistent-runfree-doctor", env: { child: {} } }),
}));
vi.mock("../config.ts", async (importOriginal) => ({
  ...await importOriginal<typeof import("../config.ts")>(),
  projectInfo: () => ({ config: { agents: { default: "claude" } } }),
  resolveAgentCommand: () => undefined,
}));

import { doctorIntent } from "./diagnostics.ts";

afterEach(() => {
  seams.calls.length = 0;
  vi.restoreAllMocks();
});

describe("runfree doctor host checks (VM-AST-1)", () => {
  test("with RUNFREE_BACKEND=vm the VM host checks print before the runtime is read", () => {
    seams.backend = "vm";
    const out: string[] = [];
    vi.spyOn(console, "log").mockImplementation((line: string) => out.push(line));
    doctorIntent({ postFailure: false });
    expect(seams.calls).toEqual(["vm-checks", "logs"]);
    expect(out.slice(0, 2)).toEqual(["VM host checks (RUNFREE_BACKEND=vm):", "  ok   host: Linux x86_64"]);
  });

  test("the Docker backend prints no VM checks (unchanged doctor)", () => {
    seams.backend = "docker";
    const out: string[] = [];
    vi.spyOn(console, "log").mockImplementation((line: string) => out.push(line));
    doctorIntent({ postFailure: false });
    expect(seams.calls).toEqual(["logs"]);
    expect(out).toEqual(["doctor: no proxy"]);
  });

  test("a post-failure diagnosis skips the host checks", () => {
    seams.backend = "vm";
    vi.spyOn(console, "log").mockImplementation(() => undefined);
    doctorIntent({ postFailure: true });
    expect(seams.calls).toEqual(["logs"]);
  });
});
