import { afterEach, describe, expect, test, vi } from "vitest";

const seams = vi.hoisted(() => ({ backend: "docker" as "docker" | "vm", calls: [] as string[], logs: undefined as string | undefined }));

vi.mock("../runtime/backend.ts", () => ({
  runtimeBackendName: () => seams.backend,
  runtimeBackend: () => ({
    logs: () => {
      seams.calls.push("logs");
      return seams.logs === undefined ? { ok: false, message: "no proxy" } : { ok: true, logs: seams.logs };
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

import { doctorIntent, doctorJsonIntent } from "./diagnostics.ts";

afterEach(() => {
  seams.calls.length = 0;
  seams.logs = undefined;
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

describe("runfree doctor --json", () => {
  function report(tail?: string): Record<string, unknown> {
    const out: string[] = [];
    vi.spyOn(console, "log").mockImplementation((line: string) => { out.push(line); });
    doctorJsonIntent({ tail });
    expect(out).toHaveLength(1);
    return JSON.parse(out[0]) as Record<string, unknown>;
  }
  const denial = (host: string) => `proxy-denial: ${JSON.stringify({
    v: 1, ts: "2026-06-10T12:00:00.000Z", reason: "host-not-allowlisted", host, method: "GET",
  })}`;

  test("lists every host and says when older lines were not read", () => {
    seams.logs = Array.from({ length: 12 }, (_unused, index) => denial(`h${index}.example.com`)).join("\n");
    const whole = report("50");
    expect(whole).toMatchObject({ version: 1, ok: true, log: { tail: 50, lines: 12, truncated: false }, suppressed: 0 });
    expect(whole.refusals).toHaveLength(12);
    expect(report("12")).toMatchObject({ log: { truncated: true } });
  });

  test("unreadable logs are an error with a code, never an empty list", () => {
    vi.spyOn(console, "log").mockImplementation(() => undefined);
    expect(() => doctorJsonIntent({})).toThrow(expect.objectContaining({ code: "logs-unavailable", message: "no proxy" }));
  });
});
