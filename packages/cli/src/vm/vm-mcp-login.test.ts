// `runfree mcp auth` on the VM backend: the login's output goes through the
// shared reader, and each ending maps to the same exit code as on Docker.

import { afterEach, expect, test, vi } from "vitest";

const seams = vi.hoisted(() => ({ launch: vi.fn() }));
vi.mock("./vm-session.ts", async (importOriginal) => ({
  ...(await importOriginal<typeof import("./vm-session.ts")>()),
  launchVmSession: seams.launch,
}));
vi.mock("../runtime/mcp-auth.ts", () => ({
  resolveMcpAuthEntry: (input: { server: string }) => {
    if (input.server === "refused") throw new Error("not approved");
    return { agent: "codex", name: input.server };
  },
}));

import { vmMcpCallback } from "./vm-session-backend.ts";

const SIGN_IN = "https://auth.example.com/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A47101%2Fcallback";
const prepare = vi.fn(async () => ({ context: {} }));
const deps = {
  prepare,
  launch: {},
  report: () => undefined,
  signals: { on: () => undefined, off: () => undefined },
  runtime: async () => ({ withTokenAutoRefresh: async (_c: unknown, _i: unknown, _o: unknown, run: () => Promise<number>) => run() }),
} as never;
const login = (server = "docs") => vmMcpCallback({ agent: "codex", server }, {} as never, {} as never, deps);

afterEach(() => {
  vi.restoreAllMocks();
  seams.launch.mockReset();
  prepare.mockClear();
});

test("prints the sign-in URL from the session's pipes and reports success", async () => {
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  seams.launch.mockImplementation(async (input) => {
    input.stdio.stdout.write(Buffer.from(`${SIGN_IN}\n`));
    return { result: { outcome: { kind: "exited", status: 0 }, exitCode: 0 } };
  });
  await expect(login()).resolves.toBe(0);
  expect(seams.launch.mock.calls[0]?.[0]).toMatchObject({
    target: { kind: "mcp-login", agent: "codex", server: "docs" },
    launchMode: "headless",
    credentials: "all", mcpServers: "all",
    stdio: { kind: "pipes" },
  });
  expect(log.mock.calls[0]?.[0]).toContain(`Sign in to docs at auth.example.com:\n\n${SIGN_IN}\n`);
});

test("Ctrl-C keeps its exit code; a lost VM is never a success", async () => {
  const error = vi.spyOn(console, "error").mockImplementation(() => {});
  seams.launch.mockResolvedValueOnce({ result: { outcome: { kind: "signal", signal: "SIGINT" }, exitCode: 130 } });
  await expect(login()).resolves.toBe(130);
  expect(error).not.toHaveBeenCalled();
  seams.launch.mockResolvedValueOnce({ result: { outcome: { kind: "lost", reason: "x" }, exitCode: 1 } });
  await expect(login()).resolves.toBe(1);
});

test("a refused server stops before the VM is prepared", async () => {
  await expect(login("refused")).rejects.toThrow("not approved");
  expect(prepare).not.toHaveBeenCalled();
  expect(seams.launch).not.toHaveBeenCalled();
});
