// Refusal guards of `runfree approve` (approveRuntime): each guard decides
// whether a decision file is written at all and how wide it is. Every refusal
// here asserts that no decision JSON reached the proxy exec.

import { spawnSync } from "node:child_process";

import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import { WRITE_APPROVAL_GRANT_TTL_MAX_MS } from "@runfree/runtime-contracts/write-approvals";
import type { ApprovalDecisionRecord, PendingApprovalRecord } from "@runfree/runtime-contracts/write-approvals";
import { setOutputWriterForTest } from "../warnings.ts";
import { approvalsRuntime, approveRuntime, type ApproveInput } from "./approvals.ts";
import type { CaptureResult, RuntimeContext, RuntimeIO } from "./types.ts";

// The parser already rejects malformed ids, so the CLI's own isApprovalId
// re-check is reachable only through this seam. Defaults to the real check.
const contracts = vi.hoisted(() => ({ isApprovalId: vi.fn<(value: string) => boolean>() }));
vi.mock("@runfree/runtime-contracts/write-approvals", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@runfree/runtime-contracts/write-approvals")>();
  contracts.isApprovalId.mockImplementation(actual.isApprovalId);
  return { ...actual, isApprovalId: contracts.isApprovalId };
});

// Not reached on any path here (no --save-mcp-rule succeeds, no picker runs).
// Stubbing them keeps their import graphs out of this file's load time; a
// call would throw, failing the test rather than passing silently.
const { unreachable } = vi.hoisted(() => ({
  unreachable: (name: string) => () => {
    throw new Error(`${name} must not be called by approve refusal tests`);
  },
}));
vi.mock("./mcp.ts", () => ({
  mcpApprovalPath: unreachable("mcpApprovalPath"),
  mcpInventory: unreachable("mcpInventory"),
  mcpRuleKeyForEntry: unreachable("mcpRuleKeyForEntry"),
  mcpRulesPath: unreachable("mcpRulesPath"),
  readMcpRules: unreachable("readMcpRules"),
  writeMcpRules: unreachable("writeMcpRules"),
}));
// The 1 MB generated asset bundle is only reached through env.ts and
// agent-image.ts image-tag helpers, which approve never calls.
vi.mock("../embedded-assets.generated.ts", () => ({
  RUNFREE_RUNTIME_COMPONENTS: {},
  RUNFREE_RUNTIME_DIGEST: "sha256:test",
  RUNFREE_VERSION: "0.0.0-test",
}));
vi.mock("@clack/prompts", () => ({
  isCancel: unreachable("isCancel"),
  select: unreachable("select"),
  text: unreachable("text"),
}));

const EPOCH = "e".repeat(64);
const SESSION = {
  sessionId: "rf-20260817-abcdef",
  name: "payments",
  command: "claude",
  startedAt: "2026-08-17T00:00:00.000Z",
};

// No filesystem: approveRuntime only derives a compose project name from the
// root and passes `env` to the docker client, which this fake replaces.
const CONTEXT = {
  projectRoot: "/nonexistent/runfree-approve-refusals/project",
  project: {},
  runtimeRoot: "/nonexistent/runfree-approve-refusals/runtime",
  env: {},
} as unknown as RuntimeContext;

function hostRecord(overrides: Partial<PendingApprovalRecord> = {}): PendingApprovalRecord {
  return {
    v: 1,
    id: "0123456789abcdef0123456789abcdef",
    host: "api.github.com",
    method: "POST",
    path: "/repos/o/r/issues",
    category: "method",
    tokenNames: [],
    generation: "sha256:policy",
    heldAt: "2026-07-08T22:00:00.000Z",
    expiresAt: "2026-07-08T22:02:00.000Z",
    ...overrides,
  };
}

function sessionHostRecord(overrides: Partial<PendingApprovalRecord> = {}): PendingApprovalRecord {
  return hostRecord({ session: SESSION, processEpoch: EPOCH, ...overrides });
}

function mcpSessionRecord(overrides: Partial<PendingApprovalRecord> = {}): PendingApprovalRecord {
  return hostRecord({
    host: "mcp.posthog.com",
    path: "/mcp",
    category: "mcp-tool",
    mcp: { agent: "codex", serverId: "codex:user:posthog", server: "posthog", method: "tools/call", tool: "create_feature_flag" },
    session: SESSION,
    processEpoch: EPOCH,
    ...overrides,
  });
}

function captureResult(status: number, stdout = "", stderr = ""): CaptureResult {
  return { status, stdout, stderr };
}

type FakeOptions = {
  proxy?: boolean;
  // Raw stdout/status of the pending-record read; defaults to the records.
  pendingRead?: CaptureResult;
  decisionResult?: CaptureResult;
};

type FakeIo = RuntimeIO & {
  calls: string[][];
  decisions: Array<Omit<ApprovalDecisionRecord, "decidedAt">>;
  execs: number;
};

function fakeIo(records: Array<PendingApprovalRecord | string | number>, options: FakeOptions = {}): FakeIo {
  const calls: string[][] = [];
  const decisions: Array<Omit<ApprovalDecisionRecord, "decidedAt">> = [];
  const io: FakeIo = {
    calls,
    decisions,
    execs: 0,
    admin: async () => 0,
    capture: (_command, args) => {
      calls.push([...args]);
      if (args[0] === "ps") return captureResult(0, options.proxy === false ? "" : "proxy-id\n");
      if (args[0] === "exec" && args.includes("node") && args.includes("-e")) {
        io.execs += 1;
        const payload = args.at(-1);
        if (typeof payload === "string" && payload.startsWith("{")) {
          decisions.push(JSON.parse(payload) as Omit<ApprovalDecisionRecord, "decidedAt">);
          return options.decisionResult ?? captureResult(0, "ok\n");
        }
        if (options.pendingRead) return options.pendingRead;
        const entries = records.map((record) => typeof record === "object" ? JSON.stringify(record) : record);
        return captureResult(0, `${JSON.stringify(entries)}\n`);
      }
      return captureResult(1, "", `unexpected docker args: ${args.join(" ")}`);
    },
    commandExists: () => true,
    confirm: () => false,
    run: () => 0,
  };
  return io;
}

let stdout: string[] = [];
let stderr: string[] = [];

beforeEach(() => {
  stdout = [];
  stderr = [];
  setOutputWriterForTest((line) => stderr.push(line));
  vi.spyOn(console, "log").mockImplementation((...args: unknown[]) => {
    stdout.push(args.join(" "));
  });
});

afterEach(() => {
  setOutputWriterForTest(undefined);
  vi.restoreAllMocks();
});

function approve(input: Partial<ApproveInput>, io: RuntimeIO): Promise<number> {
  return approveRuntime({ id: "01234567", deny: false, ...input }, CONTEXT, io);
}

async function expectRefusal(io: FakeIo, input: Partial<ApproveInput>, message: RegExp): Promise<void> {
  await expect(approve(input, io)).rejects.toThrow(message);
  expect(io.decisions).toEqual([]);
}

describe("B1 no running proxy", () => {
  test("returns 1 with the runfree up hint and never execs", async () => {
    const io = fakeIo([sessionHostRecord()], { proxy: false });

    await expect(approve({}, io)).resolves.toBe(1);

    expect(stdout).toContain("no running proxy container — start one with: runfree up");
    expect(io.calls.map((args) => args[0])).toEqual(["ps"]);
    expect(io.execs).toBe(0);
    expect(io.decisions).toEqual([]);
  });
});

describe("B2 id prefix validation", () => {
  test.each(["abc", "xyz12", "a".repeat(33)])("rejects %s before reading pending records", async (id) => {
    const io = fakeIo([sessionHostRecord()]);

    await expect(approve({ id }, io)).rejects.toThrow(/invalid approval id/u);

    expect(io.execs).toBe(0);
    expect(io.decisions).toEqual([]);
  });

  test("an uppercase hex prefix is lowercased and matches", async () => {
    const record = hostRecord({ id: "abcdef01".padEnd(32, "0") });
    const io = fakeIo([record]);

    await expect(approve({ id: "ABCDEF01" }, io)).resolves.toBe(0);

    expect(io.decisions).toEqual([{ v: 1, id: record.id, decision: "approve", scope: "request" }]);
  });
});

describe("B3 no match and ambiguous match", () => {
  test("no pending record matches the prefix", async () => {
    const io = fakeIo([hostRecord()]);

    await expect(approve({ id: "ffff" }, io)).resolves.toBe(1);

    expect(stderr.join("\n")).toContain("no pending approval matches ffff");
    expect(io.decisions).toEqual([]);
  });

  test("two records sharing the prefix are refused, naming both short ids", async () => {
    const first = hostRecord({ id: "abcd1111".padEnd(32, "0") });
    const second = hostRecord({ id: "abcd2222".padEnd(32, "0"), expiresAt: "2026-07-08T22:03:00.000Z" });
    const io = fakeIo([first, second]);

    await expect(approve({ id: "abcd" }, io)).resolves.toBe(1);

    expect(stderr.join("\n")).toContain("ambiguous approval id abcd; matches: abcd1111, abcd2222");
    expect(io.decisions).toEqual([]);
  });

  test("a record whose id fails the CLI re-check is refused", async () => {
    const io = fakeIo([hostRecord()]);
    contracts.isApprovalId.mockReturnValueOnce(false);

    await expect(approve({}, io)).resolves.toBe(1);

    expect(stderr.join("\n")).toContain("pending approval record carries a malformed id; refusing to decide it");
    expect(io.decisions).toEqual([]);
  });
});

describe("B4 malformed pending entries never match", () => {
  test("non-string entries and unparseable record JSON are skipped", async () => {
    const io = fakeIo([42, "{ not json", JSON.stringify({ ...hostRecord(), id: "0123" })]);

    await expect(approve({}, io)).resolves.toBe(1);

    expect(stderr.join("\n")).toContain("no pending approval matches 01234567");
    expect(io.decisions).toEqual([]);
  });

  test.each([
    ["non-array stdout", captureResult(0, `${JSON.stringify({ records: [JSON.stringify(hostRecord())] })}\n`)],
    ["non-JSON stdout", captureResult(0, "not json\n")],
    ["non-zero exec status", captureResult(1, `${JSON.stringify([JSON.stringify(hostRecord())])}\n`)],
  ])("%s reads as no pending records", async (_label, pendingRead) => {
    const io = fakeIo([], { pendingRead });

    await expect(approve({}, io)).resolves.toBe(1);

    expect(stderr.join("\n")).toContain("no pending approval matches 01234567");
    expect(io.decisions).toEqual([]);
  });
});

describe("B5 approve-branch flag refusals", () => {
  test("--ttl without --scope session", async () => {
    await expectRefusal(fakeIo([sessionHostRecord()]), { ttl: "15m" }, /--ttl requires --scope session/u);
    await expectRefusal(fakeIo([sessionHostRecord()]), { ttl: "15m", scope: "request" }, /--ttl requires --scope session/u);
  });

  test("--save-mcp-rule with --scope session", async () => {
    await expectRefusal(
      fakeIo([mcpSessionRecord()]),
      { saveMcpRule: "tool", scope: "session" },
      /--save-mcp-rule uses request scope after saving the MCP rule/u,
    );
  });

  test("--mcp-scope without --scope session and without --save-mcp-rule", async () => {
    await expectRefusal(fakeIo([mcpSessionRecord()]), { mcpScope: "tool" }, /--mcp-scope requires --scope session for approvals/u);
  });

  test("--mcp-scope on a non-MCP session-backed record", async () => {
    await expectRefusal(
      fakeIo([sessionHostRecord()]),
      { mcpScope: "tool", scope: "session" },
      /--mcp-scope can only be used for MCP approvals/u,
    );
  });

  test("--save-mcp-rule on a non-MCP record", async () => {
    await expectRefusal(fakeIo([sessionHostRecord()]), { saveMcpRule: "tool" }, /--save-mcp-rule can only be used for MCP approvals/u);
  });

  test("--save-mcp-rule with --deny", async () => {
    await expectRefusal(fakeIo([mcpSessionRecord()]), { saveMcpRule: "tool", deny: true }, /--save-mcp-rule cannot be used with --deny/u);
  });

  test("--scope session on a sessionless record", async () => {
    await expectRefusal(fakeIo([hostRecord()]), { scope: "session" }, /--scope session is not available for 01234567/u);
  });
});

describe("B6 --ttl parsing", () => {
  test.each([
    ["15m", 900_000],
    ["90s", 90_000],
    ["8h", 28_800_000],
  ])("%s is written as ttlMs %i", async (ttl, ttlMs) => {
    const io = fakeIo([sessionHostRecord()]);

    await expect(approve({ scope: "session", ttl }, io)).resolves.toBe(0);

    expect(io.decisions).toEqual([{ v: 1, id: sessionHostRecord().id, processEpoch: EPOCH, decision: "approve", scope: "session", ttlMs }]);
  });

  test.each(["0m", "5d", "abc", "1.5h"])("%s is an invalid duration", async (ttl) => {
    await expectRefusal(fakeIo([sessionHostRecord()]), { scope: "session", ttl }, /invalid duration/u);
  });

  test("durations past the grant maximum are refused", async () => {
    const maxMinutes = WRITE_APPROVAL_GRANT_TTL_MAX_MS / 60_000;
    const maxHours = WRITE_APPROVAL_GRANT_TTL_MAX_MS / 3_600_000;
    for (const ttl of [`${maxHours + 1}h`, `${maxMinutes + 1}m`, `${maxMinutes * 60 + 1}s`]) {
      await expectRefusal(fakeIo([sessionHostRecord()]), { scope: "session", ttl }, /duration too long/u);
    }
    // The boundary itself is accepted.
    const io = fakeIo([sessionHostRecord()]);
    await expect(approve({ scope: "session", ttl: `${maxMinutes}m` }, io)).resolves.toBe(0);
    expect(io.decisions[0]).toMatchObject({ ttlMs: WRITE_APPROVAL_GRANT_TTL_MAX_MS });
  });

  test("the spec's literal 9h and 481m are too long against the current constant", async () => {
    expect(WRITE_APPROVAL_GRANT_TTL_MAX_MS).toBeLessThan(9 * 3_600_000);
    expect(WRITE_APPROVAL_GRANT_TTL_MAX_MS).toBeLessThan(481 * 60_000);
    for (const ttl of ["9h", "481m"]) {
      await expectRefusal(fakeIo([sessionHostRecord()]), { scope: "session", ttl }, /duration too long/u);
    }
  });
});

describe("B7 decision shapes written to the proxy", () => {
  const ID = "0123456789abcdef0123456789abcdef";

  test.each<[string, PendingApprovalRecord, Partial<ApproveInput>, Omit<ApprovalDecisionRecord, "decidedAt">]>([
    ["plain approve", sessionHostRecord(), {}, { v: 1, id: ID, processEpoch: EPOCH, decision: "approve", scope: "request" }],
    ["plain approve without epoch", hostRecord(), {}, { v: 1, id: ID, decision: "approve", scope: "request" }],
    ["--scope session", sessionHostRecord(), { scope: "session" }, { v: 1, id: ID, processEpoch: EPOCH, decision: "approve", scope: "session" }],
    ["--deny", sessionHostRecord(), { deny: true }, { v: 1, id: ID, processEpoch: EPOCH, decision: "deny" }],
    ["--deny on a request-only record", hostRecord(), { deny: true }, { v: 1, id: ID, decision: "deny" }],
    ["--scope deny-session", sessionHostRecord(), { scope: "deny-session" }, { v: 1, id: ID, processEpoch: EPOCH, decision: "deny", denySession: true }],
    [
      "--deny --scope session --mcp-scope tool",
      mcpSessionRecord(),
      { deny: true, scope: "session", mcpScope: "tool" },
      { v: 1, id: ID, processEpoch: EPOCH, decision: "deny", scope: "session", mcpScope: "tool" },
    ],
    [
      "--scope session --mcp-scope method",
      mcpSessionRecord({ category: "method", mcp: { agent: "claude", server: "posthog", method: "resources/subscribe" } }),
      { scope: "session", mcpScope: "method" },
      { v: 1, id: ID, processEpoch: EPOCH, decision: "approve", scope: "session", mcpScope: "method" },
    ],
  ])("%s", async (_label, record, input, expected) => {
    const io = fakeIo([record]);

    await expect(approve(input, io)).resolves.toBe(0);

    // Exact equality: no extra ttl, mcp, or deny-session field widens the grant.
    expect(io.decisions).toEqual([expected]);
  });
});

describe("B8 decision write failures", () => {
  test.each([
    ["exit 2 (already decided)", captureResult(2, "", "already decided\n"), "approval 01234567 was already decided"],
    ["exit 1 with stderr", captureResult(1, "", "boom\n"), "deciding approval failed: boom"],
    ["exit 1 with empty stderr", captureResult(1, "", ""), "deciding approval failed: docker exec failed"],
  ])("%s returns 1 without a success summary", async (_label, decisionResult, message) => {
    const io = fakeIo([sessionHostRecord()], { decisionResult });

    await expect(approve({}, io)).resolves.toBe(1);

    expect(io.decisions).toHaveLength(1);
    expect(stderr.join("\n")).toContain(message);
    if (!message.includes("already decided")) expect(stderr.join("\n")).not.toContain("already decided");
    expect(stdout.filter((line) => /^(approved|denied) /u.test(line))).toEqual([]);
  });
});

describe("B9 success summary", () => {
  test("a request-scope approval prints the decision summary", async () => {
    const io = fakeIo([sessionHostRecord()]);

    await expect(approve({}, io)).resolves.toBe(0);

    expect(stdout).toEqual([
      "approved 0123456789abcdef0123456789abcdef: make a change on GitHub",
      "  scope: this request only — the held request is being forwarded now",
    ]);
  });
});

describe("B10 heartbeat with a dead parent", () => {
  test("resolves 0 without any docker call", async () => {
    const child = spawnSync(process.execPath, ["-e", ""]);
    const pid = child.pid;
    expect(pid).toBeGreaterThan(0);
    // spawnSync reaps the child, so the pid is dead before the heartbeat runs.
    expect(() => process.kill(pid as number, 0)).toThrow();
    const io = fakeIo([sessionHostRecord()]);

    await expect(approvalsRuntime({ kind: "heartbeat", parentPid: pid as number }, CONTEXT, io)).resolves.toBe(0);

    expect(io.calls).toEqual([]);
  });
});
