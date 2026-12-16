// The VM backend's headless denial count (plan WP6.5): from the event log,
// with the host stamp cut first, and never a count from a cut reply.

import { APPROVAL_HEADLESS_DENIED_EVENT_PREFIX } from "@runfree/runtime-contracts/write-approvals";
import { describe, expect, test } from "vitest";

import type { RuntimeContext } from "../runtime/types.ts";
import type { ProjectdReply } from "./projectd/client.ts";
import { vmCountHeadlessDenials, vmHeadlessRunDeps } from "./vm-session-backend.ts";
import { VmSessionPrepareHookRefusal } from "./vm-session-prepare.ts";

const SESSION = "rf-20261125-abc123";
const context = {} as RuntimeContext;
const event = (sessionId: string) => `2026-11-25T10:00:01.000Z ${APPROVAL_HEADLESS_DENIED_EVENT_PREFIX}${JSON.stringify({ v: 1, sessionId })}`;

function deps(reply: ProjectdReply | Error, present = true) {
  const calls: Array<Record<string, unknown>> = [];
  const projects: unknown[] = [];
  return {
    calls,
    projects,
    deps: {
      lifecycle: {
        credentials: (project?: unknown) => {
          projects.push(project);
          return {
            daemonPresent: () => present,
            call: (request: Record<string, unknown>) => {
              calls.push(request);
              if (reply instanceof Error) throw reply;
              return reply;
            },
          };
        },
      },
    } as never,
  };
}

describe("vmCountHeadlessDenials", () => {
  test("counts this session's events, after the stamp; other sessions and mid-line text do not count", () => {
    const d = deps({ ok: true, complete: true, lines: [event(SESSION), event("rf-20261125-other1"), `2026-11-25T10:00:02.000Z noise ${APPROVAL_HEADLESS_DENIED_EVENT_PREFIX}{}`, event(SESSION)] });
    expect(vmCountHeadlessDenials(d.deps, context, "2026-11-25T09:59:00.000Z", SESSION)).toBe(2);
    expect(d.calls[0]).toMatchObject({ op: "logs", since: "2026-11-25T09:59:00.000Z" });
  });

  test("reads the run's own project daemon: the transport is bound to the run's context, not the process's ambient project", () => {
    // A headless run counts after its session, outside any admin state; an
    // unbound transport finds the daemon of the CLI's package root, not the run's.
    const d = deps({ ok: true, complete: true, lines: [event(SESSION)] });
    expect(vmCountHeadlessDenials(d.deps, context, "2026-11-25T09:59:00.000Z", SESSION)).toBe(1);
    expect(d.projects).toEqual([context]);
  });

  test("unreadable, malformed, or at the query bound: null (unverified), never 0", () => {
    expect(vmCountHeadlessDenials(deps({ ok: true, lines: [] }, false).deps, context, "x", SESSION)).toBeNull();
    expect(vmCountHeadlessDenials(deps(new Error("cut")).deps, context, "x", SESSION)).toBeNull();
    expect(vmCountHeadlessDenials(deps({ ok: true, lines: [1] }).deps, context, "x", SESSION)).toBeNull();
    expect(vmCountHeadlessDenials(deps({ ok: true, complete: true, lines: Array.from({ length: 5_000 }, () => "2026-11-25T10:00:00.000Z x") }).deps, context, "x", SESSION)).toBeNull();
    // The event log rotated past the run's start (the daemon says so): no count.
    expect(vmCountHeadlessDenials(deps({ ok: true, complete: false, lines: [event(SESSION)] }).deps, context, "x", SESSION)).toBeNull();
    expect(vmCountHeadlessDenials(deps({ ok: true, lines: [event(SESSION)] }).deps, context, "x", SESSION)).toBeNull();
  });
});

describe("vmHeadlessRunDeps runtime: afterControlSelection", () => {
  const io = {} as never;
  function headlessRuntime(prepare: (options: Record<string, unknown>) => Promise<unknown>) {
    const runtime = {
      reviewHeadlessAgentLaunch: async () => undefined,
      withTokenAutoRefresh: async (_c: unknown, _io: unknown, _o: unknown, run: () => Promise<number>) => run(),
    };
    const run = vmHeadlessRunDeps({ runtime: async () => runtime, prepare: (_c: unknown, _io: unknown, options: Record<string, unknown>) => prepare(options) } as never, false).runtime;
    if (!run) throw new Error("vmHeadlessRunDeps has no runtime");
    return run;
  }

  test("prepare gets the run's hook, so the prompt copy and second preflight run before the launch", async () => {
    const order: string[] = [];
    const run = headlessRuntime(async (options) => {
      expect(await (options.afterControlSelection as () => Promise<number>)()).toBe(0);
      order.push("image work");
      return { context };
    });
    const result = await run(context, io, "claude", {}, {
      afterControlSelection: async () => { order.push("after selection"); return 0; },
      beforeLaunch: () => { order.push("before launch"); return undefined; },
      launch: async () => { order.push("launch"); return "launched"; },
    });
    expect(result).toEqual({ kind: "launched", value: "launched" });
    expect(order).toEqual(["after selection", "image work", "before launch", "launch"]);
  });

  test("a hook refusal ends the run with its status and never launches", async () => {
    const launched: string[] = [];
    const run = headlessRuntime(async (options) => {
      const status = await (options.afterControlSelection as () => Promise<number>)();
      if (status !== 0) throw new VmSessionPrepareHookRefusal("refused after selection", status);
      return { context };
    });
    const result = await run(context, io, "claude", {}, {
      afterControlSelection: async () => 7,
      beforeLaunch: () => { launched.push("before launch"); return undefined; },
      launch: async () => { launched.push("launch"); return "launched"; },
    });
    expect(result).toEqual({ kind: "refused", status: 7 });
    expect(launched).toEqual([]);
  });
});
