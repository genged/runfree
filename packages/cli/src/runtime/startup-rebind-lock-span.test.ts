import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, expect, test } from "vitest";

import { EphemeralHelperUnconfirmedError, type EphemeralHelperFence } from "./ephemeral-helper-residue.ts";
import { resumeRebindLockSpan } from "./startup.ts";
import type { CaptureResult, RuntimeIO } from "./types.ts";

// A proxy rebind releases the lifecycle lock for credential resolution and
// then re-enters a new lock span whose reproof runs helpers. Another holder may
// have left helper residue while the lock was released.

const PROJECT_ID = "0123456789ab";
const HELPER_ID = "a".repeat(64);

let stateDir: string;

beforeEach(() => {
  stateDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-rebind-span-")));
});

afterEach(() => {
  fs.rmSync(stateDir, { recursive: true, force: true });
});

function harness(options: { listingFails?: boolean; lockLost?: boolean } = {}) {
  const helpers = new Set([HELPER_ID]);
  const events: string[] = [];
  const state = { listingFails: options.listingFails === true };
  const capture = (_command: string, args: string[]): CaptureResult => {
    if (args[0] === "ps") {
      events.push("list-helpers");
      if (state.listingFails) return { status: 1, stdout: "", stderr: "Cannot connect to the Docker daemon" };
      return { status: 0, stdout: [...helpers].map((id) => `${id}\n`).join(""), stderr: "" };
    }
    if (args[0] === "container" && args[1] === "rm") {
      events.push("remove-helpers");
      for (const id of args.slice(3)) helpers.delete(id);
      return { status: 0, stdout: "", stderr: "" };
    }
    throw new Error(`unexpected docker call: ${args.join(" ")}`);
  };
  const fence: EphemeralHelperFence = {
    lifecycleLock: { assertHeld: () => { if (options.lockLost) throw new Error("project lifecycle lock was lost"); } },
    containmentIO: { capture } as unknown as RuntimeIO,
    stateDir,
  };
  const resume = (transactionUnchanged = true) => resumeRebindLockSpan({
    fence,
    projectId: PROJECT_ID,
    transactionUnchanged: () => { events.push("check-transaction"); return transactionUnchanged; },
    reprove: async () => { events.push("reprove"); },
  });
  return { helpers, events, state, resume };
}

test("residue left while the lock was released is swept before the reproof runs its helpers", async () => {
  const run = harness();
  await run.resume();
  expect(run.helpers.size).toBe(0);
  expect(run.events).toEqual(["list-helpers", "remove-helpers", "list-helpers", "check-transaction", "reprove"]);
});

test("an unconfirmed sweep refuses before the reproof, and the next attempt reclaims and reproves", async () => {
  const run = harness({ listingFails: true });
  await expect(run.resume()).rejects.toThrow(EphemeralHelperUnconfirmedError);
  await expect(run.resume()).rejects.toThrow(/runfree up.*runfree destroy --force/u);
  expect(run.events).not.toContain("reprove");
  expect(run.helpers.size).toBe(1);

  run.state.listingFails = false;
  await run.resume();
  expect(run.helpers.size).toBe(0);
  expect(run.events.at(-1)).toBe("reprove");
});

test("a lost lock refuses before any Docker call", async () => {
  const run = harness({ lockLost: true });
  await expect(run.resume()).rejects.toThrow(/lock was lost/u);
  expect(run.events).toEqual([]);
});

test("a changed proxy replacement still refuses after the sweep, before the reproof", async () => {
  const run = harness();
  await expect(run.resume(false)).rejects.toThrow(/proxy replacement changed during credential resolution/u);
  expect(run.events).not.toContain("reprove");
});
