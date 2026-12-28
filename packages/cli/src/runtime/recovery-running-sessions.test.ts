import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

import { projectHash } from "../project-identity.ts";
import { hostBootId, hostProcessStart } from "./host-identity.ts";
import { formatRunningSessions, listRunningSessions, runningSessionPickerLabel, stopRunningSession } from "./recovery-running-sessions.ts";
import { writeLiveAttachedSessionContainerRecordFixture } from "./session-container.test-harness.ts";
import {
  sessionContainerRecordPath,
  writeSessionContainerRecordV2,
  type SessionContainerRecordV2,
} from "./session-containers.ts";
import { writeSessionHostStatus } from "./session-host-status.ts";

const OTHER_BOOT = "linux:99999999-2222-3333-4444-555555555555";

let tmp: string;
let env: NodeJS.ProcessEnv;
const children: childProcess.ChildProcess[] = [];

beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), "runfree-running-sessions-"));
  env = { XDG_STATE_HOME: path.join(tmp, "state") };
});

afterEach(() => {
  for (const child of children.splice(0)) child.kill("SIGKILL");
  fs.rmSync(tmp, { recursive: true, force: true });
});

type Owner = { hostPid: number; hostBootId?: string; hostProcessStart?: string };

function ownerOf(pid: number): Owner {
  return { hostPid: pid, hostBootId: hostBootId(), hostProcessStart: hostProcessStart(pid) };
}

/** A real host process standing in for `runfree`; on SIGTERM it runs `onTerm`. */
async function startOwner(onTerm: string): Promise<{ child: childProcess.ChildProcess; owner: Owner }> {
  const child = childProcess.spawn(process.execPath, ["-e", `
    const fs = require("node:fs");
    process.on("SIGTERM", () => { ${onTerm} });
    setInterval(() => {}, 1000);
    process.stdout.write("ready");
  `], { stdio: ["ignore", "pipe", "inherit"] });
  children.push(child);
  await new Promise((resolve) => child.stdout?.once("data", resolve));
  return { child, owner: ownerOf(child.pid as number) };
}

function project(name: string): { root: string; stateDir: string } {
  const root = path.join(tmp, name);
  fs.mkdirSync(root, { recursive: true });
  const stateDir = path.join(env.XDG_STATE_HOME as string, "runfree", "projects", projectHash(root));
  fs.mkdirSync(path.join(stateDir, "sessions"), { recursive: true });
  fs.writeFileSync(path.join(stateDir, "project.json"), JSON.stringify({ projectRoot: root, updatedAt: "2026-09-01T00:00:00.000Z" }));
  return { root, stateDir };
}

function record(
  target: { root: string; stateDir: string },
  sessionId: string,
  overrides: Partial<SessionContainerRecordV2> = {},
): SessionContainerRecordV2 {
  const base = writeLiveAttachedSessionContainerRecordFixture({ stateDir: target.stateDir, projectRoot: target.root, sessionId });
  const next = { ...base, ...ownerOf(process.pid), ...overrides };
  if (next.hostProcessStart === undefined) delete next.hostProcessStart;
  fs.unlinkSync(sessionContainerRecordPath(target.stateDir, sessionId));
  writeSessionContainerRecordV2(target.stateDir, { projectId: next.projectId, composeProject: next.composeProject }, next);
  return next;
}

function hostFile(target: { root: string; stateDir: string }, id: string, overrides: Record<string, unknown> = {}): string {
  const filePath = path.join(target.stateDir, "sessions", `${id}.json`);
  fs.writeFileSync(filePath, JSON.stringify({
    id,
    projectRoot: target.root,
    composeProject: `runfree-${projectHash(target.root)}`,
    command: "claude",
    name: "payments fix",
    ...ownerOf(process.pid),
    hostTty: "/dev/ttys004",
    termProgram: "iTerm.app",
    startedAt: "2026-09-02T00:00:00.000Z",
    lastSeenAt: "2026-09-02T00:00:00.000Z",
    ...overrides,
  }));
  return filePath;
}

describe("listRunningSessions", () => {
  test("lists every project's sessions, oldest first, with where each one was started", () => {
    const api = project("api");
    const web = project("web");
    record(api, "rf-20260902-aaaaaa");
    hostFile(api, "rf-20260902-aaaaaa");
    record(web, "rf-20260901-bbbbbb", { launchMode: "headless", displayName: "nightly deps" });

    const { sessions, incomplete } = listRunningSessions(env);

    expect(incomplete).toBe(false);
    expect(sessions.map(({ sessionId, project: root, name, where, state }) => ({ sessionId, root, name, where, state }))).toEqual([
      { sessionId: "rf-20260901-bbbbbb", root: web.root, name: "nightly deps", where: "headless run", state: "running" },
      { sessionId: "rf-20260902-aaaaaa", root: api.root, name: "payments fix", where: "/dev/ttys004, iTerm.app", state: "running" },
    ]);
  });

  test("lists a live session that has only a host session file, and hides ended ones", () => {
    const api = project("api");
    hostFile(api, "rf-20260902-aaaaaa");
    hostFile(api, "rf-20260902-bbbbbb", { outcome: "interrupted" });
    hostFile(api, "rf-20260902-cccccc", { hostPid: 2_147_483_000 });

    expect(listRunningSessions(env).sessions.map(({ sessionId }) => sessionId)).toEqual(["rf-20260902-aaaaaa"]);
  });

  test("names a record whose owner died, and hides one from before a restart", () => {
    const api = project("api");
    record(api, "rf-20260902-aaaaaa", { hostPid: 2_147_483_000 });
    record(api, "rf-20260902-bbbbbb", { hostBootId: OTHER_BOOT });

    const inventory = listRunningSessions(env);

    expect(inventory.sessions.map(({ sessionId, state }) => [sessionId, state])).toEqual([["rf-20260902-aaaaaa", "owner-gone"]]);
    expect(formatRunningSessions(inventory)).toContain("run `runfree up` in that project");
  });

  test("still lists a session whose project folder was deleted", () => {
    const api = project("api");
    record(api, "rf-20260902-aaaaaa");
    fs.rmSync(api.root, { recursive: true });

    expect(listRunningSessions(env).sessions).toMatchObject([{ project: api.root, state: "running" }]);
  });

  test("one project's unreadable record is reported and hides nothing else", () => {
    const api = project("api");
    const web = project("web");
    record(web, "rf-20260902-aaaaaa");
    record(api, "rf-20260902-bbbbbb");
    fs.writeFileSync(sessionContainerRecordPath(api.stateDir, "rf-20260902-bbbbbb"), "not json");

    const inventory = listRunningSessions(env);

    expect(inventory.sessions.map(({ sessionId }) => sessionId)).toEqual(["rf-20260902-aaaaaa"]);
    expect(inventory.incomplete).toBe(true);
    expect(formatRunningSessions(inventory)).toContain("this list may be incomplete");
  });

  test("a fresh host has no sessions, and names from records cannot control the terminal", () => {
    expect(formatRunningSessions(listRunningSessions(env))).toBe("no running Runfree sessions");
    hostFile(project("api"), "rf-20260902-aaaaaa", { termProgram: "x\u001b[2Jy‮" });
    expect(formatRunningSessions(listRunningSessions(env))).not.toMatch(/[\u001b‮]/);
  });
});

describe("agent titles", () => {
  const CONVERSATION = "11111111-2222-4333-8444-555555555555";

  function claudeTitle(target: { stateDir: string }, conversationId: string, title: string): string {
    const dir = path.join(target.stateDir, "claude", "projects", "-workspace");
    fs.mkdirSync(dir, { recursive: true });
    const filePath = path.join(dir, `${conversationId}.jsonl`);
    fs.writeFileSync(filePath, `${JSON.stringify({ type: "ai-title", aiTitle: title, sessionId: conversationId })}\n`);
    return filePath;
  }

  function codexThread(target: { stateDir: string }, id: string, startedAt: Date, name: string): void {
    const codexRoot = path.join(target.stateDir, "codex");
    const stamp = startedAt.toISOString();
    const dir = path.join(codexRoot, "sessions", ...stamp.slice(0, 10).split("-"));
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, `rollout-${stamp.slice(0, 19).replaceAll(":", "-")}-${id}.jsonl`),
      `${JSON.stringify({ type: "session_meta", payload: { id, timestamp: stamp } })}\n`);
    fs.appendFileSync(path.join(codexRoot, "session_index.jsonl"), `${JSON.stringify({ id, thread_name: name })}\n`);
  }

  const minutesAgo = (minutes: number): Date => new Date(Date.now() - minutes * 60_000);
  const pickerLabel = (): string => listRunningSessions(env, { titles: true }).sessions.map((session) => runningSessionPickerLabel(session)).join("|");
  const titlesById = (): Record<string, string | undefined> => Object.fromEntries(
    listRunningSessions(env, { titles: true }).sessions.map(({ sessionId, agentTitle }) => [sessionId, agentTitle]),
  );

  test("shows the title Claude gave the session's own conversation, and only when asked for titles", () => {
    const api = project("api");
    hostFile(api, "rf-20260902-aaaaaa", { launchConversationId: CONVERSATION });
    claudeTitle(api, CONVERSATION, "Fix the login redirect");
    claudeTitle(api, "21111111-2222-4333-8444-555555555555", "Some other conversation");

    const inventory = listRunningSessions(env, { titles: true });

    expect(formatRunningSessions(inventory)).toMatch(/AGENT TITLE.*\n.*Fix the login redirect/u);
    expect(formatRunningSessions(inventory)).not.toContain("Some other conversation");
    expect(pickerLabel()).toMatch(/^"Fix the login redirect" \(agent title\), payments fix \(claude\) in /u);
    expect(listRunningSessions(env).sessions[0]).not.toHaveProperty("agentTitle");
  });

  test("a hostile title cannot control the terminal, close its quotes, or be read through a link", () => {
    const api = project("api");
    hostFile(api, "rf-20260902-aaaaaa", { launchConversationId: CONVERSATION });
    const transcript = claudeTitle(api, CONVERSATION, "a\u001b[2J\u202e\nb\" (agent title), fake");

    expect(pickerLabel()).not.toMatch(/[\u001b\u202e\n]/u);
    expect(pickerLabel().split('"')).toHaveLength(3);

    const outside = path.join(tmp, "outside.jsonl");
    fs.renameSync(transcript, outside);
    fs.symlinkSync(outside, transcript);
    expect(titlesById()).toEqual({ "rf-20260902-aaaaaa": undefined });
  });

  test("shows a Codex title only for a thread no other session could have started", () => {
    const api = project("api");
    hostFile(api, "rf-20260902-aaaaaa", { command: "codex", startedAt: minutesAgo(60).toISOString() });
    codexThread(api, "31111111-2222-7333-8444-555555555555", minutesAgo(59), "Upgrade the parser");
    expect(titlesById()).toEqual({ "rf-20260902-aaaaaa": "Upgrade the parser" });

    // A second session: its thread also falls inside the first one's window.
    hostFile(api, "rf-20260902-bbbbbb", { command: "codex", startedAt: minutesAgo(30).toISOString() });
    codexThread(api, "41111111-2222-7333-8444-555555555555", minutesAgo(29), "Whose is this");
    expect(titlesById()).toEqual({ "rf-20260902-aaaaaa": "Upgrade the parser", "rf-20260902-bbbbbb": undefined });
  });

  test("a resumed Codex session takes its exact thread's name", () => {
    const api = project("api");
    const id = "31111111-2222-7333-8444-555555555555";
    hostFile(api, "rf-20260902-aaaaaa", { command: "codex", startedAt: minutesAgo(5).toISOString(), resumeConversationId: id });
    codexThread(api, id, minutesAgo(3000), "Upgrade the parser");
    expect(titlesById()).toEqual({ "rf-20260902-aaaaaa": "Upgrade the parser" });
  });
});

describe("stopRunningSession", () => {
  test("signals the owner of that session only, and returns after its cleanup", async () => {
    const api = project("api");
    const recordPath = sessionContainerRecordPath(api.stateDir, "rf-20260902-aaaaaa");
    const target = await startOwner(`setTimeout(() => { fs.unlinkSync(${JSON.stringify(recordPath)}); process.exit(143); }, 300);`);
    const peer = await startOwner("process.exit(1);");
    record(api, "rf-20260902-aaaaaa", target.owner);
    record(api, "rf-20260902-bbbbbb", peer.owner);

    await expect(stopRunningSession("rf-20260902-aaaaaa", { env })).resolves.toMatchObject({ sessionId: "rf-20260902-aaaaaa" });

    expect(fs.existsSync(recordPath)).toBe(false);
    expect(peer.child.exitCode).toBeNull();
    expect(listRunningSessions(env).sessions.map(({ sessionId }) => sessionId)).toEqual(["rf-20260902-bbbbbb"]);
  });

  test("never signals a process that only reuses the recorded pid", async () => {
    const api = project("api");
    const kill = vi.fn();
    record(api, "rf-20260902-aaaaaa", { hostProcessStart: process.platform === "darwin" ? "darwin:1" : "linux:1" });

    await expect(stopRunningSession("rf-20260902-aaaaaa", { env, kill })).rejects.toThrow(/host process is gone.*runfree up/);
    expect(kill).not.toHaveBeenCalled();
  });

  test("never signals an owner it cannot prove, and names the way out", async () => {
    const api = project("api");
    const kill = vi.fn();
    record(api, "rf-20260902-aaaaaa", { hostProcessStart: undefined });

    await expect(stopRunningSession("rf-20260902-aaaaaa", { env, kill })).rejects.toThrow(/nothing was signalled.*runfree destroy --force/);
    expect(kill).not.toHaveBeenCalled();
  });

  test("waits for a session that is already stopping without a second signal", async () => {
    const api = project("api");
    const kill = vi.fn();
    record(api, "rf-20260902-aaaaaa");
    writeSessionHostStatus(api.stateDir, {
      v: 1,
      sessionId: "rf-20260902-aaaaaa",
      lastHeartbeatAt: "2026-09-02T00:00:00.000Z",
      aliveUntil: "2026-09-02T00:05:00.000Z",
      served: "unknown",
      terminal: "revoking",
    });
    const sleep = async (): Promise<void> => fs.unlinkSync(sessionContainerRecordPath(api.stateDir, "rf-20260902-aaaaaa"));

    await stopRunningSession("rf-20260902-aaaaaa", { env, kill, sleep });
    expect(kill).not.toHaveBeenCalled();
  });

  test("does not report success when the owner dies and leaves its record", async () => {
    const api = project("api");
    const { child, owner } = await startOwner("process.exit(1);");
    record(api, "rf-20260902-aaaaaa", owner);

    await expect(stopRunningSession("rf-20260902-aaaaaa", { env })).rejects.toThrow(/container may still run/);
    expect(child.exitCode).toBe(1);
  });

  test("a record that turns unreadable during the wait is not taken as stopped", async () => {
    const api = project("api");
    record(api, "rf-20260902-aaaaaa");
    const kill = (): void => fs.writeFileSync(sessionContainerRecordPath(api.stateDir, "rf-20260902-aaaaaa"), "not json");

    await expect(stopRunningSession("rf-20260902-aaaaaa", { env, kill, waitMs: 0 })).rejects.toThrow(/has not finished/);
  });

  test("an unknown id is refused with the listing command", async () => {
    await expect(stopRunningSession("rf-20260902-zzzzzz", { env })).rejects.toThrow(/runfree sessions --all/);
  });
});
