// Which sessions run on this host, in every project, and how to end one.
//
//   list   host records only: no Docker, no lock, no writes. Each row comes
//          from the session's lifecycle record, or from its host session file
//          when it has no record yet (a starting session, a VM session). Only
//          the optional title comes from files the agent can write.
//   stop   SIGTERM to the host `runfree` process that owns the session. That
//          process already ends its session in the safe order on a signal
//          (`withSignalCancellation`), so nothing here touches a container.
//
// A PID is not a process identity. The signal goes only to an owner whose boot
// and process start both match the record, checked again just before the
// signal, so a reused PID is never signalled.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { CliError } from "../errors.ts";
import { remedy } from "../remedies.ts";
import { formatTerminalTable } from "../terminal-table.ts";
import { recordedOnPreviousBoot } from "./host-identity.ts";
import { scanHostSessionProjects, type HostSessionProject } from "./recovery.ts";
import { readSessionTitles } from "./recovery-session-titles.ts";
import { agoOf, sanitizeAgentText, timeOf } from "./resume-selection.ts";
import {
  peekSessionContainerRecordsV2,
  sessionContainerRecordPath,
  type SessionContainerRecordV2,
} from "./session-containers.ts";
import { readSessionHostStatus } from "./session-host-status.ts";
import { sessionRecordOwnerLiveness } from "./session-record-liveness.ts";
import { sessionTeardownInFlight } from "./session-teardown-in-flight.ts";
import type { SessionMetadata } from "./types.ts";

/**
 * `owner-gone`: the owning process is proved dead, but its record remains, so
 * the container can still run. `unproved`: the owner cannot be proved alive or
 * dead. Neither can be signalled.
 */
export type RunningSessionState = "running" | "stopping" | "owner-gone" | "unproved";

type SessionOwner = Pick<SessionContainerRecordV2, "hostPid" | "hostBootId" | "hostProcessStart">;

export type RunningSession = Readonly<{
  sessionId: string;
  stateDir: string;
  /** The project folder, or the project id when the folder is not known. */
  project: string;
  name: string;
  /** What the agent called its conversation: raw agent text, for display only. */
  agentTitle?: string;
  agent: string;
  startedAt: string;
  where: string;
  state: RunningSessionState;
  owner: SessionOwner;
}>;

export type RunningSessionInventory = Readonly<{ sessions: readonly RunningSession[]; incomplete: boolean }>;

function whereOf(metadata: SessionMetadata | undefined, headless: boolean): string {
  if (headless) return "headless run";
  const parts = [metadata?.hostTty, metadata?.termProgram].filter((part): part is string => part !== undefined);
  return parts.length > 0 ? parts.join(", ") : "unknown terminal";
}

function sessionRow(
  project: HostSessionProject,
  record: SessionContainerRecordV2 | undefined,
  metadata: SessionMetadata | undefined,
  env: NodeJS.ProcessEnv,
): RunningSession | undefined {
  const source = record ?? metadata;
  if (!source) return undefined;
  // A session file marked interrupted with no record is an ended session.
  if (!record && metadata?.outcome !== undefined) return undefined;
  // No container outlives a host restart (their restart policy is `no`).
  if (recordedOnPreviousBoot(source.hostBootId, env)) return undefined;
  const liveness = sessionRecordOwnerLiveness(source, env);
  if (!record && liveness === "dead") return undefined;
  const sessionId = record?.sessionId ?? metadata?.id ?? "";
  const stopping = record !== undefined
    && sessionTeardownInFlight(record, readSessionHostStatus(project.stateDir, sessionId));
  return Object.freeze({
    sessionId,
    stateDir: project.stateDir,
    project: project.projectRoot ?? project.projectId,
    name: metadata?.name ?? record?.displayName ?? "-",
    agent: metadata?.command ?? record?.command ?? "-",
    startedAt: metadata?.startedAt ?? record?.createdAt ?? "",
    where: whereOf(metadata, (record?.launchMode ?? metadata?.launchMode) === "headless"),
    state: liveness === "dead" ? "owner-gone" : liveness === "unknown" ? "unproved" : stopping ? "stopping" : "running",
    owner: {
      hostPid: source.hostPid,
      ...(source.hostBootId === undefined ? {} : { hostBootId: source.hostBootId }),
      ...(source.hostProcessStart === undefined ? {} : { hostProcessStart: source.hostProcessStart }),
    },
  });
}

/**
 * Every session that runs on this host, or may still run, oldest first.
 * `titles` also reads each agent's own conversation title.
 */
export function listRunningSessions(
  env: NodeJS.ProcessEnv = process.env,
  options: Readonly<{ titles?: boolean }> = {},
): RunningSessionInventory {
  const scan = scanHostSessionProjects(env);
  let incomplete = scan.incomplete;
  const sessions = scan.projects.flatMap((project) => {
    let records: readonly SessionContainerRecordV2[] = [];
    // One project's unreadable records never hide another project's sessions.
    try {
      const peek = peekSessionContainerRecordsV2(project.stateDir, {
        projectId: project.projectId,
        composeProject: `runfree-${project.projectId}`,
      });
      records = peek.records;
      if (peek.unreadable > 0) incomplete = true;
    } catch {
      incomplete = true;
    }
    const recordsById = new Map(records.map((record) => [record.sessionId, record]));
    const metadataById = new Map(project.sessions.map((metadata) => [metadata.id, metadata]));
    const rows = [...new Set([...recordsById.keys(), ...metadataById.keys()])].flatMap((id) => {
      const row = sessionRow(project, recordsById.get(id), metadataById.get(id), env);
      return row ? [row] : [];
    });
    if (!options.titles || rows.length === 0) return rows;
    const titles = readSessionTitles(project, new Set(rows.map(({ sessionId }) => sessionId)), env);
    return rows.map((row) => {
      const agentTitle = titles.get(row.sessionId);
      return agentTitle === undefined ? row : Object.freeze({ ...row, agentTitle });
    });
  });
  sessions.sort((left, right) => (Date.parse(left.startedAt) || 0) - (Date.parse(right.startedAt) || 0)
    || left.sessionId.localeCompare(right.sessionId));
  return Object.freeze({ sessions: Object.freeze(sessions), incomplete });
}

function displayProject(project: string): string {
  const home = os.homedir();
  const short = project === home || project.startsWith(`${home}${path.sep}`) ? `~${project.slice(home.length)}` : project;
  return sanitizeAgentText(short, 200);
}

function displayStarted(session: RunningSession, now: Date): string {
  const startedAt = Date.parse(session.startedAt);
  return Number.isFinite(startedAt) ? `${timeOf(startedAt, now)} (${agoOf(startedAt, now)})` : "-";
}

function displayState(state: RunningSessionState): string {
  return state === "owner-gone" ? "owner gone" : state;
}

function displayTitle(session: RunningSession): string | undefined {
  const title = session.agentTitle === undefined ? "" : sanitizeAgentText(session.agentTitle, 60).trim();
  return title === "" ? undefined : title;
}

/** One session on one line, for the picker and the stop result. */
export function describeRunningSession(session: RunningSession): string {
  return `${sanitizeAgentText(session.name, 60)} (${sanitizeAgentText(session.agent, 24)}) in ${displayProject(session.project)}`;
}

export function runningSessionPickerLabel(session: RunningSession, now = new Date()): string {
  const title = displayTitle(session);
  return `${title === undefined ? "" : `"${title}" (agent title), `}${describeRunningSession(session)}, started ${displayStarted(session, now)}, ${sanitizeAgentText(session.where, 80)}`;
}

export function formatRunningSessions(inventory: RunningSessionInventory, now = new Date()): string {
  const { sessions } = inventory;
  const notes = [
    ...(sessions.some(({ state }) => state === "running") ? [`stop one with: ${remedy.sessionsStop("<session-id>")}`] : []),
    ...(sessions.some(({ state }) => state === "owner-gone")
      ? [`owner gone: the host process ended without cleanup; run \`${remedy.up()}\` in that project to remove what is left`]
      : []),
    ...(inventory.incomplete ? ["warning: some session records could not be read, so this list may be incomplete"] : []),
  ];
  if (sessions.length === 0) return ["no running Runfree sessions", ...notes].join("\n");
  const table = formatTerminalTable({
    columns: ["ID", "PROJECT", "AGENT TITLE", "NAME", "AGENT", "STATE", "STARTED", "WHERE"].map((label) => ({ label })),
    rows: sessions.map((session) => [
      session.sessionId,
      displayProject(session.project),
      displayTitle(session) ?? "-",
      sanitizeAgentText(session.name, 60),
      sanitizeAgentText(session.agent, 24),
      displayState(session.state),
      displayStarted(session, now),
      sanitizeAgentText(session.where, 80),
    ]),
  });
  return [table, ...(notes.length > 0 ? ["", ...notes] : [])].join("\n");
}

// The owner's stop: a 10 s container grace, plus up to one minute waiting for
// the project lifecycle lock before its teardown.
const STOP_WAIT_MS = 90_000;
const STOP_POLL_MS = 250;

export type StopSessionDeps = Readonly<{
  env?: NodeJS.ProcessEnv;
  kill?: (pid: number, signal: "SIGTERM") => void;
  sleep?: (ms: number) => Promise<void>;
  waitMs?: number;
}>;

function ownerGoneRefusal(session: RunningSession): CliError {
  return new CliError(
    `session ${session.sessionId}: its host process is gone but its container may still run; `
    + `run \`${remedy.up()}\` in ${displayProject(session.project)} to remove it`,
  );
}

function recordExists(session: RunningSession): boolean {
  try {
    fs.lstatSync(sessionContainerRecordPath(session.stateDir, session.sessionId));
    return true;
  } catch (error) {
    // Only a proved absence counts; any other failure is not an answer.
    return !(error instanceof Error && "code" in error && error.code === "ENOENT");
  }
}

/**
 * Ends one session and returns once its cleanup is complete. A session that is
 * already stopping is waited for and not signalled: a second signal would cut
 * its stop grace short.
 */
export async function stopRunningSession(sessionId: string, deps: StopSessionDeps = {}): Promise<RunningSession> {
  const env = deps.env ?? process.env;
  const inventory = listRunningSessions(env);
  const find = (sessions: readonly RunningSession[]): RunningSession | undefined =>
    sessions.find((candidate) => candidate.sessionId === sessionId);
  const session = find(inventory.sessions);
  if (!session) {
    throw new CliError(
      `no running session ${sanitizeAgentText(sessionId, 80)}${inventory.incomplete ? " in the records that could be read" : ""}; `
      + `run \`${remedy.sessionsAll()}\` to list them`,
    );
  }
  if (session.state === "owner-gone") throw ownerGoneRefusal(session);
  if (session.state === "unproved") {
    throw new CliError(
      `session ${session.sessionId}: its host process could not be identified for certain, so nothing was signalled; `
      + `end it in its terminal (${sanitizeAgentText(session.where, 80)}), or run \`${remedy.destroyForce()}\` in `
      + `${displayProject(session.project)}, which ends every session of that project`,
    );
  }
  if (session.state === "running" && sessionRecordOwnerLiveness(session.owner, env) === "alive") {
    try {
      (deps.kill ?? process.kill)(session.owner.hostPid, "SIGTERM");
    } catch (error) {
      // Gone between the check and the signal: the wait below reports how it ended.
      if (!(error instanceof Error && "code" in error && error.code === "ESRCH")) {
        throw new CliError(`session ${session.sessionId}: could not signal its host process; end it in its terminal (${
          sanitizeAgentText(session.where, 80)})`);
      }
    }
  }
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((resolve) => { setTimeout(resolve, ms); }));
  const deadline = performance.now() + (deps.waitMs ?? STOP_WAIT_MS);
  while (true) {
    const current = find(listRunningSessions(env).sessions);
    if (!current && !recordExists(session)) return session;
    if (current?.state === "owner-gone") throw ownerGoneRefusal(current);
    if (performance.now() >= deadline) {
      throw new CliError(`session ${session.sessionId} was asked to stop but has not finished; check \`${remedy.sessionsAll()}\``);
    }
    await sleep(STOP_POLL_MS);
  }
}
