// The title each running session's agent gave its conversation, for
// `runfree sessions --all` and the stop picker.
//
// Titles are read from files the agent can write, through the bounded readers
// that `runfree resume` uses (`claude-transcripts.ts`, `codex-rollouts.ts`).
// They are raw agent text: the caller sanitizes them, shows them as the
// agent's, and never lets one choose which session is stopped.
//
//   Claude   exact: the host chose or resumed the conversation id.
//   Codex    exact for a resumed thread. Otherwise a time match, used only for
//            a thread that no other Codex session of the project could have
//            started; an ambiguous thread names nobody.
//   others   no title file that Runfree reads.

import { CLAUDE_TRANSCRIPT_LIMITS, indexClaudeTranscripts, readClaudeTranscriptTitle } from "./claude-transcripts.ts";
import {
  createCodexScanPass,
  matchCodexThreads,
  readCodexThreadNames,
  scanCodexThreads,
  type CodexWindow,
} from "./codex-rollouts.ts";
import type { HostSessionProject } from "./recovery.ts";
import { sessionRecordOwnerLiveness } from "./session-record-liveness.ts";
import type { SessionMetadata } from "./types.ts";

/** The longest a session whose end is unknown is assumed to have run. */
const UNKNOWN_END_BOUND_MS = 24 * 60 * 60 * 1_000;

function conversationIdOf(metadata: SessionMetadata): string | undefined {
  return (metadata.resumeConversationId ?? metadata.launchConversationId)?.toLowerCase();
}

function isAgent(metadata: SessionMetadata, agent: string): boolean {
  return metadata.command.toLowerCase() === agent;
}

function claudeTitles(stateDir: string, sessions: readonly SessionMetadata[]): Map<string, string> {
  const titles = new Map<string, string>();
  const named = sessions.filter((metadata) => isAgent(metadata, "claude") && conversationIdOf(metadata) !== undefined);
  if (named.length === 0) return titles;
  const { files } = indexClaudeTranscripts(stateDir);
  for (const metadata of named.slice(0, CLAUDE_TRANSCRIPT_LIMITS.maxTitleReads)) {
    const file = files.get(conversationIdOf(metadata) as string);
    const title = file && readClaudeTranscriptTitle(file);
    if (title) titles.set(metadata.id, title);
  }
  return titles;
}

// Too wide is safe: an extra window can only make a thread ambiguous.
function codexWindow(metadata: SessionMetadata, now: number, env: NodeJS.ProcessEnv): CodexWindow | undefined {
  const startMs = Date.parse(metadata.startedAt);
  const recordedEnd = Date.parse(metadata.endedAt ?? "");
  const endMs = Number.isFinite(recordedEnd)
    ? recordedEnd
    : sessionRecordOwnerLiveness(metadata, env) === "dead" ? startMs + UNKNOWN_END_BOUND_MS : now;
  return Number.isFinite(startMs) ? { startMs, endMs } : undefined;
}

function codexTitles(
  project: HostSessionProject,
  sessions: readonly SessionMetadata[],
  env: NodeJS.ProcessEnv,
  now: number,
): Map<string, string> {
  const titles = new Map<string, string>();
  const codex = sessions.filter((metadata) => isAgent(metadata, "codex"));
  if (codex.length === 0) return titles;
  const resumed = codex.filter((metadata) => conversationIdOf(metadata) !== undefined);
  if (resumed.length > 0) {
    const names = readCodexThreadNames(project.stateDir);
    for (const metadata of resumed) {
      const name = names.get(conversationIdOf(metadata) as string);
      if (name) titles.set(metadata.id, name);
    }
  }
  const matched = codex.filter((metadata) => conversationIdOf(metadata) === undefined);
  const windows = matched.flatMap((metadata) => codexWindow(metadata, now, env) ?? []);
  if (windows.length === 0) return titles;
  const scan = scanCodexThreads({ stateDir: project.stateDir, windows, pass: createCodexScanPass() });
  // A cut-short scan can miss a newer thread, so it names nobody.
  if (!scan.complete) return titles;
  // Every Codex session of the project competes for a thread, ended ones too.
  const competitors = project.sessions
    .filter((metadata) => isAgent(metadata, "codex"))
    .map((metadata) => ({ itemId: metadata.id, window: codexWindow(metadata, now, env) }));
  const sole = matchCodexThreads(competitors, scan.threads)
    .filter(({ tabs }) => tabs === 1)
    .sort((left, right) => right.thread.startedAtMs - left.thread.startedAtMs);
  for (const metadata of matched) {
    const newest = sole.find(({ itemId }) => itemId === metadata.id);
    if (newest?.thread.name) titles.set(metadata.id, newest.thread.name);
  }
  return titles;
}

/** Raw agent-written titles of `sessionIds`, by session id. A title that cannot be read is absent. */
export function readSessionTitles(
  project: HostSessionProject,
  sessionIds: ReadonlySet<string>,
  env: NodeJS.ProcessEnv,
  now = Date.now(),
): ReadonlyMap<string, string> {
  const sessions = project.sessions.filter(({ id }) => sessionIds.has(id));
  try {
    return new Map([...claudeTitles(project.stateDir, sessions), ...codexTitles(project, sessions, env, now)]);
  } catch {
    // A title is a convenience: it never hides or blocks a session.
    return new Map();
  }
}
