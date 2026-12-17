// Write classification and write approval on the VM backend, through the
// real built CLI (`RUNFREE_BACKEND=vm`; VM runtime plan WP6.6; spec VM-T-2:
// GraphQL and Git LFS classification, `approve --scope session --ttl`,
// `--clear-deny`; the daemon's `pending`, `decide` and `clearDeny` ops).
//
// The curated `github` service (enabled with no token: requests go out
// anonymously) declares the GraphQL endpoint on api.github.com and a git-lfs
// destination on github.com, so the proxy VM's own classifiers decide:
//
//   agent (held interactive session, the stand-in runs curl as the agent)
//     ─▶ proxy VM: read?  ─▶ forwarded upstream; nothing held
//                  write? ─▶ held ─▶ `runfree approvals` lists it ─▶ `runfree approve`
//
// The session CLI attaches as the approver itself (`withWriteApprovalSession`),
// so a held write waits for a decision. A read is proven by what it is not:
// no hold appears and the answer is not the proxy's refusal; it reaches
// GitHub (whatever GitHub answers, a rate limit included) or the proxy's own
// upstream failure. No write is forwarded except the GraphQL mutations the
// test approves: anonymous, so GitHub refuses them.

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { CliProject, type PtySession, shown } from "./cli-live.ts";
import { leftoverFixtureState, waitFor } from "./fixture.ts";

const GRAPHQL = "https://api.github.com/graphql";
const LFS_BATCH = "https://github.com/git-lfs/git-lfs.git/info/lfs/objects/batch";
const OID = "a".repeat(64);

let project: CliProject;
let first: PtySession;
let probes = 0;

beforeAll(async () => {
  project = CliProject.create();
  project.ok(["service", "enable", "github", "--no-reload"]);
  project.ok(["up"]);
  first = await project.pty(["claude"], { hold: true });
}, 15 * 60_000);

afterAll(async () => {
  if (first !== undefined) await project.end(first).catch(() => undefined);
  project?.dispose();
  expect(leftoverFixtureState()).toEqual([]);
}, 10 * 60_000);

/** One HTTP answer as the agent saw it: status, whether the proxy refused it, and curl's exit. */
type Answer = Readonly<{ status: number; proxyRefused: boolean; rc: number; raw: string }>;

function parseAnswer(raw: string): Answer {
  const statuses = [...raw.matchAll(/^HTTP\/[\d.]+ (\d{3})/gm)].map((m) => Number(m[1]));
  return {
    // The last head: the first is the proxy's CONNECT answer.
    status: statuses.at(-1) ?? 0,
    proxyRefused: /^x-runfree-blocked:/im.test(raw),
    rc: Number(/^rc=(\d+)$/m.exec(raw)?.[1] ?? -1),
    raw,
  };
}

/** A POST as the agent; resolves when the request has its answer (a held one only after a decision). */
function post(session: PtySession, url: string, contentType: string, body: string): Promise<Answer> {
  probes += 1;
  const script = `curl -sS -D - -o /dev/null -X POST -H 'content-type: ${contentType}' -H 'accept: ${contentType}' --data-binary '${body}' ${url}; echo "rc=$?"\n`;
  return project.probe(session, `p${probes}`, script, 5 * 60_000).then(parseAnswer);
}

const graphql = (session: PtySession, query: string) => post(session, GRAPHQL, "application/json", JSON.stringify({ query }));
const lfs = (session: PtySession, operation: "download" | "upload") =>
  post(session, LFS_BATCH, "application/vnd.git-lfs+json", JSON.stringify({ operation, transfers: ["basic"], objects: [{ oid: OID, size: 1 }] }));
const MUTATION = 'mutation { addStar(input: {starrableId: "rfvm"}) { clientMutationId } }';

/** The ids `runfree approvals` lists (non-interactive: it lists and returns). */
function pendingIds(): string[] {
  const listed = project.ok(["approvals"]);
  return [...listed.output.matchAll(/^([0-9a-f]{8}) /gm)].map((m) => m[1] as string);
}

async function heldId(): Promise<string> {
  return waitFor("a held write in `runfree approvals`", () => pendingIds()[0], 120_000);
}

function expectForwarded(answer: Answer): void {
  expect(answer.rc, answer.raw).toBe(0);
  expect(answer.proxyRefused, answer.raw).toBe(false);
  expect(answer.status, answer.raw).toBeGreaterThan(0);
}

function expectRefusedByProxy(answer: Answer): void {
  expect(answer.status, answer.raw).toBe(403);
  expect(answer.proxyRefused, answer.raw).toBe(true);
}

describe("classification in the proxy VM", () => {
  test("GraphQL: a query on the service's endpoint is a read (forwarded, nothing held); a mutation is a write, held until decided", async () => {
    expectForwarded(await graphql(first, "{ viewer { login } }"));
    expect(pendingIds()).toEqual([]);

    const mutation = graphql(first, MUTATION);
    const id = await heldId();
    project.ok(["approve", id, "--deny"]);
    expectRefusedByProxy(await mutation);
    expect(pendingIds()).toEqual([]);
  });

  test("Git LFS on github.com (a curated git-lfs destination): a download batch is a read; an upload batch is a write, held until decided", async () => {
    expectForwarded(await lfs(first, "download"));
    expect(pendingIds()).toEqual([]);

    const upload = lfs(first, "upload");
    const id = await heldId();
    project.ok(["approve", id, "--deny"]);
    expectRefusedByProxy(await upload);
  });
});

describe("decisions", () => {
  test("approve --scope session --ttl: the held write goes out; that session's later writes to the host pass unheld until the grant expires; another session's writes are still held", async () => {
    const held = graphql(first, MUTATION);
    const id = await heldId();
    const approved = project.ok(["approve", id, "--scope", "session", "--ttl", "45s"]);
    expect(approved.output).toMatch(/all writes to this host for/);
    const grantedAt = Date.now();
    expectForwarded(await held);

    // Within the grant: no hold.
    expectForwarded(await graphql(first, MUTATION));
    expect(pendingIds()).toEqual([]);

    // Another session of the project: the grant is not its.
    const second = await project.pty(["claude"], { hold: true });
    try {
      const other = graphql(second, MUTATION);
      project.ok(["approve", await heldId(), "--deny"]);
      expectRefusedByProxy(await other);
    } finally {
      await project.end(second);
    }

    // After the grant: held again.
    const wait = grantedAt + 50_000 - Date.now();
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    const expired = graphql(first, MUTATION);
    project.ok(["approve", await heldId(), "--deny"]);
    expectRefusedByProxy(await expired);
  }, 10 * 60_000);

  test("approve --deny --scope deny-session stops asking: later writes are refused at once, never held; approvals --clear-deny brings the hold back", async () => {
    const held = graphql(first, MUTATION);
    project.ok(["approve", await heldId(), "--deny", "--scope", "deny-session"]);
    expectRefusedByProxy(await held);

    expectRefusedByProxy(await graphql(first, MUTATION));
    expect(pendingIds()).toEqual([]);

    const cleared = project.run(["approvals", "--clear-deny"]);
    expect(cleared.status, shown(cleared)).toBe(0);
    const again = graphql(first, MUTATION);
    project.ok(["approve", await heldId(), "--deny"]);
    expectRefusedByProxy(await again);
  }, 10 * 60_000);
});
