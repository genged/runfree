// A session's credential watcher that meets another operation's control lock
// (a peer session's watcher due at the same moment, a launch, a policy change)
// waits for it, as a launch's source-truth sync does, instead of failing the
// pass and backing off for a minute. Peer watchers share persisted receipts,
// so they fall due together and meet on this lock by design.

import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, expect, test, vi } from "vitest";

import { projectControlPaths, projectInfo, type ProjectInfo } from "../config.ts";
import { tryAcquireControlLock } from "../control/lock.ts";
import { createAdminState } from "./context.ts";
import { credentialSyncIntent, runAdminAction } from "./options.ts";

const BUSY_REFUSAL = "credential resolution cannot start while another control operation is in progress";
// The check after the lock: this fixture has no selected effective generation.
const NEXT_CHECK_REFUSAL = "credential resolution requires a selected effective policy generation";

const roots: string[] = [];
const children: childProcess.ChildProcess[] = [];

afterEach(() => {
  vi.restoreAllMocks();
  for (const child of children.splice(0)) child.kill("SIGKILL");
  for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
});

function writeExecutable(file: string, body: string): void {
  fs.writeFileSync(file, body, { mode: 0o755 });
}

function watchFixture(extraEnv: NodeJS.ProcessEnv = {}, options: Readonly<{ withSource?: boolean }> = {}) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "runfree-watch-control-lock-")));
  roots.push(root);
  const projectRoot = path.join(root, "project");
  const fakeBin = path.join(root, "fake-bin");
  const home = path.join(root, "home");
  const stateDir = path.join(root, "state");
  const policyPath = path.join(projectRoot, ".runfree", "network-policy.json");
  const tokenConfigPath = path.join(root, "config", "tokens.json");
  const opLogPath = path.join(root, "op-calls.log");
  fs.mkdirSync(path.dirname(policyPath), { recursive: true });
  fs.mkdirSync(path.dirname(tokenConfigPath), { recursive: true });
  fs.mkdirSync(fakeBin, { recursive: true });
  fs.mkdirSync(stateDir, { recursive: true });
  fs.writeFileSync(policyPath, `${JSON.stringify({
    hosts: ["api.github.com"],
    tokens: {
      github: {
        description: "GitHub token",
        credentials: [{ host: "api.github.com", header: "Authorization", scheme: "bearer" }],
      },
    },
  }, null, 2)}\n`);
  // Without a source the pass plans no read, so only its locked sync takes
  // the control lock.
  fs.writeFileSync(tokenConfigPath, `${JSON.stringify(options.withSource === false ? {} : {
    github: { source: "1password", ref: "op://Private/GitHub/token", refreshEverySeconds: 10 },
  }, null, 2)}\n`);
  writeExecutable(path.join(fakeBin, "op"), `#!/bin/sh
printf '%s\\n' "$*" >> ${JSON.stringify(opLogPath)}
printf 'ghp_secret\\n'
`);
  writeExecutable(path.join(fakeBin, "docker"), "#!/bin/sh\nexit 1\n");
  const env: NodeJS.ProcessEnv = {
    HOME: home,
    PATH: fakeBin,
    RUNFREE_TEST_FAKE_DOCKER: "1",
    RUNFREE_TEST_TOKEN_SYNC_WATCH_ITERATIONS: "1",
    XDG_CONFIG_HOME: path.join(home, ".config"),
    XDG_STATE_HOME: path.join(home, ".local", "state"),
    ...extraEnv,
  };
  const state = createAdminState({
    env,
    policyAccess: "effective-read-only",
    policyPath,
    projectRoot,
    stateDir,
    tokenConfigPath,
  });
  // The project as the credential precheck names its control lock.
  const discovered = projectInfo(projectRoot, env);
  const project: ProjectInfo = {
    ...discovered,
    paths: { ...discovered.paths, ...projectControlPaths(stateDir), stateDir },
  };
  const errors: string[] = [];
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation((message) => {
    errors.push(String(message));
  });
  const watch = () => runAdminAction(state, () => credentialSyncIntent({
    verbose: false, watch: true, quiet: true, delayFirstSync: false, cacheSourceSecrets: true,
  }));
  const sourceRead = (): boolean => fs.existsSync(opLogPath);
  return { project, errors, watch, sourceRead };
}

test("a watcher pass waits for a control lock another operation releases, then runs its checks", async () => {
  const fixture = watchFixture();
  const held = tryAcquireControlLock(fixture.project);
  expect(held).toBeDefined();
  const release = setTimeout(() => held?.release(), 300);
  try {
    const status = await fixture.watch();
    expect(status).toBe(0);
  } finally {
    clearTimeout(release);
    held?.release();
  }
  const logged = fixture.errors.join("\n");
  // Not the busy refusal: the pass took the released lock and reached the
  // check after it, which refuses this unconverged fixture.
  expect(logged).not.toContain(BUSY_REFUSAL);
  expect(logged).toContain(NEXT_CHECK_REFUSAL);
  // No source is read for a selection the proxy has not converged on.
  expect(fixture.sourceRead()).toBe(false);
});

test("a watcher pass with nothing to read waits for the control lock at its locked sync", async () => {
  const fixture = watchFixture({}, { withSource: false });
  const held = tryAcquireControlLock(fixture.project);
  expect(held).toBeDefined();
  const release = setTimeout(() => held?.release(), 300);
  try {
    const status = await fixture.watch();
    expect(status).toBe(0);
  } finally {
    clearTimeout(release);
    held?.release();
  }
  const logged = fixture.errors.join("\n");
  expect(logged).not.toContain(BUSY_REFUSAL);
  expect(logged).toContain(NEXT_CHECK_REFUSAL);
});

test("a watcher stopped while it waits for the control lock ends without another try", async () => {
  // The watcher's parent: once it is gone, the lifetime ends.
  const parent = childProcess.spawn("sleep", ["30"], { stdio: "ignore" });
  children.push(parent);
  const fixture = watchFixture({ RUNFREE_TOKEN_SYNC_WATCH_PARENT_PID: String(parent.pid) });
  const held = tryAcquireControlLock(fixture.project);
  expect(held).toBeDefined();
  const stop = setTimeout(() => parent.kill("SIGKILL"), 300);
  try {
    const startedAt = Date.now();
    const status = await fixture.watch();
    expect(status).toBe(0);
    // Well inside the control lock's one-minute wait: the stop ended it.
    expect(Date.now() - startedAt).toBeLessThan(10_000);
  } finally {
    clearTimeout(stop);
    held?.release();
  }
  expect(fixture.errors.join("\n")).not.toContain(BUSY_REFUSAL);
  expect(fixture.sourceRead()).toBe(false);
});

test("a watcher pass still refuses a control lock held past its wait", async () => {
  const fixture = watchFixture({ RUNFREE_TEST_CONTROL_LOCK_WAIT_MS: "300" });
  const held = tryAcquireControlLock(fixture.project);
  expect(held).toBeDefined();
  try {
    const status = await fixture.watch();
    expect(status).toBe(0);
  } finally {
    held?.release();
  }
  expect(fixture.errors.join("\n")).toContain(BUSY_REFUSAL);
  expect(fixture.sourceRead()).toBe(false);
});
