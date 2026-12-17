import childProcess from "node:child_process";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { HelloReply } from "@runfree/runtime-contracts/projectd-api";

import { CLAUDE_JSON_ASIDE_DIR } from "../claude-json.ts";
import { CliError } from "../errors.ts";
import type { RuntimeContext, RuntimeIO } from "../runtime/types.ts";
import { VM_VOLUMES_FOLDER } from "./agent-vm.ts";
import { imagesDir } from "./image-convert.ts";
import { generateProjectCa } from "./project-ca.ts";
import { projectCaPaths } from "./projectd/proxy-authority.ts";
import { ProjectdHungError, type StopResult } from "./projectd/client.ts";
import { OAUTH_DISK_FILE } from "./projectd/oauth-disk.ts";
import { projectdPaths } from "./projectd/state.ts";
import type { VmDaemon } from "./vm-backend.ts";
import {
  agentRootDiskWrites,
  ignoredRuntimeSettingsLine,
  vmAuditReport,
  vmDestroy,
  vmFollowLogs,
  type VmLifecycleDeps,
  vmPrintSessionDenialSummary,
  vmReadRecentLogs,
  vmRebuild,
  vmRecover,
  vmResources,
  vmStatus,
  vmStop,
  vmUp,
} from "./vm-lifecycle.ts";

const HASH = "0a1b2c3d4e5f";
const OTHER_HASH = "ffeeddccbbaa";
const A = "a".repeat(64);
const GEN = `sha256:${"9".repeat(64)}`;
const UID = process.getuid?.() ?? 0;

let root: string;
let env: NodeJS.ProcessEnv;
let log: string[];
let out: string[];
let errors: string[];

type Fake = VmDaemon & { ops: Record<string, unknown>[]; closed: boolean };

function fakeDaemon(hello: Partial<HelloReply> = {}, replies: Record<string, (body: Record<string, unknown>) => Record<string, unknown>> = {}): Fake {
  const full: HelloReply = { ok: true, protocol: 1, build: "b", proxyBuild: null, pid: 4242, sessions: 0, clients: 1, ...hello };
  const d: Fake = {
    hello: full,
    ops: [],
    closed: false,
    request: async (body) => {
      d.ops.push(body);
      log.push(`daemon:${body.op}`);
      const reply = replies[body.op];
      if (reply) return { ok: true, ...reply(body) } as never;
      if (body.op === "status") {
        return {
          ok: true, build: "b", pid: 4242, sessions: full.sessions,
          proxy: { state: "ready", bootId: "1".repeat(32), controlGeneration: GEN, boots: 1, lastFailure: null },
          liveSessions: [], audit: { active: false }, tokens: [],
        } as never;
      }
      return { ok: true } as never;
    },
    close: () => {
      d.closed = true;
    },
  };
  return d;
}

type Over = Partial<VmLifecycleDeps> & { running?: Fake | "hung"; lockBusy?: boolean; helpers?: number[][] | "unknown" };

function deps(over: Over = {}): VmLifecycleDeps & { stops: boolean[]; started: number } {
  const helperRounds = over.helpers === "unknown" ? undefined : [...(over.helpers ?? [])];
  const self = {
    stops: [] as boolean[],
    started: 0,
    build: "b",
    uid: UID,
    paths: () => projectdPaths(HASH, env),
    connect: async () => {
      log.push("connect");
      if (over.running === "hung") throw new ProjectdHungError("/x/projectd.sock");
      return over.running;
    },
    start: async () => {
      log.push("start");
      self.started += 1;
      return fakeDaemon();
    },
    stopDaemon: async (_paths: unknown, force: boolean): Promise<StopResult> => {
      log.push(`stop:${force}`);
      self.stops.push(force);
      return over.running === undefined ? { kind: "not-running" } : over.running === "hung" ? { kind: "killed", pid: 99 } : { kind: "stopped" };
    },
    lifecycleLock: async () => {
      if (over.lockBusy) return undefined;
      log.push("lock");
      return { assertHeld: () => {}, release: () => log.push("unlock") };
    },
    lockBlocker: () => "lock: /x/lifecycle.lock",
    helperPids: () => {
      log.push("helpers");
      if (helperRounds === undefined) return undefined;
      return helperRounds.length > 1 ? helperRounds.shift() as number[] : (helperRounds[0] ?? []);
    },
    residentBytes: () => 3 * 1024 * 1024,
    rootDiskWrites: () => [],
    verbose: async (_c: RuntimeContext, name: string, on: boolean) => {
      log.push(`verbose:${on}:${name.length > 0}`);
      return true;
    },
    credentials: () => {
      throw new Error("test: no sync transport");
    },
    sleep: async () => {},
    randomHex: () => "0123456789abcdef",
    signals: new EventEmitter() as unknown as VmLifecycleDeps["signals"],
    prepared: [] as Array<{ useApprovedPolicy?: boolean }>,
    prepareControls: async (_context: RuntimeContext, _io: RuntimeIO, options: { useApprovedPolicy?: boolean }) => {
      log.push("prepare");
      self.prepared.push(options);
      return { generation: { controlGeneration: GEN }, mechanism: "test" };
    },
    ...over,
  };
  return self as never;
}

function context(runtime: Record<string, unknown> = {}): RuntimeContext {
  return { projectRoot: path.join(root, "project"), project: { config: { version: 4, runtime }, paths: {} }, runtimeRoot: "/nonexistent", env } as unknown as RuntimeContext;
}
const io = { confirm: () => false } as unknown as RuntimeIO;

const paths = () => projectdPaths(HASH, env);

/** A project with a daemon folder, a cached disk, the OAuth disk and an overlay with a link to a host file. */
function seed(hash = HASH): void {
  const p = projectdPaths(hash, env);
  fs.mkdirSync(p.vmDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(p.vmDir, 0o700);
  fs.mkdirSync(path.join(p.vmDir, "s-1-abcdef", "fs"), { recursive: true, mode: 0o700 });
  fs.mkdirSync(imagesDir(p.stateDir), { mode: 0o700 });
  fs.writeFileSync(path.join(imagesDir(p.stateDir), `${A}.ext4`), "disk");
  fs.writeFileSync(path.join(imagesDir(p.stateDir), `${A}.config.json`), "{}");
  fs.writeFileSync(path.join(p.stateDir, OAUTH_DISK_FILE), "oauth");
  fs.writeFileSync(path.join(p.stateDir, `${OAUTH_DISK_FILE}.broken`), "old");
  const overlay = path.join(p.stateDir, VM_VOLUMES_FOLDER, "runfree-x-node-modules");
  fs.mkdirSync(path.join(overlay, "pkg"), { recursive: true });
  fs.writeFileSync(path.join(overlay, "pkg", "index.js"), "module.exports = 1;\n");
  fs.symlinkSync(path.join(root, "host-secret"), path.join(overlay, "to-host"));
  fs.symlinkSync(path.join(root, "host-dir"), path.join(overlay, "pkg", "dir-link"));
  // L1: what launches moved out of the claude-json share; a folder the guest left there is only removed here.
  const aside = path.join(p.stateDir, CLAUDE_JSON_ASIDE_DIR);
  fs.mkdirSync(path.join(aside, "1-aa", "sub"), { recursive: true, mode: 0o700 });
  fs.symlinkSync(path.join(root, "host-dir"), path.join(aside, "1-aa", "sub", "dir-link"));
  fs.symlinkSync(path.join(root, "host-secret"), path.join(aside, "2-bb"));
}

function present(): Record<string, boolean> {
  const p = paths();
  return {
    disk: fs.existsSync(path.join(imagesDir(p.stateDir), `${A}.ext4`)),
    oauth: fs.existsSync(path.join(p.stateDir, OAUTH_DISK_FILE)),
    overlays: fs.existsSync(path.join(p.stateDir, VM_VOLUMES_FOLDER)),
    session: fs.existsSync(path.join(p.vmDir, "s-1-abcdef")),
    aside: fs.existsSync(path.join(p.stateDir, CLAUDE_JSON_ASIDE_DIR)),
  };
}
const ALL = { disk: true, oauth: true, overlays: true, session: true, aside: true };
const NONE = { disk: false, oauth: false, overlays: false, session: false, aside: false };

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "rf-vm-lifecycle-"));
  env = { XDG_STATE_HOME: path.join(root, "state") };
  fs.writeFileSync(path.join(root, "host-secret"), "host file");
  fs.mkdirSync(path.join(root, "host-dir"));
  fs.writeFileSync(path.join(root, "host-dir", "keep"), "host");
  log = [];
  out = [];
  errors = [];
  vi.spyOn(console, "log").mockImplementation((line: string) => out.push(String(line)));
  vi.spyOn(console, "error").mockImplementation((line: string) => errors.push(String(line)));
});
afterEach(() => {
  vi.restoreAllMocks();
  // No walk ever touches a host file outside the project.
  expect(fs.readFileSync(path.join(root, "host-secret"), "utf8")).toBe("host file");
  expect(fs.readFileSync(path.join(root, "host-dir", "keep"), "utf8")).toBe("host");
  fs.rmSync(root, { recursive: true, force: true });
});

describe("destroy: refusals before any teardown", () => {
  it("live sessions without --force: refused, naming runfree destroy --force; nothing stopped or removed", async () => {
    seed();
    const d = deps({ running: fakeDaemon({ sessions: 2 }) });
    await expect(vmDestroy(context(), d, {})).rejects.toThrow(/nothing was destroyed: 2 session\(s\).*runfree destroy --force/);
    expect(d.stops).toEqual([]);
    expect(present()).toEqual(ALL);
    // Reclaim: --force ends the sessions and destroys.
    expect(await vmDestroy(context(), deps({ running: fakeDaemon({ sessions: 2 }) }), { force: true })).toBe(0);
    expect(present()).toEqual(NONE);
  });

  it("a hung daemon without --force: refused, naming runfree destroy --force; with it, the daemon is stopped by force", async () => {
    seed();
    const d = deps({ running: "hung" });
    await expect(vmDestroy(context(), d, {})).rejects.toThrow(/does not answer.*runfree destroy --force/);
    expect(d.stops).toEqual([]);
    expect(present()).toEqual(ALL);
    const forced = deps({ running: "hung" });
    expect(await vmDestroy(context(), forced, { force: true })).toBe(0);
    expect(forced.stops).toEqual([true]);
  });

  it("a link in the image cache's place refuses, --force included, before the daemon is stopped; reclaim: remove it", async () => {
    seed();
    const cache = imagesDir(paths().stateDir);
    fs.rmSync(cache, { recursive: true });
    fs.symlinkSync(path.join(root, "host-dir"), cache);
    const d = deps({ running: fakeDaemon() });
    await expect(vmDestroy(context(), d, { force: true })).rejects.toThrow(/nothing was destroyed: refusing to clean the converted image cache: .* is a link/);
    expect(d.stops).toEqual([]);
    expect(log).not.toContain("connect");
    fs.unlinkSync(cache);
    expect(await vmDestroy(context(), deps({ running: fakeDaemon() }), {})).toBe(0);
  });

  it("an image cache open to other users refuses before teardown", async () => {
    seed();
    fs.chmodSync(imagesDir(paths().stateDir), 0o755);
    const d = deps({ running: fakeDaemon() });
    await expect(vmDestroy(context(), d, { force: true })).rejects.toThrow(/open to other users/);
    expect(d.stops).toEqual([]);
  });

  it("a link in the overlay root's place refuses before teardown; its target is never walked", async () => {
    seed();
    const volumes = path.join(paths().stateDir, VM_VOLUMES_FOLDER);
    fs.rmSync(volumes, { recursive: true });
    fs.symlinkSync(path.join(root, "host-dir"), volumes);
    const d = deps({ running: fakeDaemon() });
    await expect(vmDestroy(context(), d, { force: true })).rejects.toThrow(/vm-volumes is not a folder of this user/);
    expect(d.stops).toEqual([]);
    expect(present().disk).toBe(true);
  });

  it("a vm/ folder open to other users refuses (SEC-12) before any socket is used", async () => {
    seed();
    fs.chmodSync(paths().vmDir, 0o755);
    const d = deps({ running: fakeDaemon() });
    await expect(vmDestroy(context(), d, { force: true })).rejects.toThrow(/nothing was destroyed: refusing to use the project daemon: .* mode 0755/);
    expect(log).not.toContain("connect");
    expect(d.stops).toEqual([]);
  });

  it("the lifecycle lock held elsewhere: refused, nothing read or removed; reclaim: retry once it is free", async () => {
    seed();
    const d = deps({ running: fakeDaemon(), lockBusy: true });
    await expect(vmDestroy(context(), d, {})).rejects.toThrow(/nothing was destroyed: a Runfree runtime lifecycle change is in progress \(lock: .*\); retry runfree destroy/);
    expect(log).toEqual([]);
    expect(present()).toEqual(ALL);
    expect(await vmDestroy(context(), deps({ running: fakeDaemon() }), {})).toBe(0);
  });
});

describe("destroy: teardown", () => {
  it("stops the daemon first, then removes disks, OAuth disk, session folders and overlays; links go as themselves; another project is untouched", async () => {
    seed();
    seed(OTHER_HASH);
    fs.writeFileSync(path.join(paths().stateDir, `${OAUTH_DISK_FILE}.tmp-1a2b`), "tmp");
    childProcess.execFileSync("mkfifo", [path.join(paths().stateDir, VM_VOLUMES_FOLDER, "runfree-x-node-modules", "pipe")]);
    const d = deps({ running: fakeDaemon() });
    expect(await vmDestroy(context(), d, {})).toBe(0);
    expect(present()).toEqual(NONE);
    expect(fs.readdirSync(paths().stateDir).filter((n) => n.startsWith("proxy-oauth") || n.startsWith(".vm-volumes"))).toEqual([]);
    // Stop before any removal; the helpers' check before the overlays.
    expect(log.indexOf("stop:false")).toBeGreaterThan(log.indexOf("connect"));
    expect(log.indexOf("helpers")).toBeGreaterThan(log.indexOf("stop:false"));
    expect(log.at(-1)).toBe("unlock");
    const other = projectdPaths(OTHER_HASH, env);
    expect(fs.existsSync(path.join(imagesDir(other.stateDir), `${A}.ext4`))).toBe(true);
    expect(fs.existsSync(path.join(other.stateDir, VM_VOLUMES_FOLDER, "runfree-x-node-modules", "pkg", "index.js"))).toBe(true);
    expect(out.join("\n")).toMatch(/removed 2 converted image disk file[\s\S]*MCP OAuth disk[\s\S]*dependency overlay folders \(\d+ entries\)[\s\S]*destroyed this project's VM runtime/);
  });

  it("removes this project's agent images after the daemon is stopped; a failed removal exits 1 naming runfree destroy, and a re-run converges", async () => {
    seed();
    const d = deps({ running: fakeDaemon() });
    expect(await vmDestroy(context(), d, {
      removeAgentImages: async () => {
        log.push("images");
        return 2;
      },
    })).toBe(0);
    expect(log.indexOf("images")).toBeGreaterThan(log.indexOf("stop:false"));
    expect(out.join("\n")).toMatch(/removed 2 project agent image\(s\)/);

    expect(await vmDestroy(context(), deps({ running: fakeDaemon() }), {
      removeAgentImages: async () => {
        throw new Error("docker image rm failed with status 1");
      },
    })).toBe(1);
    expect(errors.join("\n")).toMatch(/kept this project's agent images: docker image rm failed with status 1; make sure Docker is running, then run runfree destroy again/);
    expect(await vmDestroy(context(), deps({}), { removeAgentImages: async () => 1 })).toBe(0);
  });

  it("live sessions without --force: no agent image is removed", async () => {
    seed();
    const removeAgentImages = vi.fn(async () => 1);
    await expect(vmDestroy(context(), deps({ running: fakeDaemon({ sessions: 1 }) }), { removeAgentImages })).rejects.toThrow(/nothing was destroyed/);
    expect(removeAgentImages).not.toHaveBeenCalled();
  });

  it("VM helpers still alive: overlays kept, not moved; exit 1 naming runfree destroy; reclaim: the next destroy removes them", async () => {
    seed();
    const d = deps({ running: fakeDaemon(), helpers: [[1234]] });
    expect(await vmDestroy(context(), d, {})).toBe(1);
    expect(present()).toEqual({ ...NONE, overlays: true, aside: true });
    expect(errors.join("\n")).toMatch(/kept the dependency overlay folders: 1 process\(es\).*run runfree destroy again/);
    expect(await vmDestroy(context(), deps({}), {})).toBe(0);
    expect(present().overlays).toBe(false);
    expect(present().aside).toBe(false);
  });

  it("a claude-json-refused that is a link (host tampering) goes as the link itself; its target is untouched (L1)", async () => {
    const p = paths();
    fs.mkdirSync(p.vmDir, { recursive: true, mode: 0o700 });
    fs.chmodSync(p.vmDir, 0o700);
    fs.symlinkSync(path.join(root, "host-dir"), path.join(p.stateDir, CLAUDE_JSON_ASIDE_DIR));
    expect(await vmDestroy(context(), deps({ running: fakeDaemon() }), {})).toBe(0);
    expect(fs.existsSync(path.join(p.stateDir, CLAUDE_JSON_ASIDE_DIR))).toBe(false);
    expect(fs.readdirSync(path.join(root, "host-dir"))).toEqual(["keep"]);
  });

  it("a broken or partial project proxy CA is cleared, only its two names; a valid pair is kept (L2)", async () => {
    seed();
    const ca = projectCaPaths(paths().stateDir);
    fs.mkdirSync(path.dirname(ca.cert), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.dirname(ca.key), { recursive: true, mode: 0o700 });
    fs.writeFileSync(ca.cert, "not a cert", { mode: 0o644 });
    fs.symlinkSync(path.join(root, "host-secret"), ca.key);
    fs.writeFileSync(path.join(path.dirname(ca.key), "other"), "kept");
    expect(await vmDestroy(context(), deps({ running: fakeDaemon() }), {})).toBe(0);
    expect([fs.existsSync(ca.cert), fs.lstatSync(ca.key, { throwIfNoEntry: false })]).toEqual([false, undefined]);
    expect(fs.readdirSync(path.dirname(ca.key))).toEqual(["other"]);
    expect(out.join("\n")).toMatch(/cleared the broken project proxy CA/);

    const valid = await generateProjectCa();
    fs.writeFileSync(ca.key, valid.key, { mode: 0o600 });
    fs.writeFileSync(ca.cert, valid.cert, { mode: 0o644 });
    expect(await vmDestroy(context(), deps({}), {})).toBe(0);
    expect(fs.readFileSync(ca.cert, "utf8")).toBe(valid.cert);
  });

  it("a CA folder that is a link is not followed: nothing behind it goes; exit 1 says what to remove (L2)", async () => {
    seed();
    const ca = projectCaPaths(paths().stateDir);
    fs.mkdirSync(path.dirname(path.dirname(ca.key)), { recursive: true, mode: 0o700 });
    fs.symlinkSync(path.join(root, "host-dir"), path.dirname(ca.key));
    expect(await vmDestroy(context(), deps({ running: fakeDaemon() }), {})).toBe(1);
    expect(errors.join("\n")).toMatch(/kept the project proxy CA: .*private is a link or not a folder; remove it yourself/);
  });

  it("helpers that end within the wait are waited for", async () => {
    seed();
    expect(await vmDestroy(context(), deps({ running: fakeDaemon(), helpers: [[1], [1], []] }), {})).toBe(0);
    expect(present().overlays).toBe(false);
  });

  it("an unreadable process table keeps the overlays (unproven, not assumed)", async () => {
    seed();
    expect(await vmDestroy(context(), deps({ running: fakeDaemon(), helpers: "unknown" }), {})).toBe(1);
    expect(present().overlays).toBe(true);
  });

  it("over the removal budget: the rest is kept aside, exit 1; reclaim: the next destroy goes on from there", async () => {
    seed();
    const overlay = path.join(paths().stateDir, VM_VOLUMES_FOLDER, "runfree-x-node-modules");
    for (let i = 0; i < 20; i += 1) fs.writeFileSync(path.join(overlay, `f${i}`), "");
    const budget = { maxEntries: 10, maxMs: 60_000 };
    expect(await vmDestroy(context(), deps({ running: fakeDaemon() }), {}, budget)).toBe(1);
    expect(errors.join("\n")).toMatch(/stopped \(over 10 entries in one run\).*run runfree destroy again/);
    const aside = path.join(paths().stateDir, ".vm-volumes-removing-0123456789abcdef");
    expect(fs.existsSync(aside)).toBe(true);
    let code = 1;
    for (let i = 0; i < 5 && code !== 0; i += 1) code = await vmDestroy(context(), deps({}), {}, budget);
    expect(code).toBe(0);
    expect(fs.existsSync(aside)).toBe(false);
  });

  it("a project with no VM state: nothing to stop, nothing to remove", async () => {
    const d = deps({});
    expect(await vmDestroy(context(), d, {})).toBe(0);
    expect(d.stops).toEqual([]);
  });
});

describe("stop", () => {
  it("no vm/ folder: nothing runs, no daemon call", async () => {
    const d = deps({ running: fakeDaemon() });
    expect(await vmStop(context(), d, {})).toBe(0);
    expect(out).toEqual(["no runtime to stop"]);
    expect(d.stops).toEqual([]);
  });

  it("passes --force through; the daemon's sessions-live refusal reaches the user unchanged", async () => {
    seed();
    const refusing = deps({
      running: fakeDaemon({ sessions: 1 }),
      stopDaemon: async () => {
        throw new CliError("the project daemon refused to stop: 1 session(s) are live; end them first, or stop with force (runfree stop --force)");
      },
    });
    await expect(vmStop(context(), refusing, {})).rejects.toThrow(/runfree stop --force/);
    const forced = deps({ running: fakeDaemon({ sessions: 1 }) });
    expect(await vmStop(context(), forced, { force: true })).toBe(0);
    expect(forced.stops).toEqual([true]);
    // stop never removes state.
    expect(present()).toEqual(ALL);
  });

  it("the lifecycle lock held elsewhere: refused before any daemon call", async () => {
    seed();
    const d = deps({ running: fakeDaemon(), lockBusy: true });
    await expect(vmStop(context(), d, {})).rejects.toThrow(/lifecycle change is in progress.*retry runfree stop/);
    expect(d.stops).toEqual([]);
  });
});

describe("up and rebuild", () => {
  const converged = async () => ({ kind: "converged" as const, controlGeneration: GEN });

  it("up: ensure the daemon, then setPolicy, under the lifecycle lock", async () => {
    const d = deps({});
    const setPolicy = vi.fn(async () => {
      log.push("setPolicy");
      return converged();
    });
    expect(await vmUp(context(), io, d, setPolicy)).toBe(0);
    expect(log).toEqual(["prepare", "lock", "start", "setPolicy", "unlock"]);
  });

  it("up: today's control review runs first; a refusal prints its approval commands, returns its status, and starts nothing", async () => {
    const refusal = Object.assign(new Error([
      "desired controls require exact approval before startup:",
      `runfree control approve network-project --subject-digest sha256:${"a".repeat(64)}`,
      "runfree policy use-approved",
    ].join("\n")), { status: 3 });
    const d = deps({ prepareControls: async () => {
      log.push("prepare");
      throw refusal;
    } });
    const setPolicy = vi.fn(converged);
    expect(await vmUp(context(), io, d, setPolicy)).toBe(3);
    expect(errors.join("\n")).toContain(`runfree control approve network-project --subject-digest sha256:${"a".repeat(64)}`);
    expect(log).toEqual(["prepare"]);
    expect(d.started).toBe(0);
    expect(setPolicy).not.toHaveBeenCalled();
  });

  it("up --use-approved-policy reaches the control review; --verbose prints its progress", async () => {
    const d = deps({}) as ReturnType<typeof deps> & { prepared: Array<{ useApprovedPolicy?: boolean }> };
    expect(await vmUp(context(), io, d, converged, { useApprovedPolicy: true, verbose: true })).toBe(0);
    expect(d.prepared).toEqual([{ useApprovedPolicy: true }]);
    expect(errors.join("\n")).toMatch(/preparing approved effective controls/);
    expect(errors.join("\n")).toMatch(new RegExp(`verbose: selected ${GEN} via test`));
  });

  it("up: an unapproved policy starts no proxy VM and exits 1 with the reason", async () => {
    expect(await vmUp(context(), io, deps({}), async () => ({ kind: "deferred", reason: "the desired policy is not approved; run runfree policy review --project" }))).toBe(1);
    expect(errors.join("\n")).toMatch(/proxy VM was not started: the desired policy is not approved/);
  });

  it("up: the lifecycle lock held elsewhere starts nothing", async () => {
    const d = deps({ lockBusy: true });
    await expect(vmUp(context(), io, d, converged)).rejects.toThrow(/retry runfree up/);
    expect(d.started).toBe(0);
  });

  it("rebuild with live sessions and no yes: aborted, nothing stopped or removed", async () => {
    seed();
    const d = deps({ running: fakeDaemon({ sessions: 1 }) });
    expect(await vmRebuild(context(), io, {}, d, converged)).toBe(1);
    expect(d.stops).toEqual([]);
    expect(d.started).toBe(0);
    expect(present()).toEqual(ALL);
  });

  it("rebuild --yes: stops by force, removes converted disks only, then starts again", async () => {
    seed();
    const d = deps({ running: fakeDaemon({ sessions: 1 }) });
    expect(await vmRebuild(context(), io, { assumeYes: true }, d, converged)).toBe(0);
    expect(d.stops).toEqual([true]);
    expect(present()).toEqual({ disk: false, oauth: true, overlays: true, session: true, aside: true });
    expect(log.indexOf("stop:true")).toBeLessThan(log.indexOf("start"));
  });

  it("rebuild: Docker rebuilds the agent image (forced) before the lock; the new image converts after it, so the disk removal never takes it", async () => {
    seed();
    const d = deps({ running: fakeDaemon({ sessions: 0 }) });
    const image = {
      build: async () => {
        log.push("build");
        return `sha256:${"f".repeat(64)}`;
      },
      convert: async (id: string) => {
        log.push(`convert ${id.slice(7, 11)}`);
      },
    };
    expect(await vmRebuild(context(), io, {}, d, converged, image)).toBe(0);
    expect(log.indexOf("build")).toBeLessThan(log.indexOf("lock"));
    expect(log.indexOf("convert ffff")).toBeGreaterThan(log.lastIndexOf("unlock"));
    expect(present().disk).toBe(false);
  });

  it("rebuild with live sessions and a no: nothing is built (the question comes first)", async () => {
    seed();
    const d = deps({ running: fakeDaemon({ sessions: 1 }) });
    let built = 0;
    const image = { build: async () => { built += 1; return `sha256:${"f".repeat(64)}`; }, convert: async () => undefined };
    expect(await vmRebuild(context(), io, {}, d, converged, image)).toBe(1);
    expect(built).toBe(0);
    expect(d.stops).toEqual([]);
  });

  it("review L4: a session that ended and another that started while the rebuild prepared (same count) is not what the yes covered: nothing stopped", async () => {
    seed();
    let reads = 0;
    const live = (id: string) => [{ key: id.repeat(64).slice(0, 64), sessionId: `rf-20261125-${id.repeat(6)}`, agent: "claude", name: "n" }];
    const running = fakeDaemon({ sessions: 1 }, { status: () => {
      reads += 1;
      return { build: "b", pid: 4242, sessions: 1, proxy: { state: "ready", bootId: "1".repeat(32), controlGeneration: GEN, boots: 1, lastFailure: null }, liveSessions: live(reads === 1 ? "a" : "b"), audit: { active: false }, tokens: [] };
    } });
    const d = deps({ running });
    const yes = { ...io, confirm: () => true } as typeof io;
    expect(await vmRebuild(context(), yes, {}, d, converged)).toBe(1);
    expect(d.stops).toEqual([]);
    expect(present()).toEqual(ALL);
    // Reclaim: the same session at both reads → the rebuild goes on.
    reads = -10;
    const same = fakeDaemon({ sessions: 1 }, { status: () => ({ build: "b", pid: 4242, sessions: 1, proxy: { state: "ready", bootId: "1".repeat(32), controlGeneration: GEN, boots: 1, lastFailure: null }, liveSessions: live("a"), audit: { active: false }, tokens: [] }) });
    expect(await vmRebuild(context(), yes, {}, deps({ running: same }), converged)).toBe(0);
  });

  it("rebuild: a failed forced build stops before the lock (nothing stopped or removed)", async () => {
    seed();
    const d = deps({ running: fakeDaemon({ sessions: 0 }) });
    const image = { build: async () => { throw new Error("project agent image build failed with status 1"); }, convert: async () => undefined };
    await expect(vmRebuild(context(), io, {}, d, converged, image)).rejects.toThrow(/build failed/);
    expect(d.stops).toEqual([]);
    expect(present()).toEqual(ALL);
  });

  it("rebuild: a bad image cache refuses before anything stops", async () => {
    seed();
    fs.chmodSync(imagesDir(paths().stateDir), 0o750);
    const d = deps({ running: fakeDaemon() });
    await expect(vmRebuild(context(), io, { assumeYes: true }, d, converged)).rejects.toThrow(/nothing was rebuilt: .*open to other users/);
    expect(d.stops).toEqual([]);
  });
});

describe("status, resources, recover", () => {
  it("not running: says so, names runfree up, starts nothing", async () => {
    const d = deps({});
    expect(await vmStatus(context(), d)).toBe(0);
    expect(out).toEqual(["project daemon: not running", "proxy VM: not running (start it with: runfree up)", "converted image disks: 0 cached (0.0 MiB)"]);
    expect(d.started).toBe(0);
  });

  it("running: daemon, proxy VM, sessions with control bytes escaped, cached disks", async () => {
    seed();
    const running = fakeDaemon({}, {
      status: () => ({
        build: "b", pid: 7, sessions: 1,
        proxy: { state: "ready", bootId: "1".repeat(32), controlGeneration: GEN, boots: 1, lastFailure: null },
        liveSessions: [{ key: "k", sessionId: "rf-1", agent: "claude", name: "evil\u001b[2Jname" }], audit: { active: false }, tokens: [],
      }),
    });
    expect(await vmStatus(context(), deps({ running }))).toBe(0);
    expect(out).toContain("project daemon: running (pid 7, build b)");
    expect(out).toContain(`proxy VM: ready (boot 111111111111…, effective policy generation sha256:999999999999…)`);
    expect(out).toContain("  evil?[2Jname (claude, rf-1)");
    expect(out.find((l) => l.startsWith("converted image disks:"))).toMatch(/^converted image disks: 1 cached \(\d+\.\d MiB\)$/);
    expect(running.closed).toBe(true);
  });

  it("F5: a boot id, generation or failure with C0/C1 control bytes is printed escaped", async () => {
    const evil = "\u001b]0;pwned\u0007\u009b2J";
    for (const proxy of [
      { state: "ready", bootId: evil, controlGeneration: evil, boots: 1, lastFailure: null },
      { state: "failed", bootId: null, controlGeneration: null, boots: 1, lastFailure: evil },
    ]) {
      out.length = 0;
      const running = fakeDaemon({}, { status: () => ({ build: "b", pid: 7, sessions: 0, proxy, liveSessions: [], audit: { active: false }, tokens: [] }) });
      await vmStatus(context(), deps({ running }));
      await vmResources(context(), deps({ running }));
      expect(out.join("\n")).not.toMatch(/[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/);
    }
  });

  it("F5: a measurement reason naming a guest file with C1 bytes is printed escaped", async () => {
    seed();
    childProcess.execFileSync("mkfifo", [path.join(paths().stateDir, VM_VOLUMES_FOLDER, "runfree-x-node-modules", "p\u009b2J\u001b")]);
    await vmResources(context(), deps({}));
    const line = out.find((l) => l.includes("not measured")) ?? "";
    expect(line).toMatch(/special file/);
    expect(line).not.toMatch(/[\u0000-\u001f\u007f-\u009f]/);
  });

  it("a hung daemon: reported, exit 1, never waited on", async () => {
    expect(await vmStatus(context(), deps({ running: "hung" }))).toBe(1);
    expect(out[0]).toMatch(/project daemon: not answering .*runfree stop --force/);
  });

  it("VM-CLI-1: runtime.subnet/proxyIp/agentIp are noted once as ignored", async () => {
    expect(ignoredRuntimeSettingsLine(context())).toBeUndefined();
    await vmStatus(context({ subnet: "10.9.0.0/24", agentIp: "10.9.0.3" }), deps({}));
    expect(out.filter((l) => l.includes("ignored on the VM backend"))).toEqual([
      "note: runtime.subnet, runtime.agentIp are set in .runfree/runfree.json and ignored on the VM backend (it has no Docker network)",
    ]);
  });

  it("resources: VM caps, processes, disks, OAuth disk and overlay sizes; a special file is reported, never opened", async () => {
    seed();
    childProcess.execFileSync("mkfifo", [path.join(paths().stateDir, VM_VOLUMES_FOLDER, "runfree-x-node-modules", "pipe")]);
    fs.mkdirSync(path.join(paths().stateDir, VM_VOLUMES_FOLDER, "runfree-x-cache"));
    fs.writeFileSync(path.join(paths().stateDir, VM_VOLUMES_FOLDER, "runfree-x-cache", "a"), "x".repeat(2048));
    expect(await vmResources(context(), deps({ running: fakeDaemon(), helpers: [[11, 12]] }))).toBe(0);
    const text = out.join("\n");
    expect(text).toMatch(/agent VMs: 0 live, each fixed at 2048 MiB memory and 2 vCPUs/);
    expect(text).toMatch(/VM processes: 2, 3\.0 MiB resident/);
    expect(text).toMatch(/runfree-x-cache: 0\.0 MiB in 1 entries/);
    expect(text).toMatch(/runfree-x-node-modules: not measured \(it holds a special file "pipe"/);
  });

  it("resources: each live agent VM's root-disk writes (its snapshot layer on host disk, VM-AG-1), or plainly not measured", async () => {
    const d = deps({ running: fakeDaemon(), helpers: [[11, 12, 13]], rootDiskWrites: (vmDir, daemonPid) => {
      expect(vmDir).toBe(paths().vmDir);
      expect(daemonPid).toBe(4242);
      return [{ session: "s-1-0a1b2c", bytes: 300 * 1024 * 1024 }, { session: "s-2-0d0e0f", bytes: undefined }];
    } });
    fs.mkdirSync(paths().vmDir, { recursive: true, mode: 0o700 });
    expect(await vmResources(context(), d)).toBe(0);
    const text = out.join("\n");
    expect(text).toMatch(/agent VM root-disk writes \(snapshot layers in each session folder's scratch\/, on host disk; freed when the VM ends\):\n  s-1-0a1b2c: 300\.0 MiB\n  s-2-0d0e0f: not measured/);
  });

  it("recover: nothing to rebind on this backend; reports the proxy VM", async () => {
    expect(await vmRecover(context(), deps({ running: fakeDaemon() }))).toBe(0);
    expect(out[0]).toBe("nothing to recover: the VM backend has no proxy replacement to resume or rebind");
    expect(out[1]).toMatch(/^proxy VM: ready/);
  });
});

describe("logs", () => {
  const stamp = (s: number) => `2026-11-24T10:00:0${s}.000Z`;

  it("no daemon: refused naming runfree up; no verbose marker is pushed", async () => {
    const d = deps({});
    await expect(vmFollowLogs(context(), { verbose: true }, d)).rejects.toThrow(/start it with: runfree up/);
    expect(log.some((l) => l.startsWith("verbose"))).toBe(false);
  });

  it("follows the event log without repeating a line; --verbose pushes a marker and removes it on a signal (130)", async () => {
    const signals = new EventEmitter();
    let round = 0;
    const running = fakeDaemon({}, {
      logs: (body) => {
        round += 1;
        if (round === 1) {
          expect(body.since).toBeUndefined();
          return { lines: [`${stamp(1)} proxy-start`, `${stamp(2)} one`] };
        }
        expect(body.since).toBe(stamp(round === 2 ? 2 : 3));
        if (round === 2) return { lines: [`${stamp(2)} one`, `${stamp(2)} two`, `${stamp(3)} three`] };
        signals.emit("SIGINT");
        return { lines: [`${stamp(3)} three`] };
      },
    });
    const written: string[] = [];
    const d = deps({ running, signals: signals as never });
    const code = await vmFollowLogs(context(), { verbose: true }, d, (line) => written.push(line));
    expect(code).toBe(130);
    expect(written).toEqual([`${stamp(1)} proxy-start`, `${stamp(2)} one`, `${stamp(2)} two`, `${stamp(3)} three`]);
    expect(log.filter((l) => l.startsWith("verbose"))).toEqual(["verbose:true:true", "verbose:false:true"]);
    expect(running.closed).toBe(true);
    expect(signals.listenerCount("SIGINT")).toBe(0);
  });

  it("the daemon going away ends the follow (0) and still removes the marker", async () => {
    const running = fakeDaemon({}, {
      logs: () => {
        throw new Error("closed");
      },
    });
    expect(await vmFollowLogs(context(), { verbose: true }, deps({ running }))).toBe(0);
    expect(log.filter((l) => l.startsWith("verbose"))).toEqual(["verbose:true:true", "verbose:false:true"]);
  });

  it("doctor's tail: no daemon names runfree up; a daemon's lines are joined", () => {
    const absent = vmReadRecentLogs(300, { credentials: () => ({ daemonPresent: () => false, call: () => { throw new Error("no call"); } }) });
    expect(absent).toEqual({ ok: false, message: "no project daemon runs for this repo; start it with: runfree up" });
    const calls: unknown[] = [];
    const read = vmReadRecentLogs(300, { credentials: () => ({ daemonPresent: () => true, call: (r) => {
      calls.push(r);
      return { ok: true, lines: ["a", "b"] };
    } }) });
    expect(read).toEqual({ ok: true, logs: "a\nb" });
    expect(calls).toEqual([{ op: "logs", tail: 300 }]);
    const bad = vmReadRecentLogs(300, { credentials: () => ({ daemonPresent: () => true, call: () => ({ ok: true, lines: [1] }) }) });
    expect(bad).toMatchObject({ ok: false, message: expect.stringMatching(/malformed/) });
  });
});

describe("audit report and the session-end summary, from the event log", () => {
  const audit = (host: string) => `2026-11-24T10:00:00.000Z proxy-audit: ${JSON.stringify({ host, ts: "2026-11-24T10:00:00.000Z" })}`;

  it("audit report aggregates the audit events and suggests runfree host add", async () => {
    const running = fakeDaemon({}, { logs: (body) => {
      expect(body.tail).toBe(5000);
      return { lines: [audit("api.example.com"), audit("api.example.com"), "x"] };
    } });
    expect(await vmAuditReport(context(), false, deps({ running }))).toBe(0);
    expect(out.join("\n")).toMatch(/api\.example\.com\s+2 requests\s+runfree host add api\.example\.com/);
  });

  it("audit report with no daemon: nothing to report (JSON too)", async () => {
    expect(await vmAuditReport(context(), true, deps({}))).toBe(0);
    expect(JSON.parse(out[0] as string)).toEqual({ hosts: [] });
  });

  it("the session-end summary names a blocked host from logs since the session started", async () => {
    const denied = `2026-11-24T10:00:01.000Z proxy-denial: ${JSON.stringify({ v: 1, host: "blocked.example.com", reason: "host-not-allowlisted", generation: GEN, ts: "2026-11-24T10:00:01.000Z" })}`;
    const running = fakeDaemon({}, { logs: (body) => {
      expect(body.since).toBe("2026-11-24T10:00:00.000Z");
      return { lines: [denied] };
    } });
    await vmPrintSessionDenialSummary(context(), { sinceIso: "2026-11-24T10:00:00.000Z" }, deps({ running }));
    expect(out.join("\n")).toMatch(/Runfree blocked 1 host during this session[\s\S]*blocked\.example\.com/);
  });

  it("the summary is silent on any error and when quiet", async () => {
    await vmPrintSessionDenialSummary(context(), { sinceIso: "x" }, deps({ running: "hung" }));
    await vmPrintSessionDenialSummary(context(), { sinceIso: "x", quiet: true }, deps({ running: fakeDaemon() }));
    expect(out).toEqual([]);
    expect(log).toEqual(["connect"]);
  });
});

describe("agentRootDiskWrites (VM-AG-1, M1)", () => {
  const VM = "/s/vm";
  const DAEMON = 100;
  const RF = "/lib/rfconfine";
  type F = { link: string; blocks: number; nlink: number; file?: boolean; dev?: number };
  type P = { children?: number[]; argv?: string[]; fds?: Record<string, F>; badFd?: boolean; fdCount?: number };
  const SCRATCH_DEV = 7;
  const proc = (table: Record<number, P>) => ({
    children: (pid: number) => table[pid]?.children ?? [],
    cmdline: (pid: number) => table[pid]?.argv,
    fds: (pid: number) => {
      const p = table[pid];
      if (p === undefined || p.badFd) throw new Error("EACCES");
      if (p.fdCount !== undefined) return Array.from({ length: p.fdCount }, (_, i) => String(i));
      return Object.keys(p.fds ?? {});
    },
    readlink: (file: string) => {
      const [, pid, , fd] = file.split("/").slice(1);
      const f = table[Number(pid)]?.fds?.[fd as string];
      if (f === undefined) throw new Error("ENOENT");
      return f.link;
    },
    stat: (file: string) => {
      const [, pid, , fd] = file.split("/").slice(1);
      const f = table[Number(pid)]?.fds?.[fd as string];
      if (f === undefined) throw new Error("ENOENT");
      return { blocks: f.blocks, nlink: f.nlink, isFile: f.file ?? true, dev: f.dev ?? SCRATCH_DEV };
    },
    folderDev: (dir: string) => (dir.startsWith(`${VM}/s-`) ? SCRATCH_DEV : undefined),
  });
  const waiter = (session: string, child: number, extra: string[] = []) => ({
    argv: [RF, "run", String(DAEMON), "--scratch", `${VM}/${session}/scratch`, ...extra, "--", "/usr/bin/qemu-system-x86_64"],
    children: [child],
  });
  const LAYER = (blocks: number): F => ({ link: "/scratch/vl.Ab12Cd (deleted)", blocks, nlink: 0 });

  it("finds each session QEMU through the daemon's own children (rfconfine waiters with --scratch), never by the helper's cmdline", () => {
    const table: Record<number, P> = {
      [DAEMON]: { children: [10, 20, 30] },
      10: waiter("s-1-0a1b2c", 11),
      11: { argv: ["/usr/bin/qemu-system-x86_64"], fds: { 3: { link: "/dev/kvm", blocks: 0, nlink: 1, file: false }, 9: LAYER(614400) } },
      // The proxy VM's waiter: no --scratch, not counted.
      20: { argv: [RF, "run", String(DAEMON), "--sock", `${VM}/proxy`, "--", "/usr/bin/qemu-system-x86_64"], children: [21] },
      21: { argv: ["/usr/bin/qemu-system-x86_64"], fds: { 9: LAYER(8) } },
      // A process outside the daemon's tree claiming a session in its own cmdline: never looked at.
      99: { argv: ["/usr/bin/qemu-system-x86_64", `path=${VM}/s-9-000000/ctl`], fds: { 9: LAYER(1) } },
      30: waiter("s-2-0d0e0f", 31),
      31: { argv: ["/usr/bin/qemu-system-x86_64"], badFd: true },
    };
    expect(agentRootDiskWrites(VM, DAEMON, proc(table))).toEqual([
      { session: "s-1-0a1b2c", bytes: 614400 * 512 },
      { session: "s-2-0d0e0f", bytes: undefined },
    ]);
  });

  it("a name the helper chose is not trusted: a live file named like a deleted layer, a file on another device, a non-file, or two layers are not measured", () => {
    const cases: Record<string, F[]> = {
      "live file named '(deleted)'": [{ link: "/scratch/vl.Ab12Cd (deleted)", blocks: 9, nlink: 1 }],
      "another device": [{ link: "/scratch/vl.Ab12Cd (deleted)", blocks: 9, nlink: 0, dev: 99 }],
      "not a regular file": [{ link: "/scratch/vl.Ab12Cd (deleted)", blocks: 9, nlink: 0, file: false }],
      "two layers": [LAYER(5), LAYER(6)],
      "no layer": [],
    };
    for (const [what, files] of Object.entries(cases)) {
      const fds = Object.fromEntries(files.map((f, i) => [String(9 + i), f]));
      const table: Record<number, P> = { [DAEMON]: { children: [10] }, 10: waiter("s-1-0a1b2c", 11), 11: { argv: ["/usr/bin/qemu-system-x86_64"], fds } };
      expect(agentRootDiskWrites(VM, DAEMON, proc(table)), what).toEqual([{ session: "s-1-0a1b2c", bytes: undefined }]);
    }
  });

  it("the fd walk has an entry budget: a helper with more fds than that is not measured", () => {
    const table: Record<number, P> = { [DAEMON]: { children: [10] }, 10: waiter("s-1-0a1b2c", 11), 11: { argv: ["/usr/bin/qemu-system-x86_64"], fdCount: 100_000 } };
    expect(agentRootDiskWrites(VM, DAEMON, proc(table))).toEqual([{ session: "s-1-0a1b2c", bytes: undefined }]);
  });

  it("a waiter whose --scratch is not a session folder of this vm/ is skipped", () => {
    const table: Record<number, P> = {
      [DAEMON]: { children: [10, 20] },
      10: waiter("proxy", 11),
      20: { argv: [RF, "run", "1", "--scratch", "/elsewhere/s-1-0a1b2c/scratch", "--", "/q"], children: [21] },
    };
    expect(agentRootDiskWrites(VM, DAEMON, proc(table))).toEqual([]);
  });
});
