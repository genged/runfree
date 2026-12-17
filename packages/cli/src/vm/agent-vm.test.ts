// The agent VM launch inside addSession (plan WP3.1): fake processes, real
// files. Refusals come before any folder, copy or spawn; a failure after the
// spawn kills both helpers and removes the session folder.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Duplex, PassThrough } from "node:stream";

import { afterEach, describe, expect, test, vi } from "vitest";

import {
  type AgentMux,
  type AgentVmAttach,
  type AgentVmAttachDeps,
  type AgentVmDeps,
  AgentVmLaunchAborted,
  AgentVmLauncher,
  createAgentVmAttach,
  defaultAgentVmDeps,
  type LaunchedAgentVm,
  VM_VOLUMES_FOLDER,
} from "./agent-vm.ts";
import type { AgentVmShare } from "./agent-vm-spec.ts";
import { locateVmParts, parseVmPartsManifest } from "./assets.ts";
import { type BootProof, DEFAULT_CONSOLE_FILE_DEPS } from "./console.ts";
import type { HostMuxOptions } from "./mux.ts";
import { proveEmptyNetns } from "./netns-proof.ts";
import { ProjectdChildren } from "./projectd/children.ts";
import type { AgentVmLaunch } from "./projectd/sessions.ts";
import { projectdPathsForVmDir } from "./projectd/state.ts";
import { SessionFolders } from "./session-folder.ts";

const uid = process.getuid?.() ?? 0;
const dirs: string[] = [];

afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

class FakeChild extends EventEmitter {
  static next = 5000;
  readonly pid: number;
  readonly stdout = new PassThrough();
  readonly stderr = new PassThrough();
  exitCode: number | null = null;
  signalCode: NodeJS.Signals | null = null;
  constructor(readonly argv: readonly string[]) {
    super();
    FakeChild.next += 10;
    this.pid = FakeChild.next;
  }
  kill(): boolean {
    this.die("SIGKILL");
    return true;
  }
  die(signal: NodeJS.Signals | null = null, code: number | null = null): void {
    if (this.exitCode !== null || this.signalCode !== null) return;
    this.exitCode = code;
    this.signalCode = signal;
    this.emit("exit", code, signal);
    this.stdout.end();
    this.stderr.end();
    setImmediate(() => this.emit("close", code, signal));
  }
}

function setup(o: { attach?: AgentVmAttach; socketAppears?: boolean; host?: AgentVmDeps["host"]; darwin?: { spike?: boolean; vmDirName?: string } } = {}) {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rf-agent-vm-")));
  dirs.push(base);
  const prefix = path.join(base, "prefix");
  const assetsRoot = path.join(prefix, "libexec/runfree/0.7.0");
  const partFiles: Record<string, string> = o.darwin !== undefined ? { Image: "K", "agent-initrd.cpio.gz": "i", "converter-initrd.cpio.gz": "ci", "proxy.squashfs": "px", "oauth-blank.ext4": "ob", "rf-vz": "z" } : {
    vmlinuz: "k",
    "agent-initrd.cpio.gz": "i",
    "converter-initrd.cpio.gz": "ci",
    "proxy.squashfs": "px",
    rfconfine: "r",
    "virtiofsd/lib64/ld-linux-x86-64.so.2": "ld",
    "virtiofsd/lib/x86_64-linux-gnu/libc.so.6": "c",
    "virtiofsd/usr/libexec/virtiofsd": "v",
  };
  fs.mkdirSync(path.join(prefix, "bin"), { recursive: true });
  fs.writeFileSync(path.join(prefix, "bin/runfree"), "b", { mode: 0o755 });
  for (const [name, content] of Object.entries(partFiles)) {
    fs.mkdirSync(path.dirname(path.join(assetsRoot, name)), { recursive: true });
    fs.writeFileSync(path.join(assetsRoot, name), content, { mode: 0o644 });
  }
  for (let p = assetsRoot; p !== base; p = path.dirname(p)) fs.chmodSync(p, 0o755);
  const manifest = parseVmPartsManifest(
    { version: "0.7.0", target: o.darwin !== undefined ? "darwin-arm64" : "linux-x64", parts: Object.fromEntries(Object.entries(partFiles).map(([n, c]) => [n, createHash("sha256").update(c).digest("hex")])) },
    "test",
  );

  const stateDir = path.join(base, "state");
  const vmDir = path.join(stateDir, o.darwin?.vmDirName ?? "vm");
  fs.mkdirSync(vmDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(vmDir, 0o700);
  const paths = projectdPathsForVmDir(stateDir, vmDir);
  const work = path.join(base, "work");
  fs.mkdirSync(work);
  fs.writeFileSync(path.join(stateDir, "gitconfig"), "[user]\n\tname = agent\n", { mode: 0o600 });
  // The read-write file alone in its own folder (claude-json.ts).
  fs.mkdirSync(path.join(stateDir, "claude-json"), { mode: 0o700 });
  fs.writeFileSync(path.join(stateDir, "claude-json", "claude.json"), "{}\n", { mode: 0o600 });
  // The state folder's private neighbours: never in any helper's view.
  fs.mkdirSync(path.join(stateDir, "control"));
  const disk = path.join(base, "agent.img");
  fs.writeFileSync(disk, "disk");

  const spawned: FakeChild[] = [];
  const killed: number[] = [];
  const logs: string[] = [];
  const closed: string[] = [];
  const launched: LaunchedAgentVm[] = [];
  /** Helper pids that ignore SIGKILL (stuck in the kernel). */
  const stuck = new Set<number>();
  /** macOS: the session disk clones rf-vz was asked for, and the ones removed. */
  const clones: string[][] = [];
  const removedClones: string[] = [];
  const children = new ProjectdChildren({
    pid: 77,
    spawn: (command, args) => {
      const c = new FakeChild([command, ...args]);
      spawned.push(c);
      return c as never;
    },
  });
  const deps: AgentVmDeps = {
    paths,
    uid,
    host: o.host ?? { platform: "linux", arch: "x64" },
    parentPid: 77,
    folders: new SessionFolders(vmDir, { uid, randomBytes: (n) => Buffer.alloc(n, 0xab), log: (l) => logs.push(l) }),
    children,
    parts: () => locateVmParts(manifest, path.join(prefix, "bin/runfree")),
    accel: () => "kvm",
    // The helper's host pid: its waiter's + 1.
    helperPid: (waiter) => waiter + 1,
    kill: (pid) => {
      killed.push(pid);
      // A stuck pid ignores SIGKILL (for a fake helper, waiter + 1, only alive() reads it).
      if (!stuck.has(pid)) spawned.find((c) => c.pid === pid)?.die("SIGKILL");
    },
    // A fake helper (waiter + 1) is gone once killed, unless it is stuck.
    alive: (pid) => stuck.has(pid),
    isSocket: (file) => (o.socketAppears ?? true) && spawned.length > 0 && file.endsWith("/fs/s"),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, Math.min(ms, 1))),
    now: () => Date.now(),
    attach:
      o.attach ??
      (async (vm) => {
        launched.push(vm);
        return {
          openCtl: () => new Duplex({ read() {}, write(_c, _e, cb) { cb(); } }),
          close: () => closed.push("muxes"),
        };
      }),
    log: (l) => logs.push(l),
    deadlines: { socketMs: 200, exitMs: 500 },
    ...(o.darwin === undefined
      ? {}
      : {
          host: o.host ?? { platform: "darwin", arch: "arm64" },
          vz: {
            host: { platform: "darwin", arch: "arm64" },
            env: o.darwin.spike === false ? {} : { RUNFREE_VZ_SPIKE: "1" },
            devSwitches: true,
            consoleFile: DEFAULT_CONSOLE_FILE_DEPS,
            stopGraceMs: 10,
            sessionDisk: {
              clone: (launcher: string, source: string, target: string) => {
                clones.push([path.basename(launcher), source, target]);
                fs.writeFileSync(target, "clone", { mode: 0o600 });
              },
              remove: (target: string) => {
                removedClones.push(target);
                fs.rmSync(target, { force: true });
              },
            },
          },
        }),
  };
  const shares: AgentVmShare[] = [
    { name: "m0", kind: "dir", source: work, target: "/workspace", readOnly: false },
    { name: "m1", kind: "file", source: path.join(stateDir, "gitconfig"), target: "/home/agent/.gitconfig", readOnly: true },
    { name: "m2", kind: "file", source: path.join(stateDir, "claude-json", "claude.json"), target: "/home/agent/.claude.json", readOnly: false },
    { name: "m3", kind: "volume", source: "runfree-0123456789ab_deps", target: "/workspace/node_modules", readOnly: false },
  ];
  const abort = new AbortController();
  const launch = (over: Partial<AgentVmLaunch["vm"]> = {}): AgentVmLaunch => ({
    slot: 3,
    key: "k".repeat(64),
    agent: "claude",
    launchMode: "interactive",
    vm: { disk, shares, ...over },
    onNetOpen: () => {},
    signal: abort.signal,
  });
  const sessionEntries = () => fs.readdirSync(vmDir).filter((n) => n.startsWith("s-") || n.startsWith(".trash-"));
  return { base, assetsRoot, stateDir, vmDir, work, disk, shares, deps, spawned, killed, logs, closed, stuck, launched, clones, removedClones, launch, abort, sessionEntries, launcher: new AgentVmLauncher(deps) };
}

const FOLDER = "s-3-ababab";

describe("launch (D30, D31, VM-AG-5a, VM-AG-6, VM-AG-10)", () => {
  test("virtiofsd then QEMU, both under rfconfine with projectd as parent; shares mapped one to one, file shares alone in their folder", async () => {
    const s = setup();
    const vm = await s.launcher.launch(s.launch());
    const folder = path.join(s.vmDir, FOLDER);
    expect(s.spawned).toHaveLength(2);
    const [fsArgv, qemuArgv] = s.spawned.map((c) => c.argv) as [string[], string[]];

    // virtiofsd: its asset folder ro, its socket folder, each share bound at /share/<name>, ro shares ro.
    expect(fsArgv.slice(0, 3)).toEqual([`${s.assetsRoot}/rfconfine`, "run", "77"]);
    const sep = fsArgv.indexOf("--");
    expect(fsArgv.slice(3, sep)).toEqual([
      "--inner-id", "1000:1000",
      "--ro", `${s.assetsRoot}/virtiofsd`,
      "--rw", `${folder}/fs`,
      "--dev", "/dev/null",
      "--share-rw", "m0", s.work,
      "--share-ro", "m1", `${folder}/f/m1`,
      "--share-rw", "m2", path.join(s.stateDir, "claude-json"),
      "--share-rw", "m3", path.join(s.stateDir, VM_VOLUMES_FOLDER, "runfree-0123456789ab_deps"),
    ]);
    expect(fsArgv.slice(sep + 1)).toEqual([
      `${s.assetsRoot}/virtiofsd/lib64/ld-linux-x86-64.so.2`, "--inhibit-cache", "--library-path", `${s.assetsRoot}/virtiofsd/lib/x86_64-linux-gnu`,
      `${s.assetsRoot}/virtiofsd/usr/libexec/virtiofsd`, "--socket-path", `${folder}/fs/s`, "--shared-dir", "/share", "--sandbox", "none",
    ]);
    // VM-AG-5a: each file share is a Runfree-owned folder holding only that file, never the state folder:
    // a read-only one a copy, the read-write one its own folder, so the guest's writes persist.
    expect(fs.readdirSync(`${folder}/f`)).toEqual(["m1"]);
    expect(fs.readdirSync(`${folder}/f/m1`)).toEqual([".gitconfig"]);
    expect(fs.readFileSync(`${folder}/f/m1/.gitconfig`, "utf8")).toBe("[user]\n\tname = agent\n");
    expect(s.launched[0]?.shares.map((sh) => [sh.name, sh.file])).toEqual([["m0", undefined], ["m1", ".gitconfig"], ["m2", "claude.json"], ["m3", undefined]]);
    expect(fs.lstatSync(`${folder}/f/m1/.gitconfig`).nlink).toBe(1);
    expect(fsArgv).not.toContain(s.stateDir);
    expect(fsArgv.some((a) => a.endsWith("/control"))).toBe(false);
    // Volume folders are made once, private.
    expect(fs.lstatSync(path.join(s.stateDir, VM_VOLUMES_FOLDER, "runfree-0123456789ab_deps")).mode & 0o777).toBe(0o700);

    // QEMU: 2 GiB, 2 vCPUs, the disk snapshot=on, one share tag, its sockets in the session folder only.
    // VM-AG-1 (M1): QEMU's snapshot layer in the session folder's scratch/, never virtiofsd's.
    expect(qemuArgv.slice(0, 5)).toEqual([`${s.assetsRoot}/rfconfine`, "run", "77", "--scratch", `${folder}/scratch`]);
    expect(fsArgv).not.toContain("--scratch");
    expect(qemuArgv).toContain(`--sock`);
    expect(qemuArgv[qemuArgv.indexOf("--sock") + 1]).toBe(folder);
    const q = qemuArgv.slice(qemuArgv.indexOf("--") + 1);
    expect(q[q.indexOf("-m") + 1]).toBe("2048");
    expect(q[q.indexOf("-smp") + 1]).toBe("2");
    expect(q).toContain(`id=image,file=${s.disk},format=raw,if=none,snapshot=on,werror=report,rerror=report`);
    expect(q).toContain(`socket,id=fs-share,path=${folder}/fs/s`);
    expect(q).toContain("vhost-user-fs-device,chardev=fs-share,tag=share");
    for (const sock of ["ctl", "net", "qmp"]) expect(q.some((a) => a.includes(`path=${folder}/${sock},server=on,wait=off`))).toBe(true);
    expect(fs.existsSync(`${folder}/console`)).toBe(true);

    await vm.kill();
    expect(s.closed).toEqual(["muxes"]);
    expect(s.sessionEntries()).toEqual([]);
    expect(s.spawned.every((c) => c.signalCode === "SIGKILL")).toBe(true);
    // Both the waiter and the helper itself got SIGKILL (the helper's parent-death target is projectd, not the waiter).
    for (const c of s.spawned) expect(s.killed).toEqual(expect.arrayContaining([c.pid, c.pid + 1]));
    await vm.kill();
    expect(await vm.exited).toMatch(/exited \(SIGKILL\)/);
  });

  test.each<[string, (s: ReturnType<typeof setup>) => Partial<AgentVmLaunch["vm"]> | undefined, RegExp]>([
    ["a missing disk", (s) => ({ disk: path.join(s.base, "missing.img") }), /image disk .* cannot be read/],
    [
      "a disk that is a link",
      (s) => {
        fs.symlinkSync(s.disk, path.join(s.base, "link.img"));
        return { disk: path.join(s.base, "link.img") };
      },
      /is not a regular file/,
    ],
    ["a dir share that is a file", (s) => ({ shares: [{ ...(s.shares[0] as AgentVmShare), source: s.disk }] }), /is not a folder/],
    [
      "a file share that is a link",
      (s) => {
        fs.symlinkSync(path.join(s.stateDir, "control"), path.join(s.stateDir, "evil"));
        return { shares: [{ ...(s.shares[1] as AgentVmShare), source: path.join(s.stateDir, "evil") }] };
      },
      /not a regular, single-link file/,
    ],
    [
      "a hard-linked file share",
      (s) => {
        fs.linkSync(path.join(s.stateDir, "gitconfig"), path.join(s.base, "second-name"));
        return undefined;
      },
      /not a regular, single-link file/,
    ],
    [
      "a read-write file share whose folder holds anything else (VM-AG-5a)",
      (s) => {
        fs.writeFileSync(path.join(s.stateDir, "claude-json", "extra"), "x");
        return undefined;
      },
      /must hold only claude.json to be shared read-write/,
    ],
    [
      "a read-write file share directly in the state folder (never shared with its neighbours)",
      (s) => ({ shares: [{ ...(s.shares[2] as AgentVmShare), source: path.join(s.stateDir, "gitconfig") }] }),
      /must hold only gitconfig to be shared read-write/,
    ],
    [
      "a read-write file share swapped for a link (guest root, VM-AG-5a)",
      (s) => {
        const file = path.join(s.stateDir, "claude-json", "claude.json");
        fs.rmSync(file);
        fs.symlinkSync(path.join(s.stateDir, "gitconfig"), file);
        return undefined;
      },
      /not a regular, single-link file/,
    ],
    [
      "a part that does not match the manifest",
      (s) => {
        fs.writeFileSync(path.join(s.assetsRoot, "rfconfine"), "tampered");
        return undefined;
      },
      /rfconfine does not match this build's manifest/,
    ],
  ])("%s: refused before any folder, copy or spawn", async (_what, change, reason) => {
    const s = setup();
    const over = change(s);
    await expect(s.launcher.launch(s.launch(over ?? {}))).rejects.toThrow(reason);
    expect(s.spawned).toEqual([]);
    expect(s.sessionEntries()).toEqual([]);
    expect(fs.existsSync(path.join(s.stateDir, VM_VOLUMES_FOLDER))).toBe(false);
  });

  test("a share that would expose the vm/ folder's sockets (S1): refused by the profile check before any folder or spawn (review F3)", async () => {
    const s = setup();
    fs.mkdirSync(path.join(s.vmDir, "proxy"), { mode: 0o700 });
    await expect(s.launcher.launch(s.launch({ shares: [{ ...(s.shares[0] as AgentVmShare), source: path.join(s.vmDir, "proxy") }] }))).rejects.toThrow(/inside .*vm but outside the helper's own folder|would expose/);
    await expect(s.launcher.launch(s.launch({ shares: [{ ...(s.shares[0] as AgentVmShare), source: s.stateDir }] }))).rejects.toThrow(/would expose/);
    expect(s.spawned).toEqual([]);
    expect(s.sessionEntries()).toEqual([]);
  });

  test("a state folder reached through a link (review F4): refused before any folder or spawn", async () => {
    const s = setup();
    const link = path.join(s.base, "state-link");
    fs.symlinkSync(s.stateDir, link);
    const linked = new AgentVmLauncher({ ...s.deps, paths: projectdPathsForVmDir(link, path.join(link, "vm")) });
    await expect(linked.launch(s.launch())).rejects.toThrow(/is reached through a link/);
    expect(s.spawned).toEqual([]);
    expect(s.sessionEntries()).toEqual([]);
  });

  test.each([{ darwin: undefined }, { darwin: {} }])("a read-only file share whose source is reached through a parent link: refused before its copy folder is made (darwin: %o)", async (o) => {
    const s = setup(o);
    // The gitconfig through a link to its folder: O_NOFOLLOW sees only the last name, a plain file.
    const link = path.join(s.base, "gitconfig-folder");
    fs.symlinkSync(s.stateDir, link);
    const shares = s.shares.map((sh) => (sh.name === "m1" ? { ...sh, source: path.join(link, "gitconfig") } : sh));
    const copies: string[] = [];
    const watch = (): void => {
      for (const n of s.sessionEntries()) if (fs.existsSync(path.join(s.vmDir, n, "file-shares"))) copies.push(n);
    };
    await expect(s.launcher.launch(s.launch({ shares }))).rejects.toThrow(/the share source .*gitconfig is reached through a link/);
    watch();
    expect(copies).toEqual([]);
    expect(s.spawned).toEqual([]);
    expect(s.clones).toEqual([]);
    expect(s.sessionEntries()).toEqual([]);
  });

  test.each<[string, AgentVmDeps["host"], RegExp]>([
    ["Linux arm64", { platform: "linux", arch: "arm64" }, /Linux x86_64 only/],
    ["macOS Intel", { platform: "darwin", arch: "x64" }, /no VM launcher for darwin x64/],
  ])("%s: refused before any folder or spawn", async (_name, host, message) => {
    const s = setup({ host });
    await expect(s.launcher.launch(s.launch())).rejects.toThrow(message);
    expect(s.spawned).toEqual([]);
    expect(s.sessionEntries()).toEqual([]);
  });
});

describe("failures after the spawn: both helpers killed, the folder removed", () => {
  test("a failed attach (boot or netns proof): the VM is killed and its folder removed", async () => {
    const s = setup({
      attach: async () => {
        throw new Error("netns proof failed: interface eth0");
      },
    });
    await expect(s.launcher.launch(s.launch())).rejects.toThrow(/netns proof failed/);
    expect(s.spawned).toHaveLength(2);
    expect(s.spawned.every((c) => c.signalCode === "SIGKILL")).toBe(true);
    expect(s.sessionEntries()).toEqual([]);
  });

  test("virtiofsd exits before its socket: QEMU is never spawned", async () => {
    const s = setup({ socketAppears: false });
    const launching = s.launcher.launch(s.launch());
    await new Promise((r) => setImmediate(r));
    s.spawned[0]?.stderr.write("bad share\n");
    s.spawned[0]?.die(null, 1);
    await expect(launching).rejects.toThrow(/virtiofsd exited \(code 1\): bad share/);
    expect(s.spawned).toHaveLength(1);
    expect(s.sessionEntries()).toEqual([]);
  });

  test("no socket within the deadline: refused, nothing left", async () => {
    const s = setup({ socketAppears: false });
    await expect(s.launcher.launch(s.launch())).rejects.toThrow(/timed out .* virtiofsd's socket/);
    expect(s.spawned).toHaveLength(1);
    expect(s.sessionEntries()).toEqual([]);
  });

  test("a helper that ends by itself ends the VM: the other is killed, exited names why, the folder goes", async () => {
    const s = setup();
    const vm = await s.launcher.launch(s.launch());
    s.spawned[1]?.die(null, 0);
    expect(await vm.exited).toBe("QEMU exited (code 0)");
    expect(s.spawned[0]?.signalCode).toBe("SIGKILL");
    expect(s.sessionEntries()).toEqual([]);
  });

  test("a helper that outlives its kill: its folder stays live and unwalked, even by gc; reclaim once it is gone", async () => {
    const s = setup();
    const vm = await s.launcher.launch(s.launch());
    const virtiofsd = (s.spawned[0] as FakeChild).pid + 1;
    s.stuck.add(virtiofsd);
    const removeTree = vi.spyOn(fs, "rmdirSync");
    await vm.kill();
    expect(s.killed).toContain(virtiofsd);
    expect(s.logs.join("\n")).toMatch(/a helper outlived its kill; its folder stays until it is gone/);
    fs.mkdirSync(path.join(s.vmDir, "s-1-000000"));
    s.deps.folders.gc();
    // gc removed the dead neighbour but never walked the stuck VM's folder.
    expect(s.sessionEntries()).toEqual([FOLDER]);
    expect(removeTree.mock.calls.some(([p]) => String(p).includes(FOLDER))).toBe(false);
    removeTree.mockRestore();
    // Reclaim: the helper goes, the folder follows.
    s.stuck.clear();
    for (let i = 0; i < 200 && s.sessionEntries().length > 0; i++) await new Promise((r) => setTimeout(r, 5));
    expect(s.sessionEntries()).toEqual([]);
  });

  test("gc after a kill removes dead folders and never a live one", async () => {
    const s = setup();
    const a = await s.launcher.launch(s.launch());
    fs.mkdirSync(path.join(s.vmDir, "s-1-000000"));
    const b = await s.launcher.launch({ ...s.launch(), slot: 4 });
    await a.kill();
    // s-1-000000 was dead, s-3 was removed by its kill, s-4 is live.
    expect(s.sessionEntries()).toEqual(["s-4-ababab"]);
    await b.kill();
    expect(s.sessionEntries()).toEqual([]);
  });
});

describe("abort (user decision 2026-11-24): the session ends while its VM starts", () => {
  test("during the boot wait: both helpers killed and the folder released at once, though the attach never settles", async () => {
    let attachCalls = 0;
    // An attach that ignores the signal: the launcher must not wait on it.
    const s = setup({
      attach: () => {
        attachCalls += 1;
        return new Promise(() => {});
      },
    });
    const launching = s.launcher.launch(s.launch());
    for (let i = 0; i < 100 && attachCalls === 0; i++) await new Promise((r) => setTimeout(r, 1));
    expect(s.spawned).toHaveLength(2);
    expect(s.sessionEntries()).toEqual([FOLDER]);
    s.abort.abort();
    await expect(launching).rejects.toBeInstanceOf(AgentVmLaunchAborted);
    expect(s.spawned.every((c) => c.signalCode === "SIGKILL")).toBe(true);
    expect(s.sessionEntries()).toEqual([]);
  });

  test("an attach that resolves after the abort has its muxes closed", async () => {
    let resolveAttach: (a: { openCtl(): Duplex; close(): void }) => void = () => {};
    const s = setup({ attach: () => new Promise((resolve) => (resolveAttach = resolve)) });
    const launching = s.launcher.launch(s.launch());
    for (let i = 0; i < 100 && s.spawned.length < 2; i++) await new Promise((r) => setTimeout(r, 1));
    await new Promise((r) => setTimeout(r, 2));
    s.abort.abort();
    await expect(launching).rejects.toBeInstanceOf(AgentVmLaunchAborted);
    resolveAttach({ openCtl: () => new PassThrough(), close: () => s.closed.push("late muxes") });
    await new Promise((r) => setImmediate(r));
    expect(s.closed).toEqual(["late muxes"]);
  });

  test("during the virtiofsd socket wait: QEMU is never spawned and the folder goes", async () => {
    const s = setup({ socketAppears: false });
    const launching = s.launcher.launch(s.launch());
    await new Promise((r) => setTimeout(r, 5));
    expect(s.spawned).toHaveLength(1);
    s.abort.abort();
    await expect(launching).rejects.toBeInstanceOf(AgentVmLaunchAborted);
    expect(s.spawned).toHaveLength(1);
    expect(s.spawned[0]?.signalCode).toBe("SIGKILL");
    expect(s.sessionEntries()).toEqual([]);
  });

  test("before the launch: refused before any folder or spawn", async () => {
    const s = setup();
    s.abort.abort();
    await expect(s.launcher.launch(s.launch())).rejects.toBeInstanceOf(AgentVmLaunchAborted);
    expect(s.spawned).toEqual([]);
    expect(s.sessionEntries()).toEqual([]);
  });

  test("a mux violation reported by the attach (vm.kill) stops the VM and names the reason", async () => {
    let seen: LaunchedAgentVm | undefined;
    const s = setup({
      attach: async (vm) => {
        seen = vm;
        return { openCtl: () => new PassThrough(), close: () => s.closed.push("muxes") };
      },
    });
    const handle = await s.launcher.launch(s.launch());
    await (seen as LaunchedAgentVm).kill("mux violation: oversize frame");
    expect(await handle.exited).toBe("mux violation: oversize frame");
    expect(s.closed).toEqual(["muxes"]);
    expect(s.sessionEntries()).toEqual([]);
  });
});

// ---------------------------------------------------------------- attach

type FakeMux = AgentMux & { options: HostMuxOptions; started: boolean; closed: boolean; resyncs: string[]; ready: () => void; fail: (e: Error) => void };

describe("macOS: rf-vz through VzLauncher (plan phase M, M1; D39, O9)", () => {
  test("one helper: rf-vz as projectd's child, the image as a clone in scratch/, every share a folder of the one tag (D31)", async () => {
    const s = setup({ darwin: {} });
    const handle = await s.launcher.launch(s.launch());
    expect(s.spawned).toHaveLength(1);
    const argv = (s.spawned[0] as FakeChild).argv;
    const folder = path.join(s.vmDir, FOLDER);
    // No rfconfine and no virtiofsd: the framework serves the shares.
    expect(argv[0]).toBe(path.join(s.assetsRoot, "rf-vz"));
    expect(argv.slice(1, 6)).toEqual(["boot", "--kernel", path.join(s.assetsRoot, "Image"), "--initrd", path.join(s.assetsRoot, "agent-initrd.cpio.gz")]);
    const after = (flag: string) => argv.flatMap((a, i) => (a === flag ? [argv.slice(i + 1, i + (flag === "--share" ? 5 : flag === "--disk" ? 4 : 3))] : []));
    expect(after("--port")).toEqual([
      ["rf.ctl", path.join(folder, "ctl")],
      ["rf.net", path.join(folder, "net")],
    ]);
    expect(after("--disk")).toEqual([["rw", "-", path.join(folder, "scratch", "disk-0.img")]]);
    expect(after("--share")).toEqual([
      ["share", "m0", "rw", s.work],
      ["share", "m1", "ro", path.join(folder, "f", "m1")],
      ["share", "m2", "rw", path.join(s.stateDir, "claude-json")],
      ["share", "m3", "rw", path.join(s.stateDir, "vm-volumes", "runfree-0123456789ab_deps")],
    ]);
    expect(argv.join(" ")).not.toMatch(/rfconfine|virtiofsd|snapshot|qmp/);
    expect(s.clones).toEqual([["rf-vz", s.disk, path.join(folder, "scratch", "disk-0.img")]]);
    // The attach is told there is no waiter to prove (no netns, no QMP on macOS).
    expect(s.launched[0]?.launcher).toBe("vz");
    // Kill: SIGKILL to rf-vz itself, the clone and the folder gone.
    await handle.kill();
    expect(s.killed).toEqual([(s.spawned[0] as FakeChild).pid]);
    expect(s.removedClones).toEqual([path.join(folder, "scratch", "disk-0.img")]);
    expect(s.sessionEntries()).toEqual([]);
  });

  test.each<[string, Parameters<typeof setup>[0], RegExp]>([
    ["a release build (no spike switch)", { darwin: { spike: false } }, /RUNFREE_VZ_SPIKE=1/],
    ["a VM folder whose sockets exceed macOS's 103-byte sun_path", { darwin: { vmDirName: "v".repeat(90) } }, /unix socket limit on macOS/],
  ])("%s: refused before any folder, clone or spawn", async (_name, o, message) => {
    const s = setup(o);
    await expect(s.launcher.launch(s.launch())).rejects.toThrow(message);
    expect(s.spawned).toEqual([]);
    expect(s.clones).toEqual([]);
    expect(s.sessionEntries()).toEqual([]);
  });

  // VM-CF-2 (S1): rf-vz has no confinement profile, so the rule runs over its shares and disk.
  describe("the authority-socket rule over rf-vz's shares (VM-CF-2)", () => {
    const refusedBeforeAnySideEffect = async (s: ReturnType<typeof setup>, launcher: AgentVmLauncher, launch: AgentVmLaunch, message: RegExp) => {
      await expect(launcher.launch(launch)).rejects.toThrow(message);
      expect(s.spawned).toEqual([]);
      expect(s.clones).toEqual([]);
      expect(s.sessionEntries()).toEqual([]);
      // No volume folder made either.
      expect(fs.existsSync(path.join(s.stateDir, "vm-volumes"))).toBe(false);
    };
    const withWorkAt = (s: ReturnType<typeof setup>, source: string): AgentVmLaunch =>
      s.launch({ shares: s.shares.map((sh) => (sh.name === "m0" ? { ...sh, source } : sh)) });

    test("a share that is the state folder", async () => {
      const s = setup({ darwin: {} });
      await refusedBeforeAnySideEffect(s, s.launcher, withWorkAt(s, s.stateDir), /would expose .*state and its authority sockets/);
    });

    test("a share above the state folder", async () => {
      const s = setup({ darwin: {} });
      await refusedBeforeAnySideEffect(s, s.launcher, withWorkAt(s, s.base), /would expose .* and its authority sockets/);
    });

    test("a share inside the VM folder but outside the session's own folder", async () => {
      const s = setup({ darwin: {} });
      const other = path.join(s.vmDir, "s-9-cdcdcd");
      fs.mkdirSync(other, { mode: 0o700 });
      await expect(s.launcher.launch(withWorkAt(s, other))).rejects.toThrow(/is inside .* but outside the helper's own folder/);
      expect(s.spawned).toEqual([]);
      expect(s.clones).toEqual([]);
      expect(fs.readdirSync(s.vmDir).filter((n) => n.startsWith("s-") && n !== "s-9-cdcdcd")).toEqual([]);
    });

    test("a share whose real path is the state folder's parent (a link above it): realpath(3), not the text", async () => {
      const s = setup({ darwin: {} });
      const launcher = new AgentVmLauncher({ ...s.deps, realpath: (p) => (p === s.work ? s.base : p) });
      await refusedBeforeAnySideEffect(s, launcher, s.launch(), /would expose .* and its authority sockets/);
    });

    test("APFS ignores case: a share that names the state folder in other letters", async () => {
      const s = setup({ darwin: {} });
      const launcher = new AgentVmLauncher({ ...s.deps, realpath: (p) => (p === s.work ? s.stateDir.toUpperCase() : p) });
      await refusedBeforeAnySideEffect(s, launcher, s.launch(), /would expose .* and its authority sockets/);
    });

    test.each(["proxy-ca/private", "control"])("a share at <state>/%s (not one of Runfree's own shares)", async (rel) => {
      const s = setup({ darwin: {} });
      const dir = path.join(s.stateDir, rel);
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      await refusedBeforeAnySideEffect(s, s.launcher, withWorkAt(s, dir), /is inside the state folder .* but is not one of Runfree's own shares/);
    });

    test("a share folder that cannot be resolved", async () => {
      const s = setup({ darwin: {} });
      const launcher = new AgentVmLauncher({
        ...s.deps,
        realpath: (p) => {
          if (p === s.work) throw new Error("ENOENT: gone");
          return p;
        },
      });
      await refusedBeforeAnySideEffect(s, launcher, s.launch(), /cannot resolve the share folder .*ENOENT: gone/);
    });

    test("the default shares pass: the work folder, a volume, a read-only copy and a read-write file's own folder below the state folder", async () => {
      const s = setup({ darwin: {} });
      const vm = await s.launcher.launch(s.launch());
      expect(s.spawned).toHaveLength(1);
      await vm.kill();
    });
  });

  test("a failed attach: rf-vz is killed, its clone and the folder removed", async () => {
    const s = setup({
      darwin: {},
      attach: async () => {
        throw new Error("the agent VM kernel did not lock");
      },
    });
    await expect(s.launcher.launch(s.launch())).rejects.toThrow(/did not lock/);
    expect(s.spawned).toHaveLength(1);
    expect((s.spawned[0] as FakeChild).signalCode).toBe("SIGKILL");
    expect(s.removedClones).toHaveLength(1);
    expect(s.sessionEntries()).toEqual([]);
  });

  test("rf-vz that ends by itself ends the session: exited names it, the folder goes", async () => {
    const s = setup({ darwin: {} });
    const handle = await s.launcher.launch(s.launch());
    (s.spawned[0] as FakeChild).stderr.write("rf-vz: the guest stopped\n");
    (s.spawned[0] as FakeChild).die(null, 1);
    await expect(handle.exited).resolves.toMatch(/rf-vz exited \(code 1\): rf-vz: the guest stopped/);
    expect(s.sessionEntries()).toEqual([]);
  });

  test("rf-vz that outlives its kill keeps its folder live until it is gone (as on Linux)", async () => {
    const s = setup({ darwin: {} });
    const handle = await s.launcher.launch(s.launch());
    const child = s.spawned[0] as FakeChild;
    s.stuck.add(child.pid); // SIGKILL has not ended it yet
    const killed = handle.kill();
    await new Promise((r) => setTimeout(r, 50));
    expect(s.sessionEntries()).toEqual([FOLDER]);
    s.stuck.delete(child.pid);
    child.die("SIGKILL");
    await killed;
    for (let i = 0; i < 100 && s.sessionEntries().length > 0; i++) await new Promise((r) => setTimeout(r, 10));
    expect(s.sessionEntries()).toEqual([]);
  });
});

function attachHarness(o: { proof?: BootProof; netns?: (pid: number) => void; muxNeverReady?: boolean } = {}) {
  const events: string[] = [];
  const muxes: FakeMux[] = [];
  let qmpEvents: Parameters<AgentVmAttachDeps["qmp"]>[1] | undefined;
  let proof: BootProof = "pending";
  const exited = { resolve: (_why: string) => {} };
  const kills: string[] = [];
  const abort = new AbortController();
  let clock = 0;
  const deps: AgentVmAttachDeps = {
    helperPid: (waiter, argv0) => {
      events.push(`pid:${waiter}:${path.basename(argv0)}`);
      return waiter + 1;
    },
    proveNetns: (pid) => {
      events.push(`netns:${pid}`);
      o.netns?.(pid);
    },
    mux: (options) => {
      events.push(`mux:${options.port}`);
      let ready: () => void = () => {};
      let fail: (e: Error) => void = () => {};
      const whenReady = new Promise<void>((res, rej) => {
        ready = res;
        fail = rej;
      });
      whenReady.catch(() => undefined);
      const m: FakeMux = {
        options,
        started: false,
        closed: false,
        resyncs: [],
        ready,
        fail,
        start: () => {
          m.started = true;
          if (!o.muxNeverReady) queueMicrotask(() => m.ready());
        },
        whenReady: () => whenReady,
        open: (service: number) => {
          if (service === 7002) {
            // The guest bridge's answer to the host's time message: the clock is set.
            events.push(`time:${options.port}`);
            const t = new PassThrough();
            t.write = ((_chunk: unknown) => {
              setImmediate(() => t.push("ok\n"));
              return true;
            }) as never;
            return t as never;
          }
          events.push(`open:${options.port}`);
          return new PassThrough() as never;
        },
        resync: (why) => m.resyncs.push(why),
        close: () => {
          m.closed = true;
          events.push(`close:${options.port}`);
        },
      };
      muxes.push(m);
      return m;
    },
    qmp: (p, ev) => {
      events.push(`qmp:${path.basename(p)}`);
      qmpEvents = ev;
      return { start: () => events.push("qmp-start"), close: () => events.push("qmp-close") };
    },
    sleep: async () => {
      clock += 20;
      if (clock === 100) proof = o.proof ?? "locked";
      await new Promise((r) => setImmediate(r));
    },
    now: () => clock,
    log: (l) => events.push(`log:${l}`),
    deadlines: { proofMs: 5_000, helperMs: 1_000, muxMs: 1_000 },
  };
  const vm: LaunchedAgentVm = {
    folder: { name: FOLDER, path: `/vm/${FOLDER}` } as never,
    side: { kind: "session", sessionDir: `/vm/${FOLDER}` },
    shares: [],
    console: () => ({ proof, proofLine: proof === "pending" ? undefined : proof === "locked" ? "[init] LOCKED" : "[init] LOCK-FAILED" }),
    qemuWaiterPid: 100,
    virtiofsdWaiterPid: 200,
    virtiofsdArgv0: "/parts/virtiofsd/ld.so",
    exited: new Promise<string>((resolve) => (exited.resolve = resolve)),
    kill: async (why) => {
      kills.push(why);
    },
  };
  const launch: AgentVmLaunch = { slot: 3, key: "k".repeat(64), agent: "claude", launchMode: "interactive", vm: { disk: "/d", shares: [] }, onNetOpen: (st) => events.push(`net-open:${st.service}`), signal: abort.signal };
  return { attach: createAgentVmAttach(deps), deps, vm, launch, events, muxes, kills, abort, exited, qmp: () => qmpEvents };
}

/** A real /proc/<pid>/net view of an empty namespace, with one extra line where asked (S3). */
function fakeNetns(extra: "interface" | "route" | "address" | "none") {
  const dev = ["Inter-|   Receive", " face |bytes", "    lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0", ...(extra === "interface" ? ["  eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0"] : [])].join("\n");
  const route = extra === "route" ? "Iface\tDestination\tGateway\neth0\t00000000\t0100000A\n" : "";
  const inet6 = extra === "address" ? "fe800000000000000000000000000001 02 40 20 80     eth0\n" : "";
  return (pid: number) => proveEmptyNetns(pid, { readFile: (f) => (f.endsWith("/dev") ? dev : f.endsWith("/route") ? route : inet6) });
}

describe("attach (WP3.3, review S3)", () => {
  test("in order: boot proof, both helper pids, netns proof of each, then rf.ctl and rf.net synced, then QMP", async () => {
    const h = attachHarness();
    const attached = await h.attach(h.vm, h.launch);
    const steps = h.events.filter((e) => !e.startsWith("log:"));
    expect(steps).toEqual(["pid:100:qemu-system-x86_64", "pid:200:ld.so", "netns:101", "netns:201", "mux:rf.ctl", "mux:rf.net", "time:rf.ctl", "qmp:qmp", "qmp-start"]);
    const [ctl, net] = h.muxes as [FakeMux, FakeMux];
    expect([ctl.options.path, net.options.path]).toEqual([`/vm/${FOLDER}/ctl`, `/vm/${FOLDER}/net`]);
    expect([ctl.options.vm, net.options.vm]).toEqual(["agent", "agent"]);
    // rf.net's guest opens go to the relay; rf.ctl's are reset (the table allows none, VM-MX-7).
    net.options.onOpen({ service: 8080 } as never);
    expect(h.events.at(-1)).toBe("net-open:8080");
    attached.openCtl(7000);
    expect(h.events.at(-1)).toBe("open:rf.ctl");
    attached.close();
    expect(h.events.slice(-3)).toEqual(["qmp-close", "close:rf.ctl", "close:rf.net"]);
  });

  test("macOS (launcher vz): boot proof, then the muxes; no waiter pid, no netns proof, no QMP (header: no network device in rf-vz's argv; the bridge is PID 1)", async () => {
    const h = attachHarness();
    const attached = await h.attach({ ...h.vm, launcher: "vz" }, h.launch);
    expect(h.events.filter((e) => !e.startsWith("log:"))).toEqual(["mux:rf.ctl", "mux:rf.net", "time:rf.ctl"]);
    attached.close();
    expect(h.events.slice(-2)).toEqual(["close:rf.ctl", "close:rf.net"]);
  });

  test("macOS (launcher vz): first [init] line not LOCKED is refused before any mux, as on Linux", async () => {
    const h = attachHarness({ proof: "not-locked" });
    await expect(h.attach({ ...h.vm, launcher: "vz" }, h.launch)).rejects.toThrow(/did not lock/);
    expect(h.events.filter((e) => !e.startsWith("log:"))).toEqual([]);
  });

  test("first [init] line not LOCKED: refused before any netns proof or mux", async () => {
    const h = attachHarness({ proof: "not-locked" });
    await expect(h.attach(h.vm, h.launch)).rejects.toThrow(/did not lock: first \[init\] line "\[init\] LOCK-FAILED"/);
    expect(h.events.filter((e) => !e.startsWith("log:"))).toEqual([]);
  });

  for (const extra of ["interface", "route", "address"] as const) {
    test(`S3: a netns with an extra ${extra} fails the proof: no mux, no QMP, so no exec stream can open (fail-closed)`, async () => {
      const h = attachHarness({ netns: fakeNetns(extra) });
      await expect(h.attach(h.vm, h.launch)).rejects.toThrow(/network namespace of helper process 101 is not empty/);
      expect(h.muxes).toEqual([]);
      expect(h.events.some((e) => e.startsWith("qmp"))).toBe(false);
    });
  }

  test("S3 positive control: the same fake with nothing extra passes", async () => {
    const h = attachHarness({ netns: fakeNetns("none") });
    await h.attach(h.vm, h.launch);
    expect(h.muxes).toHaveLength(2);
  });

  test("abort during the boot wait: rejected at once, nothing attached", async () => {
    const h = attachHarness({ proof: "pending" });
    const attaching = h.attach(h.vm, { ...h.launch });
    h.abort.abort();
    await expect(attaching).rejects.toBeInstanceOf(AgentVmLaunchAborted);
    expect(h.muxes).toEqual([]);
  });

  test("the VM ending during a wait fails the attach with its reason", async () => {
    const h = attachHarness();
    const attaching = h.attach(h.vm, h.launch);
    h.exited.resolve("QEMU exited (code 1)");
    await expect(attaching).rejects.toThrow(/ended while waiting for the agent VM's boot proof: QEMU exited \(code 1\)/);
  });

  test("no mux sync within the deadline: both muxes closed before the rejection", async () => {
    const h = attachHarness({ muxNeverReady: true });
    await expect(h.attach(h.vm, h.launch)).rejects.toThrow(/timed out .* mux sync/);
    expect(h.muxes.map((m) => m.closed)).toEqual([true, true]);
    expect(h.events.some((e) => e.startsWith("qmp"))).toBe(false);
  });

  test("VM-MX-2: a violation stops the VM once; QMP port changes after it never re-sync (VM-MX-11)", async () => {
    const h = attachHarness();
    await h.attach(h.vm, h.launch);
    const [ctl, net] = h.muxes as [FakeMux, FakeMux];
    // Link loss before any violation: a re-sync of that port only.
    h.qmp()?.onPortChange("port-net", false);
    expect([ctl.resyncs, net.resyncs]).toEqual([[], ["guest closed port-net"]]);
    net.options.onViolation?.(new Error("duplicate stream id 1000001") as never);
    net.options.onViolation?.(new Error("again") as never);
    ctl.options.onViolation?.(new Error("and on the other port") as never);
    expect(h.kills).toEqual(["mux violation: duplicate stream id 1000001"]);
    h.qmp()?.onPortChange("port-ctl", true);
    h.qmp()?.onPortChange("port-net", true);
    expect([ctl.resyncs, net.resyncs]).toEqual([[], ["guest closed port-net"]]);
  });
});

describe("defaultAgentVmDeps", () => {
  // Real host on both platforms (macOS answers through ps).
  test("alive: this process runs; an exited child (zombie or reaped) does not", async () => {
    const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rf-agent-vm-")));
    dirs.push(base);
    const deps = defaultAgentVmDeps({ paths: projectdPathsForVmDir(base, path.join(base, "vm")), uid, children: new ProjectdChildren(), log: () => {}, manifest: null });
    expect(deps.alive(process.pid)).toBe(true);
    // Exited: a zombie until Node reaps it, then gone; neither counts as alive.
    const child = spawn("true", { stdio: "ignore" });
    const pid = child.pid as number;
    await new Promise((r) => child.once("spawn", r));
    for (let i = 0; i < 200 && deps.alive(pid); i++) await new Promise((r) => setTimeout(r, 5));
    expect(deps.alive(pid)).toBe(false);
    await new Promise((r) => (child.exitCode === null ? child.once("exit", r) : r(undefined)));
    await new Promise((r) => setTimeout(r, 20));
    expect(deps.alive(pid)).toBe(false);
  });
});
