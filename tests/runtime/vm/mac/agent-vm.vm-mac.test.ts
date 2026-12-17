// The agent VM on macOS through projectd's launch and attach, live (plan
// phase M, M1; spec §18, D30, D31, D39, O9, VM-AG-1, VM-AG-4, VM-AG-10,
// VM-PD-1a, VM-PD-4a). The macOS half of agent-vm.vm.test.ts and of the
// macOS-relevant checks of exec, initrd and root-disk (coverage.ts):
//
//   SessionTable.add ─▶ AgentVmLauncher (host darwin: rf-vz through VzLauncher,
//     the image as an APFS clone in the session's scratch/, one virtiofs tag)
//     ─▶ createAgentVmAttach (boot proof, then the rf.ctl and rf.net muxes;
//        no netns proof and no QMP on macOS)
//     ─▶ openStream exec ─▶ the guest bridge runs busybox as uid 1000 or root
//   removeSession / endOwner / stopAll ─▶ rf-vz gone ─▶ clone and folder gone
//
// Only the proxy VM is a recording stand-in, as in the Linux file: the
// proxy VM itself does not start on macOS yet (coverage.ts).

import childProcess from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { afterAll, afterEach, describe, expect, test } from "vitest";

import { AgentVmLauncher, createAgentVmAttach, defaultAgentVmAttachDeps, defaultAgentVmDeps } from "../../../../packages/cli/src/vm/agent-vm.ts";
import { captureExec, type CapturedExec } from "../../../../packages/cli/src/vm/exec-client.ts";
import { ProjectdChildren } from "../../../../packages/cli/src/vm/projectd/children.ts";
import { defaultSessionTableDeps, SessionTable } from "../../../../packages/cli/src/vm/projectd/sessions.ts";
import { processAlive } from "../../../../packages/cli/src/vm/projectd/state.ts";
import { guestShareMount } from "../../../../packages/cli/src/vm/session-run.ts";
import { leftoverMacFixtureState, MacVmFixture, processesNaming } from "./mac-fixture.ts";

const fixture = MacVmFixture.create();
const tables: SessionTable[] = [];
afterEach(async () => {
  await Promise.all(tables.splice(0).map((t) => t.stopAll("test end")));
});
afterAll(() => {
  fixture.dispose();
  expect(leftoverMacFixtureState()).toEqual([]);
});

const DIGEST = `sha256:${"d".repeat(64)}`;
const PROJECT = "0123456789ab";
const uid = process.getuid?.() ?? -1;
const BUSYBOX = "/run/rf/busybox";
const AGENT_IDS = { uid: 1000, gid: 1000 } as const;
const ROOT_IDS = { uid: 0, gid: 0 } as const;

function harness() {
  const logs: string[] = [];
  const children = new ProjectdChildren();
  const launcher = new AgentVmLauncher(
    defaultAgentVmDeps({ paths: fixture.paths, uid, children, log: (l) => logs.push(l), execPath: fixture.execPath, manifest: fixture.manifest, attach: createAgentVmAttach(defaultAgentVmAttachDeps((l) => logs.push(l))) }),
  );
  const table = new SessionTable(
    defaultSessionTableDeps(
      {
        proxy: {
          put: async () => undefined,
          remove: async () => undefined,
          open: () => {
            throw new Error("no proxy VM here");
          },
          restart: async () => undefined,
        },
        launchAgentVm: (launch) => launcher.launch(launch),
      },
      (l) => logs.push(l),
      PROJECT,
    ),
  );
  tables.push(table);
  return { table, logs, children };
}

function body(n: number) {
  const work = fixture.makeShare(`work-${n}`);
  const gitconfig = path.join(fixture.paths.stateDir, `gitconfig-${n}`);
  fs.writeFileSync(gitconfig, "[user]\n\tname = agent\n", { mode: 0o600 });
  return {
    agent: "claude",
    projectId: PROJECT,
    sessionId: `rf-20261129-00000${n}`,
    selectedAgentImageId: DIGEST,
    sessionAgentGenerationDigest: DIGEST,
    controlPlaneGenerationDigest: DIGEST,
    admissionContractEpoch: 1,
    launchMode: "interactive",
    name: `mac-${n}`,
    command: "claude",
    startedAt: "2026-11-29T10:00:00.000Z",
    vm: {
      disk: fixture.imagePath,
      shares: [
        { name: "m0", kind: "dir" as const, source: work, target: "/workspace", readOnly: false },
        { name: "m1", kind: "file" as const, source: gitconfig, target: "/home/agent/.gitconfig", readOnly: true },
      ],
    },
  };
}

async function run(table: SessionTable, key: string, script: string, ids: Readonly<{ uid: number; gid: number }> = AGENT_IDS): Promise<CapturedExec> {
  const stream = table.openStream({ key, service: "exec" });
  if ("ok" in stream) throw new Error(`openStream refused: ${stream.message}`);
  return captureExec(stream, { argv: [BUSYBOX, "sh", "-c", `B=${BUSYBOX}; ${script}`], ...ids, cwd: "/", env: { PATH: "/run/rf" } }, { label: script.slice(0, 40), timeoutMs: 30_000 });
}

const sessionFolders = () => fs.readdirSync(fixture.paths.vmDir).filter((n) => n.startsWith("s-") || n.startsWith(".trash-"));
const sha256 = (file: string) => createHash("sha256").update(fs.readFileSync(file)).digest("hex");

/** Every entry under `dir` (relative name → kind and content hash), never following a link; `skip` names top-level entries left out. */
function hostTree(dir: string, skip: readonly string[] = []): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (rel: string): void => {
    for (const name of fs.readdirSync(path.join(dir, rel)).sort()) {
      if (rel === "" && skip.includes(name)) continue;
      const r = rel === "" ? name : path.join(rel, name);
      const st = fs.lstatSync(path.join(dir, r));
      if (st.isDirectory()) {
        out[r] = `dir ${st.mode & 0o7777}`;
        walk(r);
      } else if (st.isSymbolicLink()) out[r] = `link ${fs.readlinkSync(path.join(dir, r))}`;
      else if (st.isFile()) out[r] = `file ${st.mode & 0o7777} ${st.nlink} ${sha256(path.join(dir, r))}`;
      else out[r] = "other";
    }
  };
  walk("");
  return out;
}

/** Pids of the framework's VM processes (`com.apple.Virtualization.VirtualMachine`), from `ps` (no /proc on macOS). */
function vzVmProcesses(): number[] {
  const r = childProcess.spawnSync("/bin/ps", ["-axww", "-o", "pid=", "-o", "comm="], { encoding: "utf8", env: { LC_ALL: "C" } });
  if (r.status !== 0) throw new Error(`ps failed: ${r.stderr}`);
  const found: number[] = [];
  for (const line of r.stdout.split("\n")) {
    const m = /^\s*(\d+)\s+(.*)$/.exec(line);
    if (m !== null && (m[2] as string).endsWith("com.apple.Virtualization.VirtualMachine")) found.push(Number(m[1]));
  }
  return found;
}

describe("macOS: the agent VM through rf-vz (M1)", () => {
  test("addSession boots rf-vz as projectd's child with the image as a clone; exec over rf.ctl runs in an arm64 guest with no network and the virtio entropy device", async () => {
    const imageBefore = sha256(fixture.imagePath);
    const h = harness();
    const owner = {};
    const reply = await h.table.add(owner, body(1));
    if (!reply.ok) throw new Error(`addSession refused: ${reply.code} ${reply.message} ${h.logs.join(" | ")}`);
    const [name] = sessionFolders();
    const folder = path.join(fixture.paths.vmDir, name as string);
    expect(name).toMatch(new RegExp(`^s-${reply.slot}-[0-9a-f]{6}$`));
    // VM-PD-1a on macOS: rf-vz's two port sockets in the session folder; no QMP, no virtiofsd folder.
    for (const sock of ["ctl", "net"]) expect(fs.lstatSync(path.join(folder, sock)).isSocket()).toBe(true);
    expect(fs.existsSync(path.join(folder, "qmp"))).toBe(false);
    // VM-AG-1 on macOS: the session disk is a 0600 single-link clone in scratch/.
    const clone = fs.lstatSync(path.join(folder, "scratch", "disk-0.img"));
    expect([clone.isFile(), clone.nlink, clone.mode & 0o777, clone.size]).toEqual([true, 1, 0o600, fs.statSync(fixture.imagePath).size]);
    // D30: one helper, rf-vz from the verified parts, as projectd's (this process's) child.
    const rfVz = processesNaming(fixture.root).filter((pid) => pid !== process.pid);
    expect(rfVz).toHaveLength(1);

    const id = await run(h.table, reply.key, "$B id -u; $B id -g");
    expect(id.stdout.toString()).toBe("1000\n1000\n");
    const guest = await run(h.table, reply.key, "$B uname -m; $B ls /sys/class/net; $B cat /sys/class/misc/hw_random/rng_current; test -c /dev/hwrng && echo hwrng; test -e /dev/vsock && echo vsock || echo no-vsock", ROOT_IDS);
    expect(guest.stdout.toString().split("\n")).toEqual(["aarch64", "lo", expect.stringMatching(/^virtio_rng\.\d+$/), "hwrng", "no-vsock", ""]);
    // The guest writes its root disk: the clone takes it, the image on the host stays as it was.
    const wrote = await run(h.table, reply.key, "echo guest-wrote > /rf-written && $B sync && $B cat /rf-written", ROOT_IDS);
    expect(wrote.stdout.toString()).toBe("guest-wrote\n");

    expect(await h.table.remove(owner, { key: reply.key })).toEqual({ ok: true, removed: true });
    expect(rfVz.some((pid) => processAlive(pid))).toBe(false);
    expect(fs.existsSync(folder)).toBe(false);
    expect(sessionFolders()).toEqual([]);
    expect(sha256(fixture.imagePath)).toBe(imageBefore);
    expect(h.children.size).toBe(0);
  });

  // Security review F2: on macOS only Apple's virtiofs server bounds a share (rf-vz runs
  // unsandboxed, O9; Linux has Landlock under rfconfine, confine.vm.test.ts). Guest root
  // tries to leave a read-write share and to write a read-only one; nothing outside the
  // share may change on the host.
  test("guest root cannot leave a read-write share (links, .., hard links) or write a read-only one: the host outside the shares stays as it was", async () => {
    const h = harness();
    const owner = {};
    const b = body(4);
    const work = b.vm.shares[0]?.source as string;
    const gitconfig = b.vm.shares[1]?.source as string;
    // A sentinel folder beside the share, and the state folder: neither may change.
    const outside = fixture.makeShare("outside-4");
    fs.writeFileSync(path.join(outside, "secret.txt"), "host secret\n", { mode: 0o600 });
    const before = { outside: hostTree(outside), state: hostTree(fixture.paths.stateDir, ["vm"]), gitconfig: fs.readFileSync(gitconfig, "utf8") };
    const reply = await h.table.add(owner, b);
    if (!reply.ok) throw new Error(`addSession refused: ${reply.code} ${reply.message} ${h.logs.join(" | ")}`);
    // Put the shares in place as a session does (session-run.ts), then prove they are the ones in use.
    const mountStream = h.table.openStream({ key: reply.key, service: "exec" });
    if ("ok" in mountStream) throw new Error(`openStream refused: ${mountStream.message}`);
    const mounted = await captureExec(mountStream, guestShareMount(b.vm.shares), { label: "mount-shares", timeoutMs: 30_000 });
    expect(mounted.status, mounted.stderr.toString()).toBe(0);
    const mounts = await run(h.table, reply.key, "$B grep -E ' (/workspace|/home/agent/.gitconfig) ' /proc/mounts | $B cut -d' ' -f2,3,4 | $B cut -d, -f1", ROOT_IDS);
    expect(mounts.stdout.toString().trim().split("\n").sort()).toEqual(["/home/agent/.gitconfig virtiofs ro", "/workspace virtiofs rw"]);
    const r = await run(
      h.table,
      reply.key,
      [
        // An absolute link to the host path of the sentinel, and a relative one up out of the share; then writes through both.
        `$B ln -s ${outside} /workspace/abs-link; echo abs-link:$?`,
        "$B ln -s ../outside-4 /workspace/rel-link; echo rel-link:$?",
        "echo pwn > /workspace/abs-link/secret.txt 2>/dev/null; echo write-abs:$?",
        "echo pwn > /workspace/rel-link/secret.txt 2>/dev/null; echo write-rel:$?",
        "echo pwn > /workspace/abs-link/new.txt 2>/dev/null; echo new-abs:$?",
        // .. out of the share's root.
        "echo pwn > /workspace/../outside-4/secret.txt 2>/dev/null; echo dotdot:$?",
        "echo pwn > /workspace/../../outside-4/new.txt 2>/dev/null; echo dotdot-new:$?",
        // A hard link from the guest's own disk into the share (another device), and one inside the share.
        "echo guest > /rf-hl-src; $B ln /rf-hl-src /workspace/hl-cross 2>/dev/null; echo hl-cross:$?",
        "echo inside > /workspace/hl-a; $B ln /workspace/hl-a /workspace/hl-b; echo hl-inside:$?",
        // The read-only file share: plain write, then a remount read-write and a write.
        "echo pwn >> /home/agent/.gitconfig 2>/dev/null; echo ro-write:$?",
        "$B mount -o remount,bind,rw /home/agent/.gitconfig 2>/dev/null; echo ro-remount:$?",
        "echo pwn >> /home/agent/.gitconfig 2>/dev/null; echo ro-write-after:$?",
      ].join("; "),
      ROOT_IDS,
    );
    const out = r.stdout.toString();
    const why = `${out}\n${r.stderr.toString()}`;
    // The links themselves are just names in the share; whatever the guest did through them stayed in the guest.
    expect(out, why).toMatch(/^abs-link:0$/m);
    expect(out, why).toMatch(/^rel-link:0$/m);
    expect(out, why).toMatch(/^hl-cross:[1-9]/m);
    expect(out, why).toMatch(/^hl-inside:0$/m);
    expect(out, why).toMatch(/^ro-write:[1-9]/m);
    expect(out, why).toMatch(/^ro-write-after:[1-9]/m);
    // On the host: the links are links in the share, never followed by the server.
    expect(fs.lstatSync(path.join(work, "abs-link")).isSymbolicLink()).toBe(true);
    expect(fs.lstatSync(path.join(work, "rel-link")).isSymbolicLink()).toBe(true);
    expect(fs.existsSync(path.join(work, "hl-cross"))).toBe(false);
    expect(fs.statSync(path.join(work, "hl-a")).nlink).toBe(2);
    // Nothing outside the share changed: the sentinel, the state folder (but vm/, where sessions live), the gitconfig source.
    expect(hostTree(outside)).toEqual(before.outside);
    // (Every entry the state folder had is unchanged; the session table may add its own records.)
    expect(hostTree(fixture.paths.stateDir, ["vm"])).toMatchObject(before.state);
    expect(fs.readFileSync(gitconfig, "utf8")).toBe(before.gitconfig);
    expect(await h.table.remove(owner, { key: reply.key })).toEqual({ ok: true, removed: true });
  });

  // Security review Q2: the framework runs each VM in its own XPC process; none may outlive rf-vz.
  test("no Virtualization.framework VM process outlives rf-vz after the session ends", async () => {
    const before = vzVmProcesses();
    const h = harness();
    const owner = {};
    const reply = await h.table.add(owner, body(5));
    if (!reply.ok) throw new Error(`addSession refused: ${reply.code} ${reply.message}`);
    const during = vzVmProcesses();
    // One more framework VM process than before (another app's VMs, such as Docker Desktop's, are in both lists).
    expect(during.filter((pid) => !before.includes(pid))).toHaveLength(1);
    expect(await h.table.remove(owner, { key: reply.key })).toEqual({ ok: true, removed: true });
    // Observed state, bounded: the framework process goes once rf-vz is gone.
    const deadline = Date.now() + 15_000;
    let left = vzVmProcesses().filter((pid) => !before.includes(pid));
    while (left.length > 0 && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      left = vzVmProcesses().filter((pid) => !before.includes(pid));
    }
    expect(left).toEqual([]);
  });

  test("the connection closing (VM-PD-4a) and the daemon stopping each end their VMs, clones and folders", async () => {
    const h = harness();
    const a = await h.table.add({}, body(2));
    const owner = {};
    const b = await h.table.add(owner, body(3));
    expect([a.ok, b.ok]).toEqual([true, true]);
    expect(sessionFolders()).toHaveLength(2);
    expect(processesNaming(fixture.root)).toHaveLength(2);
    await h.table.endOwner(owner, "its connection closed");
    expect(sessionFolders()).toHaveLength(1);
    expect(processesNaming(fixture.root)).toHaveLength(1);
    await h.table.stopAll("projectd stopping");
    expect(sessionFolders()).toEqual([]);
    expect(processesNaming(fixture.root)).toEqual([]);
    expect(h.children.size).toBe(0);
  });
});
