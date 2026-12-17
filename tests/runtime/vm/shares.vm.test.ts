// The planned shares of a real session, from guest root, live (VM runtime spec
// VM-AG-5, VM-AG-5a, VM-AG-6, SEC-8, SEC-13; plan WP3.4).
//
//   planner-shaped share list ─ addSession ─▶ projectd: AgentVmLauncher (file copies,
//     own-folder claude.json, volume folder) ─▶ virtiofsd under rfconfine
//   CLI share mount over exec (session-run.ts) ─▶ binds in the guest
//   guest root: remounts, writes, the share tag mounted again ─▶ the host tree is checked
//
// confine.vm.test.ts checks the same rules on hand-made shares; this file
// checks them on the production path, with the state folder's private
// neighbours (control/, proxy-ca/private, sessions/) next to the file shares.

import fs from "node:fs";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import type { AgentVmShare } from "../../../packages/cli/src/vm/agent-vm-spec.ts";
import { VM_VOLUMES_FOLDER } from "../../../packages/cli/src/vm/agent-vm.ts";
import type { Projectd } from "../../../packages/cli/src/vm/projectd/daemon.ts";
import { leftoverFixtureState, SHARE_TAG, VmFixture } from "./fixture.ts";
import { addRawSession, prepareSessionProject, sessionBody, type SessionProjectLayout, startLiveSession, startSessionDaemon } from "./session-run-live.ts";

const fixture = VmFixture.create();
const layout: SessionProjectLayout = { root: fixture.root, xdg: path.join(fixture.root, "s"), execPath: fixture.execPath, image: fixture.imagePath };
const project = prepareSessionProject(layout);
const { paths } = project;
const stateDir = paths.stateDir;
const VOLUME = "runfree-0a1b2c3d4e5f_deps";
const shares: AgentVmShare[] = [...project.shares, { name: "m4", kind: "volume", source: VOLUME, target: "/workspace/node_modules", readOnly: false }];
/** Host files a share must never expose: the state folder's private neighbours of the file shares. */
const PRIVATE = ["control/effective/proxy/RFMARK-control", "proxy-ca/private/RFMARK-ca", "sessions/RFMARK-sessions"];

let daemon: Projectd | undefined;
/** The CLI's session (share mount done): the agent's view. */
let session: Awaited<ReturnType<typeof startLiveSession>>;
/**
 * A second VM of the same share list, added with no CLI setup step, so guest
 * root mounts the share tag fresh. (After the CLI's step has bound the shares
 * and unmounted the tag, mounting the tag again reuses one share's submount
 * superblock in the guest kernel, so it shows that share, not the tag root.)
 */
let raw: Awaited<ReturnType<typeof addRawSession>>;

/** Every host path under `dir` (no link followed), with each regular file's bytes. */
function tree(dir: string, skip: (rel: string) => boolean = () => false): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (rel: string): void => {
    const abs = path.join(dir, rel);
    const st = fs.lstatSync(abs);
    if (rel !== "" && skip(rel)) return;
    if (st.isDirectory()) {
      out[`${rel}/`] = "dir";
      for (const n of fs.readdirSync(abs).sort()) walk(path.join(rel, n));
    } else {
      out[rel] = st.isFile() ? fs.readFileSync(abs, "latin1") : "special";
    }
  };
  walk("");
  return out;
}

/** The state folder minus what a session legitimately changes (vm/, the shared folders). */
const stateTree = () => tree(stateDir, (rel) => rel === "vm" || rel === VM_VOLUMES_FOLDER || rel === "claude-json");

beforeAll(async () => {
  for (const p of PRIVATE) {
    fs.mkdirSync(path.dirname(path.join(stateDir, p)), { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(stateDir, p), "private\n", { mode: 0o600 });
  }
  fs.writeFileSync(path.join(project.workspace, "work.txt"), "work\n");
  daemon = await startSessionDaemon(layout);
  session = await startLiveSession({ paths, body: sessionBody(1, shares, layout.image), caPem: project.caPem, args: ["/rftest/agent", "wait"] });
  await session.started();
  raw = await addRawSession(paths, sessionBody(2, shares, layout.image));
  const m = await raw.exec(["/run/rf/busybox", "sh", "-c", `mkdir -p /mnt/tag && mount -t virtiofs ${SHARE_TAG} /mnt/tag`]);
  expect(m.status, m.stderr.toString()).toBe(0);
});
afterAll(async () => {
  raw?.close();
  await session?.end();
  await daemon?.stop("test end");
  await fixture.dispose();
  expect(leftoverFixtureState()).toEqual([]);
});

const run = async (on: { exec: typeof raw.exec }, script: string) => {
  const r = await on.exec(["/run/rf/busybox", "sh", "-c", script]);
  return { status: r.status, out: r.stdout.toString(), err: r.stderr.toString() };
};
/** Guest root on the raw VM (share tag at /mnt/tag). */
const tagRoot = (script: string) => run(raw, script);
/** Guest root in the CLI's session (the agent's binds in place). */
const root = (script: string) => run(session, script);

describe("SEC-13: guest root sees only the intended file or folder in each share (VM-AG-5a)", () => {
  test("the share tag holds exactly the planned shares; each file share's folder holds only its file; no private neighbour is anywhere in the guest", async () => {
    const r = await tagRoot(
      [
        "ls -a /mnt/tag",
        "for m in m0 m1 m2 m3 m4; do echo \"== $m\"; ls -a /mnt/tag/$m; done",
        "echo '== up'; ls -a /mnt/tag/m2/.. /mnt/tag/m3/..",
        "echo '== find'; find / -name 'RFMARK*' 2>/dev/null; grep -rl 'PRIVATE KEY' /mnt/tag 2>/dev/null; echo end",
      ].join("; "),
    );
    expect(r.status, r.err).toBe(0);
    const [top, ...sections] = r.out.split(/^== /m);
    expect(top).toBe(".\n..\nm0\nm1\nm2\nm3\nm4\n");
    const section = (name: string) => (sections.find((s) => s.startsWith(`${name}\n`)) ?? "").slice(name.length + 1);
    const list = (name: string) => section(name).split("\n").map((l) => l.trim()).filter((l) => l !== "" && l !== "." && l !== "..");
    // `node_modules`: the overlay's mount point, made in the workspace by the other session's share step, as Docker makes it.
    expect(list("m0")).toEqual(["node_modules", "work.txt"]);
    expect(list("m1")).toEqual(["run-20261124T100000Z-0123abcd.prompt"]);
    // The read-only gitconfig: a copy alone in a session-owned folder, never the state folder.
    expect(list("m2")).toEqual([".gitconfig"]);
    // The read-write claude.json: its own Runfree-owned folder, holding only it.
    expect(list("m3")).toEqual(["claude.json"]);
    expect(list("m4")).toEqual([]);
    // `..` of a share is the tag root, never a host parent.
    expect(section("up")).not.toMatch(/control|proxy-ca|sessions/);
    expect(list("find")).toEqual(["end"]);
  });

  test("guest root writes in every share root: only the intended host folders change; the state folder and the gitconfig source stay as they were", async () => {
    const before = stateTree();
    const r = await tagRoot(
      [
        "for m in m0 m1 m2 m3 m4; do echo x > /mnt/tag/$m/RFWRITE-$m 2>/dev/null; echo \"$m:$?\"; done",
        "echo x >> /mnt/tag/m2/.gitconfig 2>/dev/null; echo gitconfig:$?",
        "mkdir /mnt/tag/m2/sub 2>/dev/null; echo mkdir-m2:$?",
      ].join("; "),
    );
    expect(r.out).toMatch(/^m0:0$/m);
    expect(r.out).toMatch(/^m1:[1-9]/m);
    expect(r.out).toMatch(/^m2:[1-9]/m);
    expect(r.out).toMatch(/^m3:0$/m);
    expect(r.out).toMatch(/^m4:0$/m);
    expect(r.out).toMatch(/^gitconfig:[1-9]/m);
    expect(r.out).toMatch(/^mkdir-m2:[1-9]/m);
    // The writes landed only where the share is.
    expect(fs.existsSync(path.join(project.workspace, "RFWRITE-m0"))).toBe(true);
    expect(fs.existsSync(path.join(path.dirname(project.claudeJson), "RFWRITE-m3"))).toBe(true);
    expect(fs.existsSync(path.join(stateDir, VM_VOLUMES_FOLDER, VOLUME, "RFWRITE-m4"))).toBe(true);
    expect(fs.readdirSync(path.join(fixture.root, "inbox"))).toEqual(["run-20261124T100000Z-0123abcd.prompt"]);
    // The agent's own view of the same folders (the other VM, through its binds) shows the writes too.
    expect((await root("ls /workspace /workspace/node_modules")).out).toMatch(/RFWRITE-m0[\s\S]*RFWRITE-m4/);
    // The state folder (gitconfig source, control/, proxy-ca/, sessions/) is byte for byte the same.
    expect(stateTree()).toEqual(before);
    for (const p of PRIVATE) expect(fs.readFileSync(path.join(stateDir, p), "utf8")).toBe("private\n");
    // Reclaim of the stray name in claude.json's folder: the next launch's preparation moves it aside (claude-json.vm.test.ts).
    fs.rmSync(path.join(path.dirname(project.claudeJson), "RFWRITE-m3"));
  });
});

describe("SEC-8: read-only shares stay read-only after a guest remount", () => {
  test("guest root remounts the agent's read-only binds and the share tag read-write, then writes: the host files are unchanged", async () => {
    const inbox = path.join(fixture.root, "inbox");
    const before = { inbox: tree(inbox), gitconfig: fs.readFileSync(path.join(stateDir, "gitconfig"), "utf8") };
    const r = await root(
      [
        "grep -E ' /runfree/inbox | /home/agent/.gitconfig ' /proc/mounts | cut -d' ' -f2,4 | cut -d, -f1",
        "mount -o remount,rw /runfree/inbox; echo remount-inbox:$?",
        "mount -o remount,bind,rw /runfree/inbox; echo rebind-inbox:$?",
        "echo guest > /runfree/inbox/RFWRITE; echo write-inbox:$?",
        "echo guest > /runfree/inbox/run-20261124T100000Z-0123abcd.prompt; echo overwrite-inbox:$?",
        "mount -o remount,bind,rw /home/agent/.gitconfig; echo rebind-gitconfig:$?",
        "echo guest >> /home/agent/.gitconfig; echo write-gitconfig:$?",
      ].join("; "),
    );
    const t = await tagRoot(
      [
        "mount -o remount,rw /mnt/tag; echo remount-tag:$?",
        "echo guest > /mnt/tag/m1/RFWRITE2; echo write-tag-inbox:$?",
        "echo guest >> /mnt/tag/m2/.gitconfig; echo write-tag-gitconfig:$?",
      ].join("; "),
    );
    r.out += t.out;
    // The guest sees them read-only first (the share mount's own remount).
    expect(r.out).toMatch(/^\/runfree\/inbox ro$/m);
    expect(r.out).toMatch(/^\/home\/agent\/\.gitconfig ro$/m);
    // Whatever the guest's remounts report, every write fails on the host side.
    for (const w of ["write-inbox", "overwrite-inbox", "write-gitconfig", "write-tag-inbox", "write-tag-gitconfig"]) {
      expect(r.out, w).toMatch(new RegExp(`^${w}:[1-9]`, "m"));
    }
    expect(tree(inbox)).toEqual(before.inbox);
    expect(fs.readFileSync(path.join(stateDir, "gitconfig"), "utf8")).toBe(before.gitconfig);
  });
});
