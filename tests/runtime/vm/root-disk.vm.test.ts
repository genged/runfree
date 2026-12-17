// The agent VM's root-disk writes, live (VM runtime spec VM-AG-1, Phase 7.1
// M1). The image disk is attached `snapshot=on`; QEMU puts the throwaway
// layer in its TMPDIR, `/scratch`, which rfconfine `--scratch` binds to the
// session folder's `scratch/` on host disk (it was a 256 MiB tmpfs in RAM):
//
//   guest dd ─▶ / (image, snapshot=on) ─▶ QEMU /scratch/vl.* (unlinked at once)
//     ─▶ host <vm>/s-<slot>-<hex>/scratch/  (host disk, no name)
//   QEMU SIGKILL ─▶ last fd closed ─▶ the kernel frees the space
//
// Host RAM is checked as tmpfs growth: the global Shmem minus QEMU's own
// RssShmem (guest memory is a shared memfd, so the guest's page cache shows
// up there and is not what this test is about).

import fs from "node:fs";
import path from "node:path";

import { afterAll, afterEach, describe, expect, test } from "vitest";

import { agentRootDiskWrites, projectVmHelperPids } from "../../../packages/cli/src/vm/vm-lifecycle.ts";
import { QEMU_BINARY } from "../../../packages/cli/src/vm/confine.ts";
import { type LiveSessions, liveSessions, ROOT_IDS } from "./agent-session-live.ts";
import { cmdline, leftoverFixtureState, makeAgentImage, processAlive, VmFixture, waitFor } from "./fixture.ts";

const fixture = VmFixture.create();
const tables: LiveSessions[] = [];
afterEach(async () => {
  await Promise.all(tables.splice(0).map((s) => s.table.stopAll("test end")));
});
afterAll(async () => {
  await fixture.dispose();
  expect(leftoverFixtureState()).toEqual([]);
});

const MiB = 1024 * 1024;
const WRITE_MIB = 320;
/** A 1 GiB image (sparse on the host), so the guest root has room for the write. */
const BIG_IMAGE = path.join(fixture.root, "image", "agent-1g.ext4");
makeAgentImage(BIG_IMAGE, fixture.root, "1G");

const TMPFS_MAGIC = 0x01021994;

function meminfoKiB(field: string, file = "/proc/meminfo"): number {
  const m = new RegExp(`^${field}:\\s+(\\d+) kB`, "m").exec(fs.readFileSync(file, "utf8"));
  if (m === null) throw new Error(`no ${field} in ${file}`);
  return Number(m[1]) * 1024;
}

/** Shared memory not mapped by `qemu`: tmpfs pages (and other processes' shared memory). */
function tmpfsLikeBytes(qemu: number): number {
  return meminfoKiB("Shmem") - meminfoKiB("RssShmem", `/proc/${qemu}/status`);
}

function freeBytes(): number {
  const s = fs.statfsSync(fixture.root);
  return s.bavail * s.bsize;
}

function sessionFolders(): string[] {
  return fs.readdirSync(fixture.folders.vmDir).filter((n) => /^s-\d+-[0-9a-f]{6}$/.test(n)).map((n) => path.join(fixture.folders.vmDir, n));
}

function agentQemuPid(folder: string): number {
  const pid = (projectVmHelperPids(fixture.folders.vmDir) ?? []).find((p) => {
    const argv = cmdline(p) ?? [];
    return argv[0] === QEMU_BINARY && argv.some((a) => a.includes(`${folder}/ctl`));
  });
  if (pid === undefined) throw new Error(`no QEMU for ${folder}`);
  return pid;
}

describe("root-disk writes outside any share (VM-AG-1, M1)", () => {
  test(`an agent VM writes ${WRITE_MIB} MiB to /: it succeeds, on host disk in its scratch/, not in RAM; QEMU's SIGKILL gives the space back`, async () => {
    const s = liveSessions(fixture);
    tables.push(s);
    const key = await s.add(1, BIG_IMAGE);
    const [folder] = sessionFolders() as [string];
    const scratch = path.join(folder, "scratch");
    const qemu = agentQemuPid(folder);
    // QEMU's /scratch is the session folder's scratch/, a host-disk folder, not a tmpfs.
    expect(fs.statfsSync(`/proc/${qemu}/root/scratch`).type).not.toBe(TMPFS_MAGIC);
    expect(fs.statSync(`/proc/${qemu}/root/scratch`).ino).toBe(fs.statSync(scratch).ino);
    const tmpfsBefore = tmpfsLikeBytes(qemu);
    const freeBefore = freeBytes();

    const r = await s.run(
      key,
      ["/run/rf/busybox", "sh", "-c", `/run/rf/busybox dd if=/dev/urandom of=/rf-big bs=1048576 count=${WRITE_MIB} 2>/dev/null && /run/rf/busybox sync && /run/rf/busybox stat -c %s /rf-big`],
      ROOT_IDS,
      120_000,
    );
    expect(r.stderr.toString()).toBe("");
    expect(r.status).toBe(0);
    expect(r.stdout.toString()).toBe(`${WRITE_MIB * MiB}\n`);

    // The layer has no name (QEMU unlinks it at once); QEMU's fd holds it, on host disk. The
    // launcher runs in this process, so this process is the "daemon" whose waiters are searched.
    expect(fs.readdirSync(scratch)).toEqual([]);
    const [measured] = agentRootDiskWrites(fixture.folders.vmDir, process.pid);
    expect(measured?.session).toBe(path.basename(folder));
    expect(measured?.bytes).toBeGreaterThanOrEqual(WRITE_MIB * MiB);
    expect(freeBefore - freeBytes()).toBeGreaterThan((WRITE_MIB - 32) * MiB);
    // Host RAM: no tmpfs grew by the write (the old 256 MiB /scratch tmpfs would have, and then failed it).
    expect(tmpfsLikeBytes(qemu) - tmpfsBefore).toBeLessThan(96 * MiB);

    const freeLive = freeBytes();
    process.kill(qemu, "SIGKILL");
    await waitFor("the agent QEMU to be gone", () => !processAlive(qemu));
    await waitFor("the snapshot layer's space to come back", () => freeBytes() - freeLive > (WRITE_MIB - 32) * MiB || undefined, 30_000);
    expect(!fs.existsSync(scratch) || fs.readdirSync(scratch).length === 0).toBe(true);
    await waitFor("the session to end", () => s.table.size === 0 || undefined, 30_000);
    expect(sessionFolders()).toEqual([]);
  }, 240_000);
});
