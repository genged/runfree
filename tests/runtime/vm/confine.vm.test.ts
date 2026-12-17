// Host confinement of the VM helpers, live (VM runtime spec VM-CF-1..4,
// VM-AG-5, VM-AG-5a, VM-AG-6, SEC-8, SEC-13, SEC-14; plan "Authority
// sockets", review S1; plan WP1.6).
//
// What runs inside QEMU or virtiofsd cannot be scripted, so the host-side
// negatives run the static rfconfine probe under the exact profile the
// production builders gave that VM's QEMU and virtiofsd (`qemuProfile`,
// `virtiofsdProfile`), plus only the probe's own folder. The share negatives
// run from guest root, through the real virtiofsd.
//
//   <root>/state/vm/              0700
//     projectd.sock               stand-in listener
//     proxy/{ctl,net,qmp}         stand-in listeners
//     s-1-a00001/                 this VM: ctl net qmp fs/s (+ probe-ok, the positive control)
//     s-N-…/ctl                   another session's stand-in

import childProcess from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import { afterAll, beforeAll, describe, expect, test } from "vitest";

import { verifyVmParts, VM_PART_RFCONFINE } from "../../../packages/cli/src/vm/assets.ts";
import { confineArgv, type ConfineProfile, type ConfineShare } from "../../../packages/cli/src/vm/confine.ts";
import { proveEmptyNetns } from "../../../packages/cli/src/vm/netns-proof.ts";
import { type AgentVm, helperProfiles, leftoverFixtureState, PROBE, PROJECTD_SOCKET, processAlive, runProbeUnder, SHARE_TAG, VmFixture, waitFor } from "./fixture.ts";

const ENOENT = 2;
const EXDEV = 18;
const ESRCH = 3;
const EACCES = 13;
const ROOT = { uid: 0, gid: 0 } as const;

const fixture = VmFixture.create();
let vm: AgentVm;
let shares: ConfineShare[];
let profiles: { qemu: ConfineProfile; virtiofsd: ConfineProfile };
const standIns: Record<string, { accepted: number }> = {};
let otherSessionCtl: string;

beforeAll(async () => {
  shares = fixture.makeShares([
    { name: "work", readOnly: false },
    { name: "deps", readOnly: false },
    { name: "inbox", readOnly: true },
  ]);
  const share = (name: string) => (shares.find((s) => s.name === name) as ConfineShare).hostPath;
  fs.writeFileSync(path.join(share("work"), "a.txt"), "work file\n");
  fs.writeFileSync(path.join(share("inbox"), "ro.txt"), "original\n");
  // Next to the shares on the host, never inside one (VM-AG-5a).
  fs.writeFileSync(path.join(path.dirname(share("work")), "secret.txt"), "host secret\n");
  fs.symlinkSync(path.join(path.dirname(share("work")), "secret.txt"), path.join(share("work"), "link-to-secret"));

  vm = await fixture.boot({ shares });
  profiles = helperProfiles(fixture, vm, shares);
  const { vmDir, proxyDir } = fixture.folders;
  otherSessionCtl = path.join(fixture.sessionDirFor(4000), "ctl");
  for (const p of [path.join(vmDir, PROJECTD_SOCKET), path.join(proxyDir, "ctl"), path.join(proxyDir, "net"), path.join(proxyDir, "qmp"), otherSessionCtl, path.join(vm.sessionDir, "probe-ok")]) {
    standIns[p] = await fixture.listen(p);
  }
});
afterAll(async () => {
  await fixture.dispose();
  expect(leftoverFixtureState()).toEqual([]);
});

const facts = (stdout: string) => Object.fromEntries(stdout.trim().split("\n").map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));

describe("netns proof (VM-CF-3)", () => {
  test("the real QEMU and virtiofsd pass; a process that is not confined fails", async () => {
    for (const pid of [vm.qemu.helperPid, vm.virtiofsd.helperPid, vm.qemu.waiterPid, vm.virtiofsd.waiterPid]) {
      expect(pid).toBeGreaterThan(0);
      expect(() => proveEmptyNetns(pid as number)).not.toThrow();
    }
    const plain = childProcess.spawn("/bin/sleep", ["60"], { stdio: "ignore" });
    try {
      expect(() => proveEmptyNetns(plain.pid as number)).toThrow(/network namespace of helper process [0-9]+ is not empty/);
    } finally {
      plain.kill("SIGKILL");
      await waitFor("the plain process to exit", () => !processAlive(plain.pid as number));
    }
  });
});

describe.each(["qemu", "virtiofsd"] as const)("from inside %s's confinement (VM-CF-1, VM-CF-2, S1, SEC-14)", (helper) => {
  const probe = (...args: string[]) => {
    const r = runProbeUnder(fixture, profiles[helper], args);
    expect(r.status, r.stderr).toBe(0);
    return facts(r.stdout);
  };

  test("no socket but AF_UNIX: no TCP out, no netlink, no packet socket", () => {
    expect(probe("tcp", "1.1.1.1", "443").tcp_socket).toMatch(/^errno [0-9]+$/);
    const net = probe("net");
    for (const family of ["socket_inet", "socket_inet6", "socket_netlink", "socket_packet"]) expect(net[family]).toMatch(/^errno [0-9]+$/);
  });

  test("cannot connect to projectd.sock, the proxy folder's sockets or another session's ctl; its own folder works (positive control)", async () => {
    const own = path.join(vm.sessionDir, "probe-ok");
    if (helper === "qemu") {
      expect(probe("connect", own).connect).toBe("ok");
      await waitFor("the stand-in in the VM's own folder to accept the probe", () => (standIns[own]?.accepted ?? 0) > 0);
    } else {
      // virtiofsd sees only `fs/` of the session folder.
      expect(probe("connect", own).connect).toBe(`errno ${ENOENT}`);
    }
    for (const target of Object.keys(standIns).filter((p) => p !== own)) {
      expect(probe("connect", target).connect, target).toBe(`errno ${ENOENT}`);
      expect(standIns[target]?.accepted, target).toBe(0);
    }
    for (const folder of [fixture.folders.proxyDir, path.dirname(otherSessionCtl)]) {
      expect(probe("ls", folder).ls, folder).toBe(`errno ${ENOENT}`);
    }
    // The parents of a listed path exist in the new root only as empty mount
    // points, and Landlock refuses to read them.
    for (const folder of [fixture.folders.vmDir, fixture.folders.stateDir]) {
      expect(probe("ls", folder).ls, folder).toBe(`errno ${EACCES}`);
    }
  });

  test("cannot read a host file beside the shares (SEC-13)", () => {
    const secret = path.join(fixture.root, "shares", "secret.txt");
    expect(fs.readFileSync(secret, "utf8")).toBe("host secret\n");
    expect(probe("read", secret).read).toBe(`errno ${ENOENT}`);
  });

  test("cannot ptrace or read a peer's memory, and sees no peer helper", () => {
    const p = probe("ptrace");
    expect(p.ptrace).toMatch(/^errno [0-9]+$/);
    expect(p.process_vm_readv).toMatch(/^errno [0-9]+$/);
    expect(probe("pids").pids).toMatch(/^\[1\] self=1$/);
    for (const peer of [vm.qemu.helperPid, vm.virtiofsd.helperPid]) expect(probe("kill", String(peer)).kill).toBe(`errno ${ESRCH}`);
  });
});

test("rfconfine's parent dies → the confined helper dies with it (VM-CF-1)", async () => {
  const [rfconfine] = verifyVmParts(fixture.parts(), [VM_PART_RFCONFINE]);
  const argv = confineArgv({ rfconfine, parentPid: 1, profile: { ro: [path.dirname(PROBE)], rw: [], dev: [], shares: [] }, command: [PROBE, "sleep"] });
  argv[2] = "$$";
  // A shell parent that forks rfconfine (it does not exec it: `; :` follows).
  const parent = childProcess.spawn("/bin/sh", ["-c", `${argv.map((a) => (a === "$$" ? a : `'${a}'`)).join(" ")}; :`], { stdio: ["ignore", "pipe", "ignore"] });
  let out = "";
  parent.stdout?.on("data", (c: Buffer) => (out += c.toString()));
  await waitFor("the confined probe to start", () => out.includes("sleeping"));
  const waiter = childProcessesOf(parent.pid as number)[0] as number;
  const confined = childProcessesOf(waiter)[0] as number;
  expect(confined).toBeGreaterThan(0);
  process.kill(parent.pid as number, "SIGKILL");
  await waitFor("rfconfine and the probe to die with their parent", () => !processAlive(waiter) && !processAlive(confined));
});

function childProcessesOf(pid: number): number[] {
  try {
    return fs.readFileSync(`/proc/${pid}/task/${pid}/children`, "utf8").trim().split(/\s+/).filter(Boolean).map(Number);
  } catch {
    return [];
  }
}

describe("virtiofsd shares from guest root (VM-AG-5, VM-AG-5a, VM-AG-6, SEC-8, SEC-13)", () => {
  const share = (name: string) => (shares.find((s) => s.name === name) as ConfineShare).hostPath;

  beforeAll(async () => {
    const r = await vm.sh(`mount -t virtiofs ${SHARE_TAG} /mnt`, ROOT);
    expect(r.status, r.stderr.toString()).toBe(0);
  });

  test("the share root holds exactly the planned shares; nothing beside them is reachable, a link to it included", async () => {
    const r = await vm.sh("ls -a /mnt; echo ---; ls -a /mnt/..; echo ---; cat /mnt/work/link-to-secret 2>&1; find /mnt -name 'secret*' 2>/dev/null", ROOT);
    const [top, , rest] = r.stdout.toString().split("---\n");
    expect(top).toBe(".\n..\ndeps\ninbox\nwork\n");
    expect(rest).toMatch(/No such file or directory/);
    expect(rest).not.toContain("host secret");
    expect(rest).not.toMatch(/\/mnt\/.*secret\.txt/);
  });

  test("a read-only share stays read-only after a guest remount (SEC-8); the host file is unchanged", async () => {
    const r = await vm.sh(
      [
        "echo guest > /mnt/inbox/ro.txt; echo write:$?",
        "mount -o remount,rw /mnt; echo remount:$?",
        "mkdir -p /ro && mount --bind /mnt/inbox /ro && mount -o remount,bind,rw /ro; echo bind:$?",
        "echo guest > /ro/ro.txt; echo write2:$?",
        "touch /mnt/inbox/new; echo create:$?",
        "rm /mnt/inbox/ro.txt; echo rm:$?",
      ].join("; "),
      ROOT,
    );
    const out = r.stdout.toString();
    expect(out).toMatch(/^write:[1-9]/m);
    expect(out).toMatch(/^write2:[1-9]/m);
    expect(out).toMatch(/^create:[1-9]/m);
    expect(out).toMatch(/^rm:[1-9]/m);
    expect(fs.readFileSync(path.join(share("inbox"), "ro.txt"), "utf8")).toBe("original\n");
    expect(fs.readdirSync(share("inbox"))).toEqual(["ro.txt"]);
  });

  test("a read-write share is writable and the write reaches the host (positive control)", async () => {
    expect((await vm.sh("echo from-guest > /mnt/work/new.txt", ROOT)).status).toBe(0);
    expect(fs.readFileSync(path.join(share("work"), "new.txt"), "utf8")).toBe("from-guest\n");
  });

  test("rename and hard link across shares fail with EXDEV; within one share they work", async () => {
    const p = (args: string) => vm.sh(`/rftest/probe ${args}`, ROOT).then((r) => facts(r.stdout.toString()));
    expect((await p("rename /mnt/work/a.txt /mnt/deps/a.txt")).rename).toBe(`errno ${EXDEV}`);
    expect((await p("link /mnt/work/a.txt /mnt/deps/a.txt")).link).toBe(`errno ${EXDEV}`);
    expect(fs.existsSync(path.join(share("deps"), "a.txt"))).toBe(false);
    expect((await p("rename /mnt/work/a.txt /mnt/work/b.txt")).rename).toBe("ok");
    expect((await p("link /mnt/work/b.txt /mnt/work/a.txt")).link).toBe("ok");
    expect(fs.readFileSync(path.join(share("work"), "a.txt"), "utf8")).toBe("work file\n");
  });
});
