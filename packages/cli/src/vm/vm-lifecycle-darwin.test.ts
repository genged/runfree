// macOS helper scan and resident size (plan phase M, M1): the ps/lsof
// counterparts of projectVmHelperPids and residentBytes, with injected
// runners. The real-host case runs on a Mac only.

import childProcess from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import { describe, expect, test } from "vitest";

import { darwinProjectVmHelperPids, darwinResidentBytes, type DarwinProcessTable, type ProcessTableRunner } from "./vm-lifecycle.ts";

const VM = "/Users/u/.local/state/runfree/projects/abc/vm";
const STATE = "/Users/u/.local/state/runfree/projects/abc";
const VZ = "/System/Library/Frameworks/Virtualization.framework/Versions/A/XPCServices/com.apple.Virtualization.VirtualMachine.xpc/Contents/MacOS/com.apple.Virtualization.VirtualMachine";

type Answer = Readonly<{ status: number | null; stdout: string; stderr?: string }>;

function table(ps: Answer, lsof: Record<number, Answer> = {}): DarwinProcessTable & { calls: string[][] } {
  const calls: string[][] = [];
  const run: ProcessTableRunner = (command, args) => {
    calls.push([command, ...args]);
    if (command === "/bin/ps") return ps;
    const pid = Number(args.at(-1));
    return lsof[pid] ?? { status: 1, stdout: "", stderr: "" };
  };
  return { run, self: 10, uid: 501, calls };
}

const psOut = (...rows: string[]): Answer => ({ status: 0, stdout: `${rows.join("\n")}\n`, stderr: "" });

describe("darwinProjectVmHelperPids", () => {
  test("rf-vz and the dialer naming vm/ count; this process, zombies, and other projects do not", () => {
    const t = table(
      psOut(
        `   10   501 S    node runfree ${VM}/projectd.sock`,
        `  200   501 S    ${VM}/../x/rf-vz boot --port rf.ctl ${VM}/s-1-ab/ctl --disk rw - ${VM}/s-1-ab/scratch/disk-0.img`,
        `  201   501 S    node dialer --listen ${VM}/dialer/dialer.sock`,
        `  202   501 Z    (rf-vz)`,
        `  203   501 Z    rf-vz boot ${VM}/s-2-cd/ctl`,
        `  204   501 S    rf-vz boot /Users/u/.local/state/runfree/projects/other/vm/s-1-ab/ctl`,
        `  205   501 S    /bin/zsh`,
      ),
    );
    expect(darwinProjectVmHelperPids(VM, t)).toEqual([200, 201]);
    expect(t.calls).toEqual([["/bin/ps", "-A", "-ww", "-o", "pid=,uid=,stat=,command="]]);
  });

  test("a framework VM process counts only when it has a file of this project's state folder open; another user's is never asked", () => {
    const t = table(
      psOut(`  300   501 S    ${VZ}`, `  301   501 S    ${VZ}`, `  302   502 S    ${VZ}`, `  303   501 S    ${VZ}`),
      {
        300: { status: 0, stdout: `p300\nf3\nn${STATE}/vm/s-1-ab/scratch/disk-0.img\nf4\nn/dev/null\n`, stderr: "" },
        // Docker Desktop's VM: none of our files.
        301: { status: 0, stdout: "p301\nf3\nn/Users/u/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw\n", stderr: "" },
        // A share of this project's state folder (vm-volumes), outside vm/.
        303: { status: 0, stdout: `p303\nf7\nn${STATE}/vm-volumes/node-modules\n`, stderr: "" },
      },
    );
    expect(darwinProjectVmHelperPids(VM, t)).toEqual([300, 303]);
    expect(t.calls.filter((c) => c[0] === "/usr/sbin/lsof").map((c) => c.at(-1))).toEqual(["300", "301", "303"]);
  });

  test("a VM process gone before lsof (exit 1, no output) does not count", () => {
    const t = table(psOut(`  300   501 S    ${VZ}`), { 300: { status: 1, stdout: "", stderr: "" } });
    expect(darwinProjectVmHelperPids(VM, t)).toEqual([]);
  });

  test("fail closed: a failed, killed or noisy ps, an unparsable line, an empty table, or an unclear lsof answer is undefined", () => {
    expect(darwinProjectVmHelperPids(VM, table({ status: 1, stdout: "", stderr: "" }))).toBeUndefined();
    expect(darwinProjectVmHelperPids(VM, table({ status: null, stdout: "", stderr: "" }))).toBeUndefined();
    expect(darwinProjectVmHelperPids(VM, table({ status: 0, stdout: "  1 0 S launchd\n", stderr: "ps: warning\n" }))).toBeUndefined();
    expect(darwinProjectVmHelperPids(VM, table(psOut("garbage line")))).toBeUndefined();
    expect(darwinProjectVmHelperPids(VM, table({ status: 0, stdout: "\n", stderr: "" }))).toBeUndefined();
    const vm = psOut(`  300   501 S    ${VZ}`);
    expect(darwinProjectVmHelperPids(VM, table(vm, { 300: { status: 1, stdout: "", stderr: "lsof: no such process\n" } }))).toBeUndefined();
    expect(darwinProjectVmHelperPids(VM, table(vm, { 300: { status: null, stdout: "", stderr: "" } }))).toBeUndefined();
    expect(darwinProjectVmHelperPids(VM, table(vm, { 300: { status: 0, stdout: "p300\nx?\n", stderr: "" } }))).toBeUndefined();
  });
});

describe("darwinResidentBytes", () => {
  test("sums ps rss (KiB) of the pids that still live; ps exit 1 for a gone pid keeps the others", () => {
    const calls: string[][] = [];
    const run: ProcessTableRunner = (command, args) => {
      calls.push([command, ...args]);
      return { status: 1, stdout: "  1024\n   512\n", stderr: "" };
    };
    expect(darwinResidentBytes([7, 8, 9], run)).toBe(1536 * 1024);
    expect(calls).toEqual([["/bin/ps", "-o", "rss=", "-p", "7,8,9"]]);
  });

  test("undefined when nothing is read, ps fails or writes an error, or a line is not a number; no pids asks nothing", () => {
    const answer = (a: Answer): ProcessTableRunner => () => a;
    expect(darwinResidentBytes([7], answer({ status: 1, stdout: "", stderr: "" }))).toBeUndefined();
    expect(darwinResidentBytes([7], answer({ status: null, stdout: "10\n", stderr: "" }))).toBeUndefined();
    expect(darwinResidentBytes([7], answer({ status: 0, stdout: "10\n", stderr: "ps: x\n" }))).toBeUndefined();
    expect(darwinResidentBytes([7], answer({ status: 0, stdout: "ten\n", stderr: "" }))).toBeUndefined();
    let asked = false;
    expect(
      darwinResidentBytes([], () => {
        asked = true;
        return { status: 0, stdout: "", stderr: "" };
      }),
    ).toBeUndefined();
    expect(asked).toBe(false);
  });
});

describe.skipIf(process.platform !== "darwin")("this Mac: the real ps and lsof", () => {
  test("a child naming a path in a vm folder is found until it exits; its rss reads", async () => {
    const state = fs.realpathSync(fs.mkdtempSync(path.join("/tmp", "rf-lc-")));
    const vm = path.join(state, "vm");
    fs.mkdirSync(vm);
    // sh keeps its $0 (a path in vm/) in its argv while sleep runs.
    const child = childProcess.spawn("/bin/sh", ["-c", "sleep 30; :", path.join(vm, "s-1-ab", "ctl")], { stdio: "ignore" });
    try {
      await new Promise((r) => setTimeout(r, 200));
      const found = darwinProjectVmHelperPids(vm);
      expect(found).toContain(child.pid);
      expect(darwinResidentBytes([child.pid as number])).toBeGreaterThan(0);
    } finally {
      child.kill("SIGKILL");
      await new Promise((r) => child.once("exit", r));
      fs.rmSync(state, { recursive: true, force: true });
    }
    expect(darwinProjectVmHelperPids(vm)).not.toContain(child.pid);
  });
});
