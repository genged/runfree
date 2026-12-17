import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import path from "node:path";
import { PassThrough } from "node:stream";

import { afterEach, describe, expect, test } from "vitest";

import { mkShortTmp } from "../../../../tests/support/short-tmp.ts";

import { locateVmParts, parseVmPartsManifest } from "./assets.ts";
import type { VmFolders } from "./confine.ts";
import type { ConsoleFileDeps } from "./console.ts";
import { DEFAULT_CONSOLE_FILE_DEPS } from "./console.ts";
import { type QemuArgs, type QemuChild, type QemuStart, type QemuStartDeps, qemuArgv, startQemu, virtioSerialTransportArgs } from "./qemu.ts";
import { unixSocketPathMax } from "./sockets.ts";

const BASE: QemuArgs = {
  accel: "kvm",
  memoryMiB: 2048,
  cpus: 2,
  kernel: "/a/files/kernel/vmlinuz",
  initrd: "/a/files/agent.cpio.gz",
  disks: [{ id: "root", path: "/d/sha256-x.img", mode: "snapshot" }],
  shares: [{ tag: "workspace", socketPath: "/s/fs/s" }],
  kernelArgs: [],
  // The VM folder (VM-PD-1a): `ctl`, `net`, `qmp`, and virtiofsd's `fs/s`.
  transport: { dir: "/s" },
};

describe("qemuArgv (VM-CF-3, S12)", () => {
  test("is the exact command line", () => {
    expect(qemuArgv(BASE)).toEqual([
      "/usr/bin/qemu-system-x86_64",
      "-M",
      "microvm,memory-backend=mem,acpi=off,dump-guest-core=off,rtc=off",
      "-accel",
      "kvm",
      "-cpu",
      "max",
      "-smp",
      "2",
      "-m",
      "2048",
      "-object",
      "memory-backend-memfd,id=mem,size=2048M,share=on",
      "-nodefaults",
      "-no-user-config",
      "-sandbox",
      "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
      "-display",
      "none",
      "-no-reboot",
      "-serial",
      "stdio",
      "-kernel",
      "/a/files/kernel/vmlinuz",
      "-initrd",
      "/a/files/agent.cpio.gz",
      "-append",
      "console=ttyS0 root=/dev/vda rw rdinit=/init panic=-1 lockdown=confidentiality quiet initcall_blacklist=cmos_init,early_resume_init",
      "-drive",
      "id=root,file=/d/sha256-x.img,format=raw,if=none,snapshot=on,werror=report,rerror=report",
      "-device",
      "virtio-blk-device,drive=root",
      "-chardev",
      "socket,id=fs-workspace,path=/s/fs/s",
      "-device",
      "vhost-user-fs-device,chardev=fs-workspace,tag=workspace",
      "-device",
      "virtio-serial-device",
      "-chardev",
      "socket,id=rfctl,path=/s/ctl,server=on,wait=off",
      "-device",
      "virtserialport,chardev=rfctl,name=rf.ctl,id=port-ctl",
      "-chardev",
      "socket,id=rfnet,path=/s/net,server=on,wait=off",
      "-device",
      "virtserialport,chardev=rfnet,name=rf.net,id=port-net",
      "-chardev",
      "socket,id=qmp,path=/s/qmp,server=on,wait=off",
      "-mon",
      "chardev=qmp,mode=control",
      "-device",
      "virtio-balloon-device,free-page-reporting=on",
      "-object",
      "rng-builtin,id=rng",
      "-device",
      "virtio-rng-device,rng=rng",
    ]);
  });

  test("KVM and TCG lists differ only in the accelerator (VM-SEL-5)", () => {
    const kvm = qemuArgv(BASE);
    const tcg = qemuArgv({ ...BASE, accel: "tcg" });
    const diff = kvm.map((a, i) => [a, tcg[i]]).filter(([a, b]) => a !== b);
    expect(tcg).toHaveLength(kvm.length);
    expect(diff).toEqual([["kvm", "tcg"]]);
  });

  test("disk modes: read-only and converter output", () => {
    const argv = qemuArgv({
      ...BASE,
      disks: [
        { id: "proxy", path: "/d/p.img", mode: "ro" },
        { id: "out", path: "/d/o.img", mode: "rw" },
      ],
    });
    expect(argv).toContain("id=proxy,file=/d/p.img,format=raw,if=none,readonly=on,werror=report,rerror=report");
    expect(argv).toContain("id=out,file=/d/o.img,format=raw,if=none,werror=report,rerror=report");
  });

  test("a disk serial (the OAuth disk, VM-PX-7) is on its device; a bad one is refused", () => {
    const argv = qemuArgv({ ...BASE, disks: [{ id: "oauth", path: "/d/oauth.ext4", mode: "rw", serial: "rf-oauth" }] });
    expect(argv).toContain("virtio-blk-device,drive=oauth,serial=rf-oauth");
    expect(() => qemuArgv({ ...BASE, disks: [{ id: "oauth", path: "/d/o", mode: "rw", serial: "x,drive=evil" }] })).toThrow("bad disk serial");
  });

  test("transport: one QMP monitor, no other monitor, chardev or vsock device (VM-CF-3)", () => {
    const argv = qemuArgv(BASE);
    const values = (flag: string) => argv.flatMap((a, i) => (argv[i - 1] === flag ? [a] : []));
    expect(values("-mon")).toEqual(["chardev=qmp,mode=control"]);
    for (const banned of ["-monitor", "-qmp", "-qmp-pretty", "-vnc", "-spice", "-gdb", "-s"]) expect(argv).not.toContain(banned);
    expect(values("-chardev")).toEqual([
      "socket,id=fs-workspace,path=/s/fs/s",
      "socket,id=rfctl,path=/s/ctl,server=on,wait=off",
      "socket,id=rfnet,path=/s/net,server=on,wait=off",
      "socket,id=qmp,path=/s/qmp,server=on,wait=off",
    ]);
    expect(values("-device").filter((d) => /vsock/.test(d))).toEqual([]);
  });

  test("socket files are ctl, net and qmp in the VM folder; the length backstop is per platform (VM-PD-1a)", () => {
    const sockets = (dir: string, platform: NodeJS.Platform) =>
      virtioSerialTransportArgs(dir, platform).filter((a) => a.startsWith("socket,")).map((a) => /path=([^,]+)/.exec(a)?.[1]);
    expect(sockets("/s", "linux")).toEqual(["/s/ctl", "/s/net", "/s/qmp"]);
    // `<dir>/ctl` is dir + 4 bytes: 103 + 4 = 107 fits Linux, not macOS (103).
    const at107 = `/${"d".repeat(102)}`;
    expect(sockets(at107, "linux")).toHaveLength(3);
    expect(() => virtioSerialTransportArgs(at107, "darwin")).toThrow(/107 bytes, over the 103-byte unix socket limit on darwin/);
    expect(() => virtioSerialTransportArgs(`/${"d".repeat(103)}`, "linux")).toThrow(/108 bytes, over the 107-byte/);
    expect(sockets(`/${"d".repeat(98)}`, "darwin")).toHaveLength(3);
  });

  test("never has a network option", () => {
    for (const a of qemuArgv(BASE)) expect(["-netdev", "-nic", "-net"]).not.toContain(a);
  });

  test.each<[string, Partial<QemuArgs>, RegExp]>([
    ["a comma in the transport folder (adds chardev options)", { transport: { dir: "/s/t,server=off" } }, /without commas/],
    ["a relative transport folder", { transport: { dir: "s/transport" } }, /absolute path/],
    ["a transport socket path over the unix limit", { transport: { dir: `/${"d".repeat(103)}` } }, new RegExp(`108 bytes, over the ${unixSocketPathMax(process.platform)}-byte unix socket limit on ${process.platform}.*XDG_STATE_HOME`)],
    ["a widening rftest value (S10)", { kernelArgs: ["rftest=oauthprobe"] }, /fail-only/],
    ["rftest=landlockonly (S10)", { kernelArgs: ["rftest=landlock-only"] }, /fail-only/],
    ["--test-landlock-only (S10)", { kernelArgs: ["--test-landlock-only"] }, /allowed set/],
    ["a lockdown override", { kernelArgs: ["lockdown=none"] }, /fixed by Runfree/],
    ["an init override", { kernelArgs: ["init=/bin/sh"] }, /fixed by Runfree/],
    ["an rdinit override", { kernelArgs: ["rdinit=/sbin/init"] }, /fixed by Runfree/],
    ["a space in a kernel arg", { kernelArgs: ["a b"] }, /allowed set/],
    ["a comma in a disk path", { disks: [{ id: "root", path: "/d/x.img,readonly=off", mode: "snapshot" }] }, /without commas/],
    ["a relative kernel", { kernel: "vmlinuz" }, /absolute path/],
    ["a repeated device id", { disks: [{ id: "root", path: "/d/a", mode: "ro" }, { id: "root", path: "/d/b", mode: "ro" }] }, /repeated device id/],
    ["a disk id that takes the rng object's id", { disks: [{ id: "rng", path: "/d/a", mode: "ro" }] }, /repeated device id/],
    ["a bad share tag", { shares: [{ tag: "Work space", socketPath: "/s/fs.sock" }] }, /bad or repeated device id|bad share tag/],
    ["an unknown accelerator", { accel: "hvf" as never }, /unknown accelerator/],
    ["tiny memory", { memoryMiB: 1 }, /memory/],
  ])("refuses %s", (_label, override, message) => {
    expect(() => qemuArgv({ ...BASE, ...override })).toThrow(message);
  });

  test("the fail-only breaklock arguments pass (S10)", () => {
    const argv = qemuArgv({ ...BASE, kernelArgs: ["rftest=breaklock", "rftest=breaklock-insmod"] });
    expect(argv[argv.indexOf("-append") + 1]).toMatch(/ rftest=breaklock rftest=breaklock-insmod$/);
  });
});

// startQemu: every refusal before a file or process exists.
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

class FakeChild extends EventEmitter {
  readonly stdout = new PassThrough();
  readonly kills: Array<NodeJS.Signals | number | undefined> = [];
  readonly pid = 4242;
  kill(signal?: NodeJS.Signals | number): boolean {
    this.kills.push(signal);
    return true;
  }
}

async function setup() {
  const base = mkShortTmp("rf-qemu-");
  dirs.push(base);
  // An installed release: `<prefix>/bin/runfree` and its parts folder.
  const prefix = path.join(base, "prefix");
  const assetsRoot = path.join(prefix, "libexec/runfree/0.7.0");
  const partFiles: Record<string, string> = {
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
    {
      version: "0.7.0",
      target: "linux-x64",
      parts: Object.fromEntries(Object.entries(partFiles).map(([n, c]) => [n, createHash("sha256").update(c).digest("hex")])),
    },
    "test",
  );
  const parts = locateVmParts(manifest, path.join(prefix, "bin/runfree"));
  const state = path.join(base, "state");
  const folders: VmFolders = { stateDir: state, vmDir: `${state}/vm`, proxyDir: `${state}/vm/proxy` };
  const sessionDir = `${state}/vm/s-1-abcdef`;
  fs.mkdirSync(sessionDir, { recursive: true });
  const spawned: string[][] = [];
  const created: string[] = [];
  const children: FakeChild[] = [];
  const consoleFile: ConsoleFileDeps = {
    ...DEFAULT_CONSOLE_FILE_DEPS,
    createNew: (p) => {
      created.push(p);
      return DEFAULT_CONSOLE_FILE_DEPS.createNew(p);
    },
  };
  const deps: QemuStartDeps = {
    host: { platform: "linux", arch: "x64" },
    parentPid: 77,
    spawn: (argv) => {
      spawned.push([...argv]);
      const c = new FakeChild();
      children.push(c);
      return c as unknown as QemuChild;
    },
    consoleFile,
  };
  const start: QemuStart = {
    ...BASE,
    side: { kind: "session", sessionDir },
    folders,
    assets: { parts, kernel: "vmlinuz", initrd: "agent-initrd.cpio.gz", rfconfine: "rfconfine" },
    consolePath: `${sessionDir}/agent.console`,
    // virtiofsd's socket is inside the VM folder QEMU already lists.
    socketDirs: [],
    disks: [{ id: "root", path: path.join(base, "disks/x.img"), mode: "snapshot" }],
    shares: [{ tag: "workspace", socketPath: `${sessionDir}/fs/s` }],
    transport: { dir: sessionDir },
  };
  return { assetsRoot, folders, sessionDir, spawned, created, children, deps, start };
}

describe("startQemu", () => {
  test("spawns QEMU under rfconfine from the verified assets, with the checked profile", async () => {
    const s = await setup();
    startQemu(s.start, s.deps);
    expect(s.spawned).toHaveLength(1);
    const argv = s.spawned[0] as string[];
    const files = s.assetsRoot;
    expect(argv.slice(0, 3)).toEqual([`${files}/rfconfine`, "run", "77"]);
    const sep = argv.indexOf("--");
    expect(argv.slice(3, sep)).toEqual([
      "--ro",
      "/usr",
      "--ro",
      "/etc/ld.so.cache",
      "--ro",
      `${files}/vmlinuz`,
      "--ro",
      `${files}/agent-initrd.cpio.gz`,
      "--ro",
      s.start.disks[0]?.path,
      // The transport folder: make and remove sockets only (review R1).
      "--sock",
      s.sessionDir,
      "--dev",
      "/dev/kvm",
      "--dev",
      "/dev/null",
      "--dev",
      "/dev/zero",
      "--dev",
      "/dev/urandom",
    ]);
    expect(argv.slice(sep + 1)).toEqual(qemuArgv({ ...s.start, kernel: `${files}/vmlinuz`, initrd: `${files}/agent-initrd.cpio.gz` }));
    expect(s.created).toEqual([s.start.consolePath]);
  });

  test("console output reaches this boot's file and the lock proof; a guest reset line kills QEMU at once", async () => {
    const s = await setup();
    const { console: bootConsole } = startQemu(s.start, s.deps);
    const child = s.children[0] as FakeChild;
    child.stdout.write("[init] LOCKED\n");
    await new Promise((r) => setImmediate(r));
    expect(bootConsole.proof).toBe("locked");
    expect(child.kills).toEqual([]);
    child.stdout.write("Kernel panic - not syncing: x\n");
    await new Promise((r) => setImmediate(r));
    expect(child.kills).toEqual(["SIGKILL"]);
    child.emit("exit", null, "SIGKILL");
    expect(fs.readFileSync(s.start.consolePath, "latin1")).toContain("[init] LOCKED\n");
  });

  test("console bytes that arrive after `exit` but before `close` still reach the file and the proof", async () => {
    const s = await setup();
    const { console: bootConsole } = startQemu(s.start, s.deps);
    const child = s.children[0] as FakeChild;
    child.emit("exit", 0, null);
    child.stdout.write("[init] LOCK-FAILED insmod missing\n");
    await new Promise((r) => setImmediate(r));
    expect(bootConsole.proof).toBe("not-locked");
    child.emit("close", 0, null);
    child.stdout.write("after close\n");
    await new Promise((r) => setImmediate(r));
    const text = fs.readFileSync(s.start.consolePath, "latin1");
    expect(text).toContain("[init] LOCK-FAILED insmod missing\n");
    expect(text).not.toContain("after close");
  });

  const refusals: Array<[string, (s: Awaited<ReturnType<typeof setup>>) => void, RegExp]> = [
    ["an unsupported host", (s) => Object.assign(s.deps, { host: { platform: "darwin", arch: "arm64" } }), /Linux x86_64 only/],
    ["a kernel hash mismatch", (s) => fs.writeFileSync(path.join(s.assetsRoot, "vmlinuz"), "K"), /vmlinuz does not match this build's manifest.*Reinstall runfree/],
    ["an rfconfine hash mismatch", (s) => fs.writeFileSync(path.join(s.assetsRoot, "rfconfine"), "R"), /does not match/],
    ["a world-writable parts folder", (s) => fs.chmodSync(s.assetsRoot, 0o757), /world-writable/],
    ["an agent profile listing the proxy folder", (s) => Object.assign(s.start, { socketDirs: [s.folders.proxyDir] }), /authority sockets|outside the helper's own folder/],
    ["an agent profile listing the vm/ folder", (s) => Object.assign(s.start, { socketDirs: [s.folders.vmDir] }), /authority sockets/],
    ["a widening kernel test argument", (s) => Object.assign(s.start, { kernelArgs: ["rftest=oauthprobe"] }), /fail-only/],
    ["a transport folder outside the session folder", (s) => Object.assign(s.start, { transport: { dir: s.folders.proxyDir } }), /authority sockets|outside the helper's own folder/],
  ];

  test.each(refusals)("%s refuses with no console file and no spawn", async (_label, change, message) => {
    const s = await setup();
    const stale = `${s.sessionDir}/agent.console`;
    fs.writeFileSync(stale, "[init] LOCKED\n");
    change(s);
    expect(() => startQemu(s.start, s.deps)).toThrow(message);
    expect(s.spawned).toEqual([]);
    expect(s.created).toEqual([]);
    // The older boot's file is untouched too: nothing happened.
    expect(fs.readFileSync(stale, "latin1")).toBe("[init] LOCKED\n");
  });

  test("a spawn failure closes the new console file and rethrows", async () => {
    const s = await setup();
    let closed = 0;
    const deps: QemuStartDeps = {
      ...s.deps,
      spawn: () => {
        throw new Error("ENOENT rfconfine");
      },
      consoleFile: { ...s.deps.consoleFile, close: (fd) => {
          closed += 1;
          fs.closeSync(fd);
        },
      },
    };
    expect(() => startQemu(s.start, deps)).toThrow("ENOENT rfconfine");
    expect(closed).toBe(1);
  });
});
