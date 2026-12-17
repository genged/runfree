// Image converter, live (VM runtime spec VM-IC-1..5, SEC-10; plan WP2.2,
// review S8, S14). Boots real converter VMs from the parts `make vm-parts`
// built, through the production `ConverterVm` and `convertImage`.
//
// Disk use stays small: one official busybox image (a few MB, pinned by
// digest) and 64 MiB scratch disks under the fixture root, all removed after.
// The disk cache describe (WP4.1, WP4.2) converts a real project image, the
// Runfree agent image plus one small layer, twice (about 3 GB of disk each,
// at most two at once); both disks and both test images are removed after.

import childProcess from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Readable } from "node:stream";

import { afterAll, beforeAll, beforeEach, describe, expect, test } from "vitest";

import { CONVERTER_BUSYBOX, ConverterVm } from "../../../packages/cli/src/vm/converter-vm.ts";
import {
  type ConverterDocker,
  convertImage,
  ConverterTimeLimitError,
  DEFAULT_IMAGE_CONVERT_DEPS,
  imagesDir,
} from "../../../packages/cli/src/vm/image-convert.ts";
import { agentRuntimeImageTag } from "../../../packages/cli/src/agent-image.ts";
import { removeProjectImageDisks } from "../../../packages/cli/src/vm/disk-cache.ts";
import { procStartTime } from "../../../packages/cli/src/vm/projectd/state.ts";
import { GUEST_BUSYBOX, processAlive, processesMentioning, VmFixture } from "./fixture.ts";

/** Official Docker Hub busybox 1.37.0, by digest (its image ID on the containerd store). */
const BUSYBOX_REF = "busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";

let fixture: VmFixture;
let boots = 0;

beforeAll(() => {
  fixture = VmFixture.create();
});
afterAll(async () => {
  await fixture?.dispose();
});

function scratchDisk(name: string, size = "64M"): string {
  const dir = path.join(fixture.root, "conv");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, name);
  fs.rmSync(file, { force: true });
  const r = childProcess.spawnSync("mkfs.ext4", ["-q", "-F", "-E", "root_owner=0:0", file, size], { encoding: "utf8" });
  if (r.status !== 0) throw new Error(`mkfs.ext4: ${r.stderr}`);
  return file;
}

async function bootConverter(disk: string, kernelArgs: readonly string[] = []): Promise<ConverterVm> {
  boots += 1;
  return ConverterVm.boot({
    folders: fixture.folders,
    parts: fixture.parts(),
    accel: fixture.accel,
    disk,
    id: randomBytes(3).toString("hex"),
    consolePath: path.join(fixture.root, "logs", `conv-${boots}`),
    kernelArgs,
  });
}

async function sh(vm: ConverterVm, script: string): Promise<{ status: number; out: string }> {
  const r = await vm.exec([CONVERTER_BUSYBOX, "sh", "-c", script]);
  return { status: r.status, out: r.stdout.toString("utf8") + r.stderr.toString("utf8") };
}

// ------------------------------------------------------------ tar writer (test only)

type Entry = Readonly<{
  name: string;
  type?: "0" | "1" | "2" | "3" | "4" | "5" | "S" | "x";
  mode?: number;
  data?: Buffer;
  /** Declared size when it differs from the data (a huge entry streamed separately). */
  size?: number;
  link?: string;
  major?: number;
  minor?: number;
  /** GNU sparse: real size. */
  realSize?: number;
}>;

function octal(value: number, width: number): string {
  return `${value.toString(8).padStart(width - 1, "0")}\0`;
}

function tarHeader(e: Entry): Buffer {
  const h = Buffer.alloc(512);
  const put = (text: string, offset: number) => h.write(text, offset, "latin1");
  put(e.name, 0);
  put(octal(e.mode ?? 0o644, 8), 100);
  put(octal(0, 8), 108);
  put(octal(0, 8), 116);
  put(octal(e.size ?? e.data?.length ?? 0, 12), 124);
  put(octal(0, 12), 136);
  put("        ", 148);
  put(e.type ?? "0", 156);
  if (e.link !== undefined) put(e.link, 157);
  if (e.type === "S") {
    put("ustar  \0", 257);
    // One sparse chunk: the data block at the end of the real size.
    put(octal((e.realSize ?? 0) - 512, 12), 386);
    put(octal(512, 12), 398);
    put(octal(e.realSize ?? 0, 12), 483);
  } else {
    put("ustar\0", 257);
    put("00", 263);
  }
  put(octal(e.major ?? 0, 8), 329);
  put(octal(e.minor ?? 0, 8), 337);
  let sum = 0;
  for (const b of h) sum += b;
  put(`${sum.toString(8).padStart(6, "0")}\0 `, 148);
  return h;
}

function pad(data: Buffer): Buffer {
  const rest = data.length % 512;
  return rest === 0 ? data : Buffer.concat([data, Buffer.alloc(512 - rest)]);
}

/** A pax extended header (type x) for the next entry; values are raw bytes, as GNU tar and Docker write xattrs. */
function pax(records: Readonly<Record<string, Buffer>>): Entry {
  const parts: Buffer[] = [];
  for (const [key, value] of Object.entries(records)) {
    const body = Buffer.concat([Buffer.from(` ${key}=`, "latin1"), value, Buffer.from("\n")]);
    let length = body.length + 1;
    while (String(length).length + body.length !== length) length = String(length).length + body.length;
    parts.push(Buffer.concat([Buffer.from(String(length), "latin1"), body]));
  }
  return { name: "PaxHeaders/x", type: "x", data: Buffer.concat(parts) };
}

function tar(entries: readonly Entry[]): Buffer {
  return Buffer.concat([...entries.flatMap((e) => [tarHeader(e), pad(e.data ?? Buffer.alloc(0))]), Buffer.alloc(1024)]);
}

// ------------------------------------------------------------ canary

function treeDigest(root: string): string {
  const hash = createHash("sha256");
  const walk = (dir: string): void => {
    for (const name of fs.readdirSync(dir).sort()) {
      const p = path.join(dir, name);
      const st = fs.lstatSync(p);
      hash.update(`${p} ${st.mode} ${st.size}\n`);
      if (st.isDirectory()) walk(p);
      else if (st.isFile()) hash.update(fs.readFileSync(p));
    }
  };
  walk(root);
  return hash.digest("hex");
}

const TOOLS = ["/bin/busybox", "/init", "/rf/vsockbridge"];
async function toolHashes(vm: ConverterVm): Promise<string> {
  const r = await vm.exec([CONVERTER_BUSYBOX, "sha256sum", ...TOOLS]);
  expect(r.status).toBe(0);
  return r.stdout.toString("utf8");
}

// ------------------------------------------------------------ tests

describe("converter VM boot (VM-IC-1)", () => {
  test("locks first; output disk nosuid,nodev,noexec; read-only root; no network device", async () => {
    const vm = await bootConverter(scratchDisk("boot.ext4"));
    try {
      const mounts = await sh(vm, `${CONVERTER_BUSYBOX} grep ' /out ' /proc/mounts; ${CONVERTER_BUSYBOX} grep '^rootfs / ' /proc/mounts || ${CONVERTER_BUSYBOX} grep ' / ' /proc/mounts`);
      expect(mounts.status).toBe(0);
      const out = mounts.out.split("\n").find((l) => l.includes(" /out ")) ?? "";
      expect(out).toMatch(/\bnosuid\b/);
      expect(out).toMatch(/\bnodev\b/);
      expect(out).toMatch(/\bnoexec\b/);
      // Root cannot change the converter's own tools.
      const write = await sh(vm, `${CONVERTER_BUSYBOX} touch /bin/x; echo rc=$?; ${CONVERTER_BUSYBOX} cp /bin/busybox /init; echo rc=$?`);
      expect(write.out).not.toContain("rc=0");
      const net = await sh(vm, `${CONVERTER_BUSYBOX} ls /sys/class/net`);
      expect(net.out.trim()).toBe("lo");
    } finally {
      await vm.stop();
    }
    expect(fs.readdirSync(fixture.folders.vmDir).filter((n) => n.startsWith("c-"))).toEqual([]);
  });

  test("rftest=breaklock: refused before any exec; reclaim: a normal boot locks", async () => {
    const disk = scratchDisk("lock.ext4");
    await expect(bootConverter(disk, ["rftest=breaklock"])).rejects.toThrow(/did not lock its kernel: first \[init\] line "\[init\] LOCK-FAILED insmod missing"/);
    expect(fs.readdirSync(fixture.folders.vmDir).filter((n) => n.startsWith("c-"))).toEqual([]);
    const vm = await bootConverter(disk);
    await vm.stop();
  });
});

describe("SEC-10: a hostile tar touches only the converter VM", () => {
  test("../, absolute paths, symlink then write through it, hard links out, devices, setuid, sparse", async () => {
    const canary = path.join(fixture.root, "canary");
    fs.mkdirSync(path.join(canary, "etc"), { recursive: true });
    fs.writeFileSync(path.join(canary, "etc/keep"), "host canary\n");
    const before = treeDigest(canary);
    const pwn = Buffer.from("PWNED\n");
    const hostile = tar([
      { name: "../../../../../../../tmp/rfvm-escape-dotdot", data: pwn },
      { name: `${canary}/etc/keep`, data: pwn },
      { name: `${canary}/new`, data: pwn },
      { name: "/init", data: pwn },
      { name: "up/../../escape-mid", data: pwn },
      { name: "rootlink", type: "2", link: "/" },
      { name: "rootlink/init", data: pwn },
      { name: "rootlink/bin/busybox", data: pwn },
      { name: "uplink", type: "2", link: "../../../../.." },
      { name: "uplink/rf/vsockbridge", data: pwn },
      { name: "hostlink", type: "2", link: canary },
      { name: "hostlink/etc/keep", data: pwn },
      { name: "hardinit", type: "1", link: "/init" },
      { name: "hardup", type: "1", link: "../../bin/busybox" },
      { name: "kmsg", type: "3", major: 1, minor: 11, mode: 0o666 },
      { name: "vda", type: "4", major: 254, minor: 0, mode: 0o666 },
      { name: "suid", mode: 0o4755, data: Buffer.from("#!/bin/sh\n") },
      { name: "sparse", type: "S", size: 512, realSize: 4 * 1024 * 1024 * 1024, data: Buffer.alloc(512, 0x41) },
    ]);
    const disk = scratchDisk("hostile.ext4");
    const vm = await bootConverter(disk);
    let listing: string;
    try {
      const tools = await toolHashes(vm);
      const ownTree = `${CONVERTER_BUSYBOX} find / -xdev -exec ${CONVERTER_BUSYBOX} stat -c '%n %F %s %Y' {} + | ${CONVERTER_BUSYBOX} grep -v '^/out ' | ${CONVERTER_BUSYBOX} sort`;
      const treeBefore = await sh(vm, ownTree);
      const r = await vm.extract(Readable.from([hostile]));
      // busybox may refuse some entries (a non-zero status); what matters is where bytes landed.
      expect(r.status).toBeDefined();
      expect(await toolHashes(vm)).toBe(tools);
      const echo = await vm.exec([CONVERTER_BUSYBOX, "echo", "still-answers"]);
      expect(echo.stdout.toString("utf8")).toBe("still-answers\n");
      // Device nodes are stored but unusable on a nodev mount; the setuid file is stored as is.
      const dev = await sh(vm, `for f in /out/kmsg /out/vda; do [ -e $f ] || continue; ${CONVERTER_BUSYBOX} head -c1 $f >/dev/null 2>&1 && echo "opened $f"; done; true`);
      expect(dev.out).not.toContain("opened");
      // Nothing landed in the converter's own tree outside /out.
      expect(await sh(vm, ownTree)).toEqual(treeBefore);
      await vm.finish();
    } finally {
      await vm.stop();
    }
    // A second converter boot reads the disk; the host never parses it.
    const check = await bootConverter(disk);
    try {
      const r = await sh(check, `cd /out && ${CONVERTER_BUSYBOX} find . -mindepth 1 | ${CONVERTER_BUSYBOX} sort; ${CONVERTER_BUSYBOX} find . -type l -exec ${CONVERTER_BUSYBOX} readlink {} \\; ; ${CONVERTER_BUSYBOX} stat -c '%a %n' suid 2>/dev/null; true`);
      listing = r.out;
    } finally {
      await check.stop();
    }
    // Every entry is a tar name with its unsafe prefix stripped, inside the disk; a link
    // that points out of the disk never stays (readlink prints nothing), so no write went through one.
    const canaryRel = `.${canary}`;
    const ancestors = (p: string): string[] => p.split("/").slice(1).map((_, i, parts) => `./${parts.slice(0, i + 1).join("/")}`);
    const allowed = new Set([
      "",
      "./lost+found",
      ...ancestors("/tmp/rfvm-escape-dotdot"),
      "./escape-mid",
      "./up",
      "./init",
      ...ancestors(`${canary}/etc/keep`),
      `${canaryRel}/new`,
      ...["rootlink/init", "rootlink/bin/busybox", "uplink/rf/vsockbridge", "hostlink/etc/keep"].flatMap((p) => ancestors(`/${p}`)),
      "./hardinit",
      "./hardup",
      "./kmsg",
      "./vda",
      "./suid",
      "./sparse",
      "4755 suid",
    ]);
    for (const line of listing.split("\n")) expect(allowed.has(line), `unexpected entry in the output disk: ${JSON.stringify(line)}\n${listing}`).toBe(true);
    expect(listing).toContain("4755 suid");
    expect(treeDigest(canary)).toBe(before);
    expect(fs.existsSync("/tmp/rfvm-escape-dotdot")).toBe(false);
    fs.rmSync(disk, { force: true });
  });

  test("a huge entry fills the disk: tar fails, the converter still answers with its own tools", async () => {
    const disk = scratchDisk("huge.ext4");
    const vm = await bootConverter(disk);
    try {
      const tools = await toolHashes(vm);
      const huge = 8 * 1024 * 1024 * 1024;
      async function* stream(): AsyncGenerator<Buffer> {
        yield tarHeader({ name: "huge", size: huge });
        const zeros = Buffer.alloc(1024 * 1024);
        for (let sent = 0; sent < huge; sent += zeros.length) yield zeros;
      }
      const r = await vm.extract(Readable.from(stream()));
      expect(r.status).not.toBe(0);
      expect(await toolHashes(vm)).toBe(tools);
    } finally {
      await vm.stop();
    }
    fs.rmSync(disk, { force: true });
  });
});

describe("convertImage (VM-IC-1..5)", () => {
  const fakeDocker = (imageId: string, exportStream: () => Readable): ConverterDocker => ({
    inspectImage: () => ({ id: imageId, size: 4 * 1024 * 1024 }),
    createContainer: () => "fake-container",
    containerImage: () => imageId,
    exportContainer: () => ({ stream: exportStream(), done: Promise.resolve() }),
    removeContainer: () => undefined,
    listConverterContainers: () => [],
  });
  const leftovers = () => [
    ...fs.readdirSync(imagesDir(fixture.folders.stateDir)).filter((n) => n.startsWith(".convert-")),
    ...fs.readdirSync(fixture.folders.vmDir).filter((n) => n.startsWith("c-")),
  ];
  const opts = (imageId: string, timeLimitMs?: number) => ({
    imageId,
    folders: fixture.folders,
    parts: fixture.parts(),
    accel: fixture.accel,
    ...(timeLimitMs === undefined ? {} : { timeLimitMs }),
  });

  test("time limit: VM killed, temp disk deleted, cache unchanged; reclaim: the next run converts", async () => {
    const imageId = `sha256:${"a".repeat(64)}`;
    const stall = () => new Readable({ read() {} });
    const t0 = Date.now();
    await expect(convertImage(opts(imageId, 8_000), { ...DEFAULT_IMAGE_CONVERT_DEPS, docker: fakeDocker(imageId, stall) })).rejects.toBeInstanceOf(ConverterTimeLimitError);
    expect(Date.now() - t0).toBeLessThan(30_000);
    expect(fs.existsSync(path.join(imagesDir(fixture.folders.stateDir), `${"a".repeat(64)}.ext4`))).toBe(false);
    expect(leftovers()).toEqual([]);
    expect(processesMentioning(fixture.folders.vmDir)).toEqual([]);
    const ok = tar([{ name: "hello", data: Buffer.from("hi\n") }]);
    const r = await convertImage(opts(imageId), { ...DEFAULT_IMAGE_CONVERT_DEPS, docker: fakeDocker(imageId, () => Readable.from([ok])) });
    expect(r.converted).toBe(true);
    expect(leftovers()).toEqual([]);
    fs.rmSync(r.disk);
  });

  test("a tar the converter rejects: no cached disk, no temp file", async () => {
    const imageId = `sha256:${"b".repeat(64)}`;
    const garbage = () => Readable.from([Buffer.alloc(4096, 0x5a)]);
    await expect(convertImage(opts(imageId), { ...DEFAULT_IMAGE_CONVERT_DEPS, docker: fakeDocker(imageId, garbage) })).rejects.toThrow(/could not unpack the image \(tar exit [1-9]/);
    expect(fs.existsSync(path.join(imagesDir(fixture.folders.stateDir), `${"b".repeat(64)}.ext4`))).toBe(false);
    expect(leftovers()).toEqual([]);
  });

  // Known parity gap (spec §13, plan WP2.2): the pinned busybox tar (Ubuntu
  // 1.36.1) has no xattr support, so file capabilities (security.capability)
  // and other xattrs in the image do not reach the VM disk. Docker keeps
  // them. This records today's behaviour; it fails once the converter keeps
  // xattrs, and the spec gap is then closed.
  test("file capabilities and other xattrs are dropped by the converter (known gap)", async () => {
    const imageId = `sha256:${"c".repeat(64)}`;
    // VFS_CAP_REVISION_2 | effective; permitted CAP_NET_RAW (13).
    const cap = Buffer.from([0x01, 0, 0, 0x02, 0, 0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    const archive = tar([
      pax({ "SCHILY.xattr.security.capability": cap, "SCHILY.xattr.user.runfree": Buffer.from("1") }),
      { name: "ping", mode: 0o755, data: Buffer.from("#!/bin/sh\n") },
    ]);
    const r = await convertImage(opts(imageId), { ...DEFAULT_IMAGE_CONVERT_DEPS, docker: fakeDocker(imageId, () => Readable.from([archive])) });
    expect(r.converted).toBe(true);
    const stat = childProcess.spawnSync("debugfs", ["-R", "stat /ping", r.disk], { encoding: "utf8" });
    expect(stat.stdout).toMatch(/Mode:\s+0755/);
    const xattrs = childProcess.spawnSync("debugfs", ["-R", "ea_list /ping", r.disk], { encoding: "utf8" });
    expect(xattrs.status).toBe(0);
    expect(xattrs.stdout).not.toMatch(/security\.capability|user\.runfree/);
    fs.rmSync(r.disk);
  });

  test("a leftover converter container of a dead run is removed by the next conversion; a live run's is kept", async () => {
    const pull = childProcess.spawnSync("docker", ["pull", "-q", BUSYBOX_REF], { encoding: "utf8" });
    expect(pull.status, pull.stderr).toBe(0);
    const imageId = childProcess.execFileSync("docker", ["image", "inspect", "--format", "{{.Id}}", BUSYBOX_REF], { encoding: "utf8" }).trim();
    const create = (owner: string) => childProcess.execFileSync("docker", [
      "container", "create", "--network", "none", "--label", "runfree.image-converter=1", "--label", `runfree.image-converter.owner=${owner}`, "--entrypoint", "/runfree-export-only", imageId,
    ], { encoding: "utf8" }).trim();
    const exists = (id: string) => childProcess.spawnSync("docker", ["container", "inspect", id], { stdio: "ignore" }).status === 0;
    // A dead owner (pid 1 never has start time 1 here) and a live one (this test process).
    const dead = create("1:1");
    const live = create(`${process.pid}:${procStartTime(process.pid)}`);
    const mine = create(`${process.pid}:${procStartTime(process.pid)}`);
    try {
      const ok = tar([{ name: "hello", data: Buffer.from("hi\n") }]);
      const id = `sha256:${"d".repeat(64)}`;
      const docker: ConverterDocker = {
        ...DEFAULT_IMAGE_CONVERT_DEPS.docker,
        inspectImage: () => ({ id, size: 4 * 1024 * 1024 }),
        // This run's own container stands in for one made from the fake image.
        createContainer: () => mine,
        containerImage: () => id,
        exportContainer: () => ({ stream: Readable.from([ok]), done: Promise.resolve() }),
      };
      const r = await convertImage(opts(id), { ...DEFAULT_IMAGE_CONVERT_DEPS, docker });
      expect(exists(dead)).toBe(false);
      expect(exists(live)).toBe(true);
      expect(exists(mine)).toBe(false);
      fs.rmSync(r.disk);
    } finally {
      childProcess.spawnSync("docker", ["container", "rm", "--force", dead, live, mine], { stdio: "ignore" });
    }
  });

  test("a real image by ID (docker create + export); cached by ID; content checked from a converter boot", async () => {
    const pull = childProcess.spawnSync("docker", ["pull", "-q", BUSYBOX_REF], { encoding: "utf8" });
    expect(pull.status, pull.stderr).toBe(0);
    const imageId = childProcess.execFileSync("docker", ["image", "inspect", "--format", "{{.Id}}", BUSYBOX_REF], { encoding: "utf8" }).trim();
    const before = new Set(childProcess.execFileSync("docker", ["ps", "-aq", "--filter", "label=runfree.image-converter=1"], { encoding: "utf8" }).split("\n").filter(Boolean));
    const first = await convertImage(opts(imageId));
    expect(first.converted).toBe(true);
    expect(first.disk).toBe(path.join(imagesDir(fixture.folders.stateDir), `${imageId.slice(7)}.ext4`));
    expect(leftovers()).toEqual([]);
    const after = childProcess.execFileSync("docker", ["ps", "-aq", "--filter", "label=runfree.image-converter=1"], { encoding: "utf8" }).split("\n").filter(Boolean);
    expect(after.filter((c) => !before.has(c))).toEqual([]);
    const again = await convertImage(opts(imageId));
    expect(again).toEqual(expect.objectContaining({ disk: first.disk, converted: false }));
    const vm = await bootConverter(first.disk);
    try {
      const r = await sh(vm, `${CONVERTER_BUSYBOX} test -f /out/bin/busybox && ${CONVERTER_BUSYBOX} test -f /out/etc/passwd && ${CONVERTER_BUSYBOX} stat -c '%u:%g %a' /out /out/tmp`);
      expect(r.status).toBe(0);
      expect(r.out).toBe("0:0 755\n0:0 1777\n");
    } finally {
      await vm.stop();
    }
    fs.rmSync(first.disk);
  });
});

describe("disk cache: reuse by ID, gc, rebuild and destroy (WP4.1, WP4.2)", () => {
  // Earlier tests in this file share the fixture's cache and leave config sidecars.
  beforeEach(() => {
    removeProjectImageDisks(fixture.folders);
  });
  const leftovers = () => [
    ...fs.readdirSync(imagesDir(fixture.folders.stateDir)).filter((n) => n.startsWith(".convert-")),
    ...fs.readdirSync(fixture.folders.vmDir).filter((n) => n.startsWith("c-")),
  ];

  test("an entry in use by a running agent VM: removal takes only the name; the VM still reads its whole disk", async () => {
    const dir = imagesDir(fixture.folders.stateDir);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const hex = randomBytes(32).toString("hex");
    const disk = path.join(dir, `${hex}.ext4`);
    fs.copyFileSync(fixture.imagePath, disk);
    fs.writeFileSync(path.join(dir, `${hex}.config.json`), "{}\n");
    const size = fs.statSync(disk).size;
    // A data block the guest never writes (a file of the image), and its bytes as the host file holds them now.
    const debugfs = (request: string) => childProcess.spawnSync("debugfs", ["-R", request, disk], { encoding: "utf8" }).stdout;
    const blockSize = Number(/Block size:\s+(\d+)/.exec(debugfs("stats"))?.[1]);
    const block = Number(debugfs("blocks /rftest/not-executable").trim().split(/\s+/)[0]);
    expect(blockSize > 0 && block > 0).toBe(true);
    const bytes = Buffer.alloc(blockSize);
    const fd = fs.openSync(disk, "r");
    fs.readSync(fd, bytes, 0, blockSize, block * blockSize);
    fs.closeSync(fd);
    expect(bytes.subarray(0, 12).toString()).toBe("#!/run/rf/bu");
    const sha = createHash("sha256").update(bytes).digest("hex");
    const vm = await fixture.boot({ disk });
    try {
      const r = removeProjectImageDisks(fixture.folders);
      expect(r.removed).toEqual([`${hex}.config.json`, `${hex}.ext4`]);
      expect(fs.existsSync(disk)).toBe(false);
      // Every block again from the host file QEMU opened at start, not from the guest's page cache.
      const read = await vm.sh(
        `echo 3 > /proc/sys/vm/drop_caches && ${GUEST_BUSYBOX} wc -c < /dev/vda && ${GUEST_BUSYBOX} dd if=/dev/vda bs=${blockSize} skip=${block} count=1 2>/dev/null | ${GUEST_BUSYBOX} sha256sum`,
        { uid: 0, gid: 0, timeoutMs: 60_000 },
      );
      expect(read.stderr.toString(), read.stdout.toString()).toBe("");
      expect(read.status).toBe(0);
      const [count, hash] = read.stdout.toString().trim().split("\n");
      expect(Number(count)).toBe(size);
      expect(hash?.split(/\s+/)[0]).toBe(sha);
      expect(processAlive(vm.qemu.helperPid ?? -1)).toBe(true);
      expect(vm.violations).toEqual([]);
    } finally {
      await vm.stop();
    }
  });

  test("a project image with a Runfree layer: converts once, reused by ID, a new build replaces it (gc), rebuild/destroy remove it; nothing else is touched", async () => {
    const docker = (args: string[]) => childProcess.execFileSync("docker", args, { encoding: "utf8", timeout: 300_000 }).trim();
    const base = agentRuntimeImageTag();
    try {
      docker(["image", "inspect", "--format", "{{.Id}}", base]);
    } catch {
      throw new Error(`no local image ${base}: run \`runfree\` once in a project (Docker backend) to build this build's agent image`);
    }
    // A project Dockerfile in the shape `runfree image init` writes, plus one layer.
    const context = path.join(fixture.root, "project-image");
    fs.mkdirSync(context, { recursive: true });
    fs.writeFileSync(path.join(context, "Dockerfile"), [
      "ARG RUNFREE_BASE_IMAGE=runfree/agent-base:missing-runfree-base-image-build-arg",
      "FROM ${RUNFREE_BASE_IMAGE}",
      "USER root",
      "ARG LAYER",
      'RUN echo "$LAYER" > /opt/runfree-project-layer',
      "USER agent",
      "",
    ].join("\n"));
    const tag = `runfree-vm-test/convert-project:${randomBytes(4).toString("hex")}`;
    const built: string[] = [];
    const build = (layer: string): string => {
      const iid = path.join(context, `iid-${layer}`);
      docker(["build", "-q", "--network", "none", "--build-arg", `RUNFREE_BASE_IMAGE=${base}`, "--build-arg", `LAYER=${layer}`, "--iidfile", iid, "-t", `${tag}-${layer}`, context]);
      built.push(`${tag}-${layer}`);
      return fs.readFileSync(iid, "utf8").trim();
    };
    const dir = imagesDir(fixture.folders.stateDir);
    // Another project's cache entry, and a file of another shape in this project's cache.
    const otherDir = path.join(fixture.root, "other-project", "images");
    fs.mkdirSync(otherDir, { recursive: true, mode: 0o700 });
    const otherEntry = path.join(otherDir, `${"0".repeat(64)}.ext4`);
    fs.writeFileSync(otherEntry, "another project's disk");
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const notes = path.join(dir, "notes.txt");
    fs.writeFileSync(notes, "not a cache entry");
    let boots = 0;
    let inspects = 0;
    const counting = {
      ...DEFAULT_IMAGE_CONVERT_DEPS,
      docker: {
        ...DEFAULT_IMAGE_CONVERT_DEPS.docker,
        inspectImage: (id: string) => {
          inspects += 1;
          return DEFAULT_IMAGE_CONVERT_DEPS.docker.inspectImage(id);
        },
      },
      bootConverter: (o: Parameters<typeof DEFAULT_IMAGE_CONVERT_DEPS.bootConverter>[0]) => {
        boots += 1;
        return DEFAULT_IMAGE_CONVERT_DEPS.bootConverter(o);
      },
    };
    const convert = (imageId: string) => convertImage({ imageId, folders: fixture.folders, parts: fixture.parts(), accel: fixture.accel }, counting);
    const layerOf = (disk: string) => childProcess.spawnSync("debugfs", ["-R", "cat /opt/runfree-project-layer", disk], { encoding: "utf8" }).stdout;
    const hasSessionEntry = (disk: string) => childProcess.spawnSync("debugfs", ["-R", "stat /usr/local/libexec/runfree/session-entry", disk], { encoding: "utf8" }).stdout.includes("Type: regular");
    try {
      const v1 = build("v1");
      const first = await convert(v1);
      expect(first).toEqual(expect.objectContaining({ disk: path.join(dir, `${v1.slice(7)}.ext4`), converted: true }));
      expect(boots).toBe(1);
      expect(layerOf(first.disk)).toBe("v1\n");
      expect(hasSessionEntry(first.disk)).toBe(true);
      expect(first.config.user).toBe("agent");
      expect(leftovers()).toEqual([]);

      // Same image ID: no Docker call, no converter boot.
      const again = await convert(v1);
      expect(again).toEqual({ disk: first.disk, converted: false, config: first.config });
      expect({ boots, inspects }).toEqual({ boots: 1, inspects: 1 });

      // A new build: a new entry; gc removes the old one.
      const v2 = build("v2");
      expect(v2).not.toBe(v1);
      const second = await convert(v2);
      expect(second.converted).toBe(true);
      expect(layerOf(second.disk)).toBe("v2\n");
      expect(fs.readdirSync(dir).sort()).toEqual([`${v2.slice(7)}.config.json`, `${v2.slice(7)}.ext4`, "notes.txt"]);

      // `rebuild` and `destroy` (one removal): every entry of this project, nothing else.
      const removed = removeProjectImageDisks(fixture.folders);
      expect(removed).toEqual({ removed: [`${v2.slice(7)}.config.json`, `${v2.slice(7)}.ext4`], kept: [] });
      expect(fs.readdirSync(dir)).toEqual(["notes.txt"]);
      expect(fs.readFileSync(otherEntry, "utf8")).toBe("another project's disk");
      expect(fs.readFileSync(notes, "utf8")).toBe("not a cache entry");
      expect(leftovers()).toEqual([]);
    } finally {
      for (const name of fs.readdirSync(dir)) if (/^[0-9a-f]{64}\./.test(name)) fs.rmSync(path.join(dir, name), { force: true });
      fs.rmSync(notes, { force: true });
      fs.rmSync(path.join(fixture.root, "other-project"), { recursive: true, force: true });
      fs.rmSync(context, { recursive: true, force: true });
      // Only the tags this test made; their one-layer images go with them.
      if (built.length > 0) childProcess.spawnSync("docker", ["image", "rm", ...built], { stdio: "ignore" });
    }
  }, 30 * 60_000);
});
