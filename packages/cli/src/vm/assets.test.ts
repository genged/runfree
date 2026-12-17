import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { afterEach, describe, expect, test } from "vitest";

import {
  DEFAULT_VM_PARTS_FS,
  locateVmParts,
  parseVmPartsManifest,
  VM_PART_AGENT_INITRD,
  VM_PART_CONVERTER_INITRD,
  VM_PART_KERNEL,
  VM_PART_KERNEL_IMAGE,
  VM_PART_OAUTH_BLANK,
  VM_PART_PROXY_IMAGE,
  VM_PART_RFCONFINE,
  VM_PART_VIRTIOFSD,
  VM_PART_VZ_LAUNCHER,
  VM_HOST_BUILT_PARTS_BY_TARGET,
  VM_REQUIRED_PARTS_BY_TARGET,
  type VmPartsFs,
  type VmPartsManifest,
  verifyVmParts,
  vmPartsDir,
} from "./assets.ts";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) {
    execFileSync("chmod", ["-R", "u+w", d]);
    fs.rmSync(d, { recursive: true, force: true });
  }
});

const VERSION = "0.7.0";
const FILES: Record<string, string> = {
  rfconfine: "rfconfine-bytes",
  vmlinuz: "kernel-bytes",
  "agent-initrd.cpio.gz": "initrd-bytes",
  "converter-initrd.cpio.gz": "converter-initrd-bytes",
  "proxy.squashfs": "proxy-image-bytes",
  "virtiofsd/lib64/ld-linux-x86-64.so.2": "ld",
  "virtiofsd/lib/x86_64-linux-gnu/libc.so.6": "libc",
  "virtiofsd/usr/libexec/virtiofsd": "virtiofsd",
  "licenses/linux.copyright": "GPL-2",
};

const sha = (s: string | Buffer): string => createHash("sha256").update(s).digest("hex");

/** What install.sh leaves behind: `<prefix>/bin/runfree` and `<prefix>/libexec/runfree/<v>/`. */
function install(prefix: string): void {
  fs.mkdirSync(path.join(prefix, "bin"), { recursive: true, mode: 0o755 });
  fs.writeFileSync(path.join(prefix, "bin/runfree"), "binary", { mode: 0o755 });
  const dir = vmPartsDir(path.join(prefix, "bin/runfree"), VERSION).dir;
  fs.rmSync(dir, { recursive: true, force: true });
  for (const [name, content] of Object.entries(FILES)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true, mode: 0o755 });
    fs.writeFileSync(path.join(dir, name), content, { mode: 0o644 });
  }
  for (let p = dir; p !== path.dirname(prefix); p = path.dirname(p)) fs.chmodSync(p, 0o755);
  execFileSync("chmod", ["-R", "go-w", dir]);
}

const MANIFEST: VmPartsManifest = parseVmPartsManifest(
  { version: VERSION, target: "linux-x64", parts: Object.fromEntries(Object.entries(FILES).map(([n, c]) => [n, sha(c)])) },
  "test manifest",
);

function setup() {
  const base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "rf-parts-")));
  dirs.push(base);
  const prefix = path.join(base, "prefix");
  install(prefix);
  const binary = path.join(prefix, "bin/runfree");
  const dir = path.join(prefix, "libexec/runfree", VERSION);
  return { base, prefix, binary, dir };
}

const USED = [VM_PART_KERNEL, VM_PART_AGENT_INITRD, VM_PART_RFCONFINE, VM_PART_VIRTIOFSD];

describe("VM parts location (VM-AST-4)", () => {
  test("found from the binary's real path, not from where it was called", () => {
    const s = setup();
    // Homebrew-style: a link on PATH points into the real install prefix. A
    // decoy parts folder beside the link must not be used.
    const linkPrefix = path.join(s.base, "brew");
    fs.mkdirSync(path.join(linkPrefix, "bin"), { recursive: true });
    fs.symlinkSync(s.binary, path.join(linkPrefix, "bin/runfree"));
    install(path.join(s.base, "decoy"));
    fs.cpSync(path.join(s.base, "decoy/libexec"), path.join(linkPrefix, "libexec"), { recursive: true });
    const parts = locateVmParts(MANIFEST, path.join(linkPrefix, "bin/runfree"));
    expect(parts.dir).toBe(s.dir);
    expect(verifyVmParts(parts, USED)).toEqual([
      path.join(s.dir, "vmlinuz"),
      path.join(s.dir, "agent-initrd.cpio.gz"),
      path.join(s.dir, "rfconfine"),
      path.join(s.dir, "virtiofsd"),
    ]);
  });

  test("a build without parts refuses before touching the file system", () => {
    const calls: string[] = [];
    const spy: VmPartsFs = {
      realpath: (p) => {
        calls.push(p);
        return p;
      },
      lstat: (p) => {
        calls.push(p);
        return undefined;
      },
      uid: 0,
    };
    expect(() => locateVmParts(null, "/opt/runfree/bin/runfree", spy)).toThrow(/carries no VM parts.*Reinstall runfree/);
    expect(calls).toEqual([]);
  });

  const unsafeFolders: Array<[string, (s: ReturnType<typeof setup>) => void]> = [
    ["a world-writable parts folder", (s) => fs.chmodSync(s.dir, 0o757)],
    ["a world-writable libexec parent", (s) => fs.chmodSync(path.join(s.prefix, "libexec"), 0o757)],
    ["a world-writable install prefix", (s) => fs.chmodSync(s.prefix, 0o777)],
    ["a parts folder that is a link", (s) => {
      fs.renameSync(s.dir, `${s.dir}.real`);
      fs.symlinkSync(`${s.dir}.real`, s.dir);
    }],
    ["a missing parts folder", (s) => fs.rmSync(s.dir, { recursive: true })],
  ];

  test.each(unsafeFolders)("%s is refused; reinstalling recovers", (_label, change) => {
    const s = setup();
    change(s);
    expect(() => locateVmParts(MANIFEST, s.binary)).toThrow(/refusing to start a VM: .*Reinstall runfree/);
    fs.rmSync(`${s.dir}.real`, { recursive: true, force: true });
    fs.rmSync(s.dir, { recursive: true, force: true });
    install(s.prefix);
    expect(verifyVmParts(locateVmParts(MANIFEST, s.binary), USED)).toHaveLength(4);
  });

  // VM-AST-4 trade-off, accepted by the user 2026-11-23: a group-writable
  // folder or part owned by this user is accepted.
  test("group-writable folders and parts owned by this user are accepted", () => {
    const s = setup();
    for (let p = s.dir; p !== path.dirname(s.prefix); p = path.dirname(p)) fs.chmodSync(p, 0o775);
    fs.chmodSync(path.join(s.dir, "rfconfine"), 0o775);
    fs.chmodSync(path.join(s.dir, VM_PART_KERNEL), 0o664);
    expect(verifyVmParts(locateVmParts(MANIFEST, s.binary), USED)).toHaveLength(4);
  });

  test("a folder owned by another user is refused", () => {
    const s = setup();
    const otherUid: VmPartsFs = { ...DEFAULT_VM_PARTS_FS, uid: fs.statSync(s.dir).uid + 1 };
    if (fs.statSync(s.dir).uid === 0) return; // root owns it: uid 0 is always trusted
    expect(() => locateVmParts(MANIFEST, s.binary, otherUid)).toThrow(/owned by another user/);
  });

  test("a part owned by another user is refused before use", () => {
    const s = setup();
    const me = fs.statSync(s.dir).uid;
    if (me === 0) return; // root owns it: uid 0 is always trusted
    const kernel = path.join(s.dir, VM_PART_KERNEL);
    const foreignKernel: VmPartsFs = {
      ...DEFAULT_VM_PARTS_FS,
      lstat: (p) => {
        const st = DEFAULT_VM_PARTS_FS.lstat(p);
        return st !== undefined && p === kernel ? Object.assign(Object.create(Object.getPrototypeOf(st) as object) as fs.Stats, st, { uid: me + 1 }) : st;
      },
    };
    const parts = locateVmParts(MANIFEST, s.binary, foreignKernel);
    expect(() => verifyVmParts(parts, [VM_PART_KERNEL], foreignKernel)).toThrow(/vmlinuz is owned by another user/);
  });
});

describe("VM part hashes against the compiled-in manifest (VM-AST-3, SEC-18)", () => {
  const tamper: Array<[string, (dir: string) => void, RegExp]> = [
    ["a changed kernel byte", (d) => fs.writeFileSync(path.join(d, "vmlinuz"), "kernel-bytez"), /vmlinuz does not match/],
    ["a missing initramfs", (d) => fs.rmSync(path.join(d, "agent-initrd.cpio.gz")), /missing/],
    ["an extra library beside virtiofsd", (d) => fs.writeFileSync(path.join(d, "virtiofsd/lib/x86_64-linux-gnu/libevil.so"), "x", { mode: 0o644 }), /not in this build's manifest: virtiofsd\/lib\/x86_64-linux-gnu\/libevil.so/],
    ["a changed virtiofsd library", (d) => fs.writeFileSync(path.join(d, "virtiofsd/lib/x86_64-linux-gnu/libc.so.6"), "libz"), /libc.so.6 does not match/],
    ["the loader swapped for a link to the host's", (d) => {
      fs.rmSync(path.join(d, "virtiofsd/lib64/ld-linux-x86-64.so.2"));
      fs.symlinkSync("/lib64/ld-linux-x86-64.so.2", path.join(d, "virtiofsd/lib64/ld-linux-x86-64.so.2"));
    }, /symbolic link/],
    ["a folder inside virtiofsd swapped for a link", (d) => {
      fs.renameSync(path.join(d, "virtiofsd/usr"), path.join(d, "usr-real"));
      fs.symlinkSync(path.join(d, "usr-real"), path.join(d, "virtiofsd/usr"));
    }, /symbolic link|not in this build's manifest/],
    ["rfconfine swapped for a fifo", (d) => {
      fs.rmSync(path.join(d, "rfconfine"));
      execFileSync("mkfifo", [path.join(d, "rfconfine")]);
    }, /not a file/],
    ["a world-writable part", (d) => fs.chmodSync(path.join(d, "rfconfine"), 0o757), /world-writable/],
    ["a world-writable folder inside virtiofsd", (d) => fs.chmodSync(path.join(d, "virtiofsd/usr"), 0o777), /world-writable/],
  ];

  test.each(tamper)("%s is refused before use; reinstalling recovers", (_label, change, message) => {
    const s = setup();
    const parts = locateVmParts(MANIFEST, s.binary);
    change(s.dir);
    expect(() => verifyVmParts(parts, USED)).toThrow(message);
    expect(() => verifyVmParts(parts, USED)).toThrow(/Reinstall runfree/);
    install(s.prefix);
    expect(verifyVmParts(locateVmParts(MANIFEST, s.binary), USED)).toHaveLength(4);
  });

  test("a part the manifest does not name is refused", () => {
    const s = setup();
    const parts = locateVmParts(MANIFEST, s.binary);
    expect(() => verifyVmParts(parts, ["bzImage"])).toThrow(/not in this build's manifest/);
    expect(() => verifyVmParts(parts, ["proxy/"])).toThrow(/folder proxy\/ is not in this build's manifest/);
    expect(() => verifyVmParts(parts, ["../x/"])).toThrow(/bad VM part folder/);
  });

  test("the folder chain is checked again at each use", () => {
    const s = setup();
    const parts = locateVmParts(MANIFEST, s.binary);
    fs.chmodSync(path.join(s.prefix, "libexec"), 0o777);
    expect(() => verifyVmParts(parts, [VM_PART_KERNEL])).toThrow(/world-writable/);
  });
});

describe("VM parts manifest shape", () => {
  const good = () => JSON.parse(JSON.stringify({ version: VERSION, target: "linux-x64", parts: MANIFEST.parts })) as {
    version: string;
    target: string;
    parts: Record<string, string>;
    [k: string]: unknown;
  };
  const cases: Array<[string, (m: ReturnType<typeof good>) => void, RegExp]> = [
    ["a missing required part", (m) => delete m.parts.vmlinuz, /missing required part vmlinuz/],
    ["an upper-case hash", (m) => (m.parts.vmlinuz = "A".repeat(64)), /lowercase hex sha256/],
    ["a short hash", (m) => (m.parts.vmlinuz = "a".repeat(63)), /lowercase hex sha256/],
    ["a name escaping the folder", (m) => (m.parts["../bin/runfree"] = "a".repeat(64)), /bad part name/],
    ["an absolute name", (m) => (m.parts["/etc/passwd"] = "a".repeat(64)), /bad part name/],
    ["a dot segment", (m) => (m.parts["virtiofsd/./x"] = "a".repeat(64)), /bad part name/],
    ["the listing file as a part", (m) => (m.parts.SHA256SUMS = "a".repeat(64)), /bad part name/],
    ["a name that is also a folder", (m) => (m.parts.virtiofsd = "a".repeat(64)), /also a folder/],
    ["an unknown target", (m) => (m.target = "linux-arm64"), /target must be one of linux-x64, darwin-arm64/],
    ["linux-x64 parts under the darwin-arm64 target", (m) => (m.target = "darwin-arm64"), /missing required part Image/],
    ["a loose version", (m) => (m.version = "0.7"), /exact x.y.z/],
    ["an unknown field", (m) => (m.extra = 1), /unexpected field extra/],
    ["no virtiofsd libraries", (m) => delete m.parts["virtiofsd/lib/x86_64-linux-gnu/libc.so.6"], /no libraries/],
    ["a proxy build label without its sha256: prefix", (m) => (m.proxyBuild = "a".repeat(64)), /proxyBuild must be sha256/],
    ["a proxy build label that is not a string", (m) => (m.proxyBuild = 1), /proxyBuild must be sha256/],
  ];
  test("keeps the proxy build label (OLD-2) when it has one, and accepts a manifest without one", () => {
    const label = `sha256:${"b".repeat(64)}`;
    expect(parseVmPartsManifest({ ...good(), proxyBuild: label }, "parts-manifest.json").proxyBuild).toBe(label);
    expect(parseVmPartsManifest(good(), "parts-manifest.json").proxyBuild).toBeUndefined();
  });
  test.each(cases)("%s is refused", (_label, change, message) => {
    const m = good();
    change(m);
    expect(() => parseVmPartsManifest(m, "parts-manifest.json")).toThrow(message);
  });

  test("darwin-arm64 (plan phase M): the guest parts, the arm64 proxy image and the Mac helper (rf-vz, also the lock helper) are required; no rfconfine or virtiofsd", () => {
    const guest = {
      Image: sha("arm64 kernel"),
      "agent-initrd.cpio.gz": sha("a"),
      "converter-initrd.cpio.gz": sha("c"),
      "proxy.squashfs": sha("p"),
      "oauth-blank.ext4": sha("o"),
      "licenses/linux-image.copyright": sha("l"),
    };
    const darwin: Record<string, string> = { ...guest, [VM_PART_VZ_LAUNCHER]: sha("vz") };
    expect(VM_REQUIRED_PARTS_BY_TARGET["darwin-arm64"]).toEqual([
      VM_PART_KERNEL_IMAGE,
      VM_PART_AGENT_INITRD,
      VM_PART_CONVERTER_INITRD,
      VM_PART_PROXY_IMAGE,
      VM_PART_OAUTH_BLANK,
      VM_PART_VZ_LAUNCHER,
    ]);
    expect(VM_HOST_BUILT_PARTS_BY_TARGET).toEqual({ "linux-x64": [], "darwin-arm64": [VM_PART_VZ_LAUNCHER] });
    const m = parseVmPartsManifest({ version: VERSION, target: "darwin-arm64", parts: darwin }, "darwin");
    expect(m.target).toBe("darwin-arm64");
    // No Rust lock helper: rf-vz is the lock helper too (user decision 2026-11-29).
    expect(VM_REQUIRED_PARTS_BY_TARGET["darwin-arm64"]).not.toContain("rflock");
    expect(Object.keys(m.parts)).toEqual(expect.arrayContaining([VM_PART_VZ_LAUNCHER]));
    for (const helper of [VM_PART_VZ_LAUNCHER]) {
      const { [helper]: _gone, ...without } = darwin;
      expect(() => parseVmPartsManifest({ version: VERSION, target: "darwin-arm64", parts: without }, "darwin")).toThrow(new RegExp(`missing required part ${helper}`));
    }
    // The Linux build's folder, before a Mac adds the helpers: only with withoutHostBuilt, which waives nothing else.
    expect(Object.keys(parseVmPartsManifest({ version: VERSION, target: "darwin-arm64", parts: guest }, "darwin", { withoutHostBuilt: true }).parts)).not.toContain(VM_PART_VZ_LAUNCHER);
    const { Image: _kernel, ...noKernel } = guest;
    expect(() => parseVmPartsManifest({ version: VERSION, target: "darwin-arm64", parts: noKernel }, "darwin", { withoutHostBuilt: true })).toThrow(/missing required part Image/);
    const { "proxy.squashfs": _proxy, ...noProxy } = guest;
    expect(() => parseVmPartsManifest({ version: VERSION, target: "darwin-arm64", parts: noProxy }, "darwin", { withoutHostBuilt: true })).toThrow(/missing required part proxy.squashfs/);
    const { "oauth-blank.ext4": _blank, ...noBlank } = guest;
    expect(() => parseVmPartsManifest({ version: VERSION, target: "darwin-arm64", parts: noBlank }, "darwin", { withoutHostBuilt: true })).toThrow(/missing required part oauth-blank.ext4/);
    // linux-x64 has no host-built parts: the option waives nothing there.
    const { rfconfine: _rfconfine, ...noConfine } = good().parts;
    expect(() => parseVmPartsManifest({ ...good(), parts: noConfine }, "linux", { withoutHostBuilt: true })).toThrow(/missing required part rfconfine/);
  });
});
